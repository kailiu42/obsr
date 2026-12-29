//! One durable controller execution per assigned attempt.

use std::{
    collections::HashSet,
    io, str,
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_kube::PodLogs;
use obsr_proto::{
    capability::CapabilityToken,
    dataplane::validate_result_name,
    worker::v1::{
        BeginUploadRequest, BeginUploadResponse, CancelMode, JobOutcome, ResolveInputsRequest,
        ResolveInputsResponse, ResourceTelemetry, ResultFile,
    },
};
use obsr_storage_client::v1::MAX_RESULT_FILES;
use prost::Message as _;
use serde_json::{Value, json};
use tokio::{
    fs,
    io::AsyncWriteExt as _,
    sync::mpsc,
    time::{self, Instant},
};

use crate::{
    pod,
    resources::MIB,
    slot::{DrainCause, Event, Failure, Job},
};

use super::{
    Controller, POLL, has_owner, job_name,
    manifest::{self, JobSpec},
    monitor::{self, Outcome},
    name, scratch,
    state::{self, DISCARD, NATIVE_RESULT, Progress, REJECT, RESULT},
    uid,
};

const MAX_REBUILDS: u8 = 2;
const PULL_SECONDS: u64 = 300;
const SCHEDULE_SECONDS: u64 = 600;
const LOG_POLL: Duration = Duration::from_millis(250);
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(15);
const INPUTS: &str = "inputs.pb";

pub(crate) enum Completion {
    Report(Report),
    Unschedulable,
    Discard,
}

#[derive(prost::Message)]
pub(crate) struct Report {
    #[prost(int32, tag = "1")]
    pub(crate) outcome: i32,
    #[prost(message, repeated, tag = "2")]
    pub(crate) files: Vec<ResultFile>,
    #[prost(message, optional, boxed, tag = "3")]
    pub(crate) telemetry: Option<Box<ResourceTelemetry>>,
}

impl Report {
    pub(crate) fn failure(outcome: JobOutcome) -> Self {
        Self {
            outcome: outcome.into(),
            files: Vec::new(),
            telemetry: None,
        }
    }

    fn publishable(&self) -> bool {
        matches!(
            JobOutcome::try_from(self.outcome),
            Ok(JobOutcome::Succeeded | JobOutcome::Genbuildreqs | JobOutcome::Unchanged)
        )
    }
}

enum Decision {
    Wait,
    Report(JobOutcome),
    Manifest,
    Reject,
    Discard,
    ReplaceNode,
}

fn decide(outcome: Outcome, progress: &mut Progress, now: u64) -> Decision {
    if outcome != Outcome::Unschedulable {
        progress.wait_since = None;
    }
    if outcome != Outcome::ImagePull {
        progress.pull_since = None;
    }
    match outcome {
        Outcome::Running => Decision::Wait,
        Outcome::Succeeded => Decision::Manifest,
        Outcome::OomKilled | Outcome::DiskLimit | Outcome::DeadlineExceeded => {
            Decision::Report(JobOutcome::Failed)
        }
        Outcome::PhaseFailed => Decision::Report(JobOutcome::Failed),
        Outcome::Badhost | Outcome::NativePreflightFailed => Decision::Report(JobOutcome::Badhost),
        Outcome::Fenced => Decision::Discard,
        Outcome::NodeFailure => Decision::ReplaceNode,
        Outcome::Unschedulable
            if now.saturating_sub(*progress.wait_since.get_or_insert(now)) >= SCHEDULE_SECONDS =>
        {
            if progress.started {
                Decision::Report(JobOutcome::Badhost)
            } else {
                Decision::Reject
            }
        }
        Outcome::ImagePull
            if now.saturating_sub(*progress.pull_since.get_or_insert(now)) >= PULL_SECONDS =>
        {
            Decision::ReplaceNode
        }
        Outcome::Unschedulable | Outcome::ImagePull => Decision::Wait,
    }
}

impl Controller {
    pub(crate) async fn execute(
        &self,
        job: &Job,
        xml: &[u8],
        events: &mpsc::UnboundedSender<Event>,
    ) -> Completion {
        self.execute_with_clock(job, xml, events, state::now, LOG_POLL)
            .await
    }

    pub(super) async fn execute_with_clock(
        &self,
        job: &Job,
        xml: &[u8],
        events: &mpsc::UnboundedSender<Event>,
        clock: impl Fn() -> u64 + Send + Sync,
        poll_interval: Duration,
    ) -> Completion {
        let mut cancel = job.cancel.clone();
        let mut progress = match Progress::load(&job.root) {
            Ok(progress) => progress,
            Err(_) => {
                if self.scratch.is_some() {
                    let current = job_name(job.id, job.attempt, 0);
                    if let Err(error) = self.retire_scratch(&job.root, &current).await {
                        job.drain_host(
                            events,
                            DrainCause::with_error(
                                "kube_cleanup",
                                error.context(
                                    "retiring native scratch after failing to load progress",
                                ),
                            ),
                        );
                    }
                }
                return Completion::Report(Report::failure(JobOutcome::Badhost));
            }
        };
        let attempt = async {
            if state::read_optional(&job.root, DISCARD)?.is_some() {
                return Ok(Completion::Discard);
            }
            if state::read_optional(&job.root, REJECT)?.is_some() {
                return Ok(Completion::Unschedulable);
            }
            if let Some(result) = state::read_optional(&job.root, NATIVE_RESULT)? {
                let report = Report::decode(result.as_slice())?;
                ensure!(
                    self.scratch.is_some() && report.publishable(),
                    "invalid retired native result"
                );
                return Ok(Completion::Report(report));
            }
            if let Some(result) = state::read_optional(&job.root, RESULT)? {
                let report = Report::decode(result.as_slice())?;
                if self.scratch.is_some() && report.publishable() {
                    return Ok(Completion::Discard);
                }
                return Ok(Completion::Report(report));
            }
            self.run(job, xml, events, &mut progress, &clock, poll_interval)
                .await
        };
        let mut completed = tokio::select! {
            biased;
            changed = async { cancel.wait_for(|mode| *mode != CancelMode::Unspecified).await.map(|value| *value) } => {
                let Ok(mode) = changed else {
                    // Shutdown drops the session senders without cancelling the Pod.
                    return std::future::pending().await;
                };
                match mode {
                    CancelMode::Discard => Completion::Discard,
                    CancelMode::Badhost => Completion::Report(Report::failure(JobOutcome::Badhost)),
                    _ => Completion::Report(Report::failure(JobOutcome::Failed)),
                }
            }
            result = attempt => match result {
                Ok(result) => result,
                Err(error) => {
                    tracing::warn!(job_id = job.id, %error, "Kubernetes execution did not complete");
                    let _ = crate::executor::note(&job.root, "Kubernetes execution did not complete").await;
                    Completion::Report(Report::failure(JobOutcome::Badhost))
                }
            }
        };
        // Only store publishable native results after retirement succeeds. A
        // restart before then must recheck live evidence or fail closed.
        let native_success = self.scratch.is_some()
            && matches!(&completed, Completion::Report(report) if report.publishable());
        let mut durable = if native_success {
            Ok(())
        } else {
            persist_completion(&job.root, &completed, self.scratch.is_some())
        };
        let current = job_name(job.id, job.attempt, progress.round);
        let cleanup = if self.scratch.is_some()
            || scratch::Attempt::load(&job.root).is_ok_and(|attempt| attempt.is_some())
        {
            self.retire_scratch(&job.root, &current).await
        } else if durable.is_ok() {
            self.delete_job(&current).await
        } else {
            Ok(())
        };
        if let Err(error) = cleanup {
            job.drain_host(events, DrainCause::with_error("kube_cleanup", error));
            if native_success {
                completed = Completion::Discard;
            }
        }
        if native_success {
            if job.current_lease().is_none() || *cancel.borrow() != CancelMode::Unspecified {
                completed = Completion::Discard;
            }
            durable = persist_completion(&job.root, &completed, true);
        }
        if let Err(error) = durable {
            job.drain_host(
                events,
                DrainCause::with_error("completion_persistence", error),
            );
            return Completion::Report(Report::failure(JobOutcome::Badhost));
        }
        completed
    }

    async fn run(
        &self,
        job: &Job,
        xml: &[u8],
        events: &mpsc::UnboundedSender<Event>,
        progress: &mut Progress,
        clock: &(impl Fn() -> u64 + Sync),
        poll_interval: Duration,
    ) -> Result<Completion> {
        let grant = job
            .grant
            .as_ref()
            .context("missing Kubernetes resource grant")?;
        let charged = grant
            .charged
            .context("missing Kubernetes charged resources")?;
        let config = &job.runtime.config;
        let build = &config.build;
        let Ok(info) = crate::pod::parse_buildinfo(xml) else {
            return report_note(job, JobOutcome::Failed, "invalid buildinfo").await;
        };
        if info.check == Some(false) && !crate::recipe_checks::accepted(&job.runtime) {
            return report_note(
                job,
                JobOutcome::Failed,
                crate::recipe_checks::NATIVE_REQUIRED,
            )
            .await;
        }
        if let Some(native) = &self.cfg.native {
            ensure!(
                native.accepts(grant)
                    && crate::executor::native::supports(xml, &config.worker.hostarch, false),
                "assignment does not match the native RPM profile"
            );
        }
        let meta = match crate::executor::meta::render(&info) {
            Ok(meta) => meta,
            Err(_) => return report_note(job, JobOutcome::Failed, "invalid buildinfo").await,
        };
        state::atomic(&job.root, ".build.meta", meta.as_bytes())?;
        if progress.deadline == 0 {
            progress.began = clock();
            progress.deadline = progress
                .began
                .saturating_add(build.timeout.as_secs().max(1));
            progress.last_log = progress.began;
            progress.save(&job.root)?;
        }
        let log = fs::OpenOptions::new()
            .write(true)
            .append(true)
            .open(job.root.join(".build.log"))
            .await?;
        log.set_len(progress.log_bytes).await?;
        let mut log = BuildLogs {
            log,
            stream: None,
            frame: Vec::new(),
        };
        loop {
            if self.scratch.is_some() && job.current_lease().is_none() {
                return Ok(Completion::Discard);
            }
            let remaining = progress.deadline.saturating_sub(clock());
            if remaining == 0 {
                return report_note(job, JobOutcome::Failed, "Kubernetes build timed out").await;
            }
            let current = job_name(job.id, job.attempt, progress.round);
            if let Some(replacement) = progress.replacement.take() {
                ensure!(
                    self.scratch.is_none(),
                    "native scratch does not permit a node replacement"
                );
                self.delete_job(&current).await?;
                if replacement.wait_for_ticket {
                    // The Pod may still run on a disconnected node. Stop
                    // extending its ticket and let the final projection expire.
                    let wait = progress.ticket_until.saturating_sub(clock());
                    if wait >= remaining {
                        return report_note(
                            job,
                            JobOutcome::Badhost,
                            "Kubernetes node failure; old ticket did not expire before deadline",
                        )
                        .await;
                    }
                    time::sleep(Duration::from_secs(wait)).await;
                } else {
                    self.wait_removed(&current, Instant::now() + Duration::from_secs(60))
                        .await?;
                }
                progress.retry(&replacement.node);
                progress.last_log = clock();
                log.stream = None;
                log.frame.clear();
                log.append(
                    progress,
                    b"\n[worker] retrying build on another Kubernetes node\n",
                )
                .await?;
                log.log.sync_data().await?;
                progress.save(&job.root)?;
                continue;
            }
            let spec = JobSpec {
                name: &current,
                charged_cpu_millis: charged.cpu_millis,
                cpu_limit_millis: grant.cpu_limit_millis,
                memory_bytes: charged.memory_bytes,
                disk_bytes: self.cfg.disk_overhead_mib * MIB
                    + if self.scratch.is_some() {
                        0
                    } else {
                        charged.disk_bytes
                    },
                deadline_seconds: remaining,
                excluded_nodes: &progress.excluded,
            };
            let mut scratch = if let Some(native) = &self.cfg.native {
                let node = self.native_node(native).await?;
                native.boot(&node)?;
                let mut attempt = match scratch::Attempt::load(&job.root)? {
                    Some(attempt) => {
                        ensure!(
                            native.matches(&self.cfg, &attempt, &current)
                                && attempt.request.d.0 == charged.disk_bytes
                                && attempt.request.i.0 == native.input_bytes
                                && attempt.request.a.0 == native.output_bytes
                                && attempt.request.expiry.0 == progress.deadline,
                            "durable scratch attempt does not match the assigned grant"
                        );
                        attempt
                    }
                    None => {
                        let attempt = native.plan(
                            &self.cfg,
                            current.clone(),
                            Some(charged.disk_bytes),
                            progress.deadline,
                        );
                        attempt.save(&job.root)?;
                        attempt
                    }
                };
                if attempt.id.is_none() {
                    let broker = self.native().1;
                    attempt.id = Some(match broker.reserve(&attempt.request).await {
                        Ok(id) => id,
                        Err(error)
                            if error.downcast_ref::<obsr_scratch::protocol::Error>()
                                == Some(&obsr_scratch::protocol::Error::Capacity) =>
                        {
                            return Ok(Completion::Unschedulable);
                        }
                        Err(error) => return Err(error),
                    });
                    attempt.save(&job.root)?;
                }
                Some(attempt)
            } else {
                ensure!(
                    scratch::Attempt::load(&job.root)?.is_none(),
                    "durable scratch attempt does not permit legacy execution"
                );
                None
            };
            let object = match self.get("jobs", &current).await? {
                Some(object) => object,
                None if scratch
                    .as_ref()
                    .is_some_and(|attempt| attempt.job_uid.is_some()) =>
                {
                    return report_note(
                        job,
                        JobOutcome::Badhost,
                        "registered native Kubernetes Job disappeared",
                    )
                    .await;
                }
                None if progress.transfer_started => {
                    return report_note(
                        job,
                        JobOutcome::Badhost,
                        "Kubernetes Job disappeared after artifact transfer began",
                    )
                    .await;
                }
                None => {
                    // Pagination/transport errors must never look like a missing Job.
                    if info.check == Some(false) && !crate::recipe_checks::accepted(&job.runtime) {
                        return report_note(
                            job,
                            JobOutcome::Failed,
                            crate::recipe_checks::NATIVE_REQUIRED,
                        )
                        .await;
                    }
                    let manifest = match (&scratch, &self.cfg.native) {
                        (Some(attempt), Some(native)) => {
                            if job.current_lease().is_none() {
                                return Ok(Completion::Discard);
                            }
                            manifest::native_job(
                                &self.cfg,
                                &spec,
                                &attempt.id()?.to_string(),
                                &native.node_name,
                            )
                        }
                        _ => manifest::job(&self.cfg, &spec),
                    };
                    self.create("jobs", &current, &manifest).await?
                }
            };
            let job_uid = uid(&object)?;
            if let Some(attempt) = &mut scratch {
                if job.current_lease().is_none() {
                    return Ok(Completion::Discard);
                }
                if attempt.release.is_some() {
                    if !attempt.owns_job(&object)? {
                        self.quarantine_native(
                            job,
                            events,
                            DrainCause::new("kube_native_job_ownership"),
                        );
                        return Ok(Completion::Discard);
                    }
                } else {
                    self.register_scratch(&job.root, attempt, &object).await?;
                }
            }
            if monitor::deadline_exceeded(&object) {
                return report_note(job, JobOutcome::Failed, "Kubernetes build timed out").await;
            }
            if self.get("configmaps", &current).await?.is_none() {
                let resolved = match input_manifest(job).await {
                    Ok(resolved) => resolved,
                    Err(Failure::Fenced) => return Ok(Completion::Discard),
                    Err(_) => {
                        return report_note(
                            job,
                            JobOutcome::Badhost,
                            "cannot resolve Kubernetes build inputs",
                        )
                        .await;
                    }
                };
                let (trusted_origins, storage_ca) = config.pod_storage()?;
                let input = pod::Payload {
                    buildinfo: xml.to_vec(),
                    inputs: resolved.encode_to_vec(),
                    trusted_origins,
                    storage_ca,
                    jobs: grant.jobs,
                    job_id: job.id,
                    worker_id: config.worker.id.clone(),
                    native: self.cfg.native.as_ref().map(|native| pod::NativeInput {
                        attempt: job.attempt,
                        grant: grant.encode_to_vec(),
                        wall_timeout_ms: u64::try_from(build.timeout.as_millis())
                            .unwrap_or(u64::MAX)
                            .min(remaining.saturating_mul(1000))
                            .max(1),
                        max_log_bytes: build.logsizelimit,
                        input_bytes: native.input_bytes,
                        output_bytes: native.output_bytes,
                    }),
                };
                let encoded = match input.encode() {
                    Ok(encoded) => encoded,
                    Err(_) => {
                        return report_note(
                            job,
                            JobOutcome::Failed,
                            "Kubernetes build inputs exceed the ConfigMap limit",
                        )
                        .await;
                    }
                };
                self.companion(
                    "configmaps",
                    &current,
                    job_uid,
                    "ConfigMap",
                    "binaryData",
                    json!({"input.gz": STANDARD.encode(encoded)}),
                )
                .await?;
            }
            let mut projected = None;
            let mut attempted_final_snapshot = false;
            let mut consumed = scratch.is_none();
            let mut next_gate_poll = Instant::now();
            loop {
                if scratch.is_some() && job.current_lease().is_none() {
                    return Ok(Completion::Discard);
                }
                let now = clock();
                if now >= progress.deadline {
                    return report_note(job, JobOutcome::Failed, "Kubernetes build timed out")
                        .await;
                }
                let Some(current_job) = self.get("jobs", &current).await? else {
                    return report_note(job, JobOutcome::Badhost, "Kubernetes Job disappeared")
                        .await;
                };
                ensure!(
                    uid(&current_job)? == job_uid,
                    "Kubernetes Job identity changed"
                );
                if monitor::deadline_exceeded(&current_job) {
                    return report_note(job, JobOutcome::Failed, "Kubernetes build timed out")
                        .await;
                }
                let ticket = job.cap.borrow().clone();
                if projected.as_ref().is_none_or(|(previous, enabled)| {
                    previous != &ticket || *enabled != progress.transfer_started
                }) {
                    match self
                        .project(job, &current, job_uid, &ticket, progress)
                        .await
                    {
                        Ok(true) => projected = Some((ticket, progress.transfer_started)),
                        Ok(false) => {}
                        Err(Failure::Fenced) => return Ok(Completion::Discard),
                        Err(Failure::Retry) => {}
                        Err(Failure::Outcome(outcome)) => {
                            return report_note(
                                job,
                                outcome,
                                "could not project Kubernetes job ticket",
                            )
                            .await;
                        }
                    }
                }
                let Some(pod_object) = self.pod(&current, job_uid).await? else {
                    if scratch
                        .as_ref()
                        .is_some_and(|attempt| attempt.release.is_some())
                    {
                        return report_note(
                            job,
                            JobOutcome::Badhost,
                            "native Kubernetes Pod disappeared after scratch evidence was verified",
                        )
                        .await;
                    }
                    let waiting_since = *progress.wait_since.get_or_insert(now);
                    if now.saturating_sub(waiting_since) >= SCHEDULE_SECONDS {
                        return report_note(
                            job,
                            JobOutcome::Badhost,
                            "Kubernetes Job did not create a Pod",
                        )
                        .await;
                    }
                    progress.save(&job.root)?;
                    time::sleep(POLL).await;
                    continue;
                };
                let pod_name = name(&pod_object)?;
                let status = monitor::classify(&pod_object);
                if scratch.is_some() && status.outcome == Outcome::NativePreflightFailed {
                    self.quarantine_native(job, events, DrainCause::new("kube_native_preflight"));
                }
                if let Some(attempt) = &mut scratch {
                    if status.outcome == Outcome::Succeeded
                        || (consumed
                            && status.outcome == Outcome::Running
                            && Instant::now() >= next_gate_poll)
                    {
                        if !self
                            .accept_scratch_evidence(job, attempt, &pod_object, clock, events)
                            .await
                        {
                            return Ok(Completion::Discard);
                        }
                        consumed = true;
                        next_gate_poll = Instant::now() + POLL;
                    } else if !consumed
                        && status.scheduled
                        && status.outcome == Outcome::Running
                        && Instant::now() >= next_gate_poll
                    {
                        let gated = self
                            .scratch_gate(&job.root, attempt, &pod_object, now, Some(job))
                            .await;
                        let gated = match gated {
                            Err(error) if error.is::<scratch::GeometryMismatch>() => {
                                self.quarantine_native(
                                    job,
                                    events,
                                    DrainCause::with_error("kube_native_scratch_geometry", error),
                                );
                                if job.current_lease().is_none() || attempt.release.is_some() {
                                    return Ok(Completion::Discard);
                                }
                                return report_note(
                                    job,
                                    JobOutcome::Badhost,
                                    "native RPM scratch geometry verification failed; profile quarantined",
                                )
                                .await;
                            }
                            result => result,
                        };
                        if job.current_lease().is_none() {
                            return Ok(Completion::Discard);
                        }
                        consumed = match gated {
                            Ok(consumed) => consumed,
                            Err(error) if attempt.release.is_some() => {
                                if progress.started {
                                    self.quarantine_native(
                                        job,
                                        events,
                                        DrainCause::with_error(
                                            "kube_native_scratch_release",
                                            error,
                                        ),
                                    );
                                } else {
                                    tracing::warn!(job_id = job.id, %error, "native scratch release could not be recovered");
                                }
                                return Ok(Completion::Discard);
                            }
                            Err(error) => return Err(error),
                        };
                        next_gate_poll = Instant::now() + POLL;
                    }
                }
                if status.scheduled && consumed && !progress.started {
                    progress.started = true;
                    progress.last_log = now;
                    progress.save(&job.root)?;
                    let _ = events.send(Event::Started(job.slot, job.id, job.attempt));
                }
                progress.transfer_started |= status.transfer_started;
                let decision = decide(status.outcome, progress, now);
                match decision {
                    Decision::Wait if consumed && status.build_terminated => {
                        if !std::mem::replace(&mut attempted_final_snapshot, true) {
                            log.finish(self, pod_name, progress, job).await?;
                        }
                    }
                    Decision::Wait if consumed && progress.started && !attempted_final_snapshot => {
                        log.follow(self, pod_name, progress, job).await?;
                    }
                    Decision::Report(_) | Decision::Manifest | Decision::ReplaceNode => {
                        log.finish(self, pod_name, progress, job).await?;
                    }
                    _ => {}
                }
                progress.save(&job.root)?;
                match decision {
                    Decision::Wait => {
                        if progress.log_bytes >= build.logsizelimit
                            || (!attempted_final_snapshot
                                && progress.started
                                && now.saturating_sub(progress.last_log)
                                    >= build.logidlelimit.as_secs().max(1))
                        {
                            return report_note(
                                job,
                                JobOutcome::Failed,
                                "Kubernetes build log limit reached",
                            )
                            .await;
                        }
                    }
                    Decision::Reject => return Ok(Completion::Unschedulable),
                    Decision::Discard => return Ok(Completion::Discard),
                    Decision::Report(outcome) => {
                        match status.outcome {
                            Outcome::NativePreflightFailed => {
                                return report_note(
                                    job,
                                    outcome,
                                    "native RPM sandbox verification failed; profile quarantined",
                                )
                                .await;
                            }
                            Outcome::Badhost => {
                                return report_note(
                                    job,
                                    outcome,
                                    "Kubernetes build phase infrastructure failed",
                                )
                                .await;
                            }
                            Outcome::PhaseFailed => {
                                return report_note(job, outcome, "Kubernetes build phase failed")
                                    .await;
                            }
                            _ => {}
                        }
                        let resource_failure =
                            matches!(status.outcome, Outcome::OomKilled | Outcome::DiskLimit);
                        let telemetry = resource_failure.then(|| {
                            let mut sample = progress.sample().unwrap_or_default();
                            if status.outcome == Outcome::OomKilled {
                                sample.oom_kills =
                                    Some(sample.oom_kills.unwrap_or_default().max(1));
                            } else {
                                sample.disk_evictions = Some(1);
                            }
                            sample
                        });
                        return Ok(Completion::Report(Report {
                            outcome: outcome.into(),
                            files: Vec::new(),
                            telemetry: telemetry.map(Box::new),
                        }));
                    }
                    Decision::Manifest => {
                        if progress.log_bytes >= build.logsizelimit {
                            return report_note(
                                job,
                                JobOutcome::Failed,
                                "Kubernetes build log limit reached",
                            )
                            .await;
                        }
                        let result = self.result(pod_name).await?;
                        let files = checked_manifest(result.outcome, result.files)?;
                        let telemetry = result.telemetry.or_else(|| progress.sample());
                        if matches!(
                            result.outcome,
                            JobOutcome::Succeeded
                                | JobOutcome::Genbuildreqs
                                | JobOutcome::Unchanged
                        ) {
                            let resolved = input_manifest(job).await.map_err(|_| {
                                anyhow::anyhow!("missing trusted Kubernetes build input provenance")
                            })?;
                            let ctx = pod::MetadataContext {
                                hostarch: &config.worker.hostarch,
                                worker_id: &config.worker.id,
                                job_id: job.id,
                                outcome: result.outcome,
                                started: UNIX_EPOCH + Duration::from_secs(progress.began),
                                telemetry: telemetry.as_ref(),
                            };
                            match fs::remove_dir_all(job.root.join(pod::METADATA_DIR)).await {
                                Ok(()) => {}
                                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                                Err(error) => return Err(error.into()),
                            }
                            for path in pod::render_metadata(&job.root, xml, &resolved, ctx)
                                .await?
                                .into_values()
                            {
                                fs::File::open(path).await?.sync_all().await?;
                            }
                        }
                        // A successful Pod is not authority to publish: its
                        // transfer log may arrive after scratch was revoked.
                        // This also verifies a terminal Pod seen after restart.
                        if let Some(attempt) = &scratch
                            && !self
                                .accept_scratch_evidence(job, attempt, &pod_object, clock, events)
                                .await
                        {
                            return Ok(Completion::Discard);
                        }
                        return Ok(Completion::Report(Report {
                            outcome: result.outcome.into(),
                            files,
                            telemetry: telemetry.map(Box::new),
                        }));
                    }
                    Decision::ReplaceNode => {
                        if scratch.is_some() {
                            return report_note(job, JobOutcome::Badhost,
                                "pinned scratch node failed; a dispatcher retry requires a fresh attempt").await;
                        }
                        let Some(node) = status.node.filter(|_| {
                            !progress.transfer_started && progress.round < MAX_REBUILDS
                        }) else {
                            return report_note(
                                job,
                                JobOutcome::Badhost,
                                "Kubernetes node failure; cannot retry execution",
                            )
                            .await;
                        };
                        progress.replacement = Some(state::Replacement {
                            node: node.to_owned(),
                            wait_for_ticket: status.outcome == Outcome::NodeFailure
                                && !matches!(
                                    pod_object["status"]["reason"].as_str(),
                                    Some("Evicted" | "Preempted" | "Shutdown")
                                ),
                        });
                        progress.save(&job.root)?;
                        break;
                    }
                }
                time::sleep(poll_interval).await;
            }
        }
    }

    async fn accept_scratch_evidence(
        &self,
        job: &Job,
        attempt: &scratch::Attempt,
        pod: &Value,
        clock: &impl Fn() -> u64,
        events: &mpsc::UnboundedSender<Event>,
    ) -> bool {
        let Some(lease) = job.current_lease() else {
            return false;
        };
        let verified = async {
            let (profile, broker) = self.native();
            let node = self.native_node(profile).await?;
            let boot = profile.boot(&node)?;
            let status = broker.status(attempt.id()?).await?;
            // Normal teardown preserves released evidence on the platform.
            // A revoked/missing revision must never be reissued here.
            ensure!(
                status.consumed
                    && status
                        .verify(profile, attempt, pod, boot, clock())?
                        .is_none(),
                "scratch release was not consumed"
            );
            Ok::<_, anyhow::Error>(())
        };
        match time::timeout_at(lease.deadline, verified).await {
            Ok(Ok(())) => job.current_lease().is_some(),
            Ok(Err(error)) => {
                self.quarantine_native(
                    job,
                    events,
                    DrainCause::with_error("kube_native_scratch_evidence", error),
                );
                false
            }
            Err(_) => false,
        }
    }

    async fn companion(
        &self,
        kind: &str,
        name: &str,
        owner: &str,
        api_kind: &str,
        key: &str,
        data: Value,
    ) -> Result<()> {
        let mut body = json!({
            "apiVersion":"v1", "kind":api_kind,
            "metadata":{"name":name, "labels":manifest::labels(&self.cfg),
                "ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","name":name,"uid":owner}]},
            (key): data,
        });
        if kind == "configmaps" {
            body["immutable"] = json!(true);
        }
        let object = self.create(kind, name, &body).await?;
        ensure!(
            has_owner(&object, owner),
            "Kubernetes companion has wrong Job owner"
        );
        Ok(())
    }

    async fn project(
        &self,
        job: &Job,
        name: &str,
        owner: &str,
        ticket: &CapabilityToken,
        progress: &mut Progress,
    ) -> Result<bool, Failure> {
        let upload: BeginUploadResponse = job
            .rpc(
                |_| {
                    Ok(BeginUploadRequest {
                        job_id: job.id,
                        attempt: job.attempt,
                    })
                },
                |mut client, request| async move { client.begin_upload(request).await },
            )
            .await?;
        if *job.cap.borrow() != *ticket {
            return Ok(false);
        }
        progress.ticket_until = progress.ticket_until.max(upload.expires_at);
        progress
            .save(&job.root)
            .map_err(|_| Failure::Outcome(JobOutcome::Badhost))?;
        let upload = if progress.transfer_started {
            STANDARD.encode(STANDARD.encode(upload.encode_to_vec()))
        } else {
            String::new()
        };
        let data = json!({
            "token": STANDARD.encode(ticket.as_str()),
            "upload": upload,
        });
        match self.get("secrets", name).await {
            Ok(Some(secret)) if has_owner(&secret, owner) => {
                let patch = json!({"metadata":{"resourceVersion":secret["metadata"]["resourceVersion"]},"data":data});
                self.client
                    .merge_patch(&self.resource("secrets", name), &patch)
                    .await
                    .map_err(|_| Failure::Retry)?;
            }
            Ok(Some(_)) => return Err(Failure::Outcome(JobOutcome::Badhost)),
            Ok(None) => self
                .companion("secrets", name, owner, "Secret", "data", data)
                .await
                .map_err(|_| Failure::Retry)?,
            Err(_) => return Err(Failure::Retry),
        }
        Ok(true)
    }

    async fn result(&self, pod_name: &str) -> Result<pod::Manifest> {
        time::timeout(SNAPSHOT_TIMEOUT, async {
            let mut logs = self
                .client
                .snapshot_pod_logs(&self.cfg.namespace, pod_name, "transfer")
                .await?;
            let mut frame = Vec::new();
            let mut result = None;
            while let Some(chunk) = logs.chunk().await? {
                for part in chunk.as_ref().split_inclusive(|byte| *byte == b'\n') {
                    if let Some(text) = line(&mut frame, part)? {
                        if let Some(manifest) = pod::Manifest::decode(text)? {
                            if let Some(previous) = &result {
                                ensure!(
                                    *previous == manifest,
                                    "conflicting Kubernetes artifact manifests"
                                );
                            } else {
                                result = Some(manifest);
                            }
                        }
                        frame.clear();
                    }
                }
            }
            result.context("missing Kubernetes artifact manifest")
        })
        .await
        .context("timed out reading Kubernetes artifact manifest")?
    }
}

async fn input_manifest(job: &Job) -> Result<ResolveInputsResponse, Failure> {
    if let Some(bytes) = state::read_optional(&job.root, INPUTS)
        .map_err(|_| Failure::Outcome(JobOutcome::Badhost))?
    {
        return ResolveInputsResponse::decode(bytes.as_slice())
            .map_err(|_| Failure::Outcome(JobOutcome::Badhost));
    }
    let response = job
        .rpc(
            |_| {
                Ok(ResolveInputsRequest {
                    job_id: job.id,
                    attempt: job.attempt,
                })
            },
            |mut client, request| async move { client.resolve_inputs(request).await },
        )
        .await?;
    state::atomic(&job.root, INPUTS, &response.encode_to_vec())
        .map_err(|_| Failure::Outcome(JobOutcome::Badhost))?;
    Ok(response)
}

async fn report_note(job: &Job, outcome: JobOutcome, note: &str) -> Result<Completion> {
    crate::executor::note(&job.root, note).await?;
    Ok(Completion::Report(Report::failure(outcome)))
}

fn persist_completion(root: &std::path::Path, result: &Completion, native: bool) -> Result<()> {
    match result {
        Completion::Report(report) => state::atomic(
            root,
            if native && report.publishable() {
                NATIVE_RESULT
            } else {
                RESULT
            },
            &report.encode_to_vec(),
        ),
        Completion::Unschedulable => state::atomic(root, REJECT, b""),
        Completion::Discard if native => state::atomic(root, DISCARD, b""),
        Completion::Discard => Ok(()),
    }
}

fn checked_manifest(outcome: JobOutcome, files: Vec<ResultFile>) -> Result<Vec<ResultFile>> {
    let publishes = matches!(
        outcome,
        JobOutcome::Succeeded | JobOutcome::Genbuildreqs | JobOutcome::Unchanged
    );
    ensure!(
        (publishes || files.is_empty()) && files.len() <= MAX_RESULT_FILES - 4,
        "invalid Kubernetes artifact count"
    );
    let mut names = HashSet::with_capacity(files.len());
    for file in &files {
        ensure!(
            validate_result_name(&file.name).is_ok()
                && !matches!(
                    file.name.as_str(),
                    "logfile" | "meta" | "_buildenv" | "_statistics"
                )
                && names.insert(file.name.as_str())
                && valid_hex(&file.sha256, 64)
                && valid_hex(&file.md5, 32),
            "invalid Kubernetes artifact manifest"
        );
    }
    Ok(files)
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn line<'a>(frame: &'a mut Vec<u8>, part: &[u8]) -> Result<Option<&'a str>> {
    ensure!(
        frame.len().saturating_add(part.len()) <= pod::MAX_FRAME_BYTES,
        "oversize Kubernetes execution frame"
    );
    frame.extend_from_slice(part);
    if part.ends_with(b"\n") {
        Ok(Some(str::from_utf8(frame)?.trim_end_matches(['\r', '\n'])))
    } else {
        Ok(None)
    }
}

struct BuildLogs {
    log: fs::File,
    stream: Option<PodLogs>,
    frame: Vec<u8>,
}

impl BuildLogs {
    async fn follow(
        &mut self,
        controller: &Controller,
        pod_name: &str,
        progress: &mut Progress,
        job: &Job,
    ) -> Result<()> {
        if progress.log_finalized {
            return Ok(());
        }
        if self.stream.is_none() {
            self.stream = controller
                .client
                .follow_pod_logs(&controller.cfg.namespace, pod_name, "build")
                .await
                .ok();
        }
        self.drain_follow(progress, job).await?;
        self.log.sync_data().await?;
        Ok(())
    }

    async fn drain_follow(&mut self, progress: &mut Progress, job: &Job) -> Result<()> {
        let deadline = Instant::now() + LOG_POLL;
        while let Some(stream) = &mut self.stream {
            match time::timeout_at(deadline, stream.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    self.chunk(chunk.as_ref(), progress, job).await?;
                    if progress.log_bytes >= job.runtime.config.build.logsizelimit {
                        break;
                    }
                }
                Ok(_) => {
                    self.stream = None;
                    self.frame.clear();
                }
                Err(_) => break,
            }
        }
        Ok(())
    }

    async fn finish(
        &mut self,
        controller: &Controller,
        pod_name: &str,
        progress: &mut Progress,
        job: &Job,
    ) -> Result<()> {
        if progress.log_finalized {
            return Ok(());
        }
        // The live stream can still carry bytes from an older, rotated log.
        self.drain_follow(progress, job).await?;
        self.stream = None;
        self.frame.clear();
        let Ok(mut stream) = controller
            .client
            .snapshot_pod_logs(&controller.cfg.namespace, pod_name, "build")
            .await
        else {
            self.log.sync_data().await?;
            return Ok(());
        };
        let deadline = Instant::now() + SNAPSHOT_TIMEOUT;
        let complete = loop {
            if progress.log_bytes >= job.runtime.config.build.logsizelimit {
                break true;
            }
            match time::timeout_at(deadline, stream.chunk()).await {
                Ok(Ok(Some(chunk))) => self.chunk(chunk.as_ref(), progress, job).await?,
                Ok(Ok(None)) => break true,
                Ok(Err(_)) | Err(_) => break false,
            }
        };
        self.log.sync_data().await?;
        progress.log_finalized = complete;
        Ok(())
    }

    async fn chunk(&mut self, chunk: &[u8], progress: &mut Progress, job: &Job) -> Result<()> {
        for part in chunk.split_inclusive(|byte| *byte == b'\n') {
            if let Some(text) = line(&mut self.frame, part)? {
                let log = pod::BuildLog::decode(text)?;
                let sample = pod::BuildSample::decode(text)?;
                self.frame.clear();
                if let Some(log) = log {
                    let end = log
                        .offset
                        .checked_add(log.bytes.len() as u64)
                        .context("log offset overflow")?;
                    if end <= progress.source_offset {
                        continue;
                    }
                    if log.offset > progress.source_offset {
                        self.append(progress, b"\n[worker] Kubernetes build log has a gap\n")
                            .await?;
                    }
                    let from = progress.source_offset.saturating_sub(log.offset) as usize;
                    let limit = job
                        .runtime
                        .config
                        .build
                        .logsizelimit
                        .saturating_sub(progress.log_bytes);
                    let bytes = &log.bytes[from..];
                    self.append(progress, &bytes[..bytes.len().min(limit as usize)])
                        .await?;
                    progress.source_offset = end;
                    progress.last_log = state::now();
                }
                if let Some(sample) = sample {
                    progress.record_sample(sample.offset, &sample.telemetry);
                }
            }
        }
        Ok(())
    }

    async fn append(&mut self, progress: &mut Progress, bytes: &[u8]) -> io::Result<()> {
        self.log.write_all(bytes).await?;
        progress.log_bytes += bytes.len() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pending_pods_are_rejected_after_the_schedule_deadline() {
        let mut progress = Progress::default();
        assert!(matches!(
            decide(Outcome::Unschedulable, &mut progress, 1),
            Decision::Wait
        ));
        assert!(matches!(
            decide(Outcome::Unschedulable, &mut progress, 601),
            Decision::Reject
        ));
        progress.started = true;
        assert!(matches!(
            decide(Outcome::Unschedulable, &mut progress, 602),
            Decision::Report(JobOutcome::Badhost)
        ));
        assert!(matches!(
            decide(Outcome::ImagePull, &mut progress, 602),
            Decision::Wait
        ));
        assert!(matches!(
            decide(Outcome::ImagePull, &mut progress, 902),
            Decision::ReplaceNode
        ));
    }

    #[test]
    fn transfer_manifest_cannot_replace_trusted_metadata_or_repeat_a_package() {
        let file = |name: &str| ResultFile {
            name: name.into(),
            sha256: "0".repeat(64),
            md5: "0".repeat(32),
            size: 1,
        };
        for reserved in ["logfile", "meta", "_buildenv", "_statistics", "../bad"] {
            assert!(
                checked_manifest(JobOutcome::Succeeded, vec![file(reserved)]).is_err(),
                "{reserved}"
            );
        }
        assert!(
            checked_manifest(JobOutcome::Succeeded, vec![file("a.rpm"), file("a.rpm")]).is_err()
        );
        assert!(checked_manifest(JobOutcome::Succeeded, vec![file("a.rpm")]).is_ok());
    }
}
