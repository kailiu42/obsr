use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

use obsr_model::xml::{self, BuildInfo};
use obsr_proto::builder::v1::{BuildLane, ServerIdentity};
use obsr_proto::worker::v1::{
    CancelMode, JobFinished, JobOutcome, ProjectCertificateGetRequest, ResolveInputsRequest,
    ResourceTelemetry, ResultFile, YoctoTask,
};
use tokio::{
    fs,
    sync::{mpsc, watch},
    time::{sleep, timeout},
};
use tonic::Code;
use tracing::field::Value;

use super::{
    Failure, Job, Progress,
    state::{Effect, Event, Publication},
};
use crate::{
    executor::{
        self, BuildAttempt, BuildClock, BuildPlan, BuildResult, Executor, ObsBuildExecutor, native,
        pesign::Mode,
    },
    inputs, kube, logs,
    project_certificate::ProjectCertificate,
    resources::Execution,
    rollout::shadow,
    upload::{self, ResultKind},
};

const RETRY: Duration = Duration::from_millis(250);
const MAX_PUBLICATION_DELAY: Duration = Duration::from_secs(10);
struct Superseded;

pub(super) enum Disposition {
    Finished(JobOutcome, Result<(), Uncommitted>),
    Unschedulable,
}

impl Disposition {
    pub(super) fn not_committed(outcome: JobOutcome, reason: &'static str) -> Self {
        Self::Finished(outcome, Err(Uncommitted::local(reason)))
    }
}

pub(super) struct Uncommitted {
    lease_id: Option<u64>,
    phase: &'static str,
    reason: &'static str,
    mismatched_count: Option<usize>,
}

impl Uncommitted {
    pub(super) fn local(reason: &'static str) -> Self {
        Self::new("publication", reason, None)
    }

    fn new(phase: &'static str, reason: &'static str, lease_id: Option<u64>) -> Self {
        Self {
            lease_id,
            phase,
            reason,
            mismatched_count: None,
        }
    }

    pub(super) fn warn(&self, report: &JobFinished) {
        tracing::warn!(
            job_id = report.job_id,
            attempt = report.attempt,
            lease_id = lease_field(&self.lease_id),
            phase = self.phase,
            reason = self.reason,
            outcome = report.outcome().as_str_name(),
            committed = false,
            mismatched_count = self.mismatched_count,
            "job result not committed"
        );
    }
}

fn lease_field(lease_id: &Option<u64>) -> &dyn Value {
    match lease_id {
        Some(id) => id,
        None => &"none",
    }
}

enum PrepareError {
    Rpc(Failure),
    Diagnostic(JobOutcome, anyhow::Error),
}

impl From<Failure> for PrepareError {
    fn from(error: Failure) -> Self {
        Self::Rpc(error)
    }
}

impl Job {
    pub(super) async fn run(
        &self,
        xml: Vec<u8>,
        stop: watch::Sender<CancelMode>,
        sysrq: mpsc::Receiver<String>,
        events: mpsc::UnboundedSender<super::Event>,
    ) -> Disposition {
        if let Some(controller) = &self.runtime.kube {
            // Recovery tasks wait for the lease before touching persisted jobs.
            // Discard on resume still cleans up the remote execution.
            let mut cancel = self.cancel.clone();
            let active = tokio::select! {
                result = async { cancel.wait_for(|mode| *mode == CancelMode::Discard).await.map(drop) } => result.is_ok(),
                result = self.connected() => result.is_ok(),
            };
            if !active {
                return std::future::pending().await;
            }
            let (done, finished) = watch::channel(false);
            let follow = logs::stream(self, finished, &stop);
            tokio::pin!(follow);
            let execute = controller.execute(self, &xml, &events);
            tokio::pin!(execute);
            let result = tokio::select! {
                result = &mut execute => {
                    done.send_replace(true);
                    if matches!(&result, kube::Completion::Report(_)) {
                        let _ = timeout(Duration::from_secs(3), follow).await;
                    }
                    result
                }
                () = &mut follow => execute.await,
            };
            return match result {
                kube::Completion::Discard => {
                    Disposition::not_committed(JobOutcome::Failed, "discard")
                }
                kube::Completion::Unschedulable => Disposition::Unschedulable,
                kube::Completion::Report(report) => self.publish_kube(report).await,
            };
        }
        if self.initialize().await.is_err() {
            tracing::error!(job_id = self.id, "could not create private job directory");
            let _ = events.send(super::Event::Drain);
            return Disposition::not_committed(JobOutcome::Badhost, "job_directory");
        }
        let mut mode = Mode::Normal;
        let mut replay = None;
        let result = self
            .follow_build(xml, &stop, sysrq, &mut mode, &mut replay)
            .await;
        let report = match result {
            Ok(result) => {
                if self.execution == Execution::NativeKvm
                    && (result.drain || result.outcome == JobOutcome::Badhost)
                {
                    if let Err(error) = self.runtime.resources.stop_rollout() {
                        tracing::error!(%error, "cannot fence rollout after native failure");
                    }
                    let _ = events.send(super::Event::Drain);
                }
                if result.drain {
                    let _ = events.send(super::Event::Drain);
                    // The tool may have left a VM running. Retain its control
                    // files for startup cleanup instead of deleting a live root.
                    let report = self.publish_result(result, &[], mode).await;
                    self.finish_shadow(replay, &events).await;
                    return report;
                }
                self.publish_result(result, &[], mode).await
            }
            Err(Superseded) => Disposition::Finished(
                JobOutcome::Failed,
                Err(Uncommitted::new("prepare", "fenced", None)),
            ),
        };
        self.finish_shadow(replay, &events).await;
        self.clear_slot_root(&events).await;
        report
    }

    pub(super) async fn run_yocto(
        &self,
        task: YoctoTask,
        stop: watch::Sender<CancelMode>,
        events: mpsc::UnboundedSender<super::Event>,
        progress: Option<Progress>,
    ) -> Disposition {
        if self.initialize().await.is_err() {
            tracing::error!(job_id = self.id, "could not create private job directory");
            let _ = events.send(super::Event::Drain);
            return Disposition::not_committed(JobOutcome::Badhost, "job_directory");
        }
        let (done, finished) = watch::channel(false);
        let follow = logs::stream(self, finished, &stop);
        let build = crate::yocto::execute(self, task, progress);
        tokio::pin!(follow, build);
        let crate::yocto::Completion {
            outcome,
            output,
            files,
            telemetry,
            drain,
        } = tokio::select! {
            result = &mut build => {
                done.send_replace(true);
                if *self.cancel.borrow() != CancelMode::Discard {
                    let _ = timeout(Duration::from_secs(3), follow).await;
                }
                result
            },
            () = &mut follow => build.await,
        };
        if drain {
            let _ = events.send(super::Event::Drain);
        }
        let report = self
            .publish(
                ResultKind::Yocto {
                    outcome,
                    output: output.as_ref(),
                },
                &files,
                &[],
                telemetry.as_ref(),
                Mode::Normal,
            )
            .await;
        self.clear_slot_root(&events).await;
        report
    }

    async fn clear_slot_root(&self, events: &mpsc::UnboundedSender<super::Event>) {
        if executor::clear_root(&self.root).await.is_err() {
            tracing::error!(job_id = self.id, "slot cleanup failed; draining host");
            let _ = events.send(super::Event::Drain);
        }
    }

    async fn follow_build(
        &self,
        xml: Vec<u8>,
        stop: &watch::Sender<CancelMode>,
        sysrq: mpsc::Receiver<String>,
        mode: &mut Mode,
        replay: &mut Option<shadow::Shadow>,
    ) -> Result<BuildResult, Superseded> {
        let (done, finished) = watch::channel(false);
        let follow = logs::stream(self, finished, stop);
        tokio::pin!(follow);
        let build = self.build(xml, sysrq, mode, replay);
        tokio::pin!(build);
        tokio::select! {
            result = &mut build => {
                done.send_replace(true);
                if result.is_ok() && *self.cancel.borrow() != CancelMode::Discard {
                    // Never let a stuck live stream prevent archival.
                    let _ = timeout(Duration::from_secs(3), follow).await;
                }
                result
            },
            () = &mut follow => build.await,
        }
    }

    async fn initialize(&self) -> std::io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(&self.root).await?;
        for name in [super::OWNER, ".build.log", ".build.meta"] {
            fs::File::create_new(self.root.join(name)).await?;
        }
        Ok(())
    }

    async fn failed(&self, outcome: JobOutcome, reason: &str) -> BuildResult {
        let mut result = BuildResult::empty(outcome);
        if executor::note(&self.root, reason).await.is_err() {
            result.outcome = JobOutcome::Badhost;
        }
        result
    }

    async fn build(
        &self,
        bytes: Vec<u8>,
        sysrq: mpsc::Receiver<String>,
        mode: &mut Mode,
        replay: &mut Option<shadow::Shadow>,
    ) -> Result<BuildResult, Superseded> {
        let clock = BuildClock::start();
        let Some(mut info) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| xml::from_str::<BuildInfo>(s).ok())
        else {
            return Ok(self
                .failed(JobOutcome::Failed, "invalid buildinfo XML")
                .await);
        };
        drop(bytes);
        if self.shadow.is_some() && info.buildtime.is_none_or(|time| time == 0) {
            info.buildtime = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|now| now.as_secs());
        }
        let plan = match executor::validate(
            &self.runtime.config,
            &info,
            self.pesign_admitted,
            self.execution,
        ) {
            Ok(plan) => plan,
            Err(err) => return Ok(self.failed(JobOutcome::Failed, &err.to_string()).await),
        };
        *mode = plan.mode;
        let meta = match executor::meta::render(&info) {
            Ok(meta) => meta,
            Err(err) => return Ok(self.failed(JobOutcome::Failed, &err.to_string()).await),
        };
        if fs::write(self.root.join(".build.meta"), meta)
            .await
            .is_err()
        {
            return Ok(self
                .failed(JobOutcome::Badhost, "cannot write build metadata")
                .await);
        }
        let mut cancel = self.cancel.clone();
        let inputs = tokio::select! {
            biased;
            _ = cancel.wait_for(|mode| *mode != CancelMode::Unspecified) => None,
            result = self.prepare(&plan) => Some(result),
        };
        let inputs = match inputs {
            None => {
                return Ok(self
                    .failed(JobOutcome::Failed, "job cancelled during preparation")
                    .await);
            }
            Some(Err(PrepareError::Diagnostic(outcome, error))) => {
                return Ok(self.failed(outcome, &error.to_string()).await);
            }
            Some(Err(PrepareError::Rpc(Failure::Outcome(outcome)))) => {
                return Ok(self.failed(outcome, "input preparation failed").await);
            }
            Some(Err(PrepareError::Rpc(Failure::Retry))) => {
                return Ok(self
                    .failed(JobOutcome::Badhost, "cannot resolve inputs")
                    .await);
            }
            Some(Err(PrepareError::Rpc(Failure::Fenced))) => return Err(Superseded),
            Some(Ok(inputs)) => inputs,
        };
        if self.execution == Execution::NativeKvm {
            return Ok(native::execute(
                native::Attempt {
                    runtime: self.runtime.clone(),
                    root: self.root.clone(),
                    info,
                    inputs,
                    identity: ServerIdentity {
                        job_id: self.id,
                        attempt: self.attempt,
                        lease_generation: self.generation,
                        lane: BuildLane::Primary as i32,
                    },
                    grant: self.grant,
                    slot: self.slot,
                    clock,
                },
                self.cancel.clone(),
            )
            .await);
        }
        if self.shadow.is_some() && !inputs.sources.is_empty() {
            let prepared = Arc::new((info, inputs));
            if let (Some(boot), Some(cgroups)) = (&self.runtime.native_kvm, &self.runtime.cgroups) {
                let request = shadow::Request {
                    slot: self.runtime.config.worker.slots + self.slot,
                    root: self.root.clone(),
                    inputs: prepared.clone(),
                    identity: ServerIdentity {
                        job_id: self.id,
                        attempt: self.attempt,
                        lease_generation: self.generation,
                        lane: BuildLane::Shadow as i32,
                    },
                    grant: self.grant,
                };
                match shadow::start(
                    &self.runtime.config,
                    boot.clone(),
                    cgroups.clone(),
                    request,
                    self.cancel.clone(),
                ) {
                    Ok(mut shadow) => {
                        let _ = shadow.snapshot_ready().await;
                        *replay = Some(shadow);
                    }
                    Err(_) => tracing::info!(
                        job_id = self.id,
                        attempt = self.attempt,
                        "shadow replay unavailable"
                    ),
                }
            }
            let Ok((info, inputs)) = Arc::try_unwrap(prepared) else {
                return Ok(self
                    .failed(
                        JobOutcome::Badhost,
                        "shadow still holds primary input paths",
                    )
                    .await);
            };
            // `plan` borrows buildinfo; prepare it again after the snapshot
            // has taken ownership of the original primary inputs.
            return Ok(self.legacy(&info, inputs, clock, sysrq).await);
        }
        Ok(self.execute_legacy(&plan, inputs, clock, sysrq).await)
    }

    async fn legacy(
        &self,
        info: &BuildInfo,
        inputs: inputs::PreparedInputs,
        clock: BuildClock,
        sysrq: mpsc::Receiver<String>,
    ) -> BuildResult {
        match executor::validate(
            &self.runtime.config,
            info,
            self.pesign_admitted,
            self.execution,
        ) {
            Ok(plan) => self.execute_legacy(&plan, inputs, clock, sysrq).await,
            Err(error) => self.failed(JobOutcome::Failed, &error.to_string()).await,
        }
    }

    async fn execute_legacy(
        &self,
        plan: &BuildPlan<'_>,
        inputs: inputs::PreparedInputs,
        clock: BuildClock,
        sysrq: mpsc::Receiver<String>,
    ) -> BuildResult {
        match ObsBuildExecutor
            .execute(
                &self.runtime.config,
                &self.root,
                plan,
                BuildAttempt {
                    jobid: self.id,
                    clock,
                    inputs,
                    grant: self.grant.as_ref(),
                    cgroups: self.runtime.cgroups.as_deref(),
                    slot: self.slot,
                },
                self.cancel.clone(),
                sysrq,
            )
            .await
        {
            Ok(result) => result,
            Err(_) => {
                self.failed(JobOutcome::Badhost, "obs-build execution failed")
                    .await
            }
        }
    }

    async fn finish_shadow(
        &self,
        replay: Option<shadow::Shadow>,
        events: &mpsc::UnboundedSender<super::Event>,
    ) {
        let Some(replay) = replay else {
            return;
        };
        let completion = replay.finish().await;
        if completion.drain {
            if let Err(error) = self.runtime.resources.stop_rollout() {
                tracing::error!(%error, "cannot fence rollout after shadow cleanup failure");
            }
            let _ = events.send(super::Event::Drain);
        }
        match completion.evidence {
            Ok(evidence) => {
                if let Some(comparison) = &self.shadow
                    && let Err(error) = self.runtime.resources.capture(
                        comparison,
                        (self.id, self.attempt),
                        &evidence,
                    )
                {
                    tracing::warn!(job_id = self.id, attempt = self.attempt, %error, "shadow replay not covered: capture failed");
                }
                if let Err(error) = evidence.close().await {
                    tracing::error!(%error, "cannot clean up shadow evidence");
                    if let Err(error) = self.runtime.resources.stop_rollout() {
                        tracing::error!(%error, "cannot fence rollout after shadow evidence cleanup failure");
                    }
                    let _ = events.send(super::Event::Drain);
                }
            }
            Err(error) => tracing::warn!(
                job_id = self.id,
                attempt = self.attempt,
                error = %format_args!("{error:#}"),
                "shadow replay did not produce evidence"
            ),
        }
    }

    async fn prepare(&self, plan: &BuildPlan<'_>) -> Result<inputs::PreparedInputs, PrepareError> {
        let mut retries = 0;
        let resolved = loop {
            match self
                .rpc(
                    |connection| {
                        connection.check_mode(plan.mode)?;
                        Ok(ResolveInputsRequest {
                            job_id: self.id,
                            attempt: self.attempt,
                        })
                    },
                    |mut client, request| async move { client.resolve_inputs(request).await },
                )
                .await
            {
                Err(Failure::Retry) if retries < 4 => {
                    retries += 1;
                    sleep(RETRY * retries).await;
                }
                other => break other?,
            }
        };
        let mut renewed = false;
        let capture = self.runtime.config.build.native_kvm.as_ref().map_or(
            inputs::Capture::Legacy,
            |native| {
                if self.execution == Execution::NativeKvm {
                    inputs::Capture::Native(native::input_stage_cap(native))
                } else if self.shadow.is_some() {
                    inputs::Capture::Compare(native::input_stage_cap(native))
                } else {
                    inputs::Capture::Legacy
                }
            },
        );
        let mut prepared = loop {
            self.connected().await?;
            let previous = self.cap.borrow().clone();
            match inputs::prepare(
                &self.runtime,
                &self.root,
                plan,
                &resolved,
                &self.cap,
                capture,
                self.grant.as_ref(),
            )
            .await
            {
                Ok(inputs) => break inputs,
                Err(err) if err.unauthorized() && !renewed => {
                    self.refreshed(&previous).await?;
                    renewed = true;
                }
                Err(inputs::InputError::Recipe(error)) => {
                    return Err(PrepareError::Diagnostic(JobOutcome::Failed, error));
                }
                Err(err) => {
                    return Err(err
                        .outcome()
                        .map_or(Failure::Fenced, Failure::Outcome)
                        .into());
                }
            }
        };
        if plan.mode.is_followup() || prepared.recipe.needs_project_certificate {
            let certificate = self.project_certificate(plan.mode).await?;
            if plan.mode.is_followup() {
                executor::pesign::check_certificate(
                    &self.root.join(inputs::SOURCES).join(plan.name),
                    &certificate,
                )
                .await
                .map_err(|error| PrepareError::Diagnostic(JobOutcome::Failed, error))?;
            }
            prepared.project_certificate = Some(certificate);
        }
        if plan.mode.is_followup() {
            self.pesign_lease().await?;
        }
        Ok(prepared)
    }

    async fn project_certificate(&self, mode: Mode) -> Result<ProjectCertificate, PrepareError> {
        let mut retries = 0;
        let (outcome, reason) = loop {
            let result = self
                .rpc_with(
                    self.runtime.gateway.project_certificate_client(),
                    |connection| {
                        connection.check_mode(mode)?;
                        Ok(ProjectCertificateGetRequest {
                            job_id: self.id,
                            attempt: self.attempt,
                        })
                    },
                    |mut client, request| async move { client.get(request).await },
                    true,
                )
                .await
                .map(|(response, _)| response)
                .map_err(|error| error.failure);
            match result {
                Ok(Ok(response)) => {
                    return ProjectCertificate::parse(response.certificate_pem).map_err(|error| {
                        PrepareError::Diagnostic(JobOutcome::Failed, error.into())
                    });
                }
                Ok(Err(code)) => {
                    let reason = match code {
                        Code::Unimplemented => "dispatcher does not support project certificates",
                        Code::NotFound => "effective project signing key or certificate is missing",
                        Code::Internal => {
                            "effective project signing key has expired or its certificate is invalid"
                        }
                        Code::OutOfRange | Code::ResourceExhausted => {
                            "project certificate response exceeds its size limit"
                        }
                        _ => "dispatcher rejected project certificate request",
                    };
                    break (JobOutcome::Failed, reason);
                }
                Err(Failure::Retry) if retries < 4 => {
                    retries += 1;
                    sleep(RETRY * retries).await;
                }
                Err(Failure::Retry) => {
                    break (JobOutcome::Badhost, "cannot fetch project certificate");
                }
                Err(error) => return Err(error.into()),
            }
        };
        Err(PrepareError::Diagnostic(outcome, anyhow::anyhow!(reason)))
    }

    async fn publish_kube(&self, report: kube::Report) -> Disposition {
        let outcome = JobOutcome::try_from(report.outcome).unwrap_or(JobOutcome::Badhost);
        let files = crate::pod::metadata_paths(&self.root);
        self.publish_result(
            BuildResult {
                files,
                telemetry: report.telemetry.map(|sample| *sample),
                ..BuildResult::empty(outcome)
            },
            &report.files,
            Mode::Normal,
        )
        .await
    }

    async fn publish_result(
        &self,
        result: BuildResult,
        staged: &[ResultFile],
        mode: Mode,
    ) -> Disposition {
        let kind = result.boot_failure.map_or(
            ResultKind::Outcome(result.outcome),
            ResultKind::ProjectBootFailure,
        );
        self.publish(kind, &result.files, staged, result.telemetry.as_ref(), mode)
            .await
    }

    async fn publish(
        &self,
        kind: ResultKind<'_>,
        files: &BTreeMap<String, PathBuf>,
        staged: &[ResultFile],
        telemetry: Option<&ResourceTelemetry>,
        mode: Mode,
    ) -> Disposition {
        let mut state = Publication::new(kind);
        let mut cancel = self.cancel.clone();
        let mut manifest = Vec::new();
        let mut delay = RETRY;
        let mut uncommitted = Uncommitted::local("discard");
        loop {
            state.step(Event::Cancel(*cancel.borrow_and_update()));
            let kind = match state.effect {
                Effect::Report(outcome, committed) => {
                    return Disposition::Finished(
                        outcome,
                        if committed { Ok(()) } else { Err(uncommitted) },
                    );
                }
                Effect::Commit(kind) | Effect::Stage(kind) => kind,
            };
            let action = match state.effect {
                Effect::Stage(_) => tokio::select! {
                    biased;
                    _ = cancel.changed() => continue,
                    result = upload::stage(self, kind, files, mode) => result.map(|files| {
                        manifest = files;
                        if kind.includes_outputs() {
                            manifest.extend_from_slice(staged);
                        }
                        Event::Staged
                    }),
                },
                Effect::Commit(_) => {
                    // Check cancellation at dispatch; never abort an issued commit.
                    upload::commit(self, kind, &manifest, telemetry, mode)
                        .await
                        .map(|response| match response {
                            upload::Commit::Accepted => Event::Accepted,
                            upload::Commit::Mismatch { lease_id, count } => {
                                uncommitted = Uncommitted {
                                    mismatched_count: Some(count),
                                    ..Uncommitted::new("commit", "mismatch", Some(lease_id))
                                };
                                Event::Mismatch
                            }
                            upload::Commit::Fenced { lease_id } => {
                                uncommitted = Uncommitted::new("commit", "fenced", Some(lease_id));
                                Event::Fenced
                            }
                        })
                }
                Effect::Report(..) => unreachable!(),
            };
            match action {
                Ok(event) => {
                    state.step(event);
                    delay = RETRY;
                }
                Err(upload::Problem { phase, rpc }) => match rpc.failure {
                    // W7: the lease, not an attempt count, bounds result retention.
                    // Each retry takes a fresh snapshot of both credentials.
                    Failure::Retry => {
                        if rpc.superseded {
                            tracing::debug!(
                                job_id = self.id,
                                attempt = self.attempt,
                                lease_id = lease_field(&rpc.lease_id),
                                phase,
                                reason = "superseded_rpc",
                                outcome = kind.outcome().as_str_name(),
                                "retrying job result after superseded RPC"
                            );
                        }
                        tokio::select! {
                            _ = sleep(delay) => delay = (delay + RETRY).min(MAX_PUBLICATION_DELAY),
                            _ = cancel.changed() => delay = RETRY,
                        }
                    }
                    Failure::Outcome(failure) => {
                        return Disposition::Finished(
                            failure,
                            Err(Uncommitted::new(phase, "outcome", rpc.lease_id)),
                        );
                    }
                    Failure::Fenced => {
                        let mode = *cancel.borrow();
                        let cancelled = !kind.allowed(mode);
                        if cancelled {
                            state.step(Event::Cancel(mode));
                        } else {
                            state.step(Event::Fenced);
                        }
                        match state.effect {
                            Effect::Report(_, false) => {
                                uncommitted = Uncommitted::new(phase, "fenced", rpc.lease_id);
                            }
                            Effect::Stage(next) if cancelled => {
                                tracing::warn!(
                                    job_id = self.id,
                                    attempt = self.attempt,
                                    lease_id = lease_field(&rpc.lease_id),
                                    phase,
                                    reason = "fenced",
                                    outcome = next.outcome().as_str_name(),
                                    action = "cancel",
                                    "job result fencing reclassified by cancellation"
                                );
                            }
                            _ => {}
                        }
                    }
                },
            }
        }
    }
}
