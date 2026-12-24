use std::{collections::BTreeMap, time::Duration};

use obsr_model::xml::{self, BuildInfo};
use obsr_proto::builder::v1::{BuildLane, ServerIdentity};
use obsr_proto::worker::v1::{
    CancelMode, CommitResultStatus, JobOutcome, ProjectCertificateGetRequest, ResolveInputsRequest,
};
use tokio::{
    fs,
    sync::{mpsc, watch},
    time::{sleep, timeout},
};
use tonic::Code;

use super::{
    Failure, Job,
    state::{Effect, Event, Publication},
};
use crate::{
    executor::{
        self, BuildAttempt, BuildClock, BuildPlan, BuildResult, Executor, ObsBuildExecutor, native,
    },
    inputs, kube, logs,
    project_certificate::ProjectCertificate,
    resources::Execution,
    upload,
};

const RETRY: Duration = Duration::from_millis(250);
const MAX_PUBLICATION_DELAY: Duration = Duration::from_secs(10);
struct Superseded;

pub(super) enum Disposition {
    Finished(JobOutcome, bool),
    Unschedulable,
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
            let (outcome, committed) = match result {
                kube::Completion::Discard => (JobOutcome::Failed, false),
                kube::Completion::Unschedulable => return Disposition::Unschedulable,
                kube::Completion::Report(report) => self.publish_kube(report).await,
            };
            return Disposition::Finished(outcome, committed);
        }
        if self.initialize().await.is_err() {
            tracing::error!(job_id = self.id, "could not create private job directory");
            let _ = events.send(super::Event::Drain);
            return Disposition::Finished(JobOutcome::Badhost, false);
        }
        let result = self.follow_build(xml, &stop, sysrq).await;
        let report = match result {
            Ok(result) => {
                if result.drain {
                    let _ = events.send(super::Event::Drain);
                    // The tool may have left a VM running. Retain its control
                    // files for startup cleanup instead of deleting a live root.
                    let (outcome, committed) = self.publish(result).await;
                    return Disposition::Finished(outcome, committed);
                }
                self.publish(result).await
            }
            Err(Superseded) => (JobOutcome::Failed, false),
        };
        if executor::clear_root(&self.root).await.is_err() {
            tracing::error!(job_id = self.id, "slot cleanup failed; draining host");
            let _ = events.send(super::Event::Drain);
        }
        Disposition::Finished(report.0, report.1)
    }

    async fn follow_build(
        &self,
        xml: Vec<u8>,
        stop: &watch::Sender<CancelMode>,
        sysrq: mpsc::Receiver<String>,
    ) -> Result<BuildResult, Superseded> {
        let (done, finished) = watch::channel(false);
        let follow = logs::stream(self, finished, stop);
        tokio::pin!(follow);
        let build = self.build(xml, sysrq);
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
        let mut result = BuildResult {
            outcome,
            files: BTreeMap::new(),
            drain: false,
            telemetry: None,
        };
        if executor::note(&self.root, reason).await.is_err() {
            result.outcome = JobOutcome::Badhost;
        }
        result
    }

    async fn build(
        &self,
        bytes: Vec<u8>,
        sysrq: mpsc::Receiver<String>,
    ) -> Result<BuildResult, Superseded> {
        let clock = BuildClock::start();
        let Some(info) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| xml::from_str::<BuildInfo>(s).ok())
        else {
            return Ok(self
                .failed(JobOutcome::Failed, "invalid buildinfo XML")
                .await);
        };
        drop(bytes);
        let (plan, meta) = match executor::validate(&self.runtime.config, &info)
            .and_then(|plan| Ok((plan, executor::meta::render(&info)?)))
        {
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
        Ok(
            match ObsBuildExecutor
                .execute(
                    &self.runtime.config,
                    &self.root,
                    &plan,
                    BuildAttempt {
                        jobid: self.id,
                        clock,
                        inputs: &inputs,
                        grant: self.grant.as_ref(),
                        cgroups: self.runtime.cgroups.as_ref(),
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
            },
        )
    }

    async fn prepare(&self, plan: &BuildPlan<'_>) -> Result<inputs::PreparedInputs, PrepareError> {
        let mut retries = 0;
        let resolved = loop {
            match self
                .rpc(
                    |_| {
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
        let native_cap = if self.execution == Execution::NativeKvm {
            self.runtime
                .config
                .build
                .native_kvm
                .as_ref()
                .map(native::input_stage_cap)
        } else {
            None
        };
        let mut prepared = loop {
            self.connected().await?;
            let previous = self.cap.borrow().clone();
            match inputs::prepare(
                &self.runtime,
                &self.root,
                plan,
                &resolved,
                &self.cap,
                native_cap,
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
        if prepared.recipe.needs_project_certificate {
            prepared.project_certificate = Some(self.project_certificate().await?);
        }
        Ok(prepared)
    }

    async fn project_certificate(&self) -> Result<ProjectCertificate, PrepareError> {
        let mut retries = 0;
        let (outcome, reason) = loop {
            let result = self
                .rpc_with(
                    self.runtime.gateway.project_certificate_client(),
                    |_| {
                        Ok(ProjectCertificateGetRequest {
                            job_id: self.id,
                            attempt: self.attempt,
                        })
                    },
                    |mut client, request| async move { client.get(request).await },
                    true,
                )
                .await;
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

    async fn publish(&self, result: BuildResult) -> (JobOutcome, bool) {
        self.publish_result(result, &[]).await
    }

    async fn publish_kube(&self, report: kube::Report) -> (JobOutcome, bool) {
        let outcome = JobOutcome::try_from(report.outcome).unwrap_or(JobOutcome::Badhost);
        let files = crate::pod::metadata_paths(&self.root);
        self.publish_result(
            BuildResult {
                outcome,
                files,
                drain: false,
                telemetry: report.telemetry.map(|sample| *sample),
            },
            &report.files,
        )
        .await
    }

    async fn publish_result(
        &self,
        result: BuildResult,
        staged: &[obsr_proto::worker::v1::ResultFile],
    ) -> (JobOutcome, bool) {
        let mut state = Publication::new(result.outcome);
        let mut cancel = self.cancel.clone();
        let mut manifest = Vec::new();
        let mut delay = RETRY;
        loop {
            state.step(Event::Cancel(*cancel.borrow_and_update()));
            let outcome = match state.effect {
                Effect::Report(outcome, committed) => return (outcome, committed),
                Effect::Commit(outcome) | Effect::Stage(outcome) => outcome,
            };
            let action = match state.effect {
                Effect::Stage(_) => tokio::select! {
                    biased;
                    _ = cancel.changed() => continue,
                    result = upload::stage(self, outcome, &result.files) => result.map(|files| {
                        manifest = files;
                        if matches!(outcome, JobOutcome::Succeeded | JobOutcome::Genbuildreqs | JobOutcome::Unchanged) {
                            manifest.extend_from_slice(staged);
                        }
                        Event::Staged
                    }),
                },
                Effect::Commit(_) => {
                    // Check cancellation at dispatch; never abort an issued commit.
                    upload::commit(self, outcome, &manifest, result.telemetry.as_ref())
                        .await
                        .map(|status| match status {
                            CommitResultStatus::Accepted | CommitResultStatus::AlreadyCommitted => {
                                Event::Accepted
                            }
                            CommitResultStatus::Mismatch => Event::Mismatch,
                            CommitResultStatus::Unspecified => Event::Fenced,
                        })
                }
                Effect::Report(..) => unreachable!(),
            };
            match action {
                Ok(event) => {
                    state.step(event);
                    delay = RETRY;
                }
                // W7: the lease, not an attempt count, bounds result retention.
                // Each retry takes a fresh snapshot of both credentials.
                Err(Failure::Retry) => {
                    tokio::select! {
                        _ = sleep(delay) => delay = (delay + RETRY).min(MAX_PUBLICATION_DELAY),
                        _ = cancel.changed() => delay = RETRY,
                    }
                }
                Err(Failure::Outcome(failure)) => return (failure, false),
                Err(Failure::Fenced) => {
                    let mode = *cancel.borrow();
                    if !super::allowed(mode, outcome) {
                        state.step(Event::Cancel(mode));
                    } else {
                        state.step(Event::Fenced);
                    }
                }
            }
        }
    }
}
