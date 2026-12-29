//! A slot remains occupied through the last result RPC and local teardown.

mod runner;
mod state;
pub(crate) use state::allowed;

use std::{path::PathBuf, sync::Arc, time::Duration};

use obsr_proto::{
    RESOURCE_PROTOCOL_REVISION, YOCTO_PROTOCOL_REVISION,
    capability::CapabilityToken,
    worker::v1::{
        AssignJob, CancelMode, JobFinished, JobOutcome, JobProgress, ResourceGrant, YoctoTask,
    },
};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, timeout},
};
use tonic::{Code, Request, Response, Status};

use crate::{Runtime, executor::pesign::Mode, gateway, resources::Execution, rollout::Comparison};

pub(crate) const OWNER: &str = ".obsr-slot";

pub(crate) enum Event {
    Finished(u32, JobFinished),
    Started(u32, u64, u32),
    Unschedulable(u32, u64, u32),
    InvalidGrant(u32, u64, u32),
    Drain(HostDrain),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostDrain {
    pub(crate) reason: &'static str,
    pub(crate) slot: u32,
    pub(crate) job_id: u64,
    pub(crate) attempt: u32,
}

#[derive(Debug)]
pub(crate) struct DrainCause {
    pub(crate) reason: &'static str,
    error: Option<anyhow::Error>,
}

impl DrainCause {
    pub(crate) const fn new(reason: &'static str) -> Self {
        Self {
            reason,
            error: None,
        }
    }

    pub(crate) fn with_error(reason: &'static str, error: impl Into<anyhow::Error>) -> Self {
        Self {
            reason,
            error: Some(error.into()),
        }
    }

    fn emit(self, events: &mpsc::UnboundedSender<Event>, slot: u32, job_id: u64, attempt: u32) {
        let Self { reason, error } = self;
        let error = error.as_ref().map(|error| {
            tracing::field::display(std::fmt::from_fn(move |f| write!(f, "{error:#}")))
        });
        tracing::warn!(
            reason,
            slot,
            job_id,
            attempt,
            error,
            "worker requested host drain"
        );
        let _ = events.send(Event::Drain(HostDrain {
            reason,
            slot,
            job_id,
            attempt,
        }));
    }
}

pub(super) struct ProgressUpdate {
    pub slot: u32,
    pub body: JobProgress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SstateCounts {
    pub(crate) hits: u64,
    pub(crate) queries: u64,
}

pub(crate) struct Progress {
    slot: u32,
    job_id: u64,
    attempt: u32,
    units: Vec<String>,
    lease: watch::Receiver<Option<LeaseConnection>>,
    cancel: watch::Receiver<CancelMode>,
    updates: mpsc::Sender<ProgressUpdate>,
}

impl Progress {
    pub(crate) fn report(
        &self,
        unit: &str,
        completed: u64,
        total: u64,
        sstate: Option<SstateCounts>,
    ) {
        let Some(lease) = *self.lease.borrow() else {
            return;
        };
        if lease.revision < YOCTO_PROTOCOL_REVISION
            || Instant::now() >= lease.deadline
            || *self.cancel.borrow() != CancelMode::Unspecified
            || completed > total
            || !self.units.iter().any(|assigned| assigned == unit)
        {
            return;
        }
        if let Ok(permit) = self.updates.try_reserve() {
            permit.send(ProgressUpdate {
                slot: self.slot,
                body: JobProgress {
                    job_id: self.job_id,
                    attempt: self.attempt,
                    lease_id: lease.id,
                    unit: unit.to_owned(),
                    completed,
                    total,
                    sstate_hits: sstate.map(|counts| counts.hits),
                    sstate_queries: sstate.map(|counts| counts.queries),
                    ..Default::default()
                },
            });
        }
    }
}

#[cfg(test)]
pub(super) type ProgressFixture = (
    Progress,
    watch::Sender<Option<LeaseConnection>>,
    watch::Sender<CancelMode>,
    mpsc::Receiver<ProgressUpdate>,
);

#[cfg(test)]
pub(super) fn test_progress(units: &[String]) -> ProgressFixture {
    let (lease, lease_rx) = watch::channel(Some(LeaseConnection {
        id: 1,
        revision: YOCTO_PROTOCOL_REVISION,
        deadline: Instant::now() + Duration::from_secs(600),
    }));
    let (cancel, cancel_rx) = watch::channel(CancelMode::Unspecified);
    let (updates, incoming) = mpsc::channel(1);
    (
        Progress {
            slot: 0,
            job_id: 1,
            attempt: 1,
            units: units.to_vec(),
            lease: lease_rx,
            cancel: cancel_rx,
            updates,
        },
        lease,
        cancel,
        incoming,
    )
}

pub(crate) struct Handle {
    pub(super) cap: watch::Sender<CapabilityToken>,
    pub(super) lease: watch::Sender<Option<LeaseConnection>>,
    pub cancel: watch::Sender<CancelMode>,
    pub sysrq: mpsc::Sender<String>,
}

impl Handle {
    pub fn stop(&self, mode: CancelMode) {
        self.cancel
            .send_if_modified(|current| state::strengthen(current, mode));
    }

    pub fn resume(&self, connection: LeaseConnection, token: CapabilityToken) {
        // The RPC-side reader holds this lock while constructing both the body
        // and authorization metadata. Update the data-plane token under it too.
        self.lease.send_modify(|current| {
            self.cap.send_replace(token);
            *current = Some(connection);
        });
    }

    pub(super) fn disconnect(&self) {
        self.lease.send_replace(None);
    }

    pub(super) fn invalidate(&self) {
        self.lease.send_modify(|current| {
            self.stop(CancelMode::Discard);
            *current = None;
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LeaseConnection {
    pub id: u64,
    pub revision: u32,
    pub deadline: Instant,
}

impl LeaseConnection {
    pub(crate) fn check_mode(self, mode: Mode) -> Result<(), Failure> {
        if mode.is_followup() && self.revision < RESOURCE_PROTOCOL_REVISION {
            Err(Failure::Fenced)
        } else {
            Ok(())
        }
    }
}

pub(crate) struct Launch {
    pub(super) execution: Execution,
    pub(super) shadow: Option<Comparison>,
    pub(super) revision: u32,
    pub(super) deadline: Instant,
    pub(super) pesign_admitted: bool,
    pub(super) yocto: Option<(Arc<YoctoTask>, crate::yocto::Session)>,
}

pub(super) fn spawn(
    runtime: Arc<Runtime>,
    slot: u32,
    assign: AssignJob,
    cap: CapabilityToken,
    launch: Launch,
    events: mpsc::UnboundedSender<Event>,
    progress: mpsc::Sender<ProgressUpdate>,
) -> Handle {
    start(
        runtime,
        slot,
        assign,
        Some((cap, launch)),
        events,
        Some(progress),
    )
}

pub(crate) fn recover(
    runtime: Arc<Runtime>,
    slot: u32,
    assign: AssignJob,
    events: mpsc::UnboundedSender<Event>,
) -> Handle {
    start(runtime, slot, assign, None, events, None)
}

pub(crate) fn persist_lease(runtime: &Runtime, index: u32, lease_id: u64) -> anyhow::Result<()> {
    if let Some(kube) = &runtime.kube {
        kube.persist_lease(index, lease_id)?;
    }
    Ok(())
}

pub(crate) fn forget(runtime: &Runtime, index: u32) -> anyhow::Result<()> {
    if let Some(kube) = &runtime.kube {
        kube.forget(index)?;
    }
    Ok(())
}

fn start(
    runtime: Arc<Runtime>,
    slot: u32,
    assign: AssignJob,
    accepted: Option<(CapabilityToken, Launch)>,
    events: mpsc::UnboundedSender<Event>,
    updates: Option<mpsc::Sender<ProgressUpdate>>,
) -> Handle {
    let kube = runtime.kube.as_ref();
    let initialize = match kube {
        Some(kube) if accepted.is_some() => kube.initialize(slot, &assign),
        _ => Ok(()),
    };
    let (cap, lease, execution, shadow, pesign_admitted, yocto) = match accepted {
        Some((token, launch)) => (
            token,
            Some(LeaseConnection {
                id: assign.lease_id,
                revision: launch.revision,
                deadline: launch.deadline,
            }),
            launch.execution,
            launch.shadow,
            launch.pesign_admitted,
            launch.yocto,
        ),
        // The recovery task must not consume this value. No gateway or storage
        // call is allowed before the session confirms a fresh lease.
        None => (
            CapabilityToken::try_from("obsrcap.pending.resume".to_owned())
                .expect("fixed inert recovery token is syntactically valid"),
            None,
            Execution::Legacy,
            None,
            false,
            None,
        ),
    };
    let (cap, cap_rx) = watch::channel(cap);
    let (lease, lease_rx) = watch::channel(lease);
    let (cancel, cancel_rx) = watch::channel(CancelMode::Unspecified);
    let (sysrq, sysrq_rx) = mpsc::channel(8);
    let job = Job {
        id: assign.job_id,
        attempt: assign.attempt,
        slot,
        grant: assign.grant,
        execution,
        shadow,
        pesign_admitted,
        generation: assign.lease_id,
        root: kube.map_or_else(
            || runtime.config.build.root_dir.join(slot.to_string()),
            |kube| kube.slot_root(slot),
        ),
        runtime,
        cap: cap_rx,
        lease: lease_rx,
        cancel: cancel_rx,
    };
    let mut report = JobFinished {
        job_id: job.id,
        attempt: job.attempt,
        outcome: JobOutcome::Badhost.into(),
        committed: false,
    };
    let control = cancel.clone();
    let notifications = events.clone();
    // Keep the two executors in separate task types. Otherwise the larger
    // combined future can exhaust Tokio's stack when polled in debug builds.
    let worker = if let Err(error) = initialize {
        tokio::spawn(async move {
            job.drain_host(
                &notifications,
                DrainCause::with_error("assignment_persistence", error),
            );
            runner::Disposition::not_committed(JobOutcome::Badhost, "assignment_persistence")
        })
    } else if let Some((task, session)) = yocto {
        tokio::spawn(async move {
            let progress = updates.map(|updates| Progress {
                slot,
                job_id: job.id,
                attempt: job.attempt,
                units: task.units.clone(),
                lease: job.lease.clone(),
                cancel: job.cancel.clone(),
                updates,
            });
            job.run_yocto(&task, session, control, notifications, progress)
                .await
        })
    } else {
        tokio::spawn(async move {
            job.run(assign.buildinfo, control, sysrq_rx, notifications)
                .await
        })
    };
    tokio::spawn(async move {
        let diagnostic = match worker.await {
            Ok(runner::Disposition::Finished(outcome, publication)) => {
                report.outcome = outcome.into();
                report.committed = publication.is_ok();
                publication.err()
            }
            Ok(runner::Disposition::Unschedulable) => {
                let _ = events.send(Event::Unschedulable(slot, report.job_id, report.attempt));
                return;
            }
            Ok(runner::Disposition::InvalidGrant) => {
                let _ = events.send(Event::InvalidGrant(slot, report.job_id, report.attempt));
                return;
            }
            Err(error) => {
                DrainCause::with_error("worker_task", error).emit(
                    &events,
                    slot,
                    report.job_id,
                    report.attempt,
                );
                Some(runner::Uncommitted::local("worker_task"))
            }
        };
        if let Some(diagnostic) = diagnostic {
            diagnostic.warn(&report);
        }
        metrics::counter!("obsr_worker_builds_total", "outcome" => report.outcome().as_str_name())
            .increment(1);
        let _ = events.send(Event::Finished(slot, report));
    });
    Handle {
        cap,
        lease,
        cancel,
        sysrq,
    }
}

pub(crate) struct Job {
    pub id: u64,
    pub attempt: u32,
    pub(crate) slot: u32,
    pub(crate) grant: Option<ResourceGrant>,
    execution: Execution,
    shadow: Option<Comparison>,
    pesign_admitted: bool,
    generation: u64,
    pub root: PathBuf,
    pub runtime: Arc<Runtime>,
    pub cap: watch::Receiver<CapabilityToken>,
    lease: watch::Receiver<Option<LeaseConnection>>,
    pub cancel: watch::Receiver<CancelMode>,
}

impl Job {
    pub(crate) fn drain_host(&self, events: &mpsc::UnboundedSender<Event>, cause: DrainCause) {
        cause.emit(events, self.slot, self.id, self.attempt);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Fenced,
    Retry,
    Outcome(JobOutcome),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RpcFailure {
    pub failure: Failure,
    pub lease_id: Option<u64>,
    pub superseded: bool,
    pub grpc_code: Option<Code>,
}

impl From<Failure> for RpcFailure {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            lease_id: None,
            superseded: false,
            grpc_code: None,
        }
    }
}

impl Job {
    pub(crate) fn current_lease(&self) -> Option<LeaseConnection> {
        self.lease.borrow().filter(|lease| {
            Instant::now() < lease.deadline && *self.cancel.borrow() == CancelMode::Unspecified
        })
    }

    #[cfg(test)]
    pub(crate) fn kube_fixture(
        runtime: Arc<Runtime>,
        slot: u32,
        assign: AssignJob,
        capability: CapabilityToken,
    ) -> (Self, watch::Sender<CancelMode>) {
        let root = runtime
            .kube
            .as_ref()
            .expect("Kubernetes fixture needs a controller")
            .slot_root(slot);
        let (_, lease) = watch::channel(Some(LeaseConnection {
            id: assign.lease_id,
            revision: 0,
            deadline: Instant::now() + Duration::from_secs(60),
        }));
        let (cancel, cancellation) = watch::channel(CancelMode::Unspecified);
        (
            Self {
                id: assign.job_id,
                attempt: assign.attempt,
                slot,
                grant: assign.grant,
                execution: Execution::Legacy,
                shadow: None,
                pesign_admitted: false,
                generation: assign.lease_id,
                root,
                runtime,
                cap: watch::channel(capability).1,
                lease,
                cancel: cancellation,
            },
            cancel,
        )
    }

    pub async fn connected(&self) -> Result<(), Failure> {
        let mut lease = self.lease.clone();
        lease
            .wait_for(Option::is_some)
            .await
            .map(drop)
            .map_err(|_| Failure::Fenced)
    }

    pub(super) async fn pesign_lease(&self) -> Result<(), Failure> {
        let mut lease = self.lease.clone();
        let mut cancel = self.cancel.clone();
        tokio::select! {
            biased;
            _ = cancel.wait_for(|mode| *mode == CancelMode::Discard) => Err(Failure::Fenced),
            result = lease.wait_for(Option::is_some) => {
                let connection = (*result.map_err(|_| Failure::Fenced)?).ok_or(Failure::Fenced)?;
                if Instant::now() >= connection.deadline {
                    return Err(Failure::Fenced);
                }
                connection.check_mode(Mode::Followup)
            }
        }
    }

    pub async fn rpc<B, T, F>(
        &self,
        body: impl FnOnce(LeaseConnection) -> Result<B, Failure>,
        send: impl FnOnce(gateway::Client, Request<B>) -> F,
    ) -> Result<T, Failure>
    where
        F: Future<Output = Result<Response<T>, Status>>,
    {
        self.rpc_tracked(body, send)
            .await
            .map(|(response, _)| response)
            .map_err(|error| error.failure)
    }

    pub(crate) async fn rpc_tracked<B, T, F>(
        &self,
        body: impl FnOnce(LeaseConnection) -> Result<B, Failure>,
        send: impl FnOnce(gateway::Client, Request<B>) -> F,
    ) -> Result<(T, u64), RpcFailure>
    where
        F: Future<Output = Result<Response<T>, Status>>,
    {
        let (response, lease_id) = self
            .rpc_with(self.runtime.gateway.client(), body, send, false)
            .await?;
        response
            .map(|response| (response, lease_id))
            .map_err(|code| RpcFailure {
                failure: Failure::Outcome(JobOutcome::Failed),
                lease_id: Some(lease_id),
                superseded: false,
                grpc_code: Some(code),
            })
    }

    async fn rpc_with<B, T, C, F>(
        &self,
        client: impl Future<Output = anyhow::Result<C>>,
        body: impl FnOnce(LeaseConnection) -> Result<B, Failure>,
        send: impl FnOnce(C, Request<B>) -> F,
        require_current: bool,
    ) -> Result<(Result<T, Code>, u64), RpcFailure>
    where
        F: Future<Output = Result<Response<T>, Status>>,
    {
        if self.lease.borrow().is_none() {
            let mut cancellation = self.cancel.clone();
            tokio::select! {
                biased;
                _ = cancellation.wait_for(|mode| *mode == CancelMode::Discard) => {
                    return Err(Failure::Fenced.into());
                }
                result = self.connected() => result?,
            }
        }
        let client = client.await.map_err(|_| Failure::Retry)?;
        let (connection, req) = {
            let lease = self.lease.borrow();
            if *self.cancel.borrow() == CancelMode::Discard {
                return Err(Failure::Fenced.into());
            }
            let connection = lease.ok_or(Failure::Retry)?;
            if Instant::now() >= connection.deadline {
                return Err(Failure::Fenced.into());
            }
            let request = gateway::job_request(body(connection)?, &self.cap.borrow())
                .map_err(|_| Failure::Fenced)?;
            (connection, request)
        };
        let sent_failure = |failure, grpc_code| RpcFailure {
            failure,
            lease_id: Some(connection.id),
            superseded: false,
            grpc_code,
        };
        let superseded = || RpcFailure {
            superseded: true,
            ..sent_failure(Failure::Retry, None)
        };
        // The longest live-log segment lasts sixty seconds.
        let response = timeout(Duration::from_secs(75), send(client, req))
            .await
            .map_err(|_| sent_failure(Failure::Retry, None))?;
        let response = match response {
            // A certificate is local build input, not the acknowledgment of
            // a server-side operation; discard replies from superseded leases.
            Ok(response) if require_current => {
                let lease = self.lease.borrow();
                if *lease != Some(connection) {
                    return Err(superseded());
                }
                if Instant::now() >= connection.deadline {
                    return Err(sent_failure(Failure::Fenced, None));
                }
                Ok(response.into_inner())
            }
            Ok(response) => Ok(response.into_inner()),
            Err(_) if *self.lease.borrow() != Some(connection) => return Err(superseded()),
            Err(status) => {
                let code = status.code();
                match code {
                    Code::FailedPrecondition | Code::PermissionDenied => {
                        return Err(sent_failure(Failure::Fenced, Some(code)));
                    }
                    Code::Unavailable
                    | Code::DeadlineExceeded
                    | Code::Unknown
                    | Code::Cancelled
                    | Code::Unauthenticated => {
                        return Err(sent_failure(Failure::Retry, Some(code)));
                    }
                    _ => Err(code),
                }
            }
        };
        Ok((response, connection.id))
    }

    pub async fn refreshed(&self, previous: &CapabilityToken) -> Result<(), Failure> {
        let mut cap = self.cap.clone();
        timeout(
            Duration::from_secs(60),
            cap.wait_for(|token| token != previous),
        )
        .await
        .map_err(|_| Failure::Fenced)?
        .map(|_| ())
        .map_err(|_| Failure::Fenced)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_renewal_only_fences_pesign_rpc_requests() {
        let renewed = LeaseConnection {
            id: 11,
            revision: RESOURCE_PROTOCOL_REVISION - 1,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        assert_eq!(renewed.check_mode(Mode::Followup), Err(Failure::Fenced));
        assert_eq!(renewed.check_mode(Mode::Normal), Ok(()));
    }
}
