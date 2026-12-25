//! Staging is resumable and strictly sequential. Only CommitResult publishes.

use crate::{
    executor::pesign::Mode,
    inputs,
    slot::{Failure, Job, LeaseConnection, RpcFailure},
};
use obsr_proto::worker::v1::{
    BeginUploadRequest, BootFailure, CancelMode, CommitResultRequest, CommitResultStatus,
    JobOutcome, ResourceTelemetry, ResultFile,
};
use obsr_proto::{PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION};
use obsr_storage_client::worker::{DataPlaneError, UploadTarget};
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(crate) struct Problem {
    pub phase: &'static str,
    pub rpc: RpcFailure,
}

impl Problem {
    fn file(failure: Failure) -> Self {
        // The data-plane client can refresh credentials between requests.
        // BeginUpload's lease is not the identity of a failed file transfer.
        Self {
            phase: "upload_file",
            rpc: failure.into(),
        }
    }
}

pub(crate) enum Commit {
    Accepted,
    Mismatch { lease_id: u64, count: usize },
    Fenced { lease_id: u64 },
}

/// Project boot failures are `Failed` results with a distinct, diagnostics-only payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResultKind {
    Outcome(JobOutcome),
    ProjectBootFailure(BootFailure),
}

impl ResultKind {
    pub(crate) fn outcome(self) -> JobOutcome {
        match self {
            Self::Outcome(outcome) => outcome,
            Self::ProjectBootFailure(_) => JobOutcome::Failed,
        }
    }

    pub(crate) fn includes_outputs(self) -> bool {
        matches!(
            self,
            Self::Outcome(JobOutcome::Succeeded | JobOutcome::Genbuildreqs | JobOutcome::Unchanged)
        )
    }

    pub(crate) fn allowed(self, mode: CancelMode) -> bool {
        match self {
            Self::Outcome(outcome) => crate::slot::allowed(mode, outcome),
            Self::ProjectBootFailure(_) => mode == CancelMode::Unspecified,
        }
    }

    fn check_revision(self, revision: u32) -> Result<(), Failure> {
        if matches!(self, Self::ProjectBootFailure(_)) && revision < PROJECT_BOOT_PROTOCOL_REVISION
        {
            // An ordinary FAILED result is not a replay of a ProjectBoot failure.
            return Err(Failure::Fenced);
        }
        Ok(())
    }
}

fn classify(err: DataPlaneError) -> Failure {
    match err {
        DataPlaneError::UploadExpired => Failure::Retry,
        _ => inputs::classify(&err).map_or(Failure::Fenced, Failure::Outcome),
    }
}

async fn begin(job: &Job, kind: ResultKind, mode: Mode) -> Result<UploadTarget, Problem> {
    let (response, lease_id) = job
        .rpc_tracked(
            |connection| {
                kind.check_revision(connection.revision)?;
                connection.check_mode(mode)?;
                Ok(BeginUploadRequest {
                    job_id: job.id,
                    attempt: job.attempt,
                })
            },
            |mut client, req| async move { client.begin_upload(req).await },
        )
        .await
        .map_err(|rpc| Problem {
            phase: "begin_upload",
            rpc,
        })?;
    job.runtime
        .plane
        .upload_target(&response)
        .map_err(|error| Problem {
            phase: "begin_upload",
            rpc: RpcFailure {
                lease_id: Some(lease_id),
                ..classify(error).into()
            },
        })
}

async fn file(
    job: &Job,
    kind: ResultKind,
    target: &mut UploadTarget,
    name: &str,
    path: &Path,
    mode: Mode,
) -> Result<ResultFile, Problem> {
    if !tokio::fs::symlink_metadata(path)
        .await
        .is_ok_and(|m| m.is_file() && m.nlink() == 1)
    {
        return Err(Problem::file(Failure::Outcome(JobOutcome::Failed)));
    }
    let mut renewed = false;
    let mut expired = false;
    loop {
        if mode.is_followup() {
            job.pesign_lease().await.map_err(Problem::file)?;
        } else {
            job.connected().await.map_err(Problem::file)?;
        }
        let previous = job.cap.borrow().clone();
        match job
            .runtime
            .plane
            .upload_file(target, name, &job.cap, path)
            .await
        {
            Ok(uploaded) => {
                metrics::counter!("obsr_worker_upload_bytes_total").increment(uploaded.bytes_sent);
                return Ok(ResultFile::from(&uploaded));
            }
            Err(DataPlaneError::UploadExpired) if !expired => {
                expired = true;
                *target = begin(job, kind, mode).await?;
            }
            Err(DataPlaneError::Unauthorized) if !renewed => {
                renewed = true;
                job.refreshed(&previous).await.map_err(Problem::file)?;
            }
            Err(err) => return Err(Problem::file(classify(err))),
        }
    }
}

pub(crate) async fn stage(
    job: &Job,
    kind: ResultKind,
    files: &BTreeMap<String, PathBuf>,
    mode: Mode,
) -> Result<Vec<ResultFile>, Problem> {
    let mut target = begin(job, kind, mode).await?;
    let log = job.root.join(".build.log");
    let mut manifest = vec![file(job, kind, &mut target, "logfile", &log, mode).await?];
    if kind.outcome() != JobOutcome::Badhost {
        let meta = job.root.join(".build.meta");
        manifest.push(file(job, kind, &mut target, "meta", &meta, mode).await?);
    }
    if kind.includes_outputs() {
        for (name, path) in files {
            manifest.push(file(job, kind, &mut target, name, path, mode).await?);
        }
    }
    Ok(manifest)
}

pub(crate) async fn commit(
    job: &Job,
    kind: ResultKind,
    files: &[ResultFile],
    telemetry: Option<&ResourceTelemetry>,
    mode: Mode,
) -> Result<Commit, Problem> {
    let payload = CommitPayload {
        job_id: job.id,
        attempt: job.attempt,
        kind,
        files,
        telemetry,
    };
    let (response, lease_id) = job
        .rpc_tracked(
            |connection| {
                connection.check_mode(mode)?;
                payload.request(connection, *job.cancel.borrow())
            },
            |mut client, req| async move { client.commit_result(req).await },
        )
        .await
        .map_err(|rpc| Problem {
            phase: "commit",
            rpc,
        })?;
    Ok(match response.status() {
        CommitResultStatus::Accepted | CommitResultStatus::AlreadyCommitted => Commit::Accepted,
        CommitResultStatus::Mismatch => Commit::Mismatch {
            lease_id,
            count: response.mismatched.len(),
        },
        CommitResultStatus::Unspecified => Commit::Fenced { lease_id },
    })
}

struct CommitPayload<'a> {
    job_id: u64,
    attempt: u32,
    kind: ResultKind,
    files: &'a [ResultFile],
    telemetry: Option<&'a ResourceTelemetry>,
}

impl CommitPayload<'_> {
    fn request(
        &self,
        connection: LeaseConnection,
        cancel: CancelMode,
    ) -> Result<CommitResultRequest, Failure> {
        if !self.kind.allowed(cancel) {
            return Err(Failure::Fenced);
        }
        self.kind.check_revision(connection.revision)?;
        let mut request = CommitResultRequest {
            job_id: self.job_id,
            attempt: self.attempt,
            lease_id: connection.id,
            outcome: self.kind.outcome().into(),
            files: self.files.to_vec(),
            ..Default::default()
        };
        match self.kind {
            ResultKind::ProjectBootFailure(phase) => request.boot_failure = Some(phase.into()),
            ResultKind::Outcome(_)
                if connection.revision >= RESOURCE_PROTOCOL_REVISION
                    && cancel == CancelMode::Unspecified =>
            {
                request.telemetry = self.telemetry.cloned();
            }
            ResultKind::Outcome(_) => {}
        }
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;

    #[test]
    fn project_boot_failure_replays_on_the_current_lease_without_downgrading() {
        let files = [ResultFile {
            name: "logfile".into(),
            ..ResultFile::default()
        }];
        let telemetry = ResourceTelemetry {
            setup_wall_ms: Some(45),
            ..ResourceTelemetry::default()
        };
        let payload = CommitPayload {
            job_id: 42,
            attempt: 3,
            kind: ResultKind::ProjectBootFailure(BootFailure::Handshake),
            files: &files,
            telemetry: Some(&telemetry),
        };
        let connection = LeaseConnection {
            id: 123,
            revision: PROJECT_BOOT_PROTOCOL_REVISION,
            deadline: Instant::now(),
        };
        let first = payload
            .request(connection, CancelMode::Unspecified)
            .expect("revision 3 supports project boot failure");
        assert_eq!(first.lease_id, connection.id);
        assert_eq!(first.outcome(), JobOutcome::Failed);
        assert_eq!(first.files, files);
        assert_eq!(first.boot_failure, Some(BootFailure::Handshake.into()));
        assert!(first.telemetry.is_none());
        let resumed = LeaseConnection {
            id: 124,
            ..connection
        };
        assert_eq!(
            payload.request(resumed, CancelMode::Unspecified),
            Ok(CommitResultRequest {
                lease_id: resumed.id,
                ..first
            }),
        );
        assert_eq!(
            payload.request(
                LeaseConnection {
                    revision: RESOURCE_PROTOCOL_REVISION,
                    ..resumed
                },
                CancelMode::Unspecified,
            ),
            Err(Failure::Fenced),
        );
        assert_eq!(
            payload.request(resumed, CancelMode::Kill),
            Err(Failure::Fenced),
        );
    }
}
