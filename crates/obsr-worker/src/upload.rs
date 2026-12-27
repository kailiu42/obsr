//! Staging is resumable and strictly sequential. Only CommitResult publishes.

use crate::{
    executor::pesign::Mode,
    inputs,
    slot::{Failure, Job, LeaseConnection, RpcFailure},
};
use obsr_proto::worker::v1::{
    BeginUploadRequest, BootFailure, CancelMode, CommitResultRequest, CommitResultStatus,
    JobOutcome, ResourceTelemetry, ResultFile, YoctoBuildOutput,
};
use obsr_proto::{
    PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION, YOCTO_PROTOCOL_REVISION,
};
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

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum ResultKind<'a> {
    Outcome(JobOutcome),
    ProjectBootFailure(BootFailure),
    Yocto {
        outcome: JobOutcome,
        output: Option<&'a YoctoBuildOutput>,
    },
}

impl<'a> ResultKind<'a> {
    pub(crate) fn outcome(self) -> JobOutcome {
        match self {
            Self::Outcome(outcome) | Self::Yocto { outcome, .. } => outcome,
            Self::ProjectBootFailure(_) => JobOutcome::Failed,
        }
    }

    fn yocto_output(self) -> Option<&'a YoctoBuildOutput> {
        match self {
            Self::Yocto {
                outcome: JobOutcome::Succeeded | JobOutcome::Failed,
                output,
            } => output,
            _ => None,
        }
    }

    pub(crate) fn includes_outputs(self) -> bool {
        matches!(
            self,
            Self::Outcome(JobOutcome::Succeeded | JobOutcome::Genbuildreqs | JobOutcome::Unchanged)
        ) || self.yocto_output().is_some()
    }

    fn optional_meta(self) -> bool {
        matches!(
            self,
            Self::Yocto {
                outcome: JobOutcome::Failed,
                output: None,
            }
        )
    }

    pub(crate) fn allowed(self, mode: CancelMode) -> bool {
        match self {
            Self::ProjectBootFailure(_) => mode == CancelMode::Unspecified,
            _ if self.yocto_output().is_some() => mode == CancelMode::Unspecified,
            _ => crate::slot::allowed(mode, self.outcome()),
        }
    }

    fn check_revision(self, revision: u32) -> Result<(), Failure> {
        let minimum = match self {
            Self::Outcome(_) => return Ok(()),
            Self::ProjectBootFailure(_) => PROJECT_BOOT_PROTOCOL_REVISION,
            Self::Yocto { .. } => YOCTO_PROTOCOL_REVISION,
        };
        if revision < minimum {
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

async fn begin(job: &Job, kind: ResultKind<'_>, mode: Mode) -> Result<UploadTarget, Problem> {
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
    kind: ResultKind<'_>,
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
    kind: ResultKind<'_>,
    files: &BTreeMap<String, PathBuf>,
    mode: Mode,
) -> Result<Vec<ResultFile>, Problem> {
    let mut target = begin(job, kind, mode).await?;
    let log = job.root.join(".build.log");
    let mut manifest = vec![file(job, kind, &mut target, "logfile", &log, mode).await?];
    if kind.outcome() != JobOutcome::Badhost {
        let meta = job.root.join(".build.meta");
        let missing = kind.optional_meta()
            && tokio::fs::symlink_metadata(&meta)
                .await
                .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound);
        if !missing {
            manifest.push(file(job, kind, &mut target, "meta", &meta, mode).await?);
        }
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
    kind: ResultKind<'_>,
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
    kind: ResultKind<'a>,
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
            ResultKind::Outcome(_) | ResultKind::Yocto { .. }
                if connection.revision >= RESOURCE_PROTOCOL_REVISION
                    && cancel == CancelMode::Unspecified =>
            {
                request.telemetry = self.telemetry.cloned();
                request.yocto_output = self.kind.yocto_output().cloned();
            }
            ResultKind::Outcome(_) | ResultKind::Yocto { .. } => {}
        }
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_proto::worker::v1::{
        YoctoBuildArtifact, YoctoFailed, YoctoSucceeded, YoctoUnitResult, yocto_unit_result,
    };
    use tokio::time::Instant;

    #[test]
    fn partial_yocto_result_keeps_artifacts_and_report_on_replay() {
        let artifact = YoctoBuildArtifact {
            unit: "image".into(),
            path: "artifacts/image.tar".into(),
            sha256: "a".repeat(64),
            size: 7,
        };
        let output = YoctoBuildOutput {
            schema_version: 1,
            units: vec![
                YoctoUnitResult {
                    unit: "image".into(),
                    status: Some(yocto_unit_result::Status::Succeeded(YoctoSucceeded {
                        actual_signature: "b".repeat(64),
                    })),
                },
                YoctoUnitResult {
                    unit: "other-image".into(),
                    status: Some(yocto_unit_result::Status::Failed(YoctoFailed::default())),
                },
            ],
            artifacts: vec![artifact.clone()],
        };
        let files = [
            ResultFile {
                name: "logfile".into(),
                ..Default::default()
            },
            ResultFile {
                name: artifact.path,
                size: artifact.size,
                sha256: artifact.sha256,
                ..Default::default()
            },
        ];
        let payload = CommitPayload {
            job_id: 42,
            attempt: 3,
            kind: ResultKind::Yocto {
                outcome: JobOutcome::Failed,
                output: Some(&output),
            },
            files: &files,
            telemetry: None,
        };
        let connection = LeaseConnection {
            id: 123,
            revision: YOCTO_PROTOCOL_REVISION,
            deadline: Instant::now(),
        };
        assert!(payload.kind.includes_outputs());
        let request = payload
            .request(connection, CancelMode::Unspecified)
            .unwrap();
        assert_eq!(request.outcome(), JobOutcome::Failed);
        assert_eq!(request.files, files);
        assert_eq!(request.yocto_output.as_ref(), Some(&output));
        assert!(request.boot_failure.is_none());
        assert_eq!(
            payload.request(
                LeaseConnection {
                    id: 124,
                    ..connection
                },
                CancelMode::Unspecified,
            ),
            Ok(CommitResultRequest {
                lease_id: 124,
                ..request
            }),
        );
        assert_eq!(
            payload.request(connection, CancelMode::Kill),
            Err(Failure::Fenced),
        );
    }

    #[test]
    fn yocto_diagnostics_still_require_yocto_revision() {
        let files = [ResultFile {
            name: "logfile".into(),
            ..Default::default()
        }];
        let telemetry = ResourceTelemetry {
            setup_wall_ms: Some(45),
            ..Default::default()
        };
        for (outcome, cancel) in [
            (JobOutcome::Failed, CancelMode::Unspecified),
            (JobOutcome::Badhost, CancelMode::Unspecified),
            (JobOutcome::Failed, CancelMode::Kill),
            (JobOutcome::Badhost, CancelMode::Badhost),
        ] {
            let kind = ResultKind::Yocto {
                outcome,
                output: None,
            };
            let payload = CommitPayload {
                job_id: 42,
                attempt: 3,
                kind,
                files: &files,
                telemetry: Some(&telemetry),
            };
            let connection = LeaseConnection {
                id: 123,
                revision: YOCTO_PROTOCOL_REVISION,
                deadline: Instant::now(),
            };
            assert!(!kind.includes_outputs());
            let request = payload.request(connection, cancel).unwrap();
            assert_eq!(request.outcome(), outcome);
            assert_eq!(request.files, files);
            assert!(request.yocto_output.is_none());
            assert_eq!(
                request.telemetry.as_ref(),
                (cancel == CancelMode::Unspecified).then_some(&telemetry),
            );
            assert_eq!(
                payload.request(
                    LeaseConnection {
                        revision: YOCTO_PROTOCOL_REVISION - 1,
                        ..connection
                    },
                    cancel,
                ),
                Err(Failure::Fenced),
            );
        }
    }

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
