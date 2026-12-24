//! Staging is resumable and strictly sequential. Only CommitResult publishes.

use crate::{
    inputs,
    slot::{Failure, Job, RpcFailure},
};
use obsr_proto::RESOURCE_PROTOCOL_REVISION;
use obsr_proto::worker::v1::{
    BeginUploadRequest, CancelMode, CommitResultRequest, CommitResultStatus, JobOutcome,
    ResourceTelemetry, ResultFile,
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

fn classify(err: DataPlaneError) -> Failure {
    match err {
        DataPlaneError::UploadExpired => Failure::Retry,
        _ => inputs::classify(&err).map_or(Failure::Fenced, Failure::Outcome),
    }
}

async fn begin(job: &Job) -> Result<UploadTarget, Problem> {
    let (response, lease_id) = job
        .rpc_tracked(
            |_| {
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
    target: &mut UploadTarget,
    name: &str,
    path: &Path,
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
        job.connected().await.map_err(Problem::file)?;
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
                *target = begin(job).await?;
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
    outcome: JobOutcome,
    files: &BTreeMap<String, PathBuf>,
) -> Result<Vec<ResultFile>, Problem> {
    let mut target = begin(job).await?;
    let mut manifest = vec![file(job, &mut target, "logfile", &job.root.join(".build.log")).await?];
    if outcome != JobOutcome::Badhost {
        manifest.push(file(job, &mut target, "meta", &job.root.join(".build.meta")).await?);
    }
    if matches!(
        outcome,
        JobOutcome::Succeeded | JobOutcome::Genbuildreqs | JobOutcome::Unchanged
    ) {
        for (name, path) in files {
            manifest.push(file(job, &mut target, name, path).await?);
        }
    }
    Ok(manifest)
}

pub(crate) async fn commit(
    job: &Job,
    outcome: JobOutcome,
    files: &[ResultFile],
    telemetry: Option<&ResourceTelemetry>,
) -> Result<Commit, Problem> {
    let (response, lease_id) = job
        .rpc_tracked(
            |connection| {
                let cancel = *job.cancel.borrow();
                if !crate::slot::allowed(cancel, outcome) {
                    return Err(Failure::Fenced);
                }
                Ok(CommitResultRequest {
                    job_id: job.id,
                    attempt: job.attempt,
                    lease_id: connection.id,
                    outcome: outcome.into(),
                    files: files.to_vec(),
                    telemetry: if connection.revision >= RESOURCE_PROTOCOL_REVISION
                        && cancel == CancelMode::Unspecified
                    {
                        telemetry.cloned()
                    } else {
                        None
                    },
                    boot_failure: None,
                })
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
