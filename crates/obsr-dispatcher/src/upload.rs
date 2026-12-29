//! Issues repository staging URLs and submits worker result manifests.

use std::collections::{BTreeMap, HashMap};

use obsr_db::build::jobs::{JobAttempt, PgBuildJobs};
use obsr_db::storage::ShardKind;
use obsr_model::scc::ArtifactRef;
use obsr_model::types::{
    Arch, BuildOutcome, FailureResolution, FileName, GrantRecord, LeaseId, Md5, MultibuildName,
};
use obsr_model::yocto::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoSchemaVersion, YoctoUnitResult, YoctoUnitStatus,
};
use obsr_proto::dataplane::validate_result_name;
use obsr_proto::worker::v1::{
    BeginUploadResponse, BootFailure, CommitResultRequest, CommitResultResponse,
    CommitResultStatus, JobOutcome, ResultFile, yocto_unit_result,
};
use obsr_storage_client::routes::worker_upload_url;
use obsr_storage_client::scc::FixedInput;
use obsr_storage_client::v1::{
    CommitFile, CommitRequest, CommitResponse, MAX_RESULT_FILES, MAX_UPLOAD_CHUNK_BYTES,
};
use obsr_storage_client::{ClientError, ShardId, StorageClient};
use tonic::Status;

use crate::capability::Authorized;
use crate::inputs::{external_url, shards};
use crate::lease::model_outcome;
use crate::matching::JobLane;
use crate::{Gateway, healing, pesign, telemetry, unavailable};

/// Accesses private job artifacts and submits results to the attempt's storage shard.
#[tonic::async_trait]
pub trait ResultCommitter: Send + Sync {
    /// Reads the immutable input snapshot recorded by the SCC ledger.
    ///
    /// # Errors
    /// Returns an error if the snapshot cannot be read or verified, including
    /// any inconsistent binary object references within it.
    async fn scc_inputs(
        &self,
        shard: ShardId,
        actual: &ArtifactRef,
    ) -> Result<Vec<FixedInput>, Status>;

    /// Fetches verification digests for a follow-up's exact sources from private staging.
    ///
    /// # Errors
    /// Returns an error if the lease or its staged follow-up metadata is unavailable.
    async fn followup_metadata(
        &self,
        shard: ShardId,
        job: JobAttempt,
        capability: &str,
    ) -> Result<BTreeMap<FileName, Md5>, Status>;

    /// Commits the manifest exactly once or returns an equivalent already-committed response.
    ///
    /// # Errors
    /// Returns `FAILED_PRECONDITION` for a fenced or conflicting result, or `UNAVAILABLE`
    /// for a retryable storage failure. Staging mismatches are successful responses.
    async fn commit_result(
        &self,
        shard: ShardId,
        job: JobAttempt,
        result: &CommitRequest,
    ) -> Result<CommitResponse, Status>;
}

#[tonic::async_trait]
impl ResultCommitter for StorageClient {
    async fn scc_inputs(
        &self,
        shard: ShardId,
        actual: &ArtifactRef,
    ) -> Result<Vec<FixedInput>, Status> {
        StorageClient::scc_inputs(self, shard, actual)
            .await
            .map_err(|error| match error {
                ClientError::Http(error) if error.status().as_u16() == 404 => {
                    Status::failed_precondition("fixed binary input snapshot is missing")
                }
                ClientError::InvalidSccManifest
                | ClientError::Metadata(_)
                | ClientError::MetadataTooLarge => {
                    Status::failed_precondition("fixed binary input snapshot is invalid")
                }
                error => unavailable(error),
            })
    }

    async fn followup_metadata(
        &self,
        shard: ShardId,
        job: JobAttempt,
        capability: &str,
    ) -> Result<BTreeMap<FileName, Md5>, Status> {
        self.worker_followup_metadata(shard, job.id, job.attempt, capability)
            .await
            .map_err(unavailable)
    }

    async fn commit_result(
        &self,
        shard: ShardId,
        job: JobAttempt,
        result: &CommitRequest,
    ) -> Result<CommitResponse, Status> {
        self.commit_result(shard, job.id, job.attempt, result)
            .await
            .map_err(|error| commit_error(error, job, result.lease_id))
    }
}

pub(crate) async fn begin(
    g: &Gateway,
    job: JobAttempt,
    repo_shard: i64,
    expires_at: u64,
) -> Result<BeginUploadResponse, Status> {
    let base = external_url(&shards(g).await?, ShardKind::Repo, repo_shard)?;
    let url = worker_upload_url(&base, job.id, job.attempt).map_err(unavailable)?;
    Ok(BeginUploadResponse {
        upload_url: url.into(),
        max_chunk_bytes: MAX_UPLOAD_CHUNK_BYTES as u32,
        expires_at,
    })
}

pub(crate) async fn commit(
    g: &Gateway,
    a: &Authorized,
    mut req: CommitResultRequest,
) -> Result<CommitResultResponse, Status> {
    let (job_id, attempt, lease_id) = (req.job_id, req.attempt, req.lease_id);
    a.capability
        .ensure_lease(job_id, attempt, lease_id)
        .map_err(|_| {
            tracing::warn!(
                job_id,
                attempt,
                lease_id,
                "result commit failed lease authorization"
            );
            fenced()
        })?;
    let boot_failure = project_boot(a, &req)?;
    if boot_failure.is_some() {
        // Project kernel reports are not evidence of resource pressure.
        req.telemetry = None;
    }
    let disk_evictions = req
        .telemetry
        .as_ref()
        .and_then(|sample| sample.disk_evictions);
    let mut result = manifest(req)?;
    if let Some(followup) = pesign::for_attempt(g, a.inputs.job).await? {
        pesign::validate_final(&followup.manifest, &result)?;
    }
    let grant = if boot_failure.is_some() {
        None
    } else {
        apply_telemetry(
            g,
            a.inputs.job,
            JobLane::Package,
            &mut result,
            disk_evictions,
        )
        .await
    };
    // Repostore compares the lease atomically with publication and recognizes
    // identical retries, including after an attempt no longer has a live lease.
    let response =
        g.0.committer
            .commit_result(ShardId(a.inputs.repo_shard_id), a.inputs.job, &result)
            .await?;
    if let CommitResponse::Mismatch { mismatched } = &response {
        tracing::warn!(
            job_id,
            attempt,
            lease_id,
            mismatch_count = mismatched.len(),
            "result commit has staging mismatches"
        );
    }
    if matches!(response, CommitResponse::Accepted)
        && let Some(stage) = boot_failure
    {
        tracing::info!(job = ?a.inputs.job, ?stage, "project kernel boot failed");
        metrics::counter!("obsr_dispatcher_project_boot_failed_total", "stage" => stage.as_str_name())
            .increment(1);
    }
    record_settlement(
        a.inputs.job,
        a.inputs.prpa.arch(),
        &response,
        &result,
        grant,
    );
    commit_response(response)
}

async fn apply_telemetry(
    g: &Gateway,
    job: JobAttempt,
    lane: JobLane,
    result: &mut CommitRequest,
    disk_evictions: Option<u32>,
) -> Option<GrantRecord> {
    let grant = match async {
        let mut connection = g.0.db.pool().acquire().await?;
        PgBuildJobs.resource_grant(&mut connection, job).await
    }
    .await
    {
        Ok(grant) => grant?,
        Err(_) => {
            tracing::warn!(?job, "could not read attempt grant for telemetry");
            return None;
        }
    };
    if let Some(sample) = &mut result.telemetry {
        healing::attribute(&grant, &result.outcome, sample, disk_evictions);
        result.resolution = match healing::resolution(g, job, lane, &grant, sample).await {
            Ok(resolution) => resolution,
            Err(error) => {
                tracing::warn!(?job, %error, "failed to evaluate build retry");
                None
            }
        };
    }
    Some(grant)
}

fn record_settlement(
    job: JobAttempt,
    arch: &Arch,
    response: &CommitResponse,
    result: &CommitRequest,
    grant: Option<GrantRecord>,
) {
    if matches!(response, CommitResponse::Accepted)
        && matches!(result.resolution, Some(FailureResolution::Retry { .. }))
    {
        tracing::info!(?job, "build retry was not applied at settlement");
        metrics::counter!("obsr_dispatcher_sizing_retry_denied_total").increment(1);
    }
    if matches!(
        response,
        CommitResponse::Accepted | CommitResponse::Requeued
    ) && let Some(grant) = grant
    {
        telemetry::record_accepted(arch, grant, result.telemetry.as_ref());
    }
}

fn project_boot(a: &Authorized, req: &CommitResultRequest) -> Result<Option<BootFailure>, Status> {
    let Some(stage) = req.boot_failure else {
        return Ok(None);
    };
    if !a.capability.project_boot_capable() {
        return Err(Status::permission_denied(
            "lease does not support project boot failures",
        ));
    }
    let stage = BootFailure::try_from(stage)
        .ok()
        .filter(|stage| *stage != BootFailure::Unspecified)
        .ok_or_else(|| Status::invalid_argument("invalid project boot failure stage"))?;
    if req.outcome != i32::from(JobOutcome::Failed) {
        return Err(Status::invalid_argument(
            "project boot failure requires a failed outcome",
        ));
    }
    // Match the staging contract: a logfile is required, with optional metadata.
    let diagnostics_only = match req.files.as_slice() {
        [log] => log.name == "logfile",
        [first, second] => matches!(
            (first.name.as_str(), second.name.as_str()),
            ("logfile", "meta") | ("meta", "logfile")
        ),
        _ => false,
    };
    if !diagnostics_only {
        return Err(Status::invalid_argument(
            "project boot failure requires a logfile and allows only optional meta",
        ));
    }
    Ok(Some(stage))
}

fn manifest(req: CommitResultRequest) -> Result<CommitRequest, Status> {
    if req.files.len() > MAX_RESULT_FILES {
        return Err(Status::invalid_argument("too many result files"));
    }
    let outcome = JobOutcome::try_from(req.outcome)
        .ok()
        .and_then(model_outcome)
        .ok_or_else(|| Status::invalid_argument("invalid job outcome"))?;
    let files = req
        .files
        .into_iter()
        .map(commit_file)
        .collect::<Result<_, Status>>()?;
    Ok(CommitRequest {
        lease_id: LeaseId::new(req.lease_id),
        outcome,
        files,
        telemetry: req.telemetry.map(telemetry::cleanse),
        resolution: None,
        yocto_output: None,
    })
}

pub(crate) async fn commit_yocto<'a>(
    g: &Gateway,
    job: JobAttempt,
    shard: i64,
    arch: &Arch,
    req: CommitResultRequest,
    members: impl IntoIterator<Item = &'a MultibuildName>,
) -> Result<CommitResultResponse, Status> {
    let disk_evictions = req
        .telemetry
        .as_ref()
        .and_then(|sample| sample.disk_evictions);
    let mut result = yocto_manifest(req, members)?;
    let grant = apply_telemetry(g, job, JobLane::Yocto, &mut result, disk_evictions).await;
    let response =
        g.0.committer
            .commit_result(ShardId(shard), job, &result)
            .await?;
    record_settlement(job, arch, &response, &result, grant);
    commit_response(response)
}

/// Maps a worker report without trusting it to supply the job's membership or file metadata.
fn yocto_manifest<'a>(
    mut req: CommitResultRequest,
    members: impl IntoIterator<Item = &'a MultibuildName>,
) -> Result<CommitRequest, Status> {
    if req.boot_failure.is_some() {
        return Err(Status::invalid_argument(
            "Yocto output cannot report ProjectBoot failure",
        ));
    }
    let output = req.yocto_output.take();
    let mut request = manifest(req)?;
    let Some(output) = output else {
        let files = request.files.as_slice();
        let valid = match request.outcome {
            BuildOutcome::Failed => match files {
                [log] => log.name == "logfile",
                [a, b] => matches!(
                    (a.name.as_str(), b.name.as_str()),
                    ("logfile", "meta") | ("meta", "logfile")
                ),
                _ => false,
            },
            BuildOutcome::BadHost => matches!(files, [log] if log.name == "logfile"),
            _ => false,
        };
        return if valid {
            Ok(request)
        } else {
            Err(Status::invalid_argument(
                "invalid Yocto result without output",
            ))
        };
    };
    let schema_version = YoctoSchemaVersion::try_from(output.schema_version)
        .map_err(|_| Status::invalid_argument("unsupported Yocto output schema"))?;
    if output.artifacts.len() > request.files.len() {
        return Err(Status::invalid_argument("invalid Yocto result file count"));
    }
    if !matches!(
        request.outcome,
        BuildOutcome::Succeeded | BuildOutcome::Failed
    ) {
        return Err(Status::invalid_argument("invalid Yocto outcome"));
    }
    let mut members: HashMap<_, _> = members
        .into_iter()
        .map(|member| (member.as_str(), false))
        .collect();
    if members.is_empty() || members.len() != output.units.len() {
        return Err(Status::invalid_argument(
            "Yocto result does not cover the job units",
        ));
    }
    let units = output
        .units
        .into_iter()
        .map(|result| {
            if !members
                .get_mut(result.unit.as_str())
                .is_some_and(|seen| !std::mem::replace(seen, true))
            {
                return Err(Status::invalid_argument(
                    "unknown or duplicate Yocto result unit",
                ));
            }
            let unit = result
                .unit
                .try_into()
                .map_err(|_| Status::invalid_argument("invalid Yocto unit name"))?;
            let signature = |value: String| {
                value
                    .try_into()
                    .map_err(|_| Status::invalid_argument("invalid Yocto unit signature"))
            };
            let status = match result.status {
                Some(yocto_unit_result::Status::Succeeded(result)) => YoctoUnitStatus::Succeeded {
                    actual_signature: signature(result.actual_signature)?,
                },
                Some(yocto_unit_result::Status::Failed(result)) => YoctoUnitStatus::Failed {
                    actual_signature: result.actual_signature.map(signature).transpose()?,
                    details: result.details,
                },
                Some(yocto_unit_result::Status::Blocked(result)) => YoctoUnitStatus::Blocked {
                    dependency: result
                        .dependency
                        .try_into()
                        .map_err(|_| Status::invalid_argument("invalid Yocto blocking unit"))?,
                },
                None => return Err(Status::invalid_argument("missing Yocto unit status")),
            };
            Ok(YoctoUnitResult { unit, status })
        })
        .collect::<Result<Vec<_>, Status>>()?;
    let mut files = HashMap::with_capacity(request.files.len());
    for file in &request.files {
        if files.insert(file.name.as_str(), file).is_some() {
            return Err(Status::invalid_argument("duplicate Yocto result file"));
        }
    }
    let artifacts = output
        .artifacts
        .into_iter()
        .map(|artifact| {
            if !members.contains_key(artifact.unit.as_str()) {
                return Err(Status::invalid_argument("unknown Yocto artifact owner"));
            }
            if !files.remove(artifact.path.as_str()).is_some_and(|file| {
                file.size == artifact.size && file.sha256.as_str() == artifact.sha256
            }) {
                return Err(Status::invalid_argument(
                    "Yocto artifact does not match a unique result file",
                ));
            }
            Ok(YoctoBuildArtifact {
                unit: artifact
                    .unit
                    .try_into()
                    .map_err(|_| Status::invalid_argument("invalid Yocto artifact owner"))?,
                path: artifact
                    .path
                    .try_into()
                    .map_err(|_| Status::invalid_argument("invalid Yocto artifact path"))?,
                sha256: artifact
                    .sha256
                    .try_into()
                    .map_err(|_| Status::invalid_argument("invalid Yocto artifact SHA-256"))?,
                size: artifact.size,
            })
        })
        .collect::<Result<Vec<_>, Status>>()?;
    if files
        .keys()
        .any(|name| !matches!(*name, "logfile" | "meta"))
    {
        return Err(Status::invalid_argument(
            "Yocto result file has no artifact owner",
        ));
    }
    request.yocto_output = Some(YoctoBuildOutput {
        schema_version,
        units,
        artifacts,
    });
    Ok(request)
}

fn commit_file(file: ResultFile) -> Result<CommitFile, Status> {
    let ResultFile {
        name,
        size,
        sha256,
        md5,
    } = file;
    validate_result_name(&name).map_err(|error| Status::invalid_argument(error.to_string()))?;
    Ok(CommitFile {
        name,
        size,
        sha256: sha256
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid result SHA-256"))?,
        md5: md5
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid result MD5"))?,
    })
}

fn commit_response(response: CommitResponse) -> Result<CommitResultResponse, Status> {
    let (status, mismatched) = match response {
        CommitResponse::Accepted | CommitResponse::Requeued => {
            (CommitResultStatus::Accepted, Vec::new())
        }
        CommitResponse::AlreadyCommitted => (CommitResultStatus::AlreadyCommitted, Vec::new()),
        CommitResponse::Mismatch { mismatched } => (CommitResultStatus::Mismatch, mismatched),
        _ => return Err(Status::unavailable("unsupported storage commit response")),
    };
    Ok(CommitResultResponse {
        status: status as i32,
        mismatched,
    })
}

fn commit_error(error: ClientError, job: JobAttempt, lease_id: LeaseId) -> Status {
    match error {
        ClientError::Http(error) => match error.status().as_u16() {
            409 => {
                if error.body().is_some_and(|body| body.error == "fenced") {
                    tracing::warn!(
                        job_id = job.id.get(),
                        attempt = job.attempt.get(),
                        lease_id = lease_id.get(),
                        "storage fenced result commit"
                    );
                }
                fenced()
            }
            400 | 413 | 422 => Status::invalid_argument("storage rejected the result manifest"),
            _ => unavailable(error),
        },
        ClientError::Transport(error) => unavailable(error.without_url()),
        error => unavailable(error),
    }
}

fn fenced() -> Status {
    Status::failed_precondition("result lease is no longer authorized")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use obsr_model::types::{Attempt, JobId, ProjectName};
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardRouter,
    };
    use serde_json::json;
    use tonic::Code;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const MD5: &str = "5d41402abc4b2a76b9719d911017c592";
    const SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    fn request() -> CommitResultRequest {
        CommitResultRequest {
            job_id: 45,
            attempt: 2,
            lease_id: 91,
            outcome: JobOutcome::Failed as i32,
            files: vec![ResultFile {
                name: "logfile".into(),
                size: 5,
                md5: MD5.into(),
                sha256: SHA256.into(),
            }],
            telemetry: None,
            boot_failure: None,
            yocto_output: None,
        }
    }

    #[test]
    fn rejects_invalid_path_digest_and_file_count() {
        let mut invalid_path = request();
        invalid_path.files[0].name = "results/../logfile".into();
        let mut invalid_digest = request();
        invalid_digest.files[0].sha256 = MD5.into();
        let mut excess = request();
        excess
            .files
            .resize(MAX_RESULT_FILES + 1, excess.files[0].clone());
        for req in [invalid_path, invalid_digest, excess] {
            assert_eq!(
                manifest(req).expect_err("reject invalid manifest").code(),
                Code::InvalidArgument
            );
        }
    }

    #[test]
    fn yocto_result_preserves_partial_success_at_the_file_limit() -> anyhow::Result<()> {
        use obsr_proto::worker::v1::{
            YoctoBlocked, YoctoBuildArtifact, YoctoBuildOutput, YoctoFailed, YoctoSucceeded,
            YoctoUnitResult,
        };
        use yocto_unit_result::Status::{Blocked, Failed, Succeeded};

        let members = (0..350)
            .map(|index| format!("recipe-{index}").parse::<MultibuildName>())
            .collect::<Result<Vec<_>, _>>()?;
        let units = members
            .iter()
            .enumerate()
            .map(|(index, unit)| YoctoUnitResult {
                unit: unit.as_str().to_owned(),
                status: Some(match index {
                    0 => Failed(YoctoFailed {
                        actual_signature: None,
                        details: Some("compiler error".into()),
                    }),
                    1 => Blocked(YoctoBlocked {
                        dependency: "recipe-0".into(),
                    }),
                    _ => Succeeded(YoctoSucceeded {
                        actual_signature: SHA256.into(),
                    }),
                }),
            })
            .collect();
        let mut req = request();
        let mut artifacts = Vec::new();
        for i in 1..MAX_RESULT_FILES {
            let path = format!("products/file-{i}.rpm");
            req.files.push(ResultFile {
                name: path.clone(),
                size: 5,
                sha256: SHA256.into(),
                md5: MD5.into(),
            });
            artifacts.push(YoctoBuildArtifact {
                path,
                size: 5,
                sha256: SHA256.into(),
                unit: "recipe-2".into(),
            });
        }
        req.yocto_output = Some(YoctoBuildOutput {
            schema_version: 1,
            units,
            artifacts,
        });
        let committed = yocto_manifest(req.clone(), &members)?;
        assert_eq!(committed.files.len(), MAX_RESULT_FILES);
        let validated = committed.yocto_output.expect("typed report is preserved");
        assert!(matches!(
            validated.units[0].status,
            YoctoUnitStatus::Failed { .. }
        ));
        assert!(matches!(
            validated.units[1].status,
            YoctoUnitStatus::Blocked { .. }
        ));
        assert!(matches!(
            validated.units[2].status,
            YoctoUnitStatus::Succeeded { .. }
        ));
        assert_eq!(validated.artifacts.len(), MAX_RESULT_FILES - 1);

        let mut excess = req.clone();
        excess.files.push(ResultFile {
            name: "meta".into(),
            ..req.files[0].clone()
        });
        let mut unowned = req.clone();
        unowned.files[1].name = "products/unclaimed.rpm".into();
        let mut mixed = req.clone();
        mixed.boot_failure = Some(1);
        for invalid in [excess, unowned, mixed] {
            assert_eq!(
                yocto_manifest(invalid, &members)
                    .expect_err("reject invalid Yocto manifest")
                    .code(),
                Code::InvalidArgument
            );
        }

        let invalid_output: [fn(&mut YoctoBuildOutput); 7] = [
            |output| output.units[1].unit = output.units[0].unit.clone(),
            |output| output.units[1].unit = "outside-job".into(),
            |output| output.artifacts[0].unit = "outside-job".into(),
            |output| output.artifacts[0].sha256 = "0".repeat(64),
            |output| output.artifacts[0].size += 1,
            |output| output.artifacts[0].path = "../logfile".into(),
            |output| output.artifacts[1] = output.artifacts[0].clone(),
        ];
        for mutation in invalid_output {
            let mut invalid = req.clone();
            mutation(invalid.yocto_output.as_mut().expect("fixture report"));
            assert_eq!(
                yocto_manifest(invalid, &members)
                    .expect_err("reject inconsistent Yocto result")
                    .code(),
                Code::InvalidArgument
            );
        }
        Ok(())
    }

    #[test]
    fn yocto_failure_without_runner_output_rejects_artifacts_and_preserves_telemetry()
    -> anyhow::Result<()> {
        let mut failed = request();
        failed.telemetry = Some(obsr_proto::worker::v1::ResourceTelemetry {
            main_wall_ms: Some(180),
            ..Default::default()
        });
        let verified = yocto_manifest(failed.clone(), [])?;
        assert_eq!(
            verified.telemetry.and_then(|sample| sample.main_wall_ms),
            Some(180)
        );
        assert!(verified.yocto_output.is_none());

        failed.files.push(ResultFile {
            name: "deploy/image.wic.zst".into(),
            ..failed.files[0].clone()
        });
        assert_eq!(
            yocto_manifest(failed, []).unwrap_err().code(),
            Code::InvalidArgument
        );

        let mut badhost = request();
        badhost.outcome = JobOutcome::Badhost.into();
        badhost.yocto_output = Some(Default::default());
        assert_eq!(
            yocto_manifest(badhost, []).unwrap_err().code(),
            Code::InvalidArgument
        );
        Ok(())
    }

    struct SingleShard(ShardEndpoint);

    impl ShardCatalog for SingleShard {
        fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
            Box::pin(async { Ok(vec![self.0.clone()]) })
        }

        fn placement<'a>(
            &'a self,
            _project: &'a ProjectName,
        ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[tokio::test]
    async fn maps_storage_fencing_mismatch_and_typed_replay() -> anyhow::Result<()> {
        let storage = MockServer::start().await;
        let shard = ShardId(13);
        let catalog = SingleShard(ShardEndpoint {
            kind: obsr_storage_client::ShardKind::Repository,
            id: shard,
            name: "results".into(),
            internal_url: storage.uri().parse()?,
            external_url: "https://external.test/repository".parse()?,
        });
        let token_dir = tempfile::tempdir()?;
        let token_path = token_dir.path().join("token");
        std::fs::write(&token_path, "fixture-token\n")?;
        let client = StorageClient::new(
            ShardRouter::new(Arc::new(catalog)),
            ServiceToken::new(token_path),
        )?;
        let req = manifest(request())?;
        let job = JobAttempt {
            id: JobId::new(45),
            attempt: Attempt::new(2),
        };
        let fenced = ResponseTemplate::new(409)
            .set_body_json(json!({"error": "fenced", "message": "lease is no longer current"}));
        let conflict = ResponseTemplate::new(409).set_body_json(
            json!({"error": "conflict", "message": "attempt has a different result"}),
        );
        for (response, code) in [
            (fenced, Code::FailedPrecondition),
            (conflict, Code::FailedPrecondition),
            (ResponseTemplate::new(409), Code::FailedPrecondition),
            (ResponseTemplate::new(503), Code::Unavailable),
        ] {
            let mock = commit_mock()
                .respond_with(response)
                .expect(1)
                .mount_as_scoped(&storage)
                .await;
            let error = ResultCommitter::commit_result(&client, shard, job, &req)
                .await
                .expect_err("map storage failure");
            assert_eq!(error.code(), code);
            drop(mock);
        }
        commit_mock()
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "mismatch",
                "mismatched": ["logfile", "products/missing.rpm"]
            })))
            .expect(1)
            .mount(&storage)
            .await;
        let response =
            commit_response(ResultCommitter::commit_result(&client, shard, job, &req).await?)?;
        assert_eq!(response.status(), CommitResultStatus::Mismatch);
        assert_eq!(response.mismatched, ["logfile", "products/missing.rpm"]);

        let member = "recipe".parse()?;
        let mut typed = request();
        typed.yocto_output = Some(obsr_proto::worker::v1::YoctoBuildOutput {
            schema_version: 1,
            units: vec![obsr_proto::worker::v1::YoctoUnitResult {
                unit: "recipe".into(),
                status: Some(yocto_unit_result::Status::Failed(
                    obsr_proto::worker::v1::YoctoFailed {
                        actual_signature: None,
                        details: Some("compiler error".into()),
                    },
                )),
            }],
            artifacts: Vec::new(),
        });
        let typed = yocto_manifest(typed, [&member])?;
        Mock::given(method("POST"))
            .and(path("/v1/jobs/45/2/commit"))
            .and(body_json(json!({
                "lease_id": 91,
                "outcome": "failed",
                "files": [{"name": "logfile", "size": 5, "md5": MD5, "sha256": SHA256}],
                "yocto_output": {
                    "schema_version": 1,
                    "units": [{
                        "unit": "recipe",
                        "status": {"code": "failed", "details": "compiler error"}
                    }]
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "already_committed"
            })))
            .expect(1)
            .mount(&storage)
            .await;
        let response =
            commit_response(ResultCommitter::commit_result(&client, shard, job, &typed).await?)?;
        assert_eq!(response.status(), CommitResultStatus::AlreadyCommitted);
        Ok(())
    }

    fn commit_mock() -> wiremock::MockBuilder {
        Mock::given(method("POST"))
            .and(path("/v1/jobs/45/2/commit"))
            .and(body_json(json!({
                "lease_id": 91,
                "outcome": "failed",
                "files": [{"name": "logfile", "size": 5, "md5": MD5, "sha256": SHA256}]
            })))
    }
}
