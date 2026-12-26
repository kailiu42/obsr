//! Capability-scoped uploads and fenced promotion to the sealed job tree.

use axum::body::Body;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{head, post};
use axum::{Json, Router};
use futures_util::StreamExt as _;
use obsr_db::build::BuildError;
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, CommitStatus, JobAttempt, JobLease, PgBuildJobs, ResultFile,
    YoctoCommit,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{AppendOutcome, ObjectInfo, StoreError, Volume, VolumePath};
use obsr_model::types::{
    Attempt, BuildOutcome, FailureResolution, JobId, LeaseId, ResourceTelemetry,
};
use obsr_proto::capability::{StorageAccess, VerifiedCapability};
use obsr_proto::dataplane::{UPLOAD_CONTENT_TYPE, UPLOAD_OFFSET, validate_result_name};
use obsr_storage_client::routes::{COMMIT_PATH, WORKER_UPLOAD_PATH};
use obsr_storage_client::server::auth::{AuthError, ServiceCaller, WorkerCaller};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{
    CommitFile, CommitRequest, CommitResponse, MAX_RESULT_FILES, MAX_UPLOAD_CHUNK_BYTES,
};

use crate::{RepostoreHandle, RepostoreState};

// A typed report repeats up to 4096 file paths (1024 ASCII bytes each)
// and includes their digests, owners, unit results, and JSON framing.
const MAX_MANIFEST_BYTES: usize = 12 * 1024 * 1024;
// Coalesce HTTP transport frames so each durable append covers multiple frames.
const APPEND_BATCH_BYTES: usize = 256 * 1024;

type WorkerPath = Result<Path<(JobId, Attempt, String)>, PathRejection>;
type CommitPath = Result<Path<(JobId, Attempt)>, PathRejection>;

pub(crate) fn routes() -> Router<RepostoreHandle> {
    Router::new().route(
        COMMIT_PATH,
        post(commit).layer(DefaultBodyLimit::max(MAX_MANIFEST_BYTES)),
    )
}

pub(crate) fn worker_routes() -> Router<RepostoreHandle> {
    Router::new().route(WORKER_UPLOAD_PATH, head(upload_head).patch(upload_patch))
}

async fn upload_head(
    WorkerCaller(capability): WorkerCaller,
    State(state): State<RepostoreHandle>,
    route: WorkerPath,
    uri: Uri,
) -> axum::response::Result<Response> {
    let (job, path) = upload_path(route, &uri, &capability)?;
    let lock = state.attempt_lock(job.id, job.attempt);
    let _guard = lock.read().await;
    authorize_typed_upload(&state, job, &capability).await?;
    let reader = state.volume.open_object(&path).await.map_err(store_error)?;
    Ok(with_offset(StatusCode::OK.into_response(), reader.len()))
}

async fn upload_patch(
    WorkerCaller(capability): WorkerCaller,
    State(state): State<RepostoreHandle>,
    route: WorkerPath,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> axum::response::Result<Response> {
    let (job, path) = upload_path(route, &uri, &capability)?;
    let offset = upload_headers(&headers)?;
    let length = headers
        .get(CONTENT_LENGTH)
        .and_then(|header| header.to_str().ok()?.parse::<u64>().ok());
    // Dropping the HTTP response must not drop the attempt lock while a
    // blocking append is still writing. The task owns the interrupted body.
    tokio::spawn(patch_locked(
        state, job, path, offset, length, body, capability,
    ))
    .await
    .map_err(StoreError::from)
    .map_err(store_error)?
}

fn upload_path(
    route: WorkerPath,
    uri: &Uri,
    capability: &VerifiedCapability,
) -> axum::response::Result<(JobAttempt, VolumePath)> {
    let Path((id, attempt, name)) = route.map_err(|_| invalid_path())?;
    let job_id = u64::try_from(id.get()).map_err(|_| invalid_path())?;
    capability
        .authorize(&StorageAccess::WriteIncoming {
            job_id,
            attempt: attempt.get(),
        })
        .map_err(|_| AuthError::Forbidden)?;
    // The wildcard is already decoded. A slash in the logical name must
    // come from a path boundary, not from within a percent-encoded segment.
    if uri
        .path()
        .as_bytes()
        .windows(3)
        .any(|part| part.eq_ignore_ascii_case(b"%2f"))
    {
        return Err(invalid_path().into());
    }
    validate_result_name(&name).map_err(|_| invalid_path())?;
    let path = RepoLayout::incoming_file(id, attempt, &name).map_err(store_error)?;
    Ok((JobAttempt { id, attempt }, path))
}

fn upload_headers(headers: &HeaderMap) -> Result<u64, ApiError> {
    let mut content_types = headers.get_all(CONTENT_TYPE).iter();
    let valid_type = content_types.next().is_some_and(|header| {
        header
            .as_bytes()
            .eq_ignore_ascii_case(UPLOAD_CONTENT_TYPE.as_bytes())
    });
    if !valid_type || content_types.next().is_some() {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_content_type",
            "expected application/offset+octet-stream",
        ));
    }
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_offset",
            "expected one decimal Upload-Offset",
        )
    };
    let mut offsets = headers.get_all(UPLOAD_OFFSET).iter();
    let offset = offsets
        .next()
        .and_then(|header| header.to_str().ok())
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid)?;
    if offsets.next().is_some() {
        return Err(invalid());
    }
    Ok(offset)
}

async fn patch_locked(
    state: RepostoreHandle,
    job: JobAttempt,
    path: VolumePath,
    offset: u64,
    length: Option<u64>,
    body: Body,
    capability: VerifiedCapability,
) -> axum::response::Result<Response> {
    let lock = state.attempt_lock(job.id, job.attempt);
    // Serializing writes in one attempt makes its aggregate quota and offset
    // checks atomic without reserving bytes for a stream of unknown length.
    let _guard = lock.write().await;
    let typed = authorize_typed_upload(&state, job, &capability).await?;
    let volume = &state.volume;
    let sealed = RepoLayout::job_attempt(job.id, job.attempt).map_err(store_error)?;
    let temporary = temporary_attempt(job).map_err(store_error)?;
    if volume.tree_exists(&sealed).await.map_err(store_error)?
        || volume.tree_exists(&temporary).await.map_err(store_error)?
    {
        return Err(conflict("already_committed", "attempt is sealed").into());
    }
    let existing = match volume.open_object(&path).await {
        Ok(file) => Some(file.len()),
        Err(StoreError::NotFound) => None,
        Err(error) => return Err(store_error(error).into()),
    };
    let current = existing.unwrap_or(0);
    if current != offset {
        return Ok(offset_conflict(current));
    }
    if length.is_some_and(|length| length > MAX_UPLOAD_CHUNK_BYTES as u64) {
        return Err(chunk_too_large().into());
    }

    let incoming = RepoLayout::incoming_attempt(job.id, job.attempt).map_err(store_error)?;
    let (files, bytes) = match volume.tree_usage(&incoming, MAX_RESULT_FILES).await {
        Ok(usage) => (usage.files, usage.bytes),
        Err(StoreError::NotFound) if typed => (0, 0),
        Err(StoreError::NotFound) => {
            // Import removes the sealed files. Their absence is not permission to
            // reopen an attempt; consult PG before creating a new staging tree.
            let mut connection = state.db.pool().acquire().await.map_err(db_error)?;
            let location = PgBuildJobs
                .locate(&mut connection, job.id)
                .await
                .map_err(db_error)?
                .ok_or_else(fenced)?;
            check_shard(&state, location.repo_shard_id)?;
            if location.job != job {
                return Err(fenced().into());
            }
            if location.committed_lease_id.is_some() {
                return Err(conflict("already_committed", "attempt is sealed").into());
            }
            if !matches!(
                location.state,
                BuildJobState::Dispatched | BuildJobState::Building
            ) {
                return Err(fenced().into());
            }
            (0, 0)
        }
        Err(error) => return Err(store_error(error).into()),
    };
    if existing.is_none() && files >= MAX_RESULT_FILES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_many_files",
            "attempt exceeds the result file limit",
        )
        .into());
    }
    let allowance = state
        .max_object_bytes
        .checked_sub(bytes)
        .ok_or_else(quota_exceeded)?;
    if length.is_some_and(|length| length > allowance) {
        return Err(quota_exceeded().into());
    }
    stream_append(volume, path, offset, allowance, body).await
}

// Tokens grant the attempt's path. Yocto staging additionally requires the
// current lease generation, even when a staging tree already exists.
async fn authorize_typed_upload(
    state: &RepostoreState,
    job: JobAttempt,
    capability: &VerifiedCapability,
) -> Result<bool, ApiError> {
    let mut connection = state.db.pool().acquire().await.map_err(db_error)?;
    let Some(location) = PgBuildJobs
        .yocto_job(&mut connection, job.id)
        .await
        .map_err(db_error)?
    else {
        return Ok(false);
    };
    check_shard(state, location.repo_shard_id)?;
    if location.job != job {
        return Err(fenced());
    }
    if location.committed_lease_id.is_some() {
        return Err(conflict("already_committed", "attempt is sealed"));
    }
    let lease_id = location
        .lease_id
        .filter(|_| is_active(location.state))
        .ok_or_else(fenced)?;
    let id = u64::try_from(job.id.get()).map_err(|_| invalid_path())?;
    capability
        .ensure_lease(id, job.attempt.get(), lease_id.get())
        .map_err(|_| fenced())?;
    Ok(true)
}

async fn stream_append(
    volume: &Volume,
    path: VolumePath,
    mut offset: u64,
    allowance: u64,
    body: Body,
) -> axum::response::Result<Response> {
    let mut stream = body.into_data_stream();
    let mut chunks = Vec::new();
    let mut pending = 0;
    let mut received = 0;
    let disconnected = loop {
        let chunk = match stream.next().await {
            Some(Ok(chunk)) if chunk.is_empty() => continue,
            Some(Ok(chunk)) => chunk,
            Some(Err(_)) => break true,
            None => break false,
        };
        if chunk.len() > MAX_UPLOAD_CHUNK_BYTES - received {
            return Err(chunk_too_large().into());
        }
        received += chunk.len();
        if received as u64 > allowance {
            return Err(quota_exceeded().into());
        }
        pending += chunk.len();
        chunks.push(chunk);
        if pending >= APPEND_BATCH_BYTES {
            match volume
                .append_at(&path, offset, std::mem::take(&mut chunks))
                .await
                .map_err(store_error)?
            {
                AppendOutcome::Appended(next) => offset = next,
                AppendOutcome::OffsetMismatch(current) => return Ok(offset_conflict(current)),
            }
            pending = 0;
        }
    };
    if pending != 0 || (!disconnected && received == 0) {
        match volume
            .append_at(&path, offset, chunks)
            .await
            .map_err(store_error)?
        {
            AppendOutcome::Appended(next) => offset = next,
            AppendOutcome::OffsetMismatch(current) => return Ok(offset_conflict(current)),
        }
    }
    if disconnected {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "upload body ended before the chunk was complete",
        )
        .into());
    }
    Ok(with_offset(StatusCode::NO_CONTENT.into_response(), offset))
}

async fn commit(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    route: CommitPath,
    request: Result<Json<CommitRequest>, JsonRejection>,
) -> Result<Json<CommitResponse>, ApiError> {
    let Path((id, attempt)) = route.map_err(|_| invalid_path())?;
    let id_on_wire = u64::try_from(id.get()).map_err(|_| invalid_path())?;
    let Json(mut request) = request.map_err(|error| {
        ApiError::new(
            error.status(),
            "invalid_manifest",
            "expected a complete result manifest",
        )
    })?;
    let lease_id = request.lease_id.get();
    let lease = JobLease::from_wire(id_on_wire, attempt.get(), lease_id).map_err(|_| {
        tracing::warn!(
            job_id = %id, %attempt, lease_id, reason = "invalid_lease",
            "result commit fenced"
        );
        fenced()
    })?;
    validate_manifest(&mut request)?;
    // A cancelled HTTP request cannot release the attempt lock between the
    // durable filesystem transitions and the authoritative DB transaction.
    tokio::spawn(commit_locked(state, lease, request))
        .await
        .map_err(StoreError::from)
        .map_err(store_error)?
        .map(Json)
}

fn validate_manifest(request: &mut CommitRequest) -> Result<(), ApiError> {
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_manifest",
            "expected a supported outcome and unique valid file names including logfile",
        )
    };
    if request.files.len() > MAX_RESULT_FILES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_many_files",
            "manifest exceeds the result file limit",
        ));
    }
    if let Some(output) = &mut request.yocto_output {
        if !matches!(
            request.outcome,
            BuildOutcome::Succeeded | BuildOutcome::Failed
        ) || output.units.is_empty()
            || output.artifacts.len() > request.files.len()
        {
            return Err(invalid_yocto_manifest());
        }
        output.units.sort_unstable_by(|a, b| a.unit.cmp(&b.unit));
        output
            .artifacts
            .sort_unstable_by(|a, b| a.path.as_str().cmp(b.path.as_str()));
    } else if !matches!(
        request.outcome,
        BuildOutcome::Succeeded
            | BuildOutcome::Failed
            | BuildOutcome::Unchanged
            | BuildOutcome::GenBuildReqs
            | BuildOutcome::BadHost
    ) {
        return Err(invalid());
    }
    request.files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if request
        .files
        .windows(2)
        .any(|files| files[0].name == files[1].name)
        || request
            .files
            .iter()
            .any(|file| validate_result_name(&file.name).is_err())
        || !request.files.iter().any(|file| file.name == "logfile")
    {
        return Err(invalid());
    }
    Ok(())
}

async fn commit_locked(
    state: RepostoreHandle,
    lease: JobLease,
    mut request: CommitRequest,
) -> Result<CommitResponse, ApiError> {
    // Keep the sealed manifest byte-compatible with older peers. Telemetry and
    // the advisory resolution may differ when a seal survives a failed transaction.
    let telemetry = request.telemetry.take();
    let resolution = request.resolution.take();
    let job = lease.job;
    let lock = state.attempt_lock(job.id, job.attempt);
    let _guard = lock.write().await;
    let volume = &state.volume;
    let sealed = RepoLayout::job_attempt(job.id, job.attempt).map_err(store_error)?;
    let temporary = temporary_attempt(job).map_err(store_error)?;
    let Some(location) = locate_attempt(&state, job, request.yocto_output.is_some()).await? else {
        return discard_fenced_seal(volume, &sealed, &temporary, lease, "stale_attempt").await;
    };

    let typed = location.typed;
    if typed && location.committed_lease_id.or(location.live_lease_id) != Some(lease.lease_id) {
        return Err(fenced());
    }
    if typed && request.yocto_output.is_none() {
        let meta_allowed = request.outcome == BuildOutcome::Failed;
        if !(meta_allowed || request.outcome == BuildOutcome::BadHost)
            || request
                .files
                .iter()
                .any(|file| file.name != "logfile" && !(meta_allowed && file.name == "meta"))
        {
            return Err(invalid_yocto_manifest());
        }
    }
    if location.committed_lease_id.is_none() {
        if !is_active(location.state) {
            return discard_fenced_seal(volume, &sealed, &temporary, lease, "inactive_attempt")
                .await;
        }
        restore_temporary_seal(volume, job, &temporary)
            .await
            .map_err(store_error)?;
        let manifest = RepoLayout::job_manifest(job.id, job.attempt).map_err(store_error)?;
        let matching_seal = if volume.tree_exists(&sealed).await.map_err(store_error)? {
            let matches = read_manifest(volume, &manifest)
                .await
                .map_err(|error| match error {
                    ManifestError::Storage(error) => store_error(error),
                    error => manifest_storage_error(error),
                })?
                == request;
            if !matches {
                move_seal_to_incoming(volume, job, &sealed, &temporary)
                    .await
                    .map_err(store_error)?;
            }
            matches
        } else {
            false
        };
        if !matching_seal {
            let incoming =
                RepoLayout::incoming_attempt(job.id, job.attempt).map_err(store_error)?;
            let mismatched = verify_manifest(volume, job, &incoming, &request.files).await?;
            if !mismatched.is_empty() {
                tracing::warn!(
                    job_id = %job.id, attempt = %job.attempt, lease_id = %lease.lease_id,
                    reason = "manifest_mismatch", mismatched_count = mismatched.len(),
                    "result commit manifest mismatch"
                );
                return Ok(CommitResponse::Mismatch { mismatched });
            }
            seal_attempt(volume, &incoming, &sealed, &temporary, &request).await?;
        }
    }

    // Signers and cleanup use the same attempt lock. Never try to backfill an
    // already committed attempt: its seal may have been signed or removed.
    let evidence = if let Some(archive) = &state.evidence
        && location.committed_lease_id.is_none()
        && request.outcome != BuildOutcome::BadHost
    {
        match archive.prepare(volume, job, &request.files).await {
            Ok(pending) => pending,
            Err(error) => {
                tracing::warn!(job = %job.id, attempt = %job.attempt, %error, "could not stage QA evidence");
                None
            }
        }
    } else {
        None
    };
    let badhost = request.outcome == BuildOutcome::BadHost;
    let settlement = settle(&state, lease, request, telemetry, resolution, typed).await;
    if let Some(pending) = evidence
        && let Err(error) = pending
            .finish(matches!(settlement, Ok(CommitStatus::Accepted)))
            .await
    {
        tracing::warn!(job = %job.id, attempt = %job.attempt, %error, "could not finalize QA evidence");
    }
    match settlement {
        Ok(status) => {
            // A duplicate can encounter a seal left behind after the DB committed.
            // Use the stored state, not the new advisory decision, to clean it up.
            let requeued = matches!(
                (status, location.state),
                (CommitStatus::Requeued, _)
                    | (
                        CommitStatus::AlreadyCommitted,
                        BuildJobState::Scheduled | BuildJobState::Cancelled
                    )
            );
            if badhost || requeued {
                discard_seal(volume, &sealed, &temporary).await?;
            }
            Ok(match status {
                CommitStatus::Accepted => CommitResponse::Accepted,
                CommitStatus::Requeued => CommitResponse::Requeued,
                CommitStatus::AlreadyCommitted => CommitResponse::AlreadyCommitted,
            })
        }
        Err(BuildError::Fenced) => {
            // The pre-seal snapshot cannot tell a superseded lease from a
            // superseded attempt. Leave the files untouched if PG cannot tell us.
            let action = recover_fenced_seal(&state, job, typed, &sealed, &temporary).await;
            log_commit_fence(
                lease,
                "settle_fenced",
                action.as_ref().copied().unwrap_or("recovery_failed"),
            );
            action?;
            Err(fenced())
        }
        Err(BuildError::Conflict) => Err(conflict("conflict", "attempt has a different result")),
        Err(BuildError::InvalidInput) if typed => {
            recover_fenced_seal(&state, job, typed, &sealed, &temporary).await?;
            Err(invalid_yocto_manifest())
        }
        Err(error) => Err(db_error(error)),
    }
}

struct AttemptLocation {
    typed: bool,
    state: BuildJobState,
    committed_lease_id: Option<LeaseId>,
    live_lease_id: Option<LeaseId>,
}

async fn locate_attempt(
    state: &RepostoreState,
    job: JobAttempt,
    require_yocto: bool,
) -> Result<Option<AttemptLocation>, ApiError> {
    let mut connection = state.db.pool().acquire().await.map_err(db_error)?;
    if !require_yocto
        && let Some(location) = PgBuildJobs
            .locate(&mut connection, job.id)
            .await
            .map_err(db_error)?
    {
        check_shard(state, location.repo_shard_id)?;
        return Ok((location.job == job).then_some(AttemptLocation {
            typed: false,
            state: location.state,
            committed_lease_id: location.committed_lease_id,
            live_lease_id: None,
        }));
    }
    match PgBuildJobs
        .yocto_job(&mut connection, job.id)
        .await
        .map_err(db_error)?
    {
        Some(location) => {
            check_shard(state, location.repo_shard_id)?;
            Ok((location.job == job).then_some(AttemptLocation {
                typed: true,
                state: location.state,
                committed_lease_id: location.committed_lease_id,
                live_lease_id: location.lease_id,
            }))
        }
        // A report on a package job must not touch its seal.
        None if require_yocto => Err(fenced()),
        None => Ok(None),
    }
}

fn check_shard(state: &RepostoreState, repo_shard: i64) -> Result<(), ApiError> {
    if repo_shard != state.shard.id.0 {
        Err(ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected",
            "job belongs to another repository shard",
        ))
    } else {
        Ok(())
    }
}

fn is_active(state: BuildJobState) -> bool {
    matches!(state, BuildJobState::Dispatched | BuildJobState::Building)
}

async fn recover_fenced_seal(
    state: &RepostoreState,
    job: JobAttempt,
    typed: bool,
    sealed: &VolumePath,
    temporary: &VolumePath,
) -> Result<&'static str, ApiError> {
    match locate_attempt(state, job, typed).await? {
        Some(location) if location.committed_lease_id.is_some() => Ok("retained_committed"),
        Some(location) if is_active(location.state) => {
            move_seal_to_incoming(&state.volume, job, sealed, temporary)
                .await
                .map_err(store_error)?;
            Ok("restored_incoming")
        }
        _ => {
            discard_seal(&state.volume, sealed, temporary).await?;
            Ok("discarded")
        }
    }
}

async fn discard_fenced_seal(
    volume: &Volume,
    sealed: &VolumePath,
    temporary: &VolumePath,
    lease: JobLease,
    reason: &'static str,
) -> Result<CommitResponse, ApiError> {
    let result = discard_seal(volume, sealed, temporary).await;
    let action = if result.is_ok() {
        "discarded"
    } else {
        "cleanup_failed"
    };
    log_commit_fence(lease, reason, action);
    result?;
    Err(fenced())
}

fn log_commit_fence(lease: JobLease, reason: &'static str, seal_action: &'static str) {
    tracing::warn!(
        job_id = %lease.job.id, attempt = %lease.job.attempt, lease_id = %lease.lease_id,
        reason, seal_action, "result commit fenced"
    );
}

async fn settle(
    state: &RepostoreState,
    lease: JobLease,
    request: CommitRequest,
    telemetry: Option<ResourceTelemetry>,
    resolution: Option<FailureResolution>,
    typed: bool,
) -> Result<CommitStatus, BuildError> {
    let CommitRequest {
        outcome,
        files,
        yocto_output,
        ..
    } = request;
    let manifest = files
        .into_iter()
        .map(
            |CommitFile {
                 name,
                 size,
                 sha256,
                 md5,
             }| ResultFile {
                name,
                size,
                sha256,
                md5,
            },
        )
        .collect::<Vec<_>>();
    let mut tx = state.db.pool().begin().await?;
    let status = if typed {
        PgBuildJobs
            .commit_yocto_result(
                &mut tx,
                state.shard.id.0,
                lease,
                YoctoCommit {
                    outcome: &outcome,
                    manifest: &manifest,
                    output: yocto_output.as_ref(),
                    telemetry,
                    resolution,
                },
            )
            .await?
    } else {
        PgBuildJobs
            .commit_result_with_telemetry(
                &mut tx, lease, &outcome, &manifest, telemetry, resolution,
            )
            .await?
    };
    tx.commit().await?;
    Ok(status)
}

async fn verify_manifest(
    volume: &Volume,
    job: JobAttempt,
    incoming: &VolumePath,
    files: &[CommitFile],
) -> Result<Vec<String>, ApiError> {
    let staged = match volume.list_tree(incoming, MAX_RESULT_FILES).await {
        Ok(staged) => staged,
        Err(StoreError::NotFound) => Vec::new(),
        Err(error) => return Err(store_error(error)),
    };
    let mut mismatched = Vec::new();
    for file in files {
        if staged.binary_search(&file.name).is_ok() {
            let path =
                RepoLayout::incoming_file(job.id, job.attempt, &file.name).map_err(store_error)?;
            if manifest_file_matches(
                file,
                volume.digest_object(&path).await.map_err(store_error)?,
            ) {
                continue;
            }
        }
        mismatched.push(file.name.clone());
    }
    mismatched.extend(
        staged
            .into_iter()
            .filter(|name| files.binary_search_by(|file| file.name.cmp(name)).is_err()),
    );
    mismatched.sort_unstable();
    Ok(mismatched)
}

fn manifest_file_matches(file: &CommitFile, info: ObjectInfo) -> bool {
    fn digest_matches(expected: &str, digest: &[u8]) -> bool {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        digest
            .iter()
            .zip(expected.as_bytes().as_chunks::<2>().0)
            .all(|(byte, hex)| [HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]] == *hex)
    }
    file.size == info.size
        && digest_matches(file.sha256.as_str(), &info.sha256)
        && digest_matches(file.md5.as_str(), &info.md5)
}

async fn seal_attempt(
    volume: &Volume,
    incoming: &VolumePath,
    sealed: &VolumePath,
    temporary: &VolumePath,
    request: &CommitRequest,
) -> Result<(), ApiError> {
    let manifest = temporary.join("manifest.json").map_err(store_error)?;
    let files = temporary.join("files").map_err(store_error)?;
    let encoded = serde_json::to_vec(request).map_err(manifest_storage_error)?;
    let mut writer = volume.writer().await.map_err(store_error)?;
    writer
        .write_bytes(encoded.into())
        .await
        .map_err(store_error)?;
    writer
        .commit_replace(&manifest)
        .await
        .map_err(store_error)?;
    volume
        .rename_tree(incoming, &files)
        .await
        .map_err(store_error)?;
    volume
        .rename_tree(temporary, sealed)
        .await
        .map_err(store_error)
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ManifestError {
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error("sealed manifest exceeds its size limit")]
    Oversized,
    #[error("invalid sealed manifest JSON")]
    Json(#[source] serde_json::Error),
}

pub(crate) async fn read_manifest(
    volume: &Volume,
    path: &VolumePath,
) -> Result<CommitRequest, ManifestError> {
    let reader = volume.open_object(path).await?;
    let size = reader.len();
    if size > MAX_MANIFEST_BYTES as u64 {
        return Err(ManifestError::Oversized);
    }
    let mut stream = reader.range(0, size).await?;
    let mut bytes = Vec::with_capacity(size as usize);
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.map_err(StoreError::from)?);
    }
    serde_json::from_slice(&bytes).map_err(ManifestError::Json)
}

fn temporary_attempt(job: JobAttempt) -> Result<VolumePath, StoreError> {
    format!("jobs/{}/{}.tmp", job.id, job.attempt).parse()
}

/// Restores interrupted, unpublished seals. The caller holds the attempt lock.
pub(crate) async fn restore_incomplete_seal(
    volume: &Volume,
    id: JobId,
    attempt: Attempt,
) -> Result<(), StoreError> {
    let job = JobAttempt { id, attempt };
    restore_temporary_seal(volume, job, &temporary_attempt(job)?).await
}

/// Moves an unpublished seal back to incoming under the attempt lock.
pub(crate) async fn restore_uncommitted_seal(
    volume: &Volume,
    job: JobAttempt,
    sealed: &VolumePath,
) -> Result<(), StoreError> {
    move_seal_to_incoming(volume, job, sealed, &temporary_attempt(job)?).await
}

async fn move_seal_to_incoming(
    volume: &Volume,
    job: JobAttempt,
    sealed: &VolumePath,
    temporary: &VolumePath,
) -> Result<(), StoreError> {
    volume.rename_tree(sealed, temporary).await?;
    restore_temporary_seal(volume, job, temporary).await
}

async fn restore_temporary_seal(
    volume: &Volume,
    job: JobAttempt,
    temporary: &VolumePath,
) -> Result<(), StoreError> {
    if volume.tree_exists(temporary).await? {
        let incoming = RepoLayout::incoming_attempt(job.id, job.attempt)?;
        let files = temporary.join("files")?;
        // If incoming already exists, leave the sealed files intact for recovery.
        match volume.rename_tree(&files, &incoming).await {
            Ok(()) | Err(StoreError::NotFound) => {}
            Err(error) => return Err(error),
        }
        volume.remove_tree(temporary).await?;
    }
    Ok(())
}

async fn discard_seal(
    volume: &Volume,
    sealed: &VolumePath,
    temporary: &VolumePath,
) -> Result<(), ApiError> {
    volume.remove_tree(sealed).await.map_err(store_error)?;
    volume.remove_tree(temporary).await.map_err(store_error)
}

fn with_offset(mut response: Response, offset: u64) -> Response {
    response
        .headers_mut()
        .insert(UPLOAD_OFFSET, HeaderValue::from(offset));
    response
}

fn offset_conflict(current: u64) -> Response {
    with_offset(
        conflict("offset_mismatch", "upload offset does not match").into_response(),
        current,
    )
}

fn conflict(code: &'static str, message: &'static str) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, code, message)
}

fn fenced() -> ApiError {
    conflict("fenced", "job attempt or lease is no longer current")
}

fn invalid_yocto_manifest() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_manifest",
        "invalid Yocto result manifest",
    )
}

fn invalid_path() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_path",
        "invalid result path",
    )
}

fn chunk_too_large() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "chunk_too_large",
        "upload chunk exceeds the per-request limit",
    )
}

fn quota_exceeded() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "quota_exceeded",
        "staged result exceeds the byte limit",
    )
}

fn store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "result file not found")
        }
        StoreError::UnexpectedEntry | StoreError::CrossDevice | StoreError::InvalidPath => {
            invalid_path()
        }
        StoreError::ObjectTooLarge => quota_exceeded(),
        StoreError::InsufficientSpace => ApiError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "insufficient_storage",
            "repository volume has insufficient space",
        ),
        _ => {
            tracing::error!(%error, "result storage operation failed");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage_error",
                "result storage operation failed",
            )
        }
    }
}

fn manifest_storage_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "could not process sealed result manifest");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage_error",
        "could not process sealed result manifest",
    )
}

fn db_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "result commit database operation failed");
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "database_unavailable",
        "result commit database operation failed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use obsr_filestore::{VolumeIdentity, VolumeOptions};

    #[tokio::test]
    async fn interrupted_body_persists_prefix_for_resume() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = tempfile::tempdir()?;
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("repo", 1),
            VolumeOptions::default(),
        )
        .await?;
        let path = RepoLayout::incoming_file(JobId::new(7), Attempt::new(1), "logfile")?;
        let interrupted = Body::from_stream(futures_util::stream::iter([
            Ok(Bytes::from_static(b"first")),
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "test upload was interrupted",
            )),
        ]));
        let result = stream_append(&volume, path.clone(), 0, 32, interrupted).await;
        assert!(result.is_err());
        let offset = volume.open_object(&path).await?.len();
        assert_eq!(offset, 5);
        let response = stream_append(&volume, path.clone(), offset, 27, Body::from("second"))
            .await
            .map_err(|_| std::io::Error::other("resume failed"))?;
        assert_eq!(response.headers()[UPLOAD_OFFSET], "11");
        assert_eq!(
            std::fs::read(root.path().join(path.as_str()))?,
            b"firstsecond"
        );
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_seal_restores_files_for_the_same_attempt()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("repo", 1),
            VolumeOptions::default(),
        )
        .await?;
        let job = JobId::new(7);
        let attempt = Attempt::new(1);
        let incoming = RepoLayout::incoming_attempt(job, attempt)?;
        let temporary = temporary_attempt(JobAttempt { id: job, attempt })?;
        let log = RepoLayout::incoming_file(job, attempt, "logfile")?;
        volume
            .append_at(&log, 0, vec![Bytes::from_static(b"original log")])
            .await?;
        volume
            .rename_tree(&incoming, &temporary.join("files")?)
            .await?;
        assert!(!volume.tree_exists(&incoming).await?);
        restore_incomplete_seal(&volume, job, attempt).await?;
        assert_eq!(
            std::fs::read(root.path().join(log.as_str()))?,
            b"original log"
        );
        assert!(!volume.tree_exists(&temporary).await?);
        Ok(())
    }
}
