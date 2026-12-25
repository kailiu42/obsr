//! Attempt-fenced, content-addressed Git snapshot uploads.

#[cfg(feature = "testing")]
mod fixture;
mod gc;
mod git;
mod read;
mod scan;

use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::sync::{Arc, LazyLock};

use axum::body::Body;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use axum::{Json, Router};
use futures_util::StreamExt as _;
use obsr_db::lease::Attempt;
use obsr_db::source::scm::queue::{self, ActiveScmClaim, ScmClaim, ScmError};
use obsr_db::yocto::layers::{self as db, LayerError, NewLayerSnapshot};
use obsr_db::yocto::projects;
use obsr_filestore::{StoreError, VolumePath, WriteOutcome};
use obsr_model::scm::CommitSha;
use obsr_model::types::Sha256;
use obsr_model::yocto::{LayerPath, YoctoRole};
use obsr_storage_client::routes::{LAYER_FINISH_PATH, LAYER_NEGOTIATE_PATH, LAYER_UPLOAD_PATH};
use obsr_storage_client::server::auth::RunnerCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::layers::{
    LayerEntryKind, LayerFinish, LayerManifest, LayerMissing, LayerRejection, LayerUpload,
    MAX_LAYER_COMMIT_BYTES, MAX_LAYER_JSON_BYTES, TreePath, UNSAFE_LAYER_PATH_MESSAGE,
};
use sha2::{Digest as _, Sha256 as Hasher};

use super::routes::{invalid_path, lower_hex};
use super::{BytesWritten, SrcstoreState};

#[cfg(feature = "testing")]
pub(crate) use fixture::LayerFixture;
pub(super) use gc::sweep;

type AttemptPath = Result<Path<(i64, i32)>, PathRejection>;
type BlobPath = Result<Path<(i64, i32, Sha256)>, PathRejection>;
type Upload = Result<Json<LayerUpload>, JsonRejection>;

pub(super) fn router(external_prefix: &str) -> Router<SrcstoreState> {
    Router::new()
        .merge(read::router(external_prefix))
        .route(
            LAYER_NEGOTIATE_PATH,
            post(negotiate).layer(DefaultBodyLimit::max(MAX_LAYER_JSON_BYTES)),
        )
        .route(LAYER_UPLOAD_PATH, put(upload))
        .route(
            LAYER_FINISH_PATH,
            post(finish).layer(DefaultBodyLimit::max(MAX_LAYER_JSON_BYTES)),
        )
}

async fn negotiate(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: AttemptPath,
    upload: Upload,
) -> Result<Json<LayerMissing>, ApiError> {
    let Path((source, attempt)) = path.map_err(invalid_path)?;
    let active = claim(&state, source, attempt, caller.owner()).await?;
    let Json(upload) = upload.map_err(invalid_upload)?;
    let valid = prepare(&state, &active.claim, upload).await?;
    let mut missing = Vec::new();
    for digest in blobs(&valid.manifest).into_keys() {
        match state.volume().renew(&blob_path(digest)).await {
            Ok(()) => {}
            Err(StoreError::NotFound) => missing.push(digest.clone()),
            Err(error) => return Err(storage(error)),
        }
    }
    Ok(Json(LayerMissing { missing }))
}

async fn upload(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: BlobPath,
    body: Body,
) -> Result<Response, ApiError> {
    let Path((source, attempt, digest)) = path.map_err(invalid_path)?;
    let active = claim(&state, source, attempt, caller.owner()).await?;
    layer_role(&state, active.claim.item.project_id).await?;

    let mut remaining = state.layer_limits().max_file_bytes.get();
    let mut writer = state.volume().writer().await.map_err(write_error)?;
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| reject(LayerRejection::InvalidResult))?;
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .ok_or_else(|| reject(LayerRejection::LimitExceeded))?;
        writer.write_bytes(chunk).await.map_err(write_error)?;
    }

    // Do not publish a completed transfer on behalf of an expired or superseded lease.
    claim(&state, source, attempt, caller.owner()).await?;
    let info = writer.info();
    if digest.as_str() != lower_hex(&info.sha256) {
        return Err(reject(LayerRejection::InvalidResult));
    }
    let outcome = writer
        .commit_verified_sha256(&blob_path(&digest), info.sha256)
        .await
        .map_err(write_error)?;
    Ok(match outcome {
        WriteOutcome::Created => (
            StatusCode::CREATED,
            axum::Extension(BytesWritten(info.size)),
        )
            .into_response(),
        WriteOutcome::Deduplicated => StatusCode::OK.into_response(),
    })
}

async fn finish(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: AttemptPath,
    upload: Upload,
) -> Result<Response, ApiError> {
    let Path((source, attempt)) = path.map_err(invalid_path)?;
    let active = claim(&state, source, attempt, caller.owner()).await?;
    let Json(upload) = upload.map_err(invalid_upload)?;
    let valid = prepare(&state, &active.claim, upload).await?;
    let hashes = match verify_files(&state, &valid).await? {
        Files::Verified(hashes) => hashes,
        Files::Missing(missing) => {
            return Ok((StatusCode::CONFLICT, Json(LayerMissing { missing })).into_response());
        }
    };

    let subdir = active.claim.item.url.subdir().cloned();
    let permit = super::cpu::acquire().await;
    let (projection, bytes, checksum) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        git::verify_tree(&valid.commit, &valid.manifest, &hashes).map_err(reject)?;
        let (entries, skipped) = scan::project(
            &valid.manifest,
            subdir.as_ref().map_or("", LayerPath::as_str),
            valid.role,
        )
        .map_err(reject)?;
        let bytes = valid.manifest.canonical_bytes().map_err(storage)?;
        let checksum: [u8; 32] = Hasher::digest(&bytes).into();
        let projection = Projection {
            commit: valid.commit,
            entries,
            skipped,
        };
        Ok::<_, ApiError>((projection, bytes, checksum))
    })
    .await
    .map_err(storage)??;
    let digest = Sha256::try_from(lower_hex(&checksum)).expect("hex SHA-256 is a valid digest");
    let mut writer = state.volume().writer().await.map_err(write_error)?;
    writer
        .write_bytes(bytes.into())
        .await
        .map_err(write_error)?;
    writer
        .commit_verified_sha256(&manifest_path(&digest), checksum)
        .await
        .map_err(write_error)?;

    let snapshot_id = project(&state, &active.claim, &projection, &digest).await?;
    Ok(Json(LayerFinish {
        snapshot_id,
        skipped: projection.skipped,
    })
    .into_response())
}

async fn claim(
    state: &SrcstoreState,
    source: i64,
    attempt: i32,
    owner: &str,
) -> Result<ActiveScmClaim, ApiError> {
    if source <= 0 || attempt <= 0 {
        return Err(reject(LayerRejection::InvalidResult));
    }
    let mut conn = state.db().pool().acquire().await.map_err(storage)?;
    let active = queue::find_claim(&mut conn, source, Attempt::new(attempt), owner)
        .await
        .map_err(|error| match error {
            ScmError::LeaseLost(_) => reject(LayerRejection::LeaseLost),
            other => storage(other),
        })?;
    if active.src_shard_id != state.shard().id.0 {
        return Err(ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected",
            "project belongs to a different source shard",
        ));
    }
    if active.claim.item.package_id.is_some() || active.claim.item.url.for_layer().is_err() {
        return Err(reject(LayerRejection::InvalidResult));
    }
    Ok(active)
}

async fn layer_role(state: &SrcstoreState, project_id: i64) -> Result<YoctoRole, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(storage)?;
    match projects::by_project(&mut conn, project_id)
        .await
        .map_err(storage)?
    {
        Some(project) if matches!(project.role, YoctoRole::Layer | YoctoRole::Bitbake) => {
            Ok(project.role)
        }
        _ => Err(reject(LayerRejection::InvalidResult)),
    }
}

struct Validated {
    manifest: LayerManifest,
    role: YoctoRole,
    commit: git::Commit,
}

struct Projection {
    commit: git::Commit,
    entries: Vec<db::LayerEntry>,
    skipped: Vec<TreePath>,
}

async fn prepare(
    state: &SrcstoreState,
    claim: &ScmClaim,
    upload: LayerUpload,
) -> Result<Validated, ApiError> {
    let role = layer_role(state, claim.item.project_id).await?;
    let limits = state.layer_limits();
    let fixed = claim
        .item
        .url
        .git_ref()
        .and_then(|git_ref| git_ref.as_str().parse::<CommitSha>().ok());
    let subdir = claim.item.url.subdir().cloned();
    let permit = super::cpu::acquire().await;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if upload.commit.len() > MAX_LAYER_COMMIT_BYTES
            || upload.manifest.entries.len() as u64 > limits.max_files.get()
        {
            return Err(LayerRejection::LimitExceeded);
        }
        let mut total = limits.max_total_bytes.get();
        for entry in &upload.manifest.entries {
            let size = match &entry.kind {
                LayerEntryKind::Symlink { target } => target.len() as u64,
                other => other.blob().map_or(0, |(_, size)| size),
            };
            if size > limits.max_file_bytes.get() {
                return Err(LayerRejection::LimitExceeded);
            }
            total = total
                .checked_sub(size)
                .ok_or(LayerRejection::LimitExceeded)?;
        }
        upload.manifest.validate()?;
        let commit = git::parse_commit(&upload)?;
        if fixed.is_some_and(|fixed| fixed != commit.sha) {
            return Err(LayerRejection::InvalidResult);
        }
        scan::validate_layout(
            &upload.manifest,
            subdir.as_ref().map_or("", LayerPath::as_str),
            role,
        )?;
        Ok(Validated {
            manifest: upload.manifest,
            role,
            commit,
        })
    })
    .await
    .map_err(storage)?
    .map_err(reject)
}

fn blobs(manifest: &LayerManifest) -> BTreeMap<&Sha256, u64> {
    manifest
        .entries
        .iter()
        .filter_map(|entry| entry.kind.blob())
        .collect()
}

enum Files {
    Verified(BTreeMap<Sha256, git::GitOid>),
    Missing(Vec<Sha256>),
}

async fn verify_files(state: &SrcstoreState, valid: &Validated) -> Result<Files, ApiError> {
    let format = valid.commit.format();
    let mut hashes = BTreeMap::new();
    let mut missing = Vec::new();
    for (digest, size) in blobs(&valid.manifest) {
        let path = blob_path(digest);
        // Renew before opening: sweep rechecks ctime under the same path lock.
        match state.volume().renew(&path).await {
            Ok(()) => {}
            Err(StoreError::NotFound) => {
                missing.push(digest.clone());
                continue;
            }
            Err(error) => return Err(storage(error)),
        }
        let reader = state.volume().open_object(&path).await.map_err(storage)?;
        let digest = digest.clone();
        let permit = super::cpu::acquire().await;
        let (digest, oid) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let oid = git::verify_blob(format, &digest, reader.into_file(), size)?;
            Ok::<_, git::VerifyError>((digest, oid))
        })
        .await
        .map_err(storage)?
        .map_err(|error| match error {
            git::VerifyError::Rejected(reason) => reject(reason),
            git::VerifyError::Storage(error) => storage(error),
        })?;
        hashes.insert(digest, oid);
    }
    Ok(if missing.is_empty() {
        Files::Verified(hashes)
    } else {
        Files::Missing(missing)
    })
}

async fn project(
    state: &SrcstoreState,
    claim: &ScmClaim,
    projection: &Projection,
    digest: &Sha256,
) -> Result<i64, ApiError> {
    const DEADLOCK_RETRIES: usize = 3;
    let mut retries = DEADLOCK_RETRIES;
    loop {
        match project_once(state, claim, projection, digest).await {
            Ok(id) => return Ok(id),
            Err(error) if retries > 0 && deadlock(error.as_ref()) => retries -= 1,
            Err(error) => {
                if let Some(layer) = error.downcast_ref::<LayerError>() {
                    match layer {
                        LayerError::ProjectLocked => {
                            return Err(reject(LayerRejection::ProjectLocked));
                        }
                        LayerError::Scm(ScmError::LeaseLost(_)) => {
                            return Err(reject(LayerRejection::LeaseLost));
                        }
                        LayerError::InvalidRole
                        | LayerError::InvalidSource
                        | LayerError::FixedCommitMismatch
                        | LayerError::InvalidManifest
                        | LayerError::SnapshotConflict => {
                            return Err(reject(LayerRejection::InvalidResult));
                        }
                        _ => {}
                    }
                }
                return Err(storage(error));
            }
        }
    }
}

type ProjectionError = Box<dyn Error + Send + Sync>;

async fn project_once(
    state: &SrcstoreState,
    claim: &ScmClaim,
    projection: &Projection,
    digest: &Sha256,
) -> Result<i64, ProjectionError> {
    let mut tx = state
        .db()
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let project_id = claim.item.project_id;
    let commit = &projection.commit;
    let old = if let Some(snapshot) =
        db::by_commit(&mut tx, project_id, &commit.sha, claim.item.url.subdir()).await?
    {
        // A historical snapshot keeps its original scan when scanning rules evolve.
        if &snapshot.manifest_sha256 != digest {
            return Err(LayerError::SnapshotConflict.into());
        }
        Some(db::entries(&mut tx, project_id, snapshot.id).await?)
    } else {
        None
    };
    let result = db::commit(
        &mut tx,
        claim,
        NewLayerSnapshot {
            commit_sha: &commit.sha,
            manifest_sha256: digest,
            commit_time: commit.authored_at,
            commit_author: commit.author.as_deref(),
            commit_subject: commit.subject.as_deref(),
            entries: old.as_deref().unwrap_or(&projection.entries),
        },
    )
    .await?;
    crate::package_meta::record_detached(
        &mut tx,
        result.detached_referrers,
        "Development package removed by Layer synchronization",
    )
    .await?;
    tx.commit().await?;
    Ok(result.snapshot.id)
}

fn deadlock(error: &(dyn Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if error
            .downcast_ref::<sqlx::postgres::PgDatabaseError>()
            .is_some_and(|error| error.code() == "40P01")
        {
            return true;
        }
        cause = error.source();
    }
    false
}

static LAYERS_ROOT: LazyLock<VolumePath> =
    LazyLock::new(|| "layers".parse().expect("static volume path"));
static BLOB_ROOT: LazyLock<VolumePath> =
    LazyLock::new(|| "layers/blobs".parse().expect("static volume path"));
static MANIFEST_ROOT: LazyLock<VolumePath> =
    LazyLock::new(|| "layers/manifests".parse().expect("static volume path"));

fn blob_path(digest: &Sha256) -> VolumePath {
    BLOB_ROOT
        .join(digest.as_str())
        .expect("typed SHA-256 is a valid volume path")
}

fn manifest_path(digest: &Sha256) -> VolumePath {
    MANIFEST_ROOT
        .join(digest.as_str())
        .expect("typed SHA-256 is a valid volume path")
}

// Bound both the number of cached manifests and their total serialized size.
const MAX_CACHED_MANIFESTS: usize = 8;
const MAX_CACHED_MANIFEST_BYTES: usize = 64 * 1024 * 1024;

struct IndexedManifest {
    manifest: LayerManifest,
    blobs_by_digest: Vec<usize>,
}

impl IndexedManifest {
    fn new(manifest: LayerManifest) -> Self {
        let mut blobs_by_digest: Vec<_> = manifest
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| entry.kind.blob().map(|_| index))
            .collect();
        let digest = |index: usize| {
            manifest.entries[index]
                .kind
                .blob()
                .expect("indexed entries are blobs")
                .0
        };
        blobs_by_digest.sort_unstable_by(|left, right| digest(*left).cmp(digest(*right)));
        Self {
            manifest,
            blobs_by_digest,
        }
    }

    fn blob(&self, index: usize) -> (&Sha256, u64) {
        self.manifest.entries[index]
            .kind
            .blob()
            .expect("indexed entries are blobs")
    }

    fn blob_size(&self, digest: &Sha256) -> Option<u64> {
        let index = self
            .blobs_by_digest
            .binary_search_by(|&position| self.blob(position).0.cmp(digest))
            .ok()?;
        Some(self.blob(self.blobs_by_digest[index]).1)
    }
}

#[derive(Default)]
pub(super) struct ManifestCache {
    entries: VecDeque<(Sha256, Arc<IndexedManifest>, usize)>,
    bytes: usize,
}

async fn load_manifest(
    state: &SrcstoreState,
    digest: &Sha256,
) -> Result<Arc<IndexedManifest>, ApiError> {
    let cache = state.layer_manifests();
    {
        let mut cache = cache.lock().expect("layer manifest cache poisoned");
        if let Some(index) = cache.entries.iter().position(|entry| &entry.0 == digest) {
            let entry = cache.entries.remove(index).expect("located cache entry");
            let manifest = entry.1.clone();
            cache.entries.push_back(entry);
            return Ok(manifest);
        }
    }
    let (manifest, stored_bytes) = read_manifest(state, digest).await?;
    let permit = super::cpu::acquire().await;
    let manifest = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Arc::new(IndexedManifest::new(manifest))
    })
    .await
    .map_err(storage)?;
    let size = stored_bytes
        + std::mem::size_of_val(manifest.blobs_by_digest.as_slice())
        + std::mem::size_of_val(manifest.manifest.entries.as_slice());
    if size <= MAX_CACHED_MANIFEST_BYTES {
        let mut cache = cache.lock().expect("layer manifest cache poisoned");
        if !cache.entries.iter().any(|entry| &entry.0 == digest) {
            while cache.entries.len() >= MAX_CACHED_MANIFESTS
                || cache.bytes + size > MAX_CACHED_MANIFEST_BYTES
            {
                let oldest = cache.entries.pop_front().expect("cache exceeds its budget");
                cache.bytes -= oldest.2;
            }
            cache
                .entries
                .push_back((digest.clone(), manifest.clone(), size));
            cache.bytes += size;
        }
    }
    Ok(manifest)
}

async fn read_manifest(
    state: &SrcstoreState,
    digest: &Sha256,
) -> Result<(LayerManifest, usize), ApiError> {
    let reader = state
        .volume()
        .open_object(&manifest_path(digest))
        .await
        .map_err(storage)?;
    let len = usize::try_from(reader.len()).map_err(storage)?;
    if len > MAX_LAYER_JSON_BYTES {
        return Err(storage("stored layer manifest exceeds its size limit"));
    }
    let digest = digest.clone();
    let permit = super::cpu::acquire().await;
    tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        let _permit = permit;
        let mut bytes = Vec::with_capacity(len);
        reader
            .into_file()
            .take(len as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(storage)?;
        if bytes.len() != len || lower_hex(&Hasher::digest(&bytes)) != digest.as_str() {
            return Err(storage("stored layer manifest disagrees with its address"));
        }
        let manifest: LayerManifest = serde_json::from_slice(&bytes).map_err(storage)?;
        manifest.validate().map_err(storage)?;
        Ok((manifest, len))
    })
    .await
    .map_err(storage)?
}

fn invalid_upload(error: JsonRejection) -> ApiError {
    reject(if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        LayerRejection::LimitExceeded
    } else if error.body_text().contains(UNSAFE_LAYER_PATH_MESSAGE) {
        LayerRejection::UnsafePath
    } else {
        LayerRejection::InvalidResult
    })
}

fn write_error(error: StoreError) -> ApiError {
    match error {
        StoreError::ObjectTooLarge => reject(LayerRejection::LimitExceeded),
        StoreError::DigestMismatch => reject(LayerRejection::InvalidResult),
        other => storage(other),
    }
}

fn storage(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "layer storage operation failed");
    reject(LayerRejection::Storage)
}

fn reject(reason: LayerRejection) -> ApiError {
    let status = match reason {
        LayerRejection::LimitExceeded => StatusCode::PAYLOAD_TOO_LARGE,
        LayerRejection::LeaseLost | LayerRejection::ProjectLocked => StatusCode::CONFLICT,
        LayerRejection::Storage => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    };
    ApiError::new(status, reason.code(), reason.to_string())
}
