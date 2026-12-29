//! Immutable repository inputs for bounded SCC jobs.

mod freeze;
pub(crate) mod gc;
pub(crate) mod promotion;
mod scheduler;
mod topology;
pub use promotion::{Snapshot, SnapshotPackage};

use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::Body,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::TryStreamExt as _;
use obsr_db::{
    build::scc::roots::{self, PreparePinId},
    pool::Db,
};
use obsr_filestore::{ObjectReader, StoreError, Volume, VolumePath};
use obsr_model::{scc::ArtifactRef, types::Sha256};
use obsr_storage_client::{
    ShardId,
    routes::{SCC_MANIFEST_PATH, SCC_READINESS_PATH},
    scc::{
        FixedInput, MAX_INPUT_MANIFEST_BYTES, MAX_VIEW_MANIFEST_BYTES, SCC_SCHEDULER_VERSION,
        SCC_SCHEDULER_VERSION_HEADER,
    },
    server::{auth::ServiceCaller, response::ApiError},
};
use sha2::{Digest as _, Sha256 as Hash};
use sqlx::PgTransaction;

use crate::{Repostore, RepostoreHandle, RepostoreState};

pub(crate) struct PrepareGuard {
    inner: Option<PreparedPin>,
}

struct PreparedPin {
    db: Db,
    id: PreparePinId,
    volume: Volume,
    marker: VolumePath,
}

impl PrepareGuard {
    pub(crate) fn id(&self) -> PreparePinId {
        self.inner.as_ref().expect("live prepare guard").id
    }

    /// Leaves the durable registration for recovery instead of running Drop.
    #[cfg(test)]
    pub(crate) fn persist(mut self) -> PreparePinId {
        self.inner.take().expect("live prepare guard").id
    }

    pub(crate) async fn release_in(&self, tx: &mut PgTransaction<'_>) -> Result<()> {
        roots::release_prepare(tx, self.id()).await?;
        Ok(())
    }
}

impl Drop for PrepareGuard {
    fn drop(&mut self) {
        if let Some(pin) = self.inner.take() {
            tokio::spawn(async move {
                let result = async {
                    release(&pin.db, pin.id).await?;
                    pin.volume.remove_file(&pin.marker).await?;
                    Ok::<_, anyhow::Error>(())
                }
                .await;
                if let Err(error) = result {
                    tracing::warn!(prepare_pin = pin.id.0, %error, "SCC prepare pin release deferred");
                }
            });
        }
    }
}

pub(crate) async fn prepare(state: &RepostoreState) -> Result<PrepareGuard> {
    prepare_owned(state, PrepareOwner::Local).await
}

#[derive(Clone, Copy)]
enum PrepareOwner {
    Local,
    Scheduler,
}

impl PrepareOwner {
    const fn marker(self) -> &'static [u8] {
        match self {
            Self::Local => b"local-v1",
            Self::Scheduler => b"scheduler-v1",
        }
    }
}

async fn prepare_owned(state: &RepostoreState, owner: PrepareOwner) -> Result<PrepareGuard> {
    let db = state.db.clone();
    let shard = state.shard.id;
    let volume = state.volume.clone();
    // Own registration through completion if the originating request is canceled.
    tokio::spawn(async move {
        let (id, marker) = register_prepare(
            &db,
            format!("prepare/{shard}/{}", uuid::Uuid::new_v4()),
            async |id| {
                let marker = prepare_marker(id)?;
                crate::importer::journal::write(&volume, &marker, owner.marker()).await?;
                Ok(marker)
            },
        )
        .await?;
        Ok::<_, anyhow::Error>(PrepareGuard {
            inner: Some(PreparedPin {
                db,
                id,
                volume,
                marker,
            }),
        })
    })
    .await?
}

const PREPARE_JOURNAL: &str = "scc/local-prepares";

fn prepare_marker(id: PreparePinId) -> Result<VolumePath> {
    Ok(format!("{PREPARE_JOURNAL}/{}", id.0).parse()?)
}

/// Commits a prepare pin only after its owner durably records the assigned ID.
/// A lost COMMIT response is safe because the owner can replay its release.
pub(crate) async fn register_prepare<T>(
    db: &Db,
    key: String,
    record: impl AsyncFnOnce(PreparePinId) -> Result<T>,
) -> Result<(PreparePinId, T)> {
    let artifact = ArtifactRef {
        key,
        sha256: hex::encode(Hash::digest([])),
        size_bytes: 0,
    };
    let mut tx = db.pool().begin().await?;
    let id = roots::register_prepare(&mut tx, &artifact).await?;
    let marker = record(id).await?;
    tx.commit().await?;
    Ok((id, marker))
}

/// Releases pins left by the previous owner of the exclusively opened volume.
/// Committed operations retain their actual DB roots independently of this pin.
pub(super) async fn recover_prepares(state: &RepostoreState) -> Result<()> {
    let dir = PREPARE_JOURNAL.parse()?;
    let files = match state.volume.list_tree(&dir, usize::MAX).await {
        Ok(files) => files,
        Err(StoreError::NotFound) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for file in files {
        let id: i64 = file.parse().context("invalid SCC prepare journal file")?;
        ensure!(id > 0, "invalid SCC prepare pin");
        let marker = dir.join(&file)?;
        let kind = crate::importer::journal::read_small(&state.volume, &marker).await?;
        ensure!(
            [PrepareOwner::Local, PrepareOwner::Scheduler]
                .iter()
                .any(|owner| kind.as_deref() == Some(owner.marker())),
            "invalid SCC prepare journal"
        );
        release_prepare(state, PreparePinId(id)).await?;
        state.volume.remove_file(&marker).await?;
    }
    Ok(())
}

async fn release(db: &Db, id: PreparePinId) -> Result<()> {
    let mut tx = db.pool().begin().await?;
    roots::release_prepare(&mut tx, id).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn release_prepare(state: &RepostoreState, id: PreparePinId) -> Result<()> {
    release(&state.db, id).await
}

fn path(class: &str, artifact: &ArtifactRef) -> Result<VolumePath> {
    ensure!(artifact.is_valid(), "invalid SCC artifact reference");
    let suffix = artifact.key.strip_prefix(class);
    ensure!(
        suffix.and_then(|suffix| suffix.strip_prefix('/')) == Some(artifact.sha256.as_str()),
        "invalid SCC artifact storage class",
    );
    Ok(artifact.key.parse()?)
}

async fn read_manifest(volume: &Volume, reference: &ArtifactRef) -> Result<Vec<FixedInput>> {
    let path = path("scc/inputs", reference)?;
    let size = usize::try_from(reference.size_bytes)?;
    ensure!(
        size <= MAX_INPUT_MANIFEST_BYTES,
        "SCC input manifest too large"
    );
    let reader = volume.open_object(&path).await?;
    ensure!(
        reader.len() == size as u64,
        "SCC input manifest size mismatch"
    );
    let mut body = reader.range(0, size as u64).await?;
    let mut bytes = Vec::with_capacity(size);
    while let Some(chunk) = body.try_next().await? {
        bytes.extend_from_slice(&chunk);
    }
    ensure!(
        hex::encode(Hash::digest(&bytes)) == reference.sha256,
        "SCC input manifest digest mismatch"
    );
    let inputs: Vec<FixedInput> = serde_json::from_slice(&bytes)?;
    ensure!(
        inputs.iter().all(FixedInput::is_valid),
        "invalid SCC input entry"
    );
    Ok(inputs)
}

pub(crate) async fn load_inputs(
    state: &RepostoreState,
    shard_id: i64,
    reference: &ArtifactRef,
) -> Result<Vec<FixedInput>> {
    if shard_id == state.shard.id.0 {
        read_manifest(&state.volume, reference).await
    } else {
        Ok(state
            .scc_storage
            .get()
            .context("repository peer client unavailable")?
            .scc_inputs(ShardId(shard_id), reference)
            .await?)
    }
}

pub(crate) async fn open_input(state: &RepostoreState, input: &FixedInput) -> Result<ObjectReader> {
    ensure!(
        input.is_valid() && input.shard == state.shard.id.0,
        "invalid SCC object route"
    );
    open_verified(&state.volume, "scc/objects", &input.artifact).await
}

async fn open_verified(
    volume: &Volume,
    class: &str,
    reference: &ArtifactRef,
) -> Result<ObjectReader> {
    let reader = volume.open_object(&path(class, reference)?).await?;
    ensure!(
        i64::try_from(reader.len())? == reference.size_bytes,
        "SCC object size mismatch"
    );
    let (reader, digest) = reader.sha256().await?;
    ensure!(
        hex::encode(digest) == reference.sha256,
        "SCC object digest mismatch"
    );
    Ok(reader)
}

/// Persists the selected bytes as an immutable dependency object.
///
/// # Errors
///
/// Fails if the bytes differ from the selection or cannot be stored durably.
pub(crate) async fn store_binary(
    volume: &Volume,
    reader: ObjectReader,
    digest: &Sha256,
    size: u64,
) -> Result<ArtifactRef> {
    ensure!(reader.len() == size, "SCC dependency size mismatch");
    let reference = ArtifactRef {
        key: format!("scc/objects/{digest}"),
        sha256: digest.to_string(),
        size_bytes: i64::try_from(size)?,
    };
    let path = path("scc/objects", &reference)?;
    let mut writer = volume.writer().await?;
    let mut stream = reader.range(0, size).await?;
    while let Some(chunk) = stream.try_next().await? {
        writer.write_bytes(chunk).await?;
    }
    let info = writer.info();
    ensure!(
        info.size == size && hex::encode(info.sha256) == digest.as_str(),
        "SCC dependency bytes mismatch"
    );
    writer.commit_verified_sha256(&path, info.sha256).await?;
    Ok(reference)
}

pub(super) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .merge(freeze::routes())
        .merge(scheduler::routes())
        .route(SCC_MANIFEST_PATH, get(serve_manifest))
        .route(SCC_READINESS_PATH, get(readiness))
}

async fn readiness(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
) -> Result<impl IntoResponse, ApiError> {
    if state.scc_storage.get().is_none() {
        return Err(manifest_unavailable(
            "SCC repository peer client unavailable",
        ));
    }
    if roots::active_sweep(state.db.pool())
        .await
        .map_err(manifest_unavailable)?
        .is_some()
    {
        return Err(manifest_unavailable("SCC volume sweep in progress"));
    }
    state.volume.writer().await.map_err(manifest_unavailable)?;
    Ok((
        StatusCode::NO_CONTENT,
        [(SCC_SCHEDULER_VERSION_HEADER, SCC_SCHEDULER_VERSION)],
    ))
}

pub(crate) async fn peer_manifest(
    state: &RepostoreState,
    shard: i64,
    reference: &ArtifactRef,
) -> Result<Option<Vec<u8>>> {
    let client = state
        .scc_storage
        .get()
        .context("repository peer client unavailable")?;
    Ok(client
        .scc_manifest(ShardId(shard), reference)
        .await?
        .map(|bytes| bytes.to_vec()))
}

async fn serve_manifest(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    Path((class, digest)): Path<(String, Sha256)>,
) -> Result<Response, ApiError> {
    let (limit, content_type) = match class.as_str() {
        "inputs" => (Some(MAX_INPUT_MANIFEST_BYTES), "application/json"),
        "views" => (Some(MAX_VIEW_MANIFEST_BYTES), "application/json"),
        "objects" => (None, "application/octet-stream"),
        _ => return Err(manifest_missing()),
    };
    let path = format!("scc/{class}/{digest}")
        .parse()
        .map_err(manifest_unavailable)?;
    let reader = match state.volume.open_object(&path).await {
        Ok(reader) => reader,
        Err(StoreError::NotFound) => return Err(manifest_missing()),
        Err(error) => return Err(manifest_unavailable(error)),
    };
    let size = reader.len();
    if limit.is_some_and(|limit| size > limit as u64) {
        return Err(manifest_unavailable("SCC input manifest too large"));
    }
    let reader = if class == "objects" {
        let (reader, actual) = reader.sha256().await.map_err(manifest_unavailable)?;
        if hex::encode(actual) != digest.as_str() {
            return Err(manifest_unavailable("SCC object digest mismatch"));
        }
        reader
    } else {
        reader
    };
    let body = Body::from_stream(reader.range(0, size).await.map_err(manifest_unavailable)?);
    Response::builder()
        .header("content-type", content_type)
        .header("content-length", size)
        .body(body)
        .map_err(manifest_unavailable)
}

fn manifest_missing() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "scc_manifest_missing",
        "SCC manifest not found",
    )
}
fn manifest_unavailable(error: impl std::fmt::Display) -> ApiError {
    tracing::warn!(%error, "SCC input manifest unavailable");
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "scc_input_unavailable",
        "SCC input manifest unavailable",
    )
}

/// Durably stores an exact consumption manifest on the consumer's repository volume.
///
/// Associate the returned reference with the durable job in the dispatch transaction.
///
/// # Errors
///
/// Returns an error if the manifest is invalid, exceeds its size limit, or cannot be persisted.
#[cfg(test)]
pub(crate) async fn store_inputs(volume: &Volume, inputs: &[FixedInput]) -> Result<ArtifactRef> {
    store_input_bytes(volume, &encode_inputs(inputs)?).await
}

fn encode_inputs(inputs: &[FixedInput]) -> Result<Vec<u8>> {
    ensure!(
        inputs.iter().all(FixedInput::is_valid),
        "invalid SCC input entry"
    );
    let bytes = serde_json::to_vec(inputs)?;
    ensure!(
        bytes.len() <= MAX_INPUT_MANIFEST_BYTES,
        "SCC input manifest too large"
    );
    Ok(bytes)
}

async fn store_input_bytes(volume: &Volume, bytes: &[u8]) -> Result<ArtifactRef> {
    let digest = hex::encode(Hash::digest(bytes));
    let reference = ArtifactRef {
        key: format!("scc/inputs/{digest}"),
        sha256: digest,
        size_bytes: i64::try_from(bytes.len())?,
    };
    let path = path("scc/inputs", &reference)?;
    let mut writer = volume.writer().await?;
    writer.write_chunk(bytes).await?;
    let info = writer.info();
    writer.commit_verified_sha256(&path, info.sha256).await?;
    Ok(reference)
}

/// Job input manifest held against collection until the caller binds the job root.
pub struct PreparedInputs {
    reference: ArtifactRef,
    pin: PrepareGuard,
}

impl PreparedInputs {
    /// Immutable reference for `ledger::dispatch`.
    pub fn reference(&self) -> &ArtifactRef {
        &self.reference
    }

    /// Releases the staging pin in the transaction that binds the input reference.
    ///
    /// # Errors
    ///
    /// Returns a database error if the pin cannot be released.
    pub async fn bind(self, tx: &mut PgTransaction<'_>) -> Result<()> {
        self.pin.release_in(tx).await
    }
}

impl Repostore {
    /// Verifies existing immutable dependencies and stores the exact job input manifest.
    ///
    /// Keep the returned value until the dispatch transaction has bound the
    /// manifest. Its pin protects cross-repository objects during assembly.
    ///
    /// # Errors
    ///
    /// Returns an error if the references are invalid or cannot be protected or stored.
    pub async fn prepare_scc_inputs(&self, inputs: &[FixedInput]) -> Result<PreparedInputs> {
        let bytes = encode_inputs(inputs)?;
        let pin = prepare(&self.state).await?;
        for input in inputs {
            freeze::verify(&self.state, input).await?;
        }
        let state = self.state.clone();
        // The filestore can finish publication after its caller stops waiting.
        // Retain the pin in the task until publication has settled.
        tokio::spawn(async move {
            let reference = store_input_bytes(&state.volume, &bytes).await?;
            Ok(PreparedInputs { reference, pin })
        })
        .await?
    }

    /// Freezes legacy selections and verifies immutable selections on their source shards.
    ///
    /// The exact ordered manifest lives on this (consumer) shard. Keep the
    /// returned preparation until dispatch binds the manifest in its transaction.
    ///
    /// # Errors
    ///
    /// Rejects missing, stale or unverifiable selections and fails if the
    /// inputs or consumption manifest cannot be stored under the pin.
    pub async fn prepare_scc_selections(
        &self,
        selections: Vec<obsr_storage_client::scc::InputSelection>,
    ) -> Result<PreparedInputs> {
        prepare_selections(self.state.clone(), selections, PrepareOwner::Local).await
    }
}

async fn prepare_selections(
    state: RepostoreHandle,
    selections: Vec<obsr_storage_client::scc::InputSelection>,
    owner: PrepareOwner,
) -> Result<PreparedInputs> {
    tokio::spawn(async move {
        let pin = prepare_owned(&state, owner).await?;
        let inputs = freeze::resolve(&state, selections).await?;
        let bytes = encode_inputs(&inputs)?;
        let reference = store_input_bytes(&state.volume, &bytes).await?;
        Ok(PreparedInputs { reference, pin })
    })
    .await?
}
