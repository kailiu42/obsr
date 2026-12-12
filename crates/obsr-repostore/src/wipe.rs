//! Service-only result removal. The intent survives an ambiguous PostgreSQL commit.

use anyhow::{Result, ensure};
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::build::meta::{BuildMetaRepository, PgBuildMeta};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository};
use obsr_db::build::{BuildError, Target};
use obsr_filestore::{StoreError, VolumePath, layout::RepoLayout};
use obsr_model::types::{Arch, MultibuildName, Producer, ProjectName, Prpa, RepoName};
use obsr_storage_client::routes::WIPE_PATH;
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{MAX_WIPE_JSON_BYTES, MAX_WIPE_PACKAGES, WipeRequest, WipeResponse};
use sqlx::PgTransaction;

use crate::importer::{MAX_SETTLEMENT_TRIES, journal, recovery};
use crate::writer::lock_writer;
use crate::{RepostoreHandle, RepostoreState, download, full};

pub(crate) const DIRECTORY: &str = "wipe";
const INTENT: &str = "intent.json";

pub(crate) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(WIPE_PATH, post(wipe))
        .layer(DefaultBodyLimit::max(MAX_WIPE_JSON_BYTES))
}

async fn wipe(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: Result<Path<(ProjectName, RepoName, Arch)>, PathRejection>,
    body: Result<Json<WipeRequest>, JsonRejection>,
) -> axum::response::Result<Json<WipeResponse>> {
    let Path((project, repository, arch)) = path.map_err(download::invalid_path)?;
    let Json(mut request) = body.map_err(|error| {
        ApiError::new(
            error.status(),
            "invalid_wipe",
            "expected a list of packages",
        )
    })?;
    if request.packages.len() > MAX_WIPE_PACKAGES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_many_packages",
            "too many packages to wipe",
        )
        .into());
    }
    request.packages.sort_unstable();
    request.packages.dedup();
    let target = download::local_target(&state, &Prpa::new(project, repository, arch)).await?;
    // Disconnecting must not interrupt publication or release the locks early.
    let generation = tokio::spawn(run(state, target, request))
        .await
        .map_err(anyhow::Error::from)
        .and_then(std::convert::identity)
        .map_err(|error| {
            tracing::error!(?error, "repository wipe failed");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "wipe_failed",
                "repository wipe failed",
            )
        })?;
    Ok(Json(WipeResponse { generation }))
}

async fn run(state: RepostoreHandle, target: Target, request: WipeRequest) -> Result<u64> {
    let _import = state.import_lock(&target).lock_owned().await;
    recovery::repair_target(&state, &target).await?;
    if request.packages.is_empty() {
        return generation(&state, &target).await;
    }
    let path = write_intent(&state, &target, &request).await?;

    // Unlike the bounded importer pool, concurrent HTTP writers could exhaust
    // all connections waiting for readers. Take the view before starting SQL.
    let _view = state.view_lock(&target).write_owned().await;
    let delta = commit(&state, &target, &request.packages).await?;
    for package in &request.packages {
        remove(&state, &target, package).await?;
    }
    let current = match delta {
        Some(delta) => full::apply(&state, &target, delta).await?,
        None => generation(&state, &target).await?,
    };
    state.volume.remove_tree(&path).await?;
    state.mark_settled(&target);
    Ok(current)
}

async fn write_intent(
    state: &RepostoreState,
    target: &Target,
    request: &WipeRequest,
) -> Result<VolumePath> {
    let path = RepoLayout::tmp(target.repository_id, &target.arch)?.join(DIRECTORY)?;
    journal::write(
        &state.volume,
        &path.join(INTENT)?,
        &serde_json::to_vec(request)?,
    )
    .await?;
    Ok(path)
}

async fn generation(state: &RepostoreState, target: &Target) -> Result<u64> {
    let mut conn = state.db.pool().acquire().await?;
    Ok(PgBinaries
        .full_generation(&mut conn, target)
        .await?
        .try_into()?)
}

/// Caller holds both target locks until the volume reflects the committed rows.
pub(crate) async fn commit(
    state: &RepostoreState,
    target: &Target,
    packages: &[MultibuildName],
) -> Result<Option<full::Delta>> {
    let (tx, delta) = begin_wipe(state, target, packages).await?;
    tx.commit().await?;
    Ok(delta)
}

async fn begin_wipe(
    state: &RepostoreState,
    target: &Target,
    packages: &[MultibuildName],
) -> Result<(PgTransaction<'static>, Option<full::Delta>)> {
    let producers: Vec<_> = packages.iter().cloned().map(Producer::from).collect();
    let replacements: Vec<_> = producers.iter().map(|producer| (producer, None)).collect();
    let mut attempt = 1;
    loop {
        let mut tx = state.db.pool().begin().await?;
        lock_writer(&mut tx, target).await?;
        let delta = match full::replace_many(&mut tx, target, &replacements).await {
            Err(error)
                if attempt < MAX_SETTLEMENT_TRIES
                    && matches!(
                        error.downcast_ref::<BuildError>(),
                        Some(BuildError::Conflict)
                    ) =>
            {
                tx.rollback().await?;
                attempt += 1;
                continue;
            }
            result => result?,
        };
        PgBuildMeta.delete_many(&mut tx, target, packages).await?;
        PgSuccessMeta.delete_many(&mut tx, target, packages).await?;
        state.mark_unsettled(target);
        return Ok((tx, delta));
    }
}

/// Simulates losing the commit reply: local guards are released while PostgreSQL still holds its lock.
#[cfg(test)]
pub(crate) async fn pending_wipe(
    state: &RepostoreState,
    target: &Target,
    request: &WipeRequest,
) -> Result<PgTransaction<'static>> {
    let _import = state.import_lock(target).lock_owned().await;
    write_intent(state, target, request).await?;
    let _view = state.view_lock(target).write_owned().await;
    let (tx, _) = begin_wipe(state, target, &request.packages).await?;
    Ok(tx)
}

async fn remove(state: &RepostoreState, target: &Target, package: &MultibuildName) -> Result<()> {
    let id = target.repository_id;
    let arch = &target.arch;
    let volume = &state.volume;
    volume
        .remove_tree(&RepoLayout::package(id, arch, package)?)
        .await?;
    for path in [
        RepoLayout::success_log,
        RepoLayout::failure_log,
        RepoLayout::meta,
        RepoLayout::success_meta,
    ] {
        volume.remove_file(&path(id, arch, package)?).await?;
    }
    Ok(())
}

/// PG is authoritative: never clear a package whose transaction rolled back.
pub(crate) async fn replay(
    state: &RepostoreState,
    target: &Target,
    path: &VolumePath,
) -> Result<()> {
    let reader = match state.volume.open_object(&path.join(INTENT)?).await {
        Ok(reader) => reader,
        // Interrupted creation or retirement of the intent directory.
        Err(StoreError::NotFound) => return Ok(state.volume.remove_tree(path).await?),
        Err(error) => return Err(error.into()),
    };
    let size = reader.len();
    ensure!(size <= MAX_WIPE_JSON_BYTES as u64, "oversized wipe intent");
    let WipeRequest { packages } =
        serde_json::from_slice(&journal::read_prefix(reader, size).await?)?;
    // Both queries can return 64 KiB inline per package. Bound replay memory
    // independently of the HTTP batch size, and release PG before volume I/O.
    for batch in packages.chunks(32) {
        let mut absent = Vec::new();
        let mut conn = state.db.pool().acquire().await?;
        let last = PgBuildMeta.get_many(&mut conn, target, batch).await?;
        let success = PgSuccessMeta.get_many(&mut conn, target, batch).await?;
        for package in batch {
            if !last.contains_key(package)
                && !success.contains_key(package)
                && PgBinaries
                    .list_package(&mut conn, target, &Producer::from(package.clone()))
                    .await?
                    .is_empty()
            {
                absent.push(package);
            }
        }
        drop(conn);
        for package in absent {
            remove(state, target, package).await?;
        }
    }
    full::ensure(state, target).await?;
    state.volume.remove_tree(path).await?;
    Ok(())
}
