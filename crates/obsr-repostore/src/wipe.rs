//! Service-only result removal. The intent survives an ambiguous PostgreSQL commit.

use std::borrow::Cow;

use anyhow::{Result, ensure};
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use axum::routing::post;
use axum::{Json, Router};
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::build::meta::{BuildMetaRepository, PgBuildMeta};
use obsr_db::build::success_meta::{
    PackageResultGuard, PgSuccessMeta, SuccessMetaRepository, matching_results,
};
use obsr_db::build::{BuildError, Target, lock_local_target};
use obsr_filestore::{StoreError, VolumePath, layout::RepoLayout};
use obsr_model::types::{Arch, MultibuildName, Producer, ProjectName, Prpa, RepoName};
use obsr_storage_client::routes::{CONDITIONAL_WIPE_PATH, WIPE_PATH};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{
    GuardedWipePackage, GuardedWipeRequest, GuardedWipeResponse, MAX_GUARDED_WIPE_JSON_BYTES,
    MAX_GUARDED_WIPE_PACKAGES, MAX_WIPE_JSON_BYTES, MAX_WIPE_PACKAGES, WipeRequest, WipeResponse,
};
use serde::Serialize;
use sqlx::PgTransaction;

use crate::importer::{MAX_SETTLEMENT_TRIES, journal, recovery};
use crate::writer::lock_writer;
use crate::{RepostoreHandle, RepostoreState, download, full};

pub(crate) const DIRECTORY: &str = "wipe";
const INTENT: &str = "intent.json";

pub(crate) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(
            WIPE_PATH,
            post(wipe).layer(DefaultBodyLimit::max(MAX_WIPE_JSON_BYTES)),
        )
        .route(
            CONDITIONAL_WIPE_PATH,
            post(wipe_guarded).layer(DefaultBodyLimit::max(MAX_GUARDED_WIPE_JSON_BYTES)),
        )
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
        .map_err(wipe_error)?;
    Ok(Json(WipeResponse { generation }))
}

async fn wipe_guarded(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: Result<Path<(ProjectName, RepoName, Arch)>, PathRejection>,
    body: Result<Json<GuardedWipeRequest>, JsonRejection>,
) -> axum::response::Result<Json<GuardedWipeResponse>> {
    let Path((project, repository, arch)) = path.map_err(download::invalid_path)?;
    let Json(mut request) = body.map_err(|error| {
        ApiError::new(
            error.status(),
            "invalid_wipe",
            "expected guarded package results",
        )
    })?;
    if request.packages.len() > MAX_GUARDED_WIPE_PACKAGES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_many_packages",
            "too many packages to wipe",
        )
        .into());
    }
    request
        .packages
        .sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if request
        .packages
        .windows(2)
        .any(|pair| pair[0].name == pair[1].name)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "duplicate_package",
            "each guarded package must be listed once",
        )
        .into());
    }
    let prpa = Prpa::new(project, repository, arch);
    let target = match download::local_target(&state, &prpa).await {
        Ok(target) if target.repository_id == request.repository_id => target,
        Ok(_) => {
            return Ok(Json(GuardedWipeResponse {
                applied: Vec::new(),
            }));
        }
        Err(error) => {
            let response = error.into_response();
            if response.status() == StatusCode::NOT_FOUND {
                return Ok(Json(GuardedWipeResponse {
                    applied: Vec::new(),
                }));
            }
            return Err(response.into());
        }
    };
    let applied = tokio::spawn(run_guarded(state, target, prpa, request))
        .await
        .map_err(anyhow::Error::from)
        .and_then(std::convert::identity)
        .map_err(wipe_error)?;
    Ok(Json(GuardedWipeResponse { applied }))
}

fn wipe_error(error: anyhow::Error) -> ApiError {
    tracing::error!(?error, "repository wipe failed");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "wipe_failed",
        "repository wipe failed",
    )
}

async fn run(state: RepostoreHandle, target: Target, request: WipeRequest) -> Result<u64> {
    let _import = state.import_lock(&target).lock_owned().await;
    recovery::repair_target(&state, &target).await?;
    if request.packages.is_empty() {
        return generation(&state, &target).await;
    }
    let path = write_intent(&state, &target, &request.packages).await?;

    // Unlike the bounded importer pool, concurrent HTTP writers could exhaust
    // all connections waiting for readers. Take the view before starting SQL.
    let _view = state.view_lock(&target).write_owned().await;
    let delta = commit(&state, &target, &request.packages).await?;
    match finish(&state, &target, &request.packages, delta, &path).await? {
        Some(current) => Ok(current),
        None => generation(&state, &target).await,
    }
}

async fn run_guarded(
    state: RepostoreHandle,
    target: Target,
    prpa: Prpa,
    request: GuardedWipeRequest,
) -> Result<Vec<MultibuildName>> {
    if request.packages.is_empty() {
        return Ok(Vec::new());
    }
    let _import = state.import_lock(&target).lock_owned().await;
    recovery::repair_target(&state, &target).await?;
    let _view = state.view_lock(&target).write_owned().await;
    let Some((pending, path)) = prepare_guarded_wipe(&state, &target, &prpa, &request).await?
    else {
        return Ok(Vec::new());
    };
    pending.tx.commit().await?;
    finish(&state, &target, &pending.applied, pending.delta, &path).await?;
    Ok(pending.applied.into_owned())
}

struct PendingWipe<'a> {
    tx: PgTransaction<'static>,
    applied: Cow<'a, [MultibuildName]>,
    delta: Option<full::Delta>,
}

async fn prepare_guarded_wipe<'a>(
    state: &RepostoreState,
    target: &Target,
    prpa: &'a Prpa,
    request: &'a GuardedWipeRequest,
) -> Result<Option<(PendingWipe<'a>, VolumePath)>> {
    let pending = begin_wipe(state, target, Selection::Guarded(prpa, request)).await?;
    if pending.applied.is_empty() {
        pending.tx.rollback().await?;
        return Ok(None);
    }
    // The intent records only names that passed the guard. Keep it durable before COMMIT.
    let path = write_intent(state, target, &pending.applied).await?;
    state.mark_unsettled(target);
    Ok(Some((pending, path)))
}

async fn finish(
    state: &RepostoreState,
    target: &Target,
    packages: &[MultibuildName],
    delta: Option<full::Delta>,
    path: &VolumePath,
) -> Result<Option<u64>> {
    for package in packages {
        remove(state, target, package).await?;
    }
    let generation = match delta {
        Some(delta) => Some(full::apply(state, target, delta).await?),
        None => None,
    };
    state.volume.remove_tree(path).await?;
    state.mark_settled(target);
    Ok(generation)
}

async fn write_intent(
    state: &RepostoreState,
    target: &Target,
    packages: &[MultibuildName],
) -> Result<VolumePath> {
    #[derive(Serialize)]
    struct Intent<'a> {
        packages: &'a [MultibuildName],
    }

    let path = RepoLayout::tmp(target.repository_id, &target.arch)?.join(DIRECTORY)?;
    journal::write(
        &state.volume,
        &path.join(INTENT)?,
        &serde_json::to_vec(&Intent { packages })?,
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
    let pending = begin_wipe(state, target, Selection::All(packages)).await?;
    state.mark_unsettled(target);
    pending.tx.commit().await?;
    Ok(pending.delta)
}

#[derive(Clone, Copy)]
enum Selection<'a> {
    All(&'a [MultibuildName]),
    Guarded(&'a Prpa, &'a GuardedWipeRequest),
}

async fn begin_wipe<'a>(
    state: &RepostoreState,
    target: &Target,
    selection: Selection<'a>,
) -> Result<PendingWipe<'a>> {
    let mut attempt = 1;
    loop {
        let mut tx = state.db.pool().begin().await?;
        if matches!(selection, Selection::Guarded(..)) {
            sqlx::query!("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *tx)
                .await?;
        }
        lock_writer(&mut tx, target).await?;
        let packages: Cow<'a, [MultibuildName]> = match selection {
            Selection::All(packages) => Cow::Borrowed(packages),
            Selection::Guarded(prpa, request)
                if target.repository_id == request.repository_id
                    && lock_local_target(&mut tx, target, prpa, state.shard.id.0).await? =>
            {
                let guards = request.packages.iter().map(
                    |GuardedWipePackage {
                         name,
                         last,
                         success,
                     }| PackageResultGuard {
                        name,
                        last: last.map(|version| (version.job_id, version.attempt)),
                        success: success.map(|version| (version.job_id, version.attempt)),
                    },
                );
                Cow::Owned(matching_results(&mut tx, target, guards).await?)
            }
            Selection::Guarded(..) => Cow::Borrowed(&[]),
        };
        if packages.is_empty() {
            return Ok(PendingWipe {
                tx,
                applied: packages,
                delta: None,
            });
        }
        let producers: Vec<_> = packages.iter().cloned().map(Producer::from).collect();
        let replacements: Vec<_> = producers.iter().map(|producer| (producer, None)).collect();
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
        PgBuildMeta.delete_many(&mut tx, target, &packages).await?;
        PgSuccessMeta
            .delete_many(&mut tx, target, &packages)
            .await?;
        crate::scc::promotion::wipe(state, &mut tx, target, &packages).await?;
        return Ok(PendingWipe {
            tx,
            applied: packages,
            delta,
        });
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
    write_intent(state, target, &request.packages).await?;
    let _view = state.view_lock(target).write_owned().await;
    let pending = begin_wipe(state, target, Selection::All(&request.packages)).await?;
    state.mark_unsettled(target);
    Ok(pending.tx)
}

#[cfg(test)]
pub(crate) async fn pending_guarded_wipe(
    state: &RepostoreState,
    target: &Target,
    prpa: &Prpa,
    request: &GuardedWipeRequest,
) -> Result<PgTransaction<'static>> {
    let _import = state.import_lock(target).lock_owned().await;
    let _view = state.view_lock(target).write_owned().await;
    let (pending, _) = prepare_guarded_wipe(state, target, prpa, request)
        .await?
        .ok_or_else(|| anyhow::anyhow!("test wipe guard did not match"))?;
    Ok(pending.tx)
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
    ensure!(
        size <= MAX_GUARDED_WIPE_JSON_BYTES as u64,
        "oversized wipe intent"
    );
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
