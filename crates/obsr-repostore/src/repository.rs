//! Service-only direct uploads into the reserved `_volatile` producer.

mod cpio;
mod journal;
mod receive;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, put};
use axum::{Json, Router};
use obsr_db::build::binaries::{
    BinaryFile, BinaryKind, BinaryPackage, BinaryRepository, PgBinaries,
};
use obsr_db::build::{BuildError, Target};
use obsr_db::events::{self, NewEvent};
use obsr_filestore::{StoreError, VolumePath, layout::RepoLayout};
use obsr_model::events::{EventPayload, RepoScanV1};
use obsr_model::types::{Arch, FileName, Producer, ProjectName, Prpa, RepoName};
use obsr_solv::Pool;
use obsr_storage_client::routes::{
    REPOSITORY_BINARY_PATH, REPOSITORY_UPLOAD_PATH, REPOSITORY_UPLOADS_PATH,
};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{
    RepositoryChange, RepositoryUpload, RepositoryUploadSet, RepositoryVersion,
};
use serde::Deserialize;
use sqlx::PgTransaction;

use crate::importer::{MAX_SETTLEMENT_TRIES, recovery};
use crate::{RepostoreHandle, RepostoreState, download, full};

pub(crate) use journal::{DIRECTORY, replay};

type Route<T> = Result<Path<(ProjectName, RepoName, Arch, T)>, PathRejection>;
type Versioned<T> = ([(header::HeaderName, String); 1], Json<T>);
type Response = axum::response::Result<Versioned<RepositoryChange>>;

fn with_version<T>(value: T, version: RepositoryVersion) -> Versioned<T> {
    ([(header::ETAG, version.to_string())], Json(value))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Options {
    wipe: u8,
    ignoreolder: u8,
}

pub(crate) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(REPOSITORY_BINARY_PATH, put(upload).delete(delete))
        .route(REPOSITORY_UPLOADS_PATH, get(uploads))
        .route(REPOSITORY_UPLOAD_PATH, put(upload_if).delete(delete_if))
}

fn expected_version(headers: &HeaderMap) -> Result<RepositoryVersion, ApiError> {
    let mut values = headers.get_all(header::IF_MATCH).iter();
    let first = values.next().ok_or_else(|| {
        ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "If-Match is required for a conditional repository change",
        )
    })?;
    first
        .to_str()
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|_| values.next().is_none())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_precondition",
                "If-Match must be a single strong repository version",
            )
        })
}

async fn uploads(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: Result<Path<(ProjectName, RepoName, Arch)>, PathRejection>,
) -> axum::response::Result<Versioned<RepositoryUploadSet>> {
    let Path((project, repository, arch)) = path.map_err(download::invalid_path)?;
    let target = download::local_target(&state, &Prpa::new(project, repository, arch)).await?;
    let files = current(&state, &target).await.map_err(internal)?;
    let version = journal::version(&files);
    let files = files
        .into_values()
        .map(|file| RepositoryUpload {
            name: file.filename,
            sha256: file.sha256,
            size: file.size,
        })
        .collect();
    Ok(with_version(
        RepositoryUploadSet { version, files },
        version,
    ))
}

async fn upload(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: Route<String>,
    query: Result<Query<Options>, QueryRejection>,
    body: Body,
) -> Response {
    receive_upload(state, path, query, body, None).await
}

async fn upload_if(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: Route<String>,
    query: Result<Query<Options>, QueryRejection>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    receive_upload(state, path, query, body, Some(expected_version(&headers)?)).await
}

async fn receive_upload(
    state: RepostoreHandle,
    path: Route<String>,
    query: Result<Query<Options>, QueryRejection>,
    body: Body,
    expected: Option<RepositoryVersion>,
) -> Response {
    let Path((project, repository, arch, name)) = path.map_err(download::invalid_path)?;
    let name = receive::upload_name(&name)?;
    let Query(options) = query
        .ok()
        .filter(|Query(opts)| opts.wipe <= 1 && opts.ignoreolder <= 1)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                "expected wipe and ignoreolder to be 0 or 1",
            )
        })?;
    let prpa = Prpa::new(project, repository, arch);
    let target = download::local_target(&state, &prpa).await?;
    // Reject mismatches before receiving a potentially large body. The check
    // inside change is authoritative across competing writes during reception.
    if let Some(expected) = expected {
        let files = current(&state, &target).await.map_err(internal)?;
        check_version(Some(expected), journal::version(&files)).map_err(internal)?;
    }
    let id = state.staging_id.fetch_add(1, Ordering::Relaxed);
    let guard = state.staging_lock(id).lock_owned().await;
    let stage = RepoLayout::repository_staging()
        .and_then(|root| root.join(&id.to_string()))
        .map_err(internal)?;
    state.volume.ensure_tree(&stage).await.map_err(internal)?;
    let files = match receive::receive(&state, &stage, name, body).await {
        Ok(files) => files,
        Err(error) => {
            cleanup(&state, &stage).await;
            return Err(error.into());
        }
    };
    // Only a fully received body may enter the uncancellable publication phase.
    tokio::spawn(async move {
        let _guard = guard;
        let result = change(
            &state,
            &target,
            &prpa,
            expected,
            Edit::Upload {
                options,
                files,
                stage: &stage,
            },
        )
        .await;
        cleanup(&state, &stage).await;
        result
    })
    .await
    .map_err(internal)?
    .map_err(internal)?
    .context("upload returned no result")
    .map(|(change, version)| with_version(change, version))
    .map_err(|error| internal(error).into())
}

async fn cleanup(state: &RepostoreState, stage: &VolumePath) {
    if let Err(error) = state.volume.remove_tree(stage).await {
        tracing::warn!(%error, %stage, "leaving repository staging for GC");
    }
}

async fn delete(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: Route<FileName>,
) -> Response {
    remove_upload(state, path, None).await
}

async fn delete_if(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: Route<FileName>,
    headers: HeaderMap,
) -> Response {
    remove_upload(state, path, Some(expected_version(&headers)?)).await
}

async fn remove_upload(
    state: RepostoreHandle,
    path: Route<FileName>,
    expected: Option<RepositoryVersion>,
) -> Response {
    let Path((project, repository, arch, name)) = path.map_err(download::invalid_path)?;
    let prpa = Prpa::new(project, repository, arch);
    let target = download::local_target(&state, &prpa).await?;
    tokio::spawn(async move {
        change(&state, &target, &prpa, expected, Edit::Delete(&name))
            .await
            .map_err(internal)?
            .map(|(change, version)| with_version(change, version))
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("{prpa}/{name}: No such file or directory"),
                )
            })
    })
    .await
    .map_err(internal)?
    .map_err(Into::into)
}

#[derive(Debug, thiserror::Error)]
#[error("repository upload set changed")]
struct Stale(RepositoryVersion);

fn check_version(expected: Option<RepositoryVersion>, current: RepositoryVersion) -> Result<()> {
    if expected.is_some_and(|expected| expected != current) {
        return Err(Stale(current).into());
    }
    Ok(())
}

fn internal(error: impl Into<anyhow::Error>) -> ApiError {
    let error = error.into();
    if let Some(Stale(current)) = error.downcast_ref::<Stale>() {
        return ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "repository upload set changed",
        )
        .with_etag(*current);
    }
    if matches!(
        error.downcast_ref::<StoreError>(),
        Some(StoreError::InsufficientSpace)
    ) {
        return ApiError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "insufficient_storage",
            "repository volume has insufficient space",
        );
    }
    tracing::error!(?error, "repository change failed");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "repository_change_failed",
        "repository change failed",
    )
}

enum Edit<'a> {
    Upload {
        options: Options,
        files: Vec<BinaryFile>,
        stage: &'a VolumePath,
    },
    Delete(&'a FileName),
}

type Files = BTreeMap<FileName, BinaryFile>;

async fn current(state: &RepostoreState, target: &Target) -> Result<Files> {
    let mut conn = state.db.pool().acquire().await?;
    let rows = PgBinaries
        .list_package(&mut conn, target, &Producer::Volatile)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.file.filename.clone(), row.file))
        .collect())
}

fn companion(name: &FileName) -> Option<FileName> {
    let stem = receive::binary_stem(name.as_str())?;
    format!("{stem}.meta").parse().ok()
}

fn older(pool: &mut Option<Pool>, new: &BinaryFile, old: &BinaryFile) -> Result<bool> {
    let (BinaryKind::Package(new), BinaryKind::Package(old)) = (&new.kind, &old.kind) else {
        return Ok(false);
    };
    let evr = |p: &BinaryPackage| format!("{}:{}-{}", p.epoch, p.version, p.release);
    Ok(pool
        .get_or_insert_with(Pool::new)
        .evrcmp(&evr(new), &evr(old))?
        .is_lt())
}

/// Merge by upload name, not the canonical name chosen for `:full`. Retaining
/// unchanged rows preserves their mtime and immutable IDs in a mixed batch.
fn merge(
    current: &mut Files,
    files: Vec<BinaryFile>,
    options: Options,
) -> Result<BTreeSet<FileName>> {
    let mut staged = BTreeSet::new();
    let mut pool = None;
    let mut stale = Vec::new();
    for file in files {
        let name = &file.filename;
        if options.wipe == 0
            && options.ignoreolder == 1
            && name.as_str().ends_with(".rpm")
            && let Some(old) = current.get(name)
            && older(&mut pool, &file, old)?
        {
            continue;
        }
        if options.wipe == 0
            && let Some(meta) = companion(name)
        {
            stale.push(meta);
        }
        staged.insert(name.clone());
        if current
            .get(name)
            .is_none_or(|old| old.sha256 != file.sha256)
        {
            current.insert(name.clone(), file);
        }
    }
    if options.wipe == 1 {
        current.retain(|name, _| staged.contains(name));
    } else {
        for meta in stale {
            if !staged.contains(&meta) {
                current.remove(&meta);
            }
        }
    }
    Ok(staged)
}

async fn change(
    state: &RepostoreState,
    target: &Target,
    prpa: &Prpa,
    expected: Option<RepositoryVersion>,
    edit: Edit<'_>,
) -> Result<Option<(RepositoryChange, RepositoryVersion)>> {
    let _import = state.import_lock(target).lock_owned().await;
    recovery::repair_target(state, target).await?;
    let mut files = current(state, target).await?;
    let before = journal::fingerprint(files.values());
    let before_version = journal::version_from_digest(files.is_empty(), before);
    check_version(expected, before_version)?;
    let source = match edit {
        Edit::Delete(name) => {
            if files.remove(name).is_none() {
                return Ok(None);
            }
            if let Some(meta) = companion(name) {
                files.remove(&meta);
            }
            None
        }
        Edit::Upload {
            options,
            files: incoming,
            stage,
        } => Some((stage, merge(&mut files, incoming, options)?)),
    };
    let after = journal::fingerprint(files.values());
    if before == after {
        let mut conn = state.db.pool().acquire().await?;
        let generation = PgBinaries
            .full_generation(&mut conn, target)
            .await?
            .try_into()?;
        return Ok(Some((
            RepositoryChange {
                generation,
                changed: false,
            },
            before_version,
        )));
    }
    let version = journal::version_from_digest(files.is_empty(), after);
    let files: Vec<_> = files.into_values().collect();
    let intent = journal::prepare(state, target, &files, source, after).await?;
    let _view = state.view_lock(target).write_owned().await;
    let (tx, delta) = write_change(state, target, prpa, &files).await?;
    tx.commit().await?;
    intent.install(state, target).await?;
    let generation = full::apply(state, target, delta).await?;
    intent.retire(state).await?;
    state.mark_settled(target);
    Ok(Some((
        RepositoryChange {
            generation,
            changed: true,
        },
        version,
    )))
}

async fn write_change(
    state: &RepostoreState,
    target: &Target,
    prpa: &Prpa,
    files: &[BinaryFile],
) -> Result<(PgTransaction<'static>, full::Delta)> {
    let payload = serde_json::to_value(RepoScanV1::new(prpa.clone()))?;
    let mut attempt = 1;
    loop {
        let mut tx = state.db.pool().begin().await?;
        crate::writer::lock_writer(&mut tx, target).await?;
        let delta = match full::replace_many(&mut tx, target, &[(&Producer::Volatile, Some(files))])
            .await
        {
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
            result => result?.context("missing upload delta")?,
        };
        crate::scc::promotion::advance_volatile(state, &mut tx, target).await?;
        events::append(
            &mut tx,
            &NewEvent {
                kind: RepoScanV1::TYPE,
                version: RepoScanV1::VERSION.try_into()?,
                payload: &payload,
            },
        )
        .await?;
        state.mark_unsettled(target);
        return Ok((tx, delta));
    }
}

#[cfg(test)]
async fn stage_interruption(
    state: &RepostoreState,
    target: &Target,
    file: FileName,
    body: Body,
) -> Result<(journal::Intent, Vec<BinaryFile>)> {
    let stage = RepoLayout::repository_staging()?.join("0")?;
    state.volume.ensure_tree(&stage).await?;
    let incoming = receive::receive(state, &stage, file, body)
        .await
        .map_err(|_| anyhow::anyhow!("fixture upload failed"))?;
    let mut files = current(state, target).await?;
    let staged = merge(&mut files, incoming, Options::default())?;
    let files: Vec<_> = files.into_values().collect();
    let intent = journal::prepare(
        state,
        target,
        &files,
        Some((&stage, staged)),
        journal::fingerprint(&files),
    )
    .await?;
    cleanup(state, &stage).await;
    Ok((intent, files))
}

#[cfg(test)]
pub(crate) async fn pending_upload(
    state: &RepostoreState,
    target: &Target,
    prpa: &Prpa,
    file: FileName,
    body: Body,
) -> Result<PgTransaction<'static>> {
    let _import = state.import_lock(target).lock_owned().await;
    let (_, files) = stage_interruption(state, target, file, body).await?;
    let _view = state.view_lock(target).write_owned().await;
    let (tx, _) = write_change(state, target, prpa, &files).await?;
    Ok(tx)
}

#[cfg(test)]
pub(crate) async fn interrupt_upload(
    state: &RepostoreState,
    target: &Target,
    prpa: &Prpa,
    file: FileName,
    body: Body,
    point: crate::importer::CrashPoint,
) -> Result<()> {
    use crate::importer::CrashPoint;
    let _import = state.import_lock(target).lock_owned().await;
    let (intent, files) = stage_interruption(state, target, file, body).await?;
    if !matches!(point, CrashPoint::Prepared) {
        let _view = state.view_lock(target).write_owned().await;
        let (tx, _) = write_change(state, target, prpa, &files).await?;
        tx.commit().await?;
        if matches!(point, CrashPoint::PackageExchanged) {
            intent.install(state, target).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_db::build::binaries::{BinaryDeps, BinaryOrigin};
    use time::OffsetDateTime;

    fn rpm(epoch: u32, version: &str, release: &str) -> BinaryFile {
        BinaryFile {
            filename: "tool.rpm".parse().expect("filename"),
            kind: BinaryKind::Package(Box::new(BinaryPackage {
                name: "tool".into(),
                epoch,
                version: version.into(),
                release: release.into(),
                arch: "noarch".parse().expect("arch"),
                hdrmd5: "a".repeat(32).parse().expect("md5"),
                deps: BinaryDeps::default(),
            })),
            sha256: "a".repeat(64).parse().expect("sha256"),
            size: 1,
            mtime: OffsetDateTime::UNIX_EPOCH,
            origin: BinaryOrigin::Upload,
        }
    }

    #[test]
    fn ignoreolder_compares_numeric_epoch_version_and_release() -> Result<()> {
        let mut pool = None;
        let old = rpm(2, "10", "12");
        for new in [rpm(1, "20", "99"), rpm(2, "9", "20"), rpm(2, "10", "9")] {
            assert!(older(&mut pool, &new, &old)?);
            assert!(!older(&mut pool, &old, &new)?);
        }
        assert!(!older(&mut pool, &old, &old)?);
        Ok(())
    }

    #[test]
    fn preserve_batch_meta_in_either_order_and_remove_stale_companion() -> Result<()> {
        let mut package = rpm(1, "2", "3");
        package.filename = "tool.pkg.tar.zst".parse()?;
        let mut meta = package.clone();
        meta.filename = "tool.meta".parse()?;
        meta.kind = BinaryKind::Other;
        for batch in [
            vec![meta.clone(), package.clone()],
            vec![package.clone(), meta.clone()],
        ] {
            let mut files = Files::new();
            merge(&mut files, batch, Options::default())?;
            assert_eq!(files.get(&meta.filename), Some(&meta));
            merge(&mut files, vec![package.clone()], Options::default())?;
            assert!(!files.contains_key(&meta.filename));
        }
        Ok(())
    }
}
