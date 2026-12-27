//! Published Yocto identities and reads bound to the selected composition and attempt.

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response, Result};
use axum::routing::get;
use axum::{Json, Router};
use obsr_db::build::Target;
use obsr_db::build::jobs::JobAttempt;
use obsr_db::yocto::{results::unit_artifacts, views::unit_history};
use obsr_filestore::VolumePath;
use obsr_filestore::layout::RepoLayout;
use obsr_model::types::{
    Arch, Attempt, JobId, MultibuildName, ProjectName, Prpa, RepoName, Sha256,
};
use obsr_model::yocto::LayerPath;
use obsr_storage_client::routes::{YOCTO_ARTIFACT_PATH, YOCTO_LOG_PATH, YOCTO_SUCCESS_PATH};
use obsr_storage_client::server::{auth::ServiceCaller, response::ApiError};
use obsr_storage_client::v1::{LogSelect, YoctoPublishedSuccess};
use serde::Deserialize;
use sqlx::PgConnection;

use crate::importer::yocto::{log_marker_matches, read_marker, read_promotion};
use crate::state::{RepostoreHandle, RepostoreState};

use super::{
    PackageRoute, internal_error, invalid_path, local_target_owner, not_found, read_view,
    serve_file, serve_unindexed, store_error, strong_etag,
};

type AttemptRoute = std::result::Result<
    Path<(ProjectName, RepoName, Arch, MultibuildName, JobId, Attempt)>,
    PathRejection,
>;

#[derive(Deserialize)]
struct ArtifactQuery {
    path: LayerPath,
    sha256: Sha256,
}

#[derive(Deserialize)]
struct LogQuery {
    select: LogSelect,
}

pub(super) fn routes() -> Router<RepostoreHandle> {
    Router::new()
        .route(YOCTO_SUCCESS_PATH, get(success))
        .route(YOCTO_ARTIFACT_PATH, get(artifact).head(artifact))
        .route(YOCTO_LOG_PATH, get(log).head(log))
}

async fn success(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: PackageRoute,
) -> Result<Response> {
    let Path((project, repository, arch, unit)) = path.map_err(invalid_path)?;
    let prpa = Prpa::new(project, repository, arch);
    let (target, project_id) = local_target_owner(&state, &prpa).await?;
    let latest = {
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        latest_success(&mut conn, project_id, &target, &unit).await?
    };
    let _guard = read_view(&state, &target).await?;
    let view =
        RepoLayout::package(target.repository_id, &target.arch, &unit).map_err(store_error)?;
    let job = require_success_view(&state, &view, None, latest).await?;
    let metadata = YoctoPublishedSuccess {
        job_id: job.id,
        attempt: job.attempt,
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(metadata)).into_response())
}

fn attempt_path(path: AttemptRoute) -> Result<(Prpa, MultibuildName, JobAttempt), ApiError> {
    let Path((project, repository, arch, unit, id, attempt)) = path.map_err(invalid_path)?;
    if id.get() <= 0 || i32::try_from(attempt.get()).is_err() {
        return Err(not_found());
    }
    Ok((
        Prpa::new(project, repository, arch),
        unit,
        JobAttempt { id, attempt },
    ))
}

async fn artifact(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: AttemptRoute,
    query: std::result::Result<Query<ArtifactQuery>, QueryRejection>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let (prpa, unit, job) = attempt_path(path)?;
    let Query(query) = query.map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_artifact_selection",
            "expected a relative artifact path and SHA-256",
        )
    })?;
    let (target, project_id) = local_target_owner(&state, &prpa).await?;
    let (size, latest) = {
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        let latest = latest_success(&mut conn, project_id, &target, &unit).await?;
        let size = unit_artifacts(&mut conn, job, &unit)
            .await
            .map_err(internal_error)?
            .into_iter()
            .find(|record| record.path == query.path.as_str() && record.sha256 == query.sha256)
            .ok_or_else(not_found)?
            .size;
        (size, latest)
    };

    let reader = {
        // The DB lookup never holds a view lock. If publication moved on in
        // the meantime, the new view's marker must reject this request.
        let _guard = read_view(&state, &target).await?;
        let view =
            RepoLayout::package(target.repository_id, &target.arch, &unit).map_err(store_error)?;
        require_success_view(&state, &view, Some(job), latest).await?;
        let file: VolumePath = format!("{view}/{}", query.path)
            .parse()
            .map_err(store_error)?;
        state.volume.open_object(&file).await.map_err(store_error)?
    };
    if reader.len() != size {
        return Err(not_found().into());
    }
    // The importer verified this immutable file; the opened inode survives a rename.
    serve_file(
        reader,
        &method,
        &headers,
        strong_etag(&query.sha256),
        Some(&query.sha256),
    )
    .await
}

async fn log(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    path: AttemptRoute,
    query: std::result::Result<Query<LogQuery>, QueryRejection>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let (prpa, unit, job) = attempt_path(path)?;
    let Query(query) = query.map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_log_selection",
            "expected select=last or select=succeeded",
        )
    })?;
    let (target, project_id) = local_target_owner(&state, &prpa).await?;
    let succeeded = query.select == LogSelect::LastSucceeded;
    let latest = if succeeded {
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        latest_success(&mut conn, project_id, &target, &unit).await?
    } else {
        None
    };
    let reader = {
        let _guard = read_view(&state, &target).await?;
        let id = target.repository_id;
        let arch = &target.arch;
        let file = if succeeded {
            let view = RepoLayout::package(id, arch, &unit).map_err(store_error)?;
            require_success_view(&state, &view, Some(job), latest).await?;
            RepoLayout::success_log(id, arch, &unit)
        } else {
            RepoLayout::package_logfile(id, arch, &unit)
        }
        .map_err(store_error)?;
        let reader = state.volume.open_object(&file).await.map_err(store_error)?;
        if !log_marker_matches(&state.volume, &target, &unit, succeeded, job, &reader)
            .await
            .map_err(internal_error)?
        {
            return Err(not_found().into());
        }
        reader
    };
    serve_unindexed(reader, &method, &headers).await
}

async fn latest_success(
    conn: &mut PgConnection,
    project_id: i64,
    target: &Target,
    unit: &MultibuildName,
) -> Result<Option<JobAttempt>, ApiError> {
    Ok(unit_history(conn, project_id, target, unit, None, 1)
        .await
        .map_err(internal_error)?
        .first()
        .map(|row| row.job))
}

// Read both proofs from the same public tree while holding the view lock.
async fn require_success_view(
    state: &RepostoreState,
    view: &VolumePath,
    expected: Option<JobAttempt>,
    latest: Option<JobAttempt>,
) -> Result<JobAttempt, ApiError> {
    let job = read_marker(&state.volume, view)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    // A newer history success supersedes both direct imports and promotions.
    if expected.is_some_and(|expected| expected != job)
        || latest.is_some_and(|latest| {
            (latest.id.get(), latest.attempt.get()) > (job.id.get(), job.attempt.get())
        })
    {
        return Err(not_found());
    }
    // Plan confirmation updates the current result, not the historical
    // `finished` row. Only a completed public exchange carries that proof.
    if latest != Some(job)
        && read_promotion(&state.volume, view)
            .await
            .map_err(internal_error)?
            != Some(job)
    {
        return Err(not_found());
    }
    Ok(job)
}
