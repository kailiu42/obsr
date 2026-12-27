//! Reads of imported Yocto bytes bound to the selected composition and attempt.

use axum::Router;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{Response, Result};
use axum::routing::get;
use obsr_db::build::Target;
use obsr_db::build::jobs::JobAttempt;
use obsr_db::yocto::{results::unit_artifacts, views::unit_history};
use obsr_filestore::VolumePath;
use obsr_filestore::layout::RepoLayout;
use obsr_model::types::{
    Arch, Attempt, JobId, MultibuildName, ProjectName, Prpa, RepoName, Sha256,
};
use obsr_model::yocto::LayerPath;
use obsr_storage_client::routes::{YOCTO_ARTIFACT_PATH, YOCTO_LOG_PATH};
use obsr_storage_client::server::{auth::ServiceCaller, response::ApiError};
use obsr_storage_client::v1::LogSelect;
use serde::Deserialize;
use sqlx::PgConnection;

use crate::importer::yocto::{log_marker_matches, read_marker, read_promotion};
use crate::state::{RepostoreHandle, RepostoreState};

use super::{
    internal_error, invalid_path, local_target_owner, not_found, read_view, serve_file,
    serve_unindexed, store_error, strong_etag,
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
        .route(YOCTO_ARTIFACT_PATH, get(artifact).head(artifact))
        .route(YOCTO_LOG_PATH, get(log).head(log))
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
    let (size, recorded_success) = {
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        let recorded_success = select_success(&mut conn, project_id, &target, &unit, job).await?;
        let size = unit_artifacts(&mut conn, job, &unit)
            .await
            .map_err(internal_error)?
            .into_iter()
            .find(|record| record.path == query.path.as_str() && record.sha256 == query.sha256)
            .ok_or_else(not_found)?
            .size;
        (size, recorded_success)
    };

    let reader = {
        // The DB lookup never holds a view lock. If publication moved on in
        // the meantime, the new view's marker must reject this request.
        let _guard = read_view(&state, &target).await?;
        let view =
            RepoLayout::package(target.repository_id, &target.arch, &unit).map_err(store_error)?;
        require_success_view(&state, &view, job, recorded_success).await?;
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
    let recorded_success = if succeeded {
        let mut conn = state.db.pool().acquire().await.map_err(internal_error)?;
        select_success(&mut conn, project_id, &target, &unit, job).await?
    } else {
        false
    };
    let reader = {
        let _guard = read_view(&state, &target).await?;
        let id = target.repository_id;
        let arch = &target.arch;
        let file = if succeeded {
            let view = RepoLayout::package(id, arch, &unit).map_err(store_error)?;
            require_success_view(&state, &view, job, recorded_success).await?;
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

async fn select_success(
    conn: &mut PgConnection,
    project_id: i64,
    target: &Target,
    unit: &MultibuildName,
    job: JobAttempt,
) -> Result<bool, ApiError> {
    let latest = unit_history(conn, project_id, target, unit, None, 1)
        .await
        .map_err(internal_error)?;
    let latest = latest.first().map(|row| row.job);
    // Imports cannot settle a result older than the current unit attempt.
    // A newer history success supersedes both direct imports and promotions.
    if latest.is_some_and(|latest| {
        (latest.id.get(), latest.attempt.get()) > (job.id.get(), job.attempt.get())
    }) {
        return Err(not_found());
    }
    Ok(latest == Some(job))
}

async fn require_success_view(
    state: &RepostoreState,
    view: &VolumePath,
    job: JobAttempt,
    recorded_success: bool,
) -> Result<(), ApiError> {
    if read_marker(&state.volume, view)
        .await
        .map_err(internal_error)?
        != Some(job)
    {
        return Err(not_found());
    }
    // Plan confirmation updates the current result, not the historical
    // `finished` row. Only a completed public exchange carries that proof.
    if !recorded_success
        && read_promotion(&state.volume, view)
            .await
            .map_err(internal_error)?
            != Some(job)
    {
        return Err(not_found());
    }
    Ok(())
}
