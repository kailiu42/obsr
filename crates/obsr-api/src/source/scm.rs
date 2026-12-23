//! Source-write admission and project synchronization requests.

use axum::http::StatusCode;
use obsr_backend::source::{SourceErrorKind, SourceServiceError};
use obsr_db::{source::scm, yocto::projects};
use obsr_model::{types::ProjectName, yocto::YoctoRole};
use sqlx::{PgConnection, PgTransaction};

use crate::{app::AppState, auth::Principal, authz::LockMode, error::ApiError};

use super::meta::write_lock;

fn check_error(error: impl std::fmt::Display) -> SourceServiceError {
    tracing::error!(%error, "SCM source policy lookup failed");
    SourceServiceError::new(
        SourceErrorKind::Internal,
        "internal_error",
        "Could not check SCM source policy",
    )
}

/// Read the installed role for an already visible project identity.
pub(crate) async fn project_role(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<Option<YoctoRole>, SourceServiceError> {
    Ok(projects::by_project(conn, project_id)
        .await
        .map_err(check_error)?
        .map(|project| project.role))
}

async fn is_managed_in(
    conn: &mut PgConnection,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<bool, SourceServiceError> {
    if matches!(
        project_role(conn, project_id).await?,
        Some(YoctoRole::Layer | YoctoRole::Bitbake)
    ) {
        return Ok(true);
    }
    Ok(scm::find_managing_source(conn, project_id, package_id)
        .await
        .map_err(check_error)?
        .is_some())
}

/// Check an already authorized target, including inheritance from its project.
pub(crate) async fn is_managed(
    state: &AppState,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<bool, ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    Ok(is_managed_in(&mut conn, project_id, package_id).await?)
}

/// Reject an ordinary source write after authorization.
pub(crate) async fn ensure_writable(
    state: &AppState,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<(), ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    Ok(ensure_writable_in(&mut conn, project_id, package_id).await?)
}

/// Apply the same guard using the caller's connection or transaction.
pub(crate) async fn ensure_writable_in(
    conn: &mut PgConnection,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<(), SourceServiceError> {
    if is_managed_in(conn, project_id, package_id).await? {
        return Err(SourceServiceError::new(
            SourceErrorKind::Forbidden,
            "scmsync_read_only",
            "SCM-managed sources are read-only",
        ));
    }
    Ok(())
}

/// Queue the exact project registration after checking current authorization.
pub(crate) async fn queue_project_sync(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
) -> Result<(), ApiError> {
    let missing = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "no_scm_source",
            "The project has no synchronizable SCM source",
        )
    };
    if project_role(tx, project_id).await? == Some(YoctoRole::Composition) {
        return Err(missing());
    }
    scm::request_sync(tx, project_id, None)
        .await
        .map_err(|error| match error {
            scm::queue::ScmError::NotFound => missing(),
            other => ApiError::internal(other),
        })
}

/// Queue an interactive request using fresh policy under the project write lock.
pub(crate) async fn sync_project(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
) -> Result<(), ApiError> {
    let mut tx = write_lock(state, project).await?;
    let subject = state.authz.subject_uncached(actor).await?;
    let scope = state.authz.project(&subject, project).await?;
    let authorized = scope.modify(LockMode::Enforce)?;
    queue_project_sync(&mut tx, authorized.target().id).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(())
}
