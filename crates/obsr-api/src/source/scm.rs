//! Source-write admission and exact-scoped synchronization requests.

use axum::http::StatusCode;
use obsr_backend::source::{SourceErrorKind, SourceServiceError};
use obsr_db::{
    source::scm::{self, ScmState},
    transitions::StateMachine,
    yocto::projects,
};
use obsr_model::{
    types::{PackageName, ProjectName},
    yocto::YoctoRole,
};
use sqlx::{PgConnection, PgTransaction};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Authorized, Denial, LockMode, ModifyPackage, PackageScope},
    error::ApiError,
};

use super::meta::{PackageScmsync, package_scmsync, write_lock};
use super::yocto;

/// Changing or synchronizing a Git source requires authority over both scopes.
pub(crate) fn authorize_package(
    scope: &PackageScope<'_>,
) -> Result<Authorized<ModifyPackage>, Denial> {
    let authorized = scope.modify(LockMode::Enforce)?;
    let _project = scope.project().modify(LockMode::Enforce)?;
    Ok(authorized)
}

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

fn no_scm_source(package: bool) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "no_scm_source",
        if package {
            "The package has no synchronizable SCM source"
        } else {
            "The project has no synchronizable SCM source"
        },
    )
}

/// Queue only the exact registration after the caller has checked authorization.
pub(crate) async fn queue_sync(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
) -> Result<(), ApiError> {
    let role = project_role(tx, project_id).await?;
    if package_id.is_some() {
        if !matches!(
            package_scmsync(tx, project_id, role).await?,
            PackageScmsync::Writable
        ) {
            return Err(no_scm_source(true));
        }
    } else if role == Some(YoctoRole::Composition) {
        return Err(no_scm_source(false));
    }
    scm::request_sync(tx, project_id, package_id)
        .await
        .map_err(|error| match error {
            scm::queue::ScmError::NotFound => no_scm_source(package_id.is_some()),
            other => ApiError::internal(other),
        })
}

pub(crate) struct ProjectSyncStatus {
    pub(crate) state: &'static str,
    pub(crate) code: Option<&'static str>,
}

/// Read the direct registration and source policy in the same snapshot.
pub(crate) async fn project_sync_status(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
) -> Result<ProjectSyncStatus, ApiError> {
    let (mut tx, actor) = yocto::read_snapshot(state, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    scope.source_access()?;
    if project_role(&mut tx, scope.id()).await? == Some(YoctoRole::Composition) {
        return Err(no_scm_source(false));
    }
    let source = scm::find_source(&mut tx, scope.id(), None)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| no_scm_source(false))?;
    tx.commit().await.map_err(ApiError::internal)?;

    // Retries and reruns can retain a diagnostic from an earlier attempt.
    let code = (source.state == ScmState::Failed).then(|| {
        match source.last_error.as_ref().map(|error| error.code.as_str()) {
            Some("project_locked") => "project_locked",
            _ => "sync_failed",
        }
    });
    Ok(ProjectSyncStatus {
        state: source.state.as_str(),
        code,
    })
}

/// Queue an interactive project request using fresh policy under the metadata lock.
pub(crate) async fn sync_project(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
) -> Result<(), ApiError> {
    sync(state, actor, project, None).await
}

/// Queue an interactive package request without falling back to the project source.
pub(crate) async fn sync_package(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    package: &PackageName,
) -> Result<(), ApiError> {
    sync(state, actor, project, Some(package)).await
}

async fn sync(
    state: &AppState,
    actor: &Principal,
    project: &ProjectName,
    package: Option<&PackageName>,
) -> Result<(), ApiError> {
    let mut tx = write_lock(state, project).await?;
    let subject = state.authz.subject_uncached(actor).await?;
    let (project_id, package_id) = if let Some(package) = package {
        let scope = state.authz.package(&subject, project, package).await?;
        let authorized = authorize_package(&scope)?;
        let target = authorized.target();
        (target.project_id, Some(target.id))
    } else {
        let scope = state.authz.project(&subject, project).await?;
        let authorized = scope.modify(LockMode::Enforce)?;
        (authorized.target().id, None)
    };
    queue_sync(&mut tx, project_id, package_id).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(())
}
