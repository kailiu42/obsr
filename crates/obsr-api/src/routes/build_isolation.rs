//! Bearer-authenticated access to a source package's effective build isolation.

use axum::{
    Extension, Json, Router,
    extract::{Path, State, rejection::PathRejection},
    http::header,
    response::{IntoResponse, Response},
    routing::get,
};
use obsr_db::{
    build::policies,
    source::packages::{PackageRepository, PgPackages},
};
use obsr_model::types::{EffectivePolicy, IsolationPolicy, PackageName, ProjectName};
use serde::Serialize;

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, Subject},
    error::ApiError,
    source::invalid,
};

pub(super) fn router() -> Router<AppState> {
    Router::new().route(
        "/obsr/v1/projects/{project}/packages/{package}/build-isolation",
        get(get_isolation),
    )
}

#[derive(Serialize)]
struct BuildIsolation {
    isolation_policy: IsolationPolicy,
}

async fn get_isolation(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(ProjectName, PackageName)>, PathRejection>,
) -> Result<Response, ApiError> {
    let Principal::User { user_id, .. } = principal else {
        return Err(ApiError::authentication_required());
    };
    let Path((project, package)) = path.map_err(|_| invalid("Invalid project or package name"))?;

    // Authorize against the same snapshot that supplies the policy and scope IDs.
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(ApiError::internal)?;
    let subject = Subject::for_owner(&mut tx, user_id).await?;
    let scope = subject
        .project_snapshot(&mut tx, &project)
        .await
        .map_err(hide_target)?;
    let project_id = scope.id();
    let row = PgPackages
        .get_by_name(&mut tx, project_id, &package)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::missing)?;
    let package_scope = scope.package_in(&mut tx, row).await?;
    package_scope.source_access().map_err(hide_target)?;

    let (project, package) = policies::read(&mut tx, project_id, Some(package_scope.id()))
        .await
        .map_err(ApiError::internal)?;
    let effective = EffectivePolicy::merge(
        project.as_ref().map(|row| &row.policy),
        package.as_ref().map(|row| &row.policy),
    );
    tx.commit().await.map_err(ApiError::internal)?;
    Ok((
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(BuildIsolation {
            isolation_policy: effective.isolation_policy,
        }),
    )
        .into_response())
}

fn hide_target(denial: Denial) -> ApiError {
    match denial {
        Denial::UnknownProject(_) | Denial::SourceAccess => ApiError::missing(),
        other => other.into(),
    }
}
