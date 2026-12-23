//! Checked archival of projects and packages from the browser.

use axum::{
    Extension,
    extract::{Path, Query, State},
    http::StatusCode,
};
use obsr_backend::source::DeleteMode;
use obsr_model::types::{PackageName, ProjectName};
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    routes::projects::delete_checked,
    ui::{UiError, problem::Problem},
};

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(delete_project))
        .routes(routes!(delete_package))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct DeleteQuery {
    /// Allow repository dependencies when deleting a project, or devel dependencies when deleting a package.
    #[param(default = false)]
    force: Option<bool>,
    /// Optional message for the metadata revision history.
    #[serde(default, deserialize_with = "super::optional_text")]
    comment: Option<String>,
}

impl DeleteQuery {
    fn mode(&self) -> DeleteMode {
        if self.force.unwrap_or_default() {
            DeleteMode::Force
        } else {
            DeleteMode::Normal
        }
    }
}

/// Delete a project. External package development references block even forced deletion.
#[utoipa::path(
    delete, path = "/ui-api/v1/projects/{project}", operation_id = "deleteProject",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), DeleteQuery, ("X-CSRF-Token" = String, Header)),
    responses(
        (status = 204, description = "Project deleted"),
        (status = 400, description = "Invalid request or blocking references", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Deletion or CSRF authorization failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Metadata write lock unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn delete_project(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    Query(query): Query<DeleteQuery>,
) -> Result<StatusCode, UiError> {
    delete_checked(
        &state,
        &principal,
        &project,
        None,
        query.mode(),
        query.comment.as_deref(),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a package, requiring force to remove incoming development references.
#[utoipa::path(
    delete, path = "/ui-api/v1/projects/{project}/packages/{package}", operation_id = "deletePackage",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("package" = String, Path), DeleteQuery, ("X-CSRF-Token" = String, Header)),
    responses(
        (status = 204, description = "Package deleted"),
        (status = 400, description = "Invalid request or blocking development references", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Deletion is not permitted, including for SCM-managed sources", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project or package not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Metadata write lock unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn delete_package(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    Query(query): Query<DeleteQuery>,
) -> Result<StatusCode, UiError> {
    delete_checked(
        &state,
        &principal,
        &project,
        Some(&package),
        query.mode(),
        query.comment.as_deref(),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
