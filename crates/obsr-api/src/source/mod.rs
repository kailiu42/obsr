//! Shared OBS source responses and metadata operations.

mod error;
pub(crate) mod layers;
pub(crate) mod meta;
pub(crate) mod scm;
pub(crate) mod services;
pub(crate) mod yocto;
pub(crate) mod yocto_plan;

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use obsr_db::source::{
    Visibility,
    packages::Package,
    projects::{PgProjects, Project, ProjectRepository, ProjectViewer},
};
use obsr_model::types::ProjectName;

use crate::error::{ApiError, XML_CONTENT_TYPE};
pub(crate) use crate::xml::response as xml;
use crate::{app::AppState, authz::Subject};

/// Resolve the caller's visibility in the database, not by enumerating
/// hidden projects and authorizing them individually.
pub(crate) async fn projects(
    state: &AppState,
    subject: &Subject,
    visibility: Visibility,
) -> Result<Vec<Project>, ApiError> {
    if matches!(visibility, Visibility::IncludeDeleted) {
        if !subject.is_admin() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "no_permission_for_deleted",
                "Only administrators can see deleted projects",
            ));
        }
        return Ok(state.sources.list_projects(visibility).await?);
    }
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    PgProjects
        .list_visible(&mut conn, project_viewer(subject))
        .await
        .map_err(ApiError::internal)
}

pub(crate) fn project_viewer(subject: &Subject) -> ProjectViewer {
    if subject.is_admin() {
        ProjectViewer::Admin
    } else if let Some(user_id) = subject.user_id() {
        ProjectViewer::User { user_id }
    } else {
        ProjectViewer::Anonymous
    }
}

pub(crate) async fn packages(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    visibility: Visibility,
    expand: bool,
) -> Result<Vec<Package>, ApiError> {
    state.authz.project(subject, project).await?;
    if expand
        && matches!(visibility, Visibility::Live)
        && !state.sources.project_meta(project).await?.links.is_empty()
    {
        return Err(unsupported("project link expansion"));
    }
    Ok(state.sources.list_packages(project, visibility).await?)
}

pub(crate) fn api_ok() -> Response {
    (
        [(header::CONTENT_TYPE, XML_CONTENT_TYPE)],
        "<status code=\"ok\">\n  <summary>Ok</summary>\n</status>\n",
    )
        .into_response()
}

pub(crate) const BACKEND_OK_BODY: &str = "<status code=\"ok\" />\n";

pub(crate) fn backend_ok() -> Response {
    (
        [(header::CONTENT_TYPE, crate::xml::BACKEND_XML_CONTENT_TYPE)],
        BACKEND_OK_BODY,
    )
        .into_response()
}

pub(crate) fn invalid(parameter: &str) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_parameter",
        format!("Invalid parameter: {parameter}"),
    )
}

pub(crate) fn unsupported(option: &str) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "unsupported",
        format!("Unsupported: {option}"),
    )
}
