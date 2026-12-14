//! Conditional replacements of the same documents served by the OBS source API.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use obsr_model::types::{PackageName, ProjectName};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    routes::projects,
    source::meta,
    ui::{UiError, problem::Problem},
};

const PROJECT_META: &str = "/ui-api/v1/projects/{project}/meta";
const PACKAGE_META: &str = "/ui-api/v1/projects/{project}/packages/{package}/meta";
const PRJCONF: &str = "/ui-api/v1/projects/{project}/prjconf";

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_project_meta, put_project_meta))
        .routes(routes!(get_package_meta, put_package_meta))
        .routes(routes!(get_prjconf, put_prjconf))
}

#[derive(Serialize, ToSchema)]
struct MetaDocument {
    content: String,
}

#[derive(Deserialize, ToSchema)]
struct MetaEdit {
    content: String,
    comment: Option<String>,
}

impl MetaEdit {
    fn conditional<'a>(&'a self, headers: &'a HeaderMap) -> Result<meta::Edit<'a>, ApiError> {
        Ok(meta::Edit {
            body: self.content.as_bytes(),
            comment: self.comment.as_deref(),
            precondition: meta::Precondition::IfMatch(required_if_match(headers)?),
        })
    }
}

pub(super) fn required_if_match(headers: &HeaderMap) -> Result<&HeaderValue, ApiError> {
    headers.get(header::IF_MATCH).ok_or_else(|| {
        ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "Supply the current ETag in If-Match",
        )
    })
}

fn document(content: String) -> Response {
    let tag = meta::etag(&content);
    ([(header::ETAG, tag)], Json(MetaDocument { content })).into_response()
}

/// Read the current project metadata XML.
#[utoipa::path(
    get, path = PROJECT_META, operation_id = "getProjectMeta",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path)),
    responses((status = 200, body = MetaDocument, headers(("ETag" = String))))
)]
async fn get_project_meta(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<Response, UiError> {
    let subject = state.authz.subject(&principal).await?;
    Ok(document(
        meta::read_project_meta(&state, &subject, &project).await?,
    ))
}

/// Replace project metadata and return its canonical XML.
#[utoipa::path(
    put, path = PROJECT_META, operation_id = "putProjectMeta",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path),
        ("If-Match" = String, Header, description = "The strong ETag from the last read"),
        ("X-CSRF-Token" = String, Header)
    ),
    request_body = MetaEdit,
    responses(
        (status = 200, body = MetaDocument, headers(("ETag" = String))),
        (status = 400, description = "Invalid metadata", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "Stale ETag", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_project_meta(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    headers: HeaderMap,
    Json(edit): Json<MetaEdit>,
) -> Result<Response, UiError> {
    let content =
        meta::write_project_meta(&state, &principal, &project, edit.conditional(&headers)?).await?;
    Ok(document(content))
}

/// Read the current package metadata XML.
#[utoipa::path(
    get, path = PACKAGE_META, operation_id = "getPackageMeta",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path), ("package" = String, Path)),
    responses((status = 200, body = MetaDocument, headers(("ETag" = String))))
)]
async fn get_package_meta(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
) -> Result<Response, UiError> {
    let subject = state.authz.subject(&principal).await?;
    state.authz.package(&subject, &project, &package).await?;
    Ok(document(
        meta::read_package_meta(&state, &project, &package).await?,
    ))
}

/// Replace package metadata and return its canonical XML.
#[utoipa::path(
    put, path = PACKAGE_META, operation_id = "putPackageMeta",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path), ("package" = String, Path),
        ("If-Match" = String, Header, description = "The strong ETag from the last read"),
        ("X-CSRF-Token" = String, Header)
    ),
    request_body = MetaEdit,
    responses(
        (status = 200, body = MetaDocument, headers(("ETag" = String))),
        (status = 400, description = "Invalid metadata", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "Stale ETag", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_package_meta(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    headers: HeaderMap,
    Json(edit): Json<MetaEdit>,
) -> Result<Response, UiError> {
    let content = meta::write_package_meta(
        &state,
        &principal,
        &project,
        &package,
        edit.conditional(&headers)?,
    )
    .await?;
    Ok(document(content))
}

/// Read the current project configuration text.
#[utoipa::path(
    get, path = PRJCONF, operation_id = "getPrjconf",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path)),
    responses((status = 200, body = MetaDocument, headers(("ETag" = String))))
)]
async fn get_prjconf(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<Response, UiError> {
    let subject = state.authz.subject(&principal).await?;
    Ok(document(
        projects::read_config(&state, &subject, &project, None).await?,
    ))
}

/// Replace project configuration text.
#[utoipa::path(
    put, path = PRJCONF, operation_id = "putPrjconf",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path),
        ("If-Match" = String, Header, description = "The strong ETag from the last read"),
        ("X-CSRF-Token" = String, Header)
    ),
    request_body = MetaEdit,
    responses(
        (status = 200, body = MetaDocument, headers(("ETag" = String))),
        (status = 400, description = "Invalid configuration", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "Stale ETag", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_prjconf(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    headers: HeaderMap,
    Json(edit): Json<MetaEdit>,
) -> Result<Response, UiError> {
    projects::write_config(
        &state,
        &principal,
        &project,
        edit.content.as_bytes(),
        edit.comment.as_deref(),
        Some(required_if_match(&headers)?),
    )
    .await?;
    Ok(document(edit.content))
}
