//! Browser endpoints for project Yocto roles, domains, and composition configuration.

use axum::{
    Extension, Json,
    extract::{
        DefaultBodyLimit, FromRequest, Path, Query, Request, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use obsr_db::yocto::{
    config::{YoctoConfigRevision, YoctoConfigRevisionPage},
    projects,
};
use obsr_model::{
    types::{PackageName, ProjectName},
    yocto::YoctoRole,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    error::ApiError,
    mcp::{
        PureRead,
        conditional::{self, Condition},
    },
    source::{invalid, meta, yocto},
    ui::{UiError, problem::Problem},
};

use super::{assignments::BuildRules, domains, meta::required_if_match};

const ROLE: &str = "/ui-api/v1/projects/{project}/yocto";
const DOMAIN: &str = "/ui-api/v1/projects/{project}/yocto/domain";
const CONFIG: &str = "/ui-api/v1/projects/{project}/yocto/config";
const REVISIONS: &str = "/ui-api/v1/projects/{project}/yocto/config/revisions";
const PACKAGE_FLAGS: &str = "/ui-api/v1/projects/{project}/yocto/packages/{package}/flags";
// JSON can encode each input byte as a six-byte Unicode escape.
const MAX_EDIT_BYTES: usize = 6 * yocto::MAX_CONFIG_BYTES + 64 * 1024;

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_role, put_role))
        .routes(routes!(put_domain))
        .routes(routes!(get_config, put_config))
        .routes(routes!(get_revisions))
        .routes(routes!(get_package_flags, put_package_flags))
}

#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum YoctoRoleName {
    Layer,
    Bitbake,
    Composition,
}

impl From<YoctoRole> for YoctoRoleName {
    fn from(role: YoctoRole) -> Self {
        match role {
            YoctoRole::Layer => Self::Layer,
            YoctoRole::Bitbake => Self::Bitbake,
            YoctoRole::Composition => Self::Composition,
        }
    }
}

impl From<YoctoRoleName> for YoctoRole {
    fn from(role: YoctoRoleName) -> Self {
        match role {
            YoctoRoleName::Layer => Self::Layer,
            YoctoRoleName::Bitbake => Self::Bitbake,
            YoctoRoleName::Composition => Self::Composition,
        }
    }
}

#[derive(Serialize, ToSchema)]
struct YoctoRoleView {
    /// Null if no role is installed.
    #[schema(required)]
    role: Option<YoctoRoleName>,
    /// Returned only to administrators and project maintainers.
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
}

impl From<yocto::RoleView> for YoctoRoleView {
    fn from(view: yocto::RoleView) -> Self {
        Self {
            role: view.role.map(Into::into),
            domain: view.domain,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct SetYoctoRole {
    role: YoctoRoleName,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct SetYoctoDomain {
    /// Registered trust domain name, or null to remove the assignment.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    domain: Option<String>,
}

#[derive(Deserialize)]
struct ConfigQuery {
    rev: Option<i64>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct YoctoConfigEdit {
    /// Original composition YAML, up to 256 KiB of UTF-8.
    content: String,
    comment: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct YoctoConfigDocument {
    content: String,
    rev: i64,
    sha256: String,
}

#[derive(Serialize, ToSchema)]
struct YoctoConfigRevisionItem {
    rev: i64,
    sha256: String,
    /// Unix timestamp in seconds.
    time: i64,
    user: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct YoctoConfigRevisions {
    items: Vec<YoctoConfigRevisionItem>,
    #[schema(required)]
    next_before: Option<i64>,
}

impl From<YoctoConfigRevisionPage> for YoctoConfigRevisions {
    fn from(page: YoctoConfigRevisionPage) -> Self {
        Self {
            next_before: page.next_before,
            items: page
                .items
                .into_iter()
                .map(|item| YoctoConfigRevisionItem {
                    rev: item.rev,
                    sha256: item.sha256.to_string(),
                    time: item.time.unix_timestamp(),
                    user: item.user_login.into(),
                    comment: item.comment,
                })
                .collect(),
        }
    }
}

/// Read the project's installed Yocto role.
#[utoipa::path(
    get, path = ROLE, operation_id = "getYoctoRole",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path)),
    responses((status = 200, body = YoctoRoleView),
        (status = 404, description = "Project not visible", body = Problem<'_>, content_type = "application/problem+json"))
)]
async fn get_role(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    pure: Option<Extension<PureRead>>,
) -> Result<Response, UiError> {
    let (view, tag) = yocto::read_role(&state, &principal, &project, pure.is_some()).await?;
    let response = Json(YoctoRoleView::from(view)).into_response();
    match tag {
        Some(tag) => Ok(conditional::with_tag(response, &tag)?),
        None => Ok(response),
    }
}

/// Install an immutable Yocto role on a project with no packages.
#[utoipa::path(
    put, path = ROLE, operation_id = "putYoctoRole",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    request_body = SetYoctoRole,
    responses((status = 200, body = YoctoRoleView),
        (status = 400, description = "Project has packages or is incompatible with the role", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Maintainer permission required or project is locked", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not visible", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "A different role is already installed", body = Problem<'_>, content_type = "application/problem+json"))
)]
async fn put_role(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    condition: Condition,
    Json(edit): Json<SetYoctoRole>,
) -> Result<Json<YoctoRoleView>, UiError> {
    Ok(Json(
        yocto::set_role(&state, &principal, &project, edit.role.into(), condition)
            .await?
            .into(),
    ))
}

/// Assign or clear the trust domain of a Yocto project as an administrator.
#[utoipa::path(
    put, path = DOMAIN, operation_id = "putYoctoProjectDomain",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    request_body = SetYoctoDomain,
    responses((status = 200, body = YoctoRoleView),
        (status = 400, description = "The project has no Yocto role", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Administrator permission required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project or domain not found", body = Problem<'_>, content_type = "application/problem+json"))
)]
async fn put_domain(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    condition: Condition,
    Json(edit): Json<SetYoctoDomain>,
) -> Result<Json<YoctoRoleView>, UiError> {
    let mut tx = meta::write_lock(&state, &project).await?;
    let actor = state.authz.subject_uncached(&principal).await?;
    actor.require_admin()?;
    let project = actor.project_snapshot(&mut tx, &project).await?;
    if condition.expected().is_some() {
        let settings = projects::by_project(&mut tx, project.id())
            .await
            .map_err(yocto::project_error)?;
        yocto::check_role(&condition, settings.as_ref())?;
    }
    let domain_id = match edit.domain.as_deref() {
        Some(name) => Some(domains::by_name(&mut tx, name).await?.id),
        None => None,
    };
    let settings = projects::set_domain(&mut tx, project.id(), domain_id)
        .await
        .map_err(yocto::project_error)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Json(YoctoRoleView {
        role: Some(settings.role.into()),
        domain: edit.domain,
    }))
}

/// Read the current or selected composition revision as original YAML.
#[utoipa::path(
    get, path = CONFIG, operation_id = "getYoctoConfig",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path), ("rev" = Option<i64>, Query, minimum = 1)),
    responses((status = 200, body = YoctoConfigDocument, headers(("ETag" = String))),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not visible or revision not found", body = Problem<'_>, content_type = "application/problem+json"))
)]
async fn get_config(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    query: Result<Query<ConfigQuery>, QueryRejection>,
) -> Result<Response, UiError> {
    let Query(query) = query.map_err(|_| invalid("query"))?;
    Ok(config_response(
        yocto::read_config(&state, &principal, &project, query.rev).await?,
    ))
}

/// Write a new composition revision, preserving the submitted YAML.
#[utoipa::path(
    put, path = CONFIG, operation_id = "putYoctoConfig",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path),
        ("If-Match" = String, Header, description = "The last configuration ETag, or the literal \"0\" (including quotes) for the first revision"),
        ("X-CSRF-Token" = String, Header)
    ),
    request_body = YoctoConfigEdit,
    responses(
        (status = 200, body = YoctoConfigDocument, headers(("ETag" = String))),
        (status = 400, description = "Invalid configuration, role or project reference", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Maintainer permission required or project is locked", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not visible", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "Stale ETag", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 413, description = "Request body too large", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_config(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    mut request: Request,
) -> Result<Response, UiError> {
    let expected = required_if_match(request.headers())?.clone();
    DefaultBodyLimit::max(state.max_body_size.min(MAX_EDIT_BYTES)).apply(&mut request);
    let Json(edit) = Json::<YoctoConfigEdit>::from_request(request, &state)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                invalid("body")
            }
        })?;
    let revision = yocto::write_config(
        &state,
        &principal,
        &project,
        yocto::ConfigEdit {
            body: edit.content.as_bytes(),
            comment: edit.comment.as_deref(),
            if_match: Some(&expected),
        },
    )
    .await?;
    Ok(config_response(revision))
}

/// List revision metadata for the composition without any YAML bodies.
#[utoipa::path(
    get, path = REVISIONS, operation_id = "listYoctoConfigRevisions",
    security((), ("sessionCookie" = [])),
    params(
        ("project" = String, Path),
        ("before" = Option<i64>, Query, minimum = 1, description = "Return revisions strictly older than this revision number"),
        ("limit" = Option<u16>, Query, minimum = 1, maximum = 500, description = "Page size; defaults to 100")
    ),
    responses((status = 200, body = YoctoConfigRevisions),
        (status = 400, description = "Invalid pagination", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "A source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not visible", body = Problem<'_>, content_type = "application/problem+json"))
)]
async fn get_revisions(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    query: Result<Query<yocto::HistoryQuery>, QueryRejection>,
) -> Result<Json<YoctoConfigRevisions>, UiError> {
    let Query(query) = query.map_err(|_| invalid("query"))?;
    Ok(Json(
        yocto::history(&state, &principal, &project, query)
            .await?
            .into(),
    ))
}

fn config_response(revision: YoctoConfigRevision) -> Response {
    let tag = yocto::config_etag(&revision);
    let document = YoctoConfigDocument {
        content: revision.content,
        rev: revision.rev,
        sha256: revision.sha256.to_string(),
    };
    ([(header::ETAG, tag)], Json(document)).into_response()
}

/// Read the explicit check rules for a composition's logical package.
#[utoipa::path(
    get, path = PACKAGE_FLAGS, operation_id = "getYoctoPackageFlags",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path), ("package" = String, Path, description = "Logical package without a flavor")),
    responses(
        (status = 200, body = BuildRules, headers(
            ("ETag" = String),
            ("X-OBSR-Check-Unmatched" = bool, description = "Present when saved rules have no unique current logical package mapping")
        )),
        (status = 400, description = "The project is not a composition", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "The source or a reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project or logical package not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_package_flags(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(ProjectName, PackageName)>, PathRejection>,
) -> Result<Response, UiError> {
    let Path((project, package)) = path.map_err(|_| invalid("project/package"))?;
    Ok(check_response(
        yocto::check::read(&state, &principal, &project, &package).await?,
    ))
}

/// Replace ordered rules of kind `check` only; an empty list restores inheritance.
#[utoipa::path(
    put, path = PACKAGE_FLAGS, operation_id = "putYoctoPackageFlags",
    security(("sessionCookie" = [])),
    params(
        ("project" = String, Path),
        ("package" = String, Path, description = "Logical package without a flavor"),
        ("If-Match" = String, Header, description = "The strong ETag from the last read"),
        ("X-CSRF-Token" = String, Header)
    ),
    request_body = BuildRules,
    responses(
        (status = 200, body = BuildRules, headers(
            ("ETag" = String),
            ("X-OBSR-Check-Unmatched" = bool, description = "Present when saved rules have no unique current logical package mapping")
        )),
        (status = 400, description = "Invalid check rules or logical package mapping", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Access, edit permission, lock or CSRF validation failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project or logical package not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "Check rule changes are disabled", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 412, description = "ETag does not match", body = Problem<'_>, content_type = "application/problem+json", headers(("ETag" = String))),
        (status = 413, description = "Request body too large", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 428, description = "Missing If-Match", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_package_flags(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(ProjectName, PackageName)>, PathRejection>,
    mut request: Request,
) -> Result<Response, UiError> {
    let Path((project, package)) = path.map_err(|_| invalid("project/package"))?;
    let expected = yocto::check::required_if_match(request.headers())?;
    DefaultBodyLimit::max(state.max_body_size).apply(&mut request);
    let Json(edit) = Json::<BuildRules>::from_request(request, &state)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                invalid("body")
            }
        })?;
    let mut flags = Vec::new();
    edit.replace_flags(&mut flags);
    Ok(check_response(
        yocto::check::write(&state, &principal, &project, &package, &expected, flags).await?,
    ))
}

fn check_response(document: yocto::check::Document) -> Response {
    (
        document.headers,
        Json(BuildRules::from_flags(document.flags)),
    )
        .into_response()
}
