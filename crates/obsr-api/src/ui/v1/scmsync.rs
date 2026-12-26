//! Project and package SCM configuration and redacted synchronization status.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use obsr_db::source::scm::{self, ManagedSource, ScmState};
use obsr_model::{
    scm::CommitSha,
    types::{PackageName, ProjectName},
    yocto::YoctoRole,
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::LockMode,
    error::ApiError,
    mcp::{
        PureRead,
        conditional::{self, Condition},
    },
    source::{meta, scm as policy},
    ui::{UiError, problem::Problem},
};

const SOURCE: &str = "/ui-api/v1/projects/{project}/scmsync";
const SYNC: &str = "/ui-api/v1/projects/{project}/scmsync/sync";
const PACKAGE_SOURCE: &str = "/ui-api/v1/projects/{project}/packages/{package}/scmsync";
const PACKAGE_SYNC: &str = "/ui-api/v1/projects/{project}/packages/{package}/scmsync/sync";

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_scmsync, put_scmsync))
        .routes(routes!(sync))
        .routes(routes!(get_package_scmsync, put_package_scmsync))
        .routes(routes!(sync_package))
}

#[derive(Serialize, ToSchema)]
struct ScmsyncStatus {
    /// Directly configured source, or null if no source is configured at this scope.
    #[schema(required)]
    source: Option<ScmsyncSource>,
    can_edit: bool,
    can_sync: bool,
}

impl ScmsyncStatus {
    fn response(self, revision: bool) -> Result<Response, UiError> {
        if !revision {
            return Ok(Json(self).into_response());
        }
        let tag = self
            .source
            .as_ref()
            .map(|source| conditional::etag(&source.url))
            .transpose()?;
        Ok(conditional::with_tag(
            Json(self).into_response(),
            tag.as_deref().unwrap_or(conditional::ABSENT),
        )?)
    }
}

#[derive(Serialize, ToSchema)]
struct ScmsyncSource {
    /// The configured Git address in its original form.
    url: String,
    state: ScmsyncState,
    #[schema(value_type = Option<String>, required, pattern = "^([0-9a-f]{40}|[0-9a-f]{64})$")]
    current_commit: Option<CommitSha>,
    #[schema(required, format = DateTime)]
    checked_at: Option<String>,
    #[schema(required, format = DateTime)]
    synced_at: Option<String>,
    #[schema(required)]
    last_error: Option<ScmsyncDiagnostic>,
    /// The source is pinned to a commit and needs a manual sync after unlocking.
    sync_required_after_unlock: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum ScmsyncState {
    Pending,
    Running,
    Idle,
    Failed,
}

#[derive(Serialize, ToSchema)]
struct ScmsyncDiagnostic {
    code: String,
    detail: String,
}

impl TryFrom<ManagedSource> for ScmsyncSource {
    type Error = ApiError;

    fn try_from(source: ManagedSource) -> Result<Self, Self::Error> {
        fn timestamp(value: Option<OffsetDateTime>) -> Result<Option<String>, ApiError> {
            value
                .map(|date| date.format(&Rfc3339))
                .transpose()
                .map_err(ApiError::internal)
        }
        let fixed = source
            .url
            .git_ref()
            .is_some_and(|git_ref| git_ref.as_str().parse::<CommitSha>().is_ok());
        let sync_required_after_unlock = fixed
            && source.last_error.as_ref().is_some_and(|error| {
                matches!(error.code.as_str(), "project_locked" | "package_locked")
            });
        Ok(Self {
            url: source.url.as_str().to_owned(),
            state: match source.state {
                ScmState::Pending => ScmsyncState::Pending,
                ScmState::Running => ScmsyncState::Running,
                ScmState::Idle => ScmsyncState::Idle,
                ScmState::Failed => ScmsyncState::Failed,
            },
            current_commit: source.current_commit,
            checked_at: timestamp(source.checked_at)?,
            synced_at: timestamp(source.synced_at)?,
            last_error: source.last_error.map(|diagnostic| ScmsyncDiagnostic {
                code: diagnostic.code,
                detail: diagnostic.detail,
            }),
            sync_required_after_unlock,
        })
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct ScmsyncUpdate {
    /// A Git URL with optional SCM options and ref, or null to stop syncing.
    /// Removing the source preserves the last snapshot. Layer and BitBake source edits remain disabled.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    url: Option<String>,
}

async fn status(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: Option<&PackageName>,
) -> Result<ScmsyncStatus, UiError> {
    let subject = state.authz.subject_uncached(principal).await?;
    let (project_id, package_id, writable) = if let Some(package) = package {
        let scope = state.authz.package(&subject, project, package).await?;
        (
            scope.project().id(),
            Some(scope.id()),
            policy::authorize_package(&scope).is_ok(),
        )
    } else {
        let scope = state.authz.project(&subject, project).await?;
        (scope.id(), None, scope.modify(LockMode::Enforce).is_ok())
    };
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let source = scm::find_source(&mut conn, project_id, package_id)
        .await
        .map_err(ApiError::internal)?
        .map(ScmsyncSource::try_from)
        .transpose()?;
    let can_edit = if !writable {
        false
    } else {
        let role = policy::project_role(&mut conn, project_id).await?;
        if package_id.is_some() {
            matches!(
                meta::package_scmsync(&mut conn, project_id, role).await?,
                meta::PackageScmsync::Writable
            )
        } else {
            role != Some(YoctoRole::Composition)
        }
    };
    Ok(ScmsyncStatus {
        can_edit,
        can_sync: can_edit && source.is_some(),
        source,
    })
}

/// Read the configured source and its last synchronization result.
#[utoipa::path(
    get, path = SOURCE, operation_id = "getProjectScmsync",
    params(("project" = String, Path)),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = ScmsyncStatus),
        (status = 404, description = "Project not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_scmsync(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    pure: Option<Extension<PureRead>>,
) -> Result<Response, UiError> {
    status(&state, &principal, &project, None)
        .await?
        .response(pure.is_some())
}

/// Set or remove the project source. A changed URL automatically queues synchronization.
#[utoipa::path(
    put, path = SOURCE, operation_id = "putProjectScmsync",
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    security(("sessionCookie" = [])),
    request_body = ScmsyncUpdate,
    responses(
        (status = 200, body = ScmsyncStatus),
        (status = 400, description = "Invalid URL or a Composition project", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Project modification is not permitted", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_scmsync(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    condition: Condition,
    Json(update): Json<ScmsyncUpdate>,
) -> Result<Response, UiError> {
    meta::write_project_scmsync(
        &state,
        &principal,
        &project,
        update.url.as_deref(),
        &condition,
    )
    .await?;
    status(&state, &principal, &project, None)
        .await?
        .response(condition.expected().is_some())
}

/// Request an asynchronous check of the configured project source.
#[utoipa::path(
    post, path = SYNC, operation_id = "syncProjectScmsync",
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    security(("sessionCookie" = [])),
    responses(
        (status = 202, description = "Synchronization requested"),
        (status = 400, description = "No synchronizable project source", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Project modification is not permitted", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn sync(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<StatusCode, UiError> {
    policy::sync_project(&state, &principal, &project).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Read the package's directly configured source and its last synchronization result.
#[utoipa::path(
    get, path = PACKAGE_SOURCE, operation_id = "getPackageScmsync",
    params(("project" = String, Path), ("package" = String, Path)),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = ScmsyncStatus),
        (status = 404, description = "Project or package not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_package_scmsync(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    pure: Option<Extension<PureRead>>,
) -> Result<Response, UiError> {
    status(&state, &principal, &project, Some(&package))
        .await?
        .response(pure.is_some())
}

/// Set or remove the package source. A changed URL automatically queues synchronization.
#[utoipa::path(
    put, path = PACKAGE_SOURCE, operation_id = "putPackageScmsync",
    params(("project" = String, Path), ("package" = String, Path), ("X-CSRF-Token" = String, Header)),
    security(("sessionCookie" = [])),
    request_body = ScmsyncUpdate,
    responses(
        (status = 200, body = ScmsyncStatus),
        (status = 400, description = "Invalid URL or a Composition project", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Package modification is not permitted or sources are managed by the project", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project or package not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_package_scmsync(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
    condition: Condition,
    Json(update): Json<ScmsyncUpdate>,
) -> Result<Response, UiError> {
    meta::write_package_scmsync(
        &state,
        &principal,
        &project,
        &package,
        update.url.as_deref(),
        &condition,
    )
    .await?;
    status(&state, &principal, &project, Some(&package))
        .await?
        .response(condition.expected().is_some())
}

/// Request an asynchronous check of the directly configured package source.
#[utoipa::path(
    post, path = PACKAGE_SYNC, operation_id = "syncPackageScmsync",
    params(("project" = String, Path), ("package" = String, Path), ("X-CSRF-Token" = String, Header)),
    security(("sessionCookie" = [])),
    responses(
        (status = 202, description = "Synchronization requested"),
        (status = 400, description = "No synchronizable package source", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Package modification is not permitted", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project or package not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn sync_package(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((project, package)): Path<(ProjectName, PackageName)>,
) -> Result<StatusCode, UiError> {
    policy::sync_package(&state, &principal, &project, &package).await?;
    Ok(StatusCode::ACCEPTED)
}
