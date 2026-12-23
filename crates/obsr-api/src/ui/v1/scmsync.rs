//! Project SCM configuration and redacted synchronization status.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use obsr_db::source::scm::{self, ManagedSource, ScmState};
use obsr_model::{scm::CommitSha, types::ProjectName, yocto::YoctoRole};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::LockMode,
    error::ApiError,
    source::{meta, scm as policy},
    ui::{UiError, problem::Problem},
};

const SOURCE: &str = "/ui-api/v1/projects/{project}/scmsync";
const SYNC: &str = "/ui-api/v1/projects/{project}/scmsync/sync";

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_scmsync, put_scmsync))
        .routes(routes!(sync))
}

#[derive(Serialize, ToSchema)]
struct ScmsyncStatus {
    /// Project-wide source, or null if not configured.
    #[schema(required)]
    source: Option<ScmsyncSource>,
    can_edit: bool,
    can_sync: bool,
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
            && source
                .last_error
                .as_ref()
                .is_some_and(|error| error.code == "project_locked");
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
    /// A Git URL with an optional ref and subdir, or null to stop syncing.
    /// Removing the source preserves the last snapshot and does not enable source edits.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required)]
    url: Option<String>,
}

async fn status(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
) -> Result<ScmsyncStatus, UiError> {
    let subject = state.authz.subject_uncached(principal).await?;
    let scope = state.authz.project(&subject, project).await?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let source = scm::find_source(&mut conn, scope.id(), None)
        .await
        .map_err(ApiError::internal)?
        .map(ScmsyncSource::try_from)
        .transpose()?;
    let role = policy::project_role(&mut conn, scope.id()).await?;
    let writable = scope.modify(LockMode::Enforce).is_ok();
    Ok(ScmsyncStatus {
        can_edit: writable && matches!(role, Some(YoctoRole::Layer | YoctoRole::Bitbake)),
        can_sync: writable && source.is_some() && role != Some(YoctoRole::Composition),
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
) -> Result<Json<ScmsyncStatus>, UiError> {
    Ok(Json(status(&state, &principal, &project).await?))
}

/// Set or remove the project source. A changed URL automatically queues synchronization.
#[utoipa::path(
    put, path = SOURCE, operation_id = "putProjectScmsync",
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    security(("sessionCookie" = [])),
    request_body = ScmsyncUpdate,
    responses(
        (status = 200, body = ScmsyncStatus),
        (status = 400, description = "Invalid URL or a role other than Layer or BitBake", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Project modification is not permitted", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not found", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn put_scmsync(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    Json(update): Json<ScmsyncUpdate>,
) -> Result<Json<ScmsyncStatus>, UiError> {
    meta::write_project_scmsync(&state, &principal, &project, update.url.as_deref()).await?;
    Ok(Json(status(&state, &principal, &project).await?))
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
