//! Browser views and administration of project signing keys.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use obsr_backend::{KeyOwner, ProjectKey};
use obsr_model::types::ProjectName;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::LockMode,
    routes::keys::{self, KeyCommand},
    ui::{UiError, problem::Problem},
};

const PROJECT_KEY: &str = "/ui-api/v1/projects/{project}/key";

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(
        get_project_key,
        change_project_key,
        delete_project_key
    ))
}

#[derive(Debug, Serialize, ToSchema)]
struct ProjectKeyResponse {
    /// The effective signing key, including inherited keys. Null if none is available.
    #[schema(required)]
    key: Option<PublicProjectKey>,
    permissions: KeyPermissions,
}

#[derive(Debug, Serialize, ToSchema)]
struct PublicProjectKey {
    fingerprint: String,
    algorithm: String,
    /// Expiration in Unix seconds, or null if the key does not expire.
    #[schema(required)]
    expires_at: Option<u64>,
    /// ASCII-armored OpenPGP public key.
    armored: String,
    source: KeySource,
    /// The project that owns the key, or null for a global fallback.
    #[schema(required)]
    source_project: Option<String>,
}

impl PublicProjectKey {
    fn from_key(key: ProjectKey, project: &ProjectName) -> Self {
        let ProjectKey {
            owner,
            armored,
            mut info,
        } = key;
        let (source, source_project) = match owner {
            KeyOwner::Project(owner) if &owner == project => {
                (KeySource::Project, Some(owner.into()))
            }
            KeyOwner::Project(owner) => (KeySource::Ancestor, Some(owner.into())),
            KeyOwner::Global => (KeySource::Global, None),
        };
        info.fingerprint.make_ascii_lowercase();
        info.algo.make_ascii_lowercase();
        Self {
            fingerprint: info.fingerprint,
            algorithm: info.algo,
            expires_at: info.expires,
            armored,
            source,
            source_project,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum KeySource {
    Project,
    Ancestor,
    Global,
}

#[derive(Debug, Serialize, ToSchema)]
struct KeyPermissions {
    /// Generate or replace the project's own key.
    create: bool,
    /// Extend the project's own key, if present.
    extend: bool,
    /// Retire the project's own key, if permitted by instance policy.
    delete: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ProjectKeyEdit {
    Create {},
    Extend {
        /// Days to extend the key. Omit or supply zero for the signer's default.
        #[schema(maximum = 99999)]
        days: Option<u32>,
    },
}

/// Show the effective public signing key and available key operations.
#[utoipa::path(
    get, path = PROJECT_KEY, operation_id = "getProjectKey",
    security((), ("sessionCookie" = [])),
    params(("project" = String, Path)),
    responses(
        (status = 200, body = ProjectKeyResponse),
        (status = 404, description = "Project not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Key lookup unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn get_project_key(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<Json<ProjectKeyResponse>, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let scope = state.authz.project(&subject, &project).await?;
    let keys = keys::service(&state)?;
    let key = keys::effective_key(keys, &project).await?;
    let own_key = key
        .as_ref()
        .is_some_and(|key| key.owner.project() == Some(&project));
    let administrable = keys.administrable();
    let create = administrable && scope.modify(LockMode::Enforce).is_ok();
    let delete = administrable
        && own_key
        && scope.delete_signing_key().is_ok()
        && keys::retirement_allowed(&state, keys, &project).await?;
    Ok(Json(ProjectKeyResponse {
        key: key.map(|key| PublicProjectKey::from_key(key, &project)),
        permissions: KeyPermissions {
            create,
            extend: create && own_key,
            delete,
        },
    }))
}

/// Generate or extend the project's own signing key.
#[utoipa::path(
    post, path = PROJECT_KEY, operation_id = "changeProjectKey",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    request_body = ProjectKeyEdit,
    responses(
        (status = 204, description = "Project key updated"),
        (status = 400, description = "Invalid action or duration, or no own key to extend", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Project locked or authorization failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "Key update conflict", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Signing service unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn change_project_key(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
    Json(edit): Json<ProjectKeyEdit>,
) -> Result<StatusCode, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let scope = state.authz.project(&subject, &project).await?;
    let authorized = scope.modify(LockMode::Enforce)?;
    let command = match edit {
        ProjectKeyEdit::Create {} => KeyCommand::Create,
        ProjectKeyEdit::Extend { days } => KeyCommand::Extend(days),
    };
    command.apply(keys::service(&state)?, &authorized).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Retire only the project's own signing key; inherited keys are unaffected.
#[utoipa::path(
    delete, path = PROJECT_KEY, operation_id = "deleteProjectKey",
    security(("sessionCookie" = [])),
    params(("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses(
        (status = 204, description = "Project key retired or already absent"),
        (status = 400, description = "Instance policy requires a project or ancestor key", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "Deletion or CSRF authorization failed", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 409, description = "Key retirement conflict", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Signing service unavailable", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn delete_project_key(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(project): Path<ProjectName>,
) -> Result<StatusCode, UiError> {
    let subject = state.authz.subject(&principal).await?;
    let scope = state.authz.project(&subject, &project).await?;
    let authorized = scope.delete_signing_key()?;
    keys::retire_key(&state, &authorized.target().name).await?;
    Ok(StatusCode::NO_CONTENT)
}
