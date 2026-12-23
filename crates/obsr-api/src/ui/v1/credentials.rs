//! Administrator management of SCM credential metadata and grants, not secrets.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use obsr_db::source::scm::credentials::{
    CredentialError, GrantTarget, PgScmCredentials, ScmCredential,
};
use obsr_model::{
    scm::{CredentialName, CredentialScope},
    types::ProjectName,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{app::AppState, auth::Principal, error::ApiError, ui::UiError};

const COLLECTION: &str = "/ui-api/v1/scm/credentials";
const ITEM: &str = "/ui-api/v1/scm/credentials/{name}";
const PROJECT_GRANT: &str = "/ui-api/v1/scm/credentials/{name}/grants/projects/{project}";
const DOMAIN_GRANT: &str = "/ui-api/v1/scm/credentials/{name}/grants/domains/{domain}";

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_credentials, register_credential))
        .routes(routes!(delete_credential))
        .routes(routes!(grant_project, revoke_project))
        .routes(routes!(grant_domain, revoke_domain))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Registration {
    name: String,
    host: String,
    port: u16,
    path_prefix: String,
}

#[derive(Serialize, ToSchema)]
struct Credential {
    name: String,
    host: String,
    port: u16,
    path_prefix: String,
    project_grants: Vec<String>,
    domain_grants: Vec<String>,
}

/// List credential scopes and grants. Credential values are managed outside the API.
#[utoipa::path(get, path = COLLECTION, operation_id = "listScmCredentials",
    security(("sessionCookie" = [])), responses((status = 200, body = Vec<Credential>)))]
async fn list_credentials(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<Credential>>, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let entries = PgScmCredentials
        .list(&mut conn)
        .await
        .map_err(credential_error)?;
    Ok(Json(
        entries
            .into_iter()
            .map(|entry| Credential {
                name: entry.credential.name.as_str().into(),
                host: entry.credential.scope.host().into(),
                port: entry.credential.scope.port(),
                path_prefix: entry.credential.scope.path_prefix().into(),
                project_grants: entry.project_grants,
                domain_grants: entry.domain_grants,
            })
            .collect(),
    ))
}

/// Register a credential scope. The deployment must configure a credential with the same name
/// and allow the host and path before a grant can take effect.
#[utoipa::path(post, path = COLLECTION, operation_id = "registerScmCredential",
    security(("sessionCookie" = [])), request_body = Registration, params(("X-CSRF-Token" = String, Header)),
    responses((status = 201, description = "Credential scope registered"),
        (status = 400, description = "Invalid credential name or scope"), (status = 409, description = "Name already exists")))]
async fn register_credential(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Json(input): Json<Registration>,
) -> Result<StatusCode, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let name = credential_name(&input.name)?;
    let scope =
        CredentialScope::new(&input.host, input.port, &input.path_prefix).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_credential_scope",
                "Invalid SCM credential scope",
            )
        })?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    PgScmCredentials
        .register_credential(&mut conn, &name, &scope)
        .await
        .map_err(credential_error)?;
    Ok(StatusCode::CREATED)
}

/// Remove credential metadata and its grants from future syncs. Running syncs continue.
#[utoipa::path(delete, path = ITEM, operation_id = "deleteScmCredential",
    security(("sessionCookie" = [])), params(("name" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses((status = 204, description = "Credential metadata deleted")))]
async fn delete_credential(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
) -> Result<StatusCode, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let credential = find(&mut conn, &name).await?;
    if !PgScmCredentials
        .delete_credential(&mut conn, credential.id)
        .await
        .map_err(credential_error)?
    {
        return Err(ApiError::missing().into());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Allow subsequent Git syncs for a project to use the named credential.
#[utoipa::path(put, path = PROJECT_GRANT, operation_id = "grantProjectScmCredential",
    security(("sessionCookie" = [])), params(("name" = String, Path), ("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses((status = 204, description = "Credential granted to project")))]
async fn grant_project(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((name, project)): Path<(String, ProjectName)>,
) -> Result<StatusCode, UiError> {
    edit_project(&state, &principal, &name, &project, GrantEdit::Grant).await
}

/// Revoke a credential for subsequent project syncs without interrupting a running sync.
#[utoipa::path(delete, path = PROJECT_GRANT, operation_id = "revokeProjectScmCredential",
    security(("sessionCookie" = [])), params(("name" = String, Path), ("project" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses((status = 204, description = "Project grant revoked")))]
async fn revoke_project(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((name, project)): Path<(String, ProjectName)>,
) -> Result<StatusCode, UiError> {
    edit_project(&state, &principal, &name, &project, GrantEdit::Revoke).await
}

/// Grant use to Fetch jobs of the exact trust domain, not its descendants.
#[utoipa::path(put, path = DOMAIN_GRANT, operation_id = "grantDomainScmCredential",
    security(("sessionCookie" = [])), params(("name" = String, Path), ("domain" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses((status = 204, description = "Credential granted to domain")))]
async fn grant_domain(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((name, domain)): Path<(String, String)>,
) -> Result<StatusCode, UiError> {
    edit_domain(&state, &principal, &name, &domain, GrantEdit::Grant).await
}

/// Revoke the exact domain's grant for subsequent jobs without interrupting running jobs.
#[utoipa::path(delete, path = DOMAIN_GRANT, operation_id = "revokeDomainScmCredential",
    security(("sessionCookie" = [])), params(("name" = String, Path), ("domain" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses((status = 204, description = "Domain grant revoked")))]
async fn revoke_domain(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path((name, domain)): Path<(String, String)>,
) -> Result<StatusCode, UiError> {
    edit_domain(&state, &principal, &name, &domain, GrantEdit::Revoke).await
}

enum GrantEdit {
    Grant,
    Revoke,
}

impl GrantEdit {
    async fn apply(
        self,
        conn: &mut PgConnection,
        name: &str,
        target: GrantTarget,
    ) -> Result<StatusCode, UiError> {
        let credential = find(conn, name).await?;
        match self {
            Self::Grant => {
                PgScmCredentials
                    .grant_credential(conn, credential.id, target)
                    .await
            }
            Self::Revoke => {
                PgScmCredentials
                    .revoke_credential(conn, credential.id, target)
                    .await
            }
        }
        .map_err(credential_error)?;
        Ok(StatusCode::NO_CONTENT)
    }
}

async fn edit_project(
    state: &AppState,
    principal: &Principal,
    name: &str,
    project: &ProjectName,
    edit: GrantEdit,
) -> Result<StatusCode, UiError> {
    let subject = state.authz.subject_uncached(principal).await?;
    subject.require_admin()?;
    let id = state.authz.project(&subject, project).await?.id();
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    edit.apply(&mut conn, name, GrantTarget::Project(id)).await
}

async fn edit_domain(
    state: &AppState,
    principal: &Principal,
    name: &str,
    domain: &str,
    edit: GrantEdit,
) -> Result<StatusCode, UiError> {
    state
        .authz
        .subject_uncached(principal)
        .await?
        .require_admin()?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let domain = super::domains::by_name(&mut conn, domain).await?;
    edit.apply(&mut conn, name, GrantTarget::Domain(domain.id))
        .await
}

async fn find(conn: &mut PgConnection, name: &str) -> Result<ScmCredential, ApiError> {
    PgScmCredentials
        .by_name(conn, &credential_name(name)?)
        .await
        .map_err(credential_error)?
        .ok_or_else(ApiError::missing)
}

fn credential_name(name: &str) -> Result<CredentialName, ApiError> {
    name.parse().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_credential_name",
            "Invalid SCM credential name",
        )
    })
}

fn credential_error(error: CredentialError) -> ApiError {
    match error {
        CredentialError::NameExists => ApiError::new(
            StatusCode::CONFLICT,
            "credential_exists",
            "SCM credential name already exists",
        ),
        CredentialError::Database(error)
            if error
                .as_database_error()
                .is_some_and(|db| db.is_foreign_key_violation()) =>
        {
            ApiError::missing()
        }
        error => ApiError::internal(error),
    }
}
