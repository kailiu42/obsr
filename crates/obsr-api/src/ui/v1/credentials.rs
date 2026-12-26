//! Administrator management of SCM credential metadata and grants, not secrets.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use obsr_db::{
    advisory,
    source::scm::credentials::{
        CredentialError, GrantTarget, PgScmCredentials, ScmCredential, ScmCredentialSummary,
    },
};
use obsr_model::{
    scm::{CredentialName, CredentialScope},
    types::ProjectName,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgTransaction};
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
    let mut tx = write_lock(&state, &name).await?;
    PgScmCredentials
        .register_credential(&mut tx, &name, &scope)
        .await
        .map_err(credential_error)?;
    tx.commit().await.map_err(ApiError::internal)?;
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
    let mut deletion = CredentialDeletion::begin(&state, &principal, &name).await?;
    let credential = find(&mut deletion.tx, &deletion.name).await?;
    deletion.delete(credential.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Holds the same per-credential lock for preview, confirmation revalidation, and deletion.
pub(crate) struct CredentialDeletion<'a> {
    tx: PgTransaction<'a>,
    name: CredentialName,
}

impl<'a> CredentialDeletion<'a> {
    pub(crate) async fn begin(
        state: &'a AppState,
        principal: &Principal,
        name: &str,
    ) -> Result<Self, ApiError> {
        state
            .authz
            .subject_uncached(principal)
            .await?
            .require_admin()?;
        let name = credential_name(name)?;
        let tx = write_lock(state, &name).await?;
        Ok(Self { tx, name })
    }

    pub(crate) async fn preview(&mut self) -> Result<Option<ScmCredentialSummary>, ApiError> {
        Ok(PgScmCredentials
            .list(&mut self.tx)
            .await
            .map_err(credential_error)?
            .into_iter()
            .find(|entry| entry.credential.name == self.name))
    }

    pub(crate) async fn delete(mut self, id: i64) -> Result<(), ApiError> {
        if !PgScmCredentials
            .delete_credential(&mut self.tx, id)
            .await
            .map_err(credential_error)?
        {
            return Err(ApiError::missing());
        }
        self.tx.commit().await.map_err(ApiError::internal)
    }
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
        name: &CredentialName,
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
    let name = credential_name(name)?;
    let mut tx = write_lock(state, &name).await?;
    let result = edit.apply(&mut tx, &name, GrantTarget::Project(id)).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(result)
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
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let domain = super::domains::by_name(&mut tx, domain).await?;
    let name = credential_name(name)?;
    lock_name(&mut tx, &name).await?;
    let result = edit
        .apply(&mut tx, &name, GrantTarget::Domain(domain.id))
        .await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(result)
}

async fn write_lock<'a>(
    state: &'a AppState,
    name: &CredentialName,
) -> Result<PgTransaction<'a>, ApiError> {
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    lock_name(&mut tx, name).await?;
    Ok(tx)
}

async fn lock_name(tx: &mut PgTransaction<'_>, name: &CredentialName) -> Result<(), ApiError> {
    advisory::xact_lock(tx, "scm-credential", name.as_str())
        .await
        .map_err(ApiError::internal)
}

async fn find(conn: &mut PgConnection, name: &CredentialName) -> Result<ScmCredential, ApiError> {
    PgScmCredentials
        .by_name(conn, name)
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
