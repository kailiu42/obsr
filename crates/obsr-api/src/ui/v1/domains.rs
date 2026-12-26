//! Administrator management of Yocto trust domains.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use obsr_db::{
    advisory,
    yocto::domains::{self, DomainError, DomainSummary, YoctoDomain},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgTransaction};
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
    ui::UiError,
};

const COLLECTION: &str = "/ui-api/v1/yocto/domains";
const ITEM: &str = "/ui-api/v1/yocto/domains/{name}";

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_domains, create_domain))
        .routes(routes!(update_domain, delete_domain))
}

#[derive(Serialize, ToSchema)]
struct TrustDomain {
    name: String,
    #[schema(required)]
    parent: Option<String>,
    #[schema(required)]
    quota_bytes: Option<i64>,
    active_project_count: i64,
    archived_project_count: i64,
}

impl From<DomainSummary> for TrustDomain {
    fn from(row: DomainSummary) -> Self {
        Self {
            name: row.domain.name,
            parent: row.parent_name,
            quota_bytes: row.domain.quota_bytes,
            active_project_count: row.active_project_count,
            archived_project_count: row.archived_project_count,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct NewDomain {
    name: String,
    parent: Option<String>,
    quota_bytes: Option<i64>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct DomainSettings {
    /// Immediate parent, or null/omitted to clear the parent.
    parent: Option<String>,
    /// Storage quota in bytes, or null/omitted to clear the quota.
    quota_bytes: Option<i64>,
}

/// List trust domains and the number of projects directly assigned to each domain.
#[utoipa::path(get, path = COLLECTION, operation_id = "listYoctoDomains",
    security(("sessionCookie" = [])), responses((status = 200, body = Vec<TrustDomain>)))]
async fn list_domains(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    pure: Option<Extension<PureRead>>,
) -> Result<Response, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let domains = domains::list(&mut conn).await.map_err(domain_error)?;
    if pure.is_some() {
        #[derive(Serialize)]
        struct VersionedDomain {
            #[serde(flatten)]
            domain: TrustDomain,
            version: String,
        }
        let entries = domains
            .into_iter()
            .map(|row| {
                Ok(VersionedDomain {
                    version: conditional::etag(&domain_state(&row.domain))?,
                    domain: row.into(),
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        Ok(Json(entries).into_response())
    } else {
        let entries: Vec<_> = domains.into_iter().map(TrustDomain::from).collect();
        Ok(Json(entries).into_response())
    }
}

/// Register a trust domain, optionally with a parent and an explicit quota.
#[utoipa::path(post, path = COLLECTION, operation_id = "createYoctoDomain",
    security(("sessionCookie" = [])), request_body = NewDomain, params(("X-CSRF-Token" = String, Header)),
    responses((status = 201, description = "Domain created"), (status = 409, description = "Name already exists or ancestry cycle")))]
async fn create_domain(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Json(input): Json<NewDomain>,
) -> Result<StatusCode, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    validate_name(&input.name)?;
    let mut tx = registry_transaction(&state).await?;
    if input.parent.as_deref() == Some(input.name.as_str()) {
        return Err(domain_error(DomainError::Cycle).into());
    }
    let parent = parent_id(&mut tx, input.parent.as_deref()).await?;
    let new = domains::create_domain(&mut tx, &input.name, input.quota_bytes)
        .await
        .map_err(domain_error)?;
    if parent.is_some() {
        domains::set_parent(&mut tx, new.id, parent)
            .await
            .map_err(domain_error)?;
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(StatusCode::CREATED)
}

/// Replace the domain's immediate parent and quota together.
#[utoipa::path(put, path = ITEM, operation_id = "updateYoctoDomain",
    security(("sessionCookie" = [])), params(("name" = String, Path), ("X-CSRF-Token" = String, Header)),
    request_body = DomainSettings, responses((status = 204, description = "Domain updated"),
        (status = 400, description = "Invalid quota"), (status = 409, description = "Ancestry cycle")))]
async fn update_domain(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
    condition: Condition,
    Json(input): Json<DomainSettings>,
) -> Result<StatusCode, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let mut tx = registry_transaction(&state).await?;
    let domain = edit_target(&mut tx, &name, &condition).await?;
    let parent = parent_id(&mut tx, input.parent.as_deref()).await?;
    domains::set_parent(&mut tx, domain.id, parent)
        .await
        .map_err(domain_error)?;
    domains::set_quota(&mut tx, domain.id, input.quota_bytes)
        .await
        .map_err(domain_error)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a domain which is not referenced by a child or active or archived project.
#[utoipa::path(delete, path = ITEM, operation_id = "deleteYoctoDomain",
    security(("sessionCookie" = [])), params(("name" = String, Path), ("X-CSRF-Token" = String, Header)),
    responses((status = 204, description = "Domain deleted"), (status = 409, description = "Domain in use")))]
async fn delete_domain(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(name): Path<String>,
    condition: Condition,
) -> Result<StatusCode, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let mut tx = registry_transaction(&state).await?;
    let domain = edit_target(&mut tx, &name, &condition).await?;
    domains::delete(&mut tx, domain.id)
        .await
        .map_err(domain_error)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn registry_transaction(state: &AppState) -> Result<PgTransaction<'static>, ApiError> {
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    advisory::xact_lock(&mut tx, "yocto-domain", "registry")
        .await
        .map_err(ApiError::internal)?;
    Ok(tx)
}

fn domain_state(domain: &YoctoDomain) -> (&str, Option<i64>, Option<i64>) {
    // Project counts are informational, not part of the settings being edited.
    (&domain.name, domain.parent_id, domain.quota_bytes)
}

async fn edit_target(
    conn: &mut PgConnection,
    name: &str,
    condition: &Condition,
) -> Result<YoctoDomain, ApiError> {
    validate_name(name)?;
    let domain = domains::domain_by_name(conn, name)
        .await
        .map_err(domain_error)?;
    condition.check_value(domain.as_ref().map(domain_state).as_ref())?;
    domain.ok_or_else(ApiError::missing)
}

async fn parent_id(conn: &mut PgConnection, name: Option<&str>) -> Result<Option<i64>, ApiError> {
    match name {
        Some(name) => Ok(Some(by_name(conn, name).await?.id)),
        None => Ok(None),
    }
}

pub(super) async fn by_name(conn: &mut PgConnection, name: &str) -> Result<YoctoDomain, ApiError> {
    validate_name(name)?;
    domains::domain_by_name(conn, name)
        .await
        .map_err(domain_error)?
        .ok_or_else(ApiError::missing)
}

fn validate_name(name: &str) -> Result<(), ApiError> {
    const MAX_DOMAIN_NAME_BYTES: usize = 128;
    if name.is_empty()
        || name.len() > MAX_DOMAIN_NAME_BYTES
        || name.trim() != name
        || matches!(name, "." | "..")
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_domain_name",
            "Invalid trust domain name",
        ));
    }
    Ok(())
}

pub(super) fn domain_error(error: DomainError) -> ApiError {
    match error {
        DomainError::NotFound => ApiError::missing(),
        DomainError::NameExists => ApiError::new(
            StatusCode::CONFLICT,
            "domain_exists",
            "Trust domain already exists",
        ),
        DomainError::InUse => ApiError::new(
            StatusCode::CONFLICT,
            "domain_in_use",
            "Trust domain is still referenced, possibly by an archived project",
        ),
        DomainError::Cycle => ApiError::new(
            StatusCode::CONFLICT,
            "domain_cycle",
            "Trust domain ancestry cannot contain a cycle",
        ),
        DomainError::InvalidQuota => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_domain_quota",
            "Trust domain quota must be positive",
        ),
        error => ApiError::internal(error),
    }
}
