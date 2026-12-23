//! Administrator management of exact HTTPS egress origins.

use axum::{
    Extension, Json,
    extract::{Query, State},
    http::StatusCode,
};
use obsr_db::egress;
use obsr_model::egress::EgressOrigin;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{app::AppState, auth::Principal, error::ApiError, ui::UiError};

const ORIGINS: &str = "/ui-api/v1/egress/origins";

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_origins, add_origin, remove_origin))
}

#[derive(Deserialize, IntoParams, ToSchema)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct OriginInput {
    /// Exact, lower-case DNS hostname. Does not permit private IP access.
    host: String,
    /// HTTPS port.
    port: u16,
}

impl OriginInput {
    fn validate(self) -> Result<EgressOrigin, ApiError> {
        EgressOrigin::new(self.host, self.port).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_egress_origin",
                "Invalid HTTPS egress origin",
            )
        })
    }
}

#[derive(Serialize, ToSchema)]
struct AllowedOrigin {
    host: String,
    port: u16,
    created_by: String,
    /// Time first allowlisted, in Unix seconds.
    created_at: i64,
}

/// List the configured exact HTTPS origins.
#[utoipa::path(get, path = ORIGINS, operation_id = "listEgressOrigins",
    security(("sessionCookie" = [])), responses((status = 200, body = Vec<AllowedOrigin>)))]
async fn list_origins(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<AllowedOrigin>>, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let entries = egress::list(&mut conn).await.map_err(ApiError::internal)?;
    Ok(Json(
        entries
            .into_iter()
            .map(|entry| AllowedOrigin {
                host: entry.origin.host().into(),
                port: entry.origin.port(),
                created_by: entry.creator.into(),
                created_at: entry.created_at.unix_timestamp(),
            })
            .collect(),
    ))
}

/// Add an exact HTTPS hostname and port. Private-network exceptions remain deployment-only.
#[utoipa::path(post, path = ORIGINS, operation_id = "addEgressOrigin",
    security(("sessionCookie" = [])), request_body = OriginInput, params(("X-CSRF-Token" = String, Header)),
    responses((status = 201, description = "Origin added"), (status = 204, description = "Origin already exists"),
        (status = 400, description = "Invalid HTTPS origin")))]
async fn add_origin(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Json(input): Json<OriginInput>,
) -> Result<StatusCode, UiError> {
    let subject = state.authz.subject_uncached(&principal).await?;
    subject.require_admin()?;
    let user = subject
        .user_id()
        .ok_or_else(ApiError::authentication_required)?;
    let origin = input.validate()?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let added = egress::add(&mut conn, &origin, user)
        .await
        .map_err(ApiError::internal)?;
    Ok(if added {
        StatusCode::CREATED
    } else {
        StatusCode::NO_CONTENT
    })
}

/// Remove a configured HTTPS origin.
#[utoipa::path(delete, path = ORIGINS, operation_id = "removeEgressOrigin",
    security(("sessionCookie" = [])), params(OriginInput, ("X-CSRF-Token" = String, Header)),
    responses((status = 204, description = "Origin removed"), (status = 400, description = "Invalid HTTPS origin")))]
async fn remove_origin(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Query(input): Query<OriginInput>,
) -> Result<StatusCode, UiError> {
    state
        .authz
        .subject_uncached(&principal)
        .await?
        .require_admin()?;
    let origin = input.validate()?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    egress::remove(&mut conn, &origin)
        .await
        .map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}
