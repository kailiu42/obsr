//! Trusted-client endpoints; never mount these on the internal MCP router.

use axum::{
    Extension, Json, Router,
    body::to_bytes,
    extract::{Path, Request, State, rejection::PathRejection},
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use obsr_db::{
    auth::trigger_tokens::{PgTriggerTokens, TokenState, TriggerTokenRepository},
    mcp::handoffs::{self, Authorization, AuthorizeOutcome, HandoffPurpose, HandoffView},
};
use obsr_model::types::{Login, TriggerOperation};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;

use crate::{
    app::AppState,
    authz::Subject,
    error::ApiError,
    routes::tokens::{self, CreateQuery},
    trigger,
};

const BODY_MAX: usize = 1024;

#[derive(Deserialize, Serialize)]
pub(crate) struct TokenCreateSummary {
    pub(crate) login: Login,
    pub(crate) operation: TriggerOperation,
    pub(crate) parameters: CreateQuery,
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/obsr/v1/handoffs/{id}", get(view))
        .route("/obsr/v1/handoffs/{id}/token", post(take_token))
        .route("/obsr/v1/handoffs/{id}/credential", post(submit_credential))
        .layer(RequestBodyLimitLayer::new(BODY_MAX))
}

pub(crate) fn purpose_name(purpose: HandoffPurpose) -> &'static str {
    match purpose {
        HandoffPurpose::TokenCreate => "token_create",
        HandoffPurpose::Trigger => "trigger",
    }
}

pub(crate) fn timestamp(at: OffsetDateTime) -> Result<String, ApiError> {
    at.format(&Rfc3339).map_err(ApiError::internal)
}

async fn pending(
    conn: &mut PgConnection,
    id: Uuid,
    subject: i64,
    purpose: Option<HandoffPurpose>,
) -> Result<HandoffView, ApiError> {
    handoffs::client_view(conn, id, subject)
        .await
        .map_err(ApiError::internal)?
        .filter(|view| purpose.is_none_or(|purpose| purpose == view.purpose))
        .ok_or_else(ApiError::missing)
}

async fn view(
    State(state): State<AppState>,
    Extension(actor): Extension<Subject>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let id = handoff_id(path)?;
    let subject = actor
        .user_id()
        .ok_or_else(ApiError::authentication_required)?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let view = pending(&mut conn, id, subject, None).await?;
    let explanation = match view.purpose {
        HandoffPurpose::TokenCreate => "Create and retrieve a new operation token once.",
        HandoffPurpose::Trigger => {
            "Prove possession of the bound operation token. The operation runs only when the caller resumes the write."
        }
    };
    Ok(no_store(Json(json!({
        "id": id.to_string(),
        "purpose": purpose_name(view.purpose),
        "expires_at": timestamp(view.expires_at)?,
        "summary": view.summary,
        "explanation": explanation,
    }))))
}

async fn take_token(
    State(state): State<AppState>,
    Extension(actor): Extension<Subject>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let id = handoff_id(path)?;
    let subject = actor
        .user_id()
        .ok_or_else(ApiError::authentication_required)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    let view = pending(&mut tx, id, subject, Some(HandoffPurpose::TokenCreate)).await?;
    let summary: TokenCreateSummary =
        serde_json::from_value(view.summary).map_err(ApiError::internal)?;
    let actor = Subject::for_owner(&mut tx, subject).await?;
    let (secret, token_id) = tokens::create_in(
        &state,
        &mut tx,
        &actor,
        &summary.login,
        Ok(summary.parameters),
    )
    .await?;
    authorize(
        &mut tx,
        id,
        subject,
        Authorization::TokenCreate {
            result_token_id: token_id.get(),
        },
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(no_store(Json(json!({"id": token_id, "token": secret}))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    token: String,
}

async fn submit_credential(
    State(state): State<AppState>,
    Extension(actor): Extension<Subject>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let id = handoff_id(path)?;
    let subject = actor
        .user_id()
        .ok_or_else(ApiError::authentication_required)?;
    let view = {
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        pending(&mut conn, id, subject, Some(HandoffPurpose::Trigger)).await?
    };
    let digest = {
        let body = to_bytes(request.into_body(), BODY_MAX)
            .await
            .map_err(|_| ApiError::body_too_large())?;
        let credential: Credential =
            serde_json::from_slice(&body).map_err(|_| trigger::bad_request())?;
        trigger::bearer_digest(&credential.token).map_err(|_| trigger::invalid())?
    };
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let token = PgTriggerTokens
        .lookup(&mut conn, digest)
        .await
        .map_err(trigger::storage)?
        .filter(|token| {
            Some(token.id.get()) == view.token_id
                && token.owner_id == subject
                && token.state == TokenState::Enabled
        })
        .ok_or_else(trigger::invalid)?;
    authorize(
        &mut conn,
        id,
        subject,
        Authorization::Trigger {
            expected_token_id: token.id.get(),
        },
    )
    .await?;
    Ok(no_store(StatusCode::NO_CONTENT))
}

async fn authorize(
    conn: &mut PgConnection,
    id: Uuid,
    subject: i64,
    authorization: Authorization,
) -> Result<(), ApiError> {
    match handoffs::authorize(conn, id, subject, authorization)
        .await
        .map_err(ApiError::internal)?
    {
        AuthorizeOutcome::Authorized => Ok(()),
        AuthorizeOutcome::Invalid => Err(ApiError::missing()),
    }
}

fn handoff_id(path: Result<Path<String>, PathRejection>) -> Result<Uuid, ApiError> {
    let Path(id) = path.map_err(|_| ApiError::missing())?;
    id.parse().map_err(|_| ApiError::missing())
}

fn no_store(value: impl IntoResponse) -> Response {
    (
        [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        value,
    )
        .into_response()
}
