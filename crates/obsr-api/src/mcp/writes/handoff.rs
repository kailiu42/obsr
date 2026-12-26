use std::time::Duration;

use axum::{
    Json,
    extract::Query,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use obsr_db::{
    auth::trigger_tokens::{
        PgTriggerTokens, TokenState, TriggerError, TriggerToken, TriggerTokenRepository,
    },
    mcp::{
        self, Sha256Digest,
        handoffs::{self, ConsumeOutcome, CreateError, HandoffPurpose, NewHandoff},
    },
};
use obsr_model::types::{Login, TriggerTokenId};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Dispatch, Identity, WriteCall, invalid};
use crate::{
    app::AppState,
    authz::Subject,
    error::ApiError,
    handoffs::{TokenCreateSummary, purpose_name, timestamp},
    routes::tokens::{self, CreateQuery},
    trigger::{self, Selection},
};

const TTL: Duration = Duration::from_secs(600);
const MAX_OPEN: u32 = 8;

pub(super) async fn execute(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
) -> Result<Response, ApiError> {
    let purpose = match call.op.action {
        "create_token" => HandoffPurpose::TokenCreate,
        "trigger" => HandoffPurpose::Trigger,
        _ => return Err(invalid()),
    };
    let subject = identity.body.subject_id;
    // As with confirmations, hash canonical arguments and never include the handoff ID.
    let canonical = serde_json::to_vec(&(
        subject,
        purpose_name(purpose),
        call.op.tool,
        call.op.action,
        &call.params,
    ))
    .map_err(ApiError::internal)?;
    let digest = Sha256Digest(Sha256::digest(canonical).into());

    if let Some(id) = call.handoff_id {
        let outcome = {
            let mut conn = state.app.pool.acquire().await.map_err(ApiError::internal)?;
            handoffs::consume(&mut conn, id, subject, call.op.tool, call.op.action, digest)
                .await
                .map_err(ApiError::internal)?
        };
        let token_id = match outcome {
            ConsumeOutcome::Pending { expires_at } => {
                return pending(id, purpose, expires_at);
            }
            ConsumeOutcome::Consumed { token_id } => token_id,
            ConsumeOutcome::Invalid | ConsumeOutcome::Mismatch => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "handoff_invalid",
                    "Handoff is invalid or no longer available",
                ));
            }
        };
        let data = finish(state, identity, call, purpose, token_id).await?;
        return Ok(Json(data).into_response());
    }

    let (summary, token_id) = match purpose {
        HandoffPurpose::TokenCreate => (
            serde_json::to_value(create_preview(&state.app, subject, call).await?)
                .map_err(ApiError::internal)?,
            None,
        ),
        HandoffPurpose::Trigger => {
            let (token_id, selection) = trigger_selection(call)?;
            let token = {
                let mut conn = state.app.pool.acquire().await.map_err(ApiError::internal)?;
                owned_token(&mut conn, subject, token_id).await?
            };
            check_enabled(&state.app, &token)?;
            let (project, package) = trigger::preview(&state.app, &token, selection).await?;
            (
                json!({
                    "operation": token.operation,
                    "target": {"project": project, "package": package},
                    "parameters": call.params,
                }),
                Some(token.id.get()),
            )
        }
    };
    let id = Uuid::new_v4();
    let mut conn = state.app.pool.acquire().await.map_err(ApiError::internal)?;
    mcp::purge_expired(&mut conn, 16)
        .await
        .map_err(ApiError::internal)?;
    handoffs::create_handoff(
        &mut conn,
        NewHandoff {
            id,
            subject_id: subject,
            purpose,
            tool: call.op.tool,
            action: call.op.action,
            digest,
            summary: &summary,
            token_id,
            ttl: TTL,
        },
        MAX_OPEN,
    )
    .await
    .map_err(|err| match err {
        CreateError::TooMany => ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_handoffs",
            "Too many open handoffs",
        ),
        CreateError::InvalidInput => invalid(),
        CreateError::Store(err) => ApiError::internal(err),
    })?;
    let view = handoffs::client_view(&mut conn, id, subject)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::missing)?;
    pending(id, purpose, view.expires_at)
}

fn pending(
    id: Uuid,
    purpose: HandoffPurpose,
    expires_at: OffsetDateTime,
) -> Result<Response, ApiError> {
    let data = json!({
        "outcome": "pending_authorization",
        "handoff": {
            "id": id.to_string(),
            "expires_at": timestamp(expires_at)?,
            "purpose": purpose_name(purpose),
            "client_path": format!("/obsr/v1/handoffs/{id}"),
        },
    });
    Ok(Json(data).into_response())
}

async fn create_preview(
    state: &AppState,
    subject: i64,
    call: &WriteCall<'_>,
) -> Result<TokenCreateSummary, ApiError> {
    let login: Login = call.param("login")?.parse().map_err(|_| invalid())?;
    let Query(parameters) =
        Query::<CreateQuery>::try_from_uri(&call.uri()?).map_err(|_| trigger::bad_request())?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let actor = Subject::for_owner(&mut conn, subject).await?;
    // The trusted client can collect only a token it will own.
    if actor.login() != Some(&login) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "change_userinfo_no_permission",
            "A handoff can only create a token for its caller",
        ));
    }
    let operation = tokens::preview_create(state, &mut conn, &actor, &login, &parameters).await?;
    Ok(TokenCreateSummary {
        login,
        operation,
        parameters,
    })
}

fn trigger_selection(call: &WriteCall<'_>) -> Result<(TriggerTokenId, Selection), ApiError> {
    let Query(selection) =
        Query::<Selection>::try_from_uri(&call.uri()?).map_err(|_| trigger::bad_request())?;
    let token_id = selection
        .id
        .and_then(|id| TriggerTokenId::try_from(id).ok())
        .ok_or_else(invalid)?;
    Ok((token_id, selection))
}

async fn owned_token(
    conn: &mut PgConnection,
    subject: i64,
    id: TriggerTokenId,
) -> Result<TriggerToken, ApiError> {
    PgTriggerTokens
        .sealed(conn, id)
        .await
        .map_err(trigger::storage)?
        .map(|sealed| sealed.token)
        .filter(|token| token.owner_id == subject)
        .ok_or_else(trigger::invalid)
}

fn check_enabled(state: &AppState, token: &TriggerToken) -> Result<(), ApiError> {
    state
        .trigger_keys
        .as_ref()
        .ok_or_else(trigger::unavailable)?;
    match token.state {
        TokenState::Enabled => Ok(()),
        TokenState::Disabled => Err(trigger::storage(TriggerError::Disabled)),
        TokenState::Revoked => Err(trigger::invalid()),
    }
}

async fn finish(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
    purpose: HandoffPurpose,
    token_id: i64,
) -> Result<Value, ApiError> {
    let token_id = TriggerTokenId::try_from(token_id).map_err(ApiError::internal)?;
    let token = {
        let mut conn = state.app.pool.acquire().await.map_err(ApiError::internal)?;
        owned_token(&mut conn, identity.body.subject_id, token_id).await?
    };
    Ok(match purpose {
        HandoffPurpose::TokenCreate => {
            let summary = create_preview(&state.app, identity.body.subject_id, call).await?;
            json!({
                "outcome": "committed",
                "id": token.id,
                "login": summary.login,
                "operation": token.operation,
                "description": token.description,
                "enabled": token.state == TokenState::Enabled,
            })
        }
        HandoffPurpose::Trigger => {
            let (expected, selection) = trigger_selection(call)?;
            if expected != token_id {
                return Err(trigger::invalid());
            }
            check_enabled(&state.app, &token)?;
            state.app.limits.check(Some(&identity.principal), None)?;
            trigger::invoke(&state.app, token, None, selection).await?;
            json!({"outcome": "committed"})
        }
    })
}
