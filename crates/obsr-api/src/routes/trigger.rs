//! POST-only endpoints with operation credentials instead of an OIDC principal.

use axum::{
    Router,
    body::Bytes,
    extract::{FromRequest, MatchedPath, Query, Request, State, rejection::QueryRejection},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::post,
};
use obsr_model::types::{TriggerOperation, TriggerTokenId};

use crate::{
    app::AppState,
    error::ApiError,
    middleware::audit::ClientIp,
    source::{api_ok, unsupported},
    trigger::{self, Selection, bad_request, invalid},
};

pub(crate) fn router(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/trigger", post(dispatch))
        .route("/trigger/webhook", post(dispatch))
        .route("/trigger/rebuild", post(dispatch))
        .route("/trigger/runservice", post(dispatch))
        .route("/trigger/release", post(dispatch))
        .method_not_allowed_fallback(super::method_not_allowed)
        .route_layer(middleware::from_fn_with_state(state.clone(), quota))
}

async fn quota(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let ip = request.extensions().get::<ClientIp>().and_then(|ip| ip.0);
    state.limits.check(None, ip)?;
    Ok(next.run(request).await)
}

async fn dispatch(
    State(state): State<AppState>,
    path: MatchedPath,
    query: Result<Query<Selection>, QueryRejection>,
    mut request: Request,
) -> Result<Response, ApiError> {
    let headers = std::mem::take(request.headers_mut());
    let body = Bytes::from_request(request, &state)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                bad_request()
            }
        })?;
    let Query(selection) = query.map_err(|_| bad_request())?;
    let id = selection
        .id
        .map(TriggerTokenId::try_from)
        .transpose()
        .map_err(|_| bad_request())?;
    let keys = state
        .trigger_keys
        .as_ref()
        .ok_or_else(trigger::unavailable)?;
    let (token, digest) = trigger::authenticate(keys, &state.pool, &headers, id, &body).await?;
    // Only the body is signed. Neither the URL nor a query parameter may
    // supply any part of the operation or its scope for a signed request.
    if digest.is_some() && (token.package_id.is_none() || selection.has_selectors()) {
        return Err(invalid());
    }
    match path.as_str() {
        "/trigger" | "/trigger/webhook" => {}
        route if route.strip_prefix("/trigger/") == Some(token.operation.as_str()) => {}
        _ => return Err(invalid()),
    }
    match token.operation {
        TriggerOperation::Rebuild => trigger::rebuild(&state, token, digest, selection).await?,
        TriggerOperation::Runservice | TriggerOperation::Release => {
            return Err(unsupported(token.operation.as_str()));
        }
    }
    Ok(api_ok())
}
