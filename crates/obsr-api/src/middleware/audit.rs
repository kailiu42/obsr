use std::net::IpAddr;

use axum::{
    extract::{MatchedPath, Request, State},
    http::Method,
    middleware::Next,
    response::Response,
};
use obsr_model::types::Login;

use crate::{
    app::{AppState, REQUEST_ID},
    client_ip,
    error::ERROR_CODE,
};

#[derive(Clone, Copy)]
pub(super) struct ClientIp(pub(super) Option<IpAddr>);

#[derive(Clone)]
pub(super) struct LoginLabel(pub(super) Login);

pub(crate) async fn log(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let request_id = request.headers().get(&REQUEST_ID).cloned();
    let route = request.extensions().get::<MatchedPath>().cloned();
    let client_ip = client_ip::resolve(&request, &state.trusted_proxies);
    request.extensions_mut().insert(ClientIp(client_ip));
    let mut response = next.run(request).await;
    let login = response.extensions_mut().remove::<LoginLabel>();
    let status = response.status();
    if method == Method::GET && !status.is_client_error() && !status.is_server_error() {
        return response;
    }
    let reason = response
        .headers()
        .get(&ERROR_CODE)
        .and_then(|value| value.to_str().ok())
        .or_else(|| status.canonical_reason())
        .unwrap_or("request completed");
    tracing::info!(
        target: "obsr_api::audit",
        request_id = request_id.as_ref().and_then(|id| id.to_str().ok()).unwrap_or("-"),
        principal = login.as_ref().map_or("anonymous", |login| login.0.as_str()),
        client_ip = ?client_ip,
        %method,
        path = route.as_ref().map_or("<unmatched>", MatchedPath::as_str),
        status = status.as_u16(),
        reason,
        "API access"
    );
    response
}
