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
    error::ErrorCode,
};

#[derive(Clone, Copy)]
pub(crate) struct ClientIp(pub(crate) Option<IpAddr>);

#[derive(Clone)]
pub(crate) struct LoginLabel(pub(crate) Login);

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
        .extensions()
        .get::<ErrorCode>()
        .map(|code| code.0.as_ref())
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
