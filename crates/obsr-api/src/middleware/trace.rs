use std::time::Duration;

use axum::{
    extract::MatchedPath,
    http::{Method, Request, Response},
};
use tracing::{Span, field};

use crate::app::REQUEST_ID;

pub(crate) fn bounded_method(method: &Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

pub(crate) fn span<B>(request: &Request<B>) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("<unmatched>", MatchedPath::as_str);
    tracing::info_span!(
        "api.request",
        method = bounded_method(request.method()),
        route,
        request_id = request
            .headers()
            .get(&REQUEST_ID)
            .and_then(|id| id.to_str().ok())
            .unwrap_or("-"),
        status = field::Empty,
        duration_ms = field::Empty,
    )
}

pub(crate) fn response<B>(response: &Response<B>, duration: Duration, span: &Span) {
    let status = response.status().as_u16();
    span.record("status", status);
    span.record("duration_ms", duration.as_secs_f64() * 1000.0);
    tracing::debug!(parent: span, "API response");
    metrics::counter!("obsr_api_http_requests_total", "status" => status.to_string()).increment(1);
    metrics::histogram!("obsr_api_http_request_duration_seconds").record(duration.as_secs_f64());
}
