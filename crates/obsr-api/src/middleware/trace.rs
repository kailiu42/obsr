use std::time::Duration;

use axum::{
    extract::MatchedPath,
    http::{Request, Response},
};
use tracing::{Span, field};

use crate::app::REQUEST_ID;

pub(crate) fn span<B>(request: &Request<B>) -> Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("<unmatched>", MatchedPath::as_str);
    let method = match request.method().as_str() {
        method @ ("GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS") => method,
        _ => "OTHER",
    };
    tracing::info_span!(
        "api.request",
        method,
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
