//! Record actual HTTP traffic on the internal MCP listener, not business intent.

use std::time::Instant;

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri},
    response::Response,
};

use crate::{app::REQUEST_ID, middleware::trace::bounded_method};

use super::{Dispatch, dispatch, ops, read_route, trace_id, write_route, writes};

pub(super) async fn record(State(state): State<Dispatch>, request: Request) -> Response {
    let mut record = EgressRecord {
        started: Instant::now(),
        request_id: request_id(request.headers()),
        method: bounded_method(request.method()),
        route: route(&state.auth.catalog, &state.auth.writes, request.uri()).map(str::to_owned),
        status: None,
    };
    let response = dispatch(state, request).await;
    record.status = Some(response.status());
    response
}

fn request_id(headers: &HeaderMap) -> HeaderValue {
    match trace_id(headers) {
        Ok(Some(_)) => headers[&REQUEST_ID].clone(),
        Ok(None) => HeaderValue::from_static("-"),
        Err(()) => HeaderValue::from_static("invalid"),
    }
}

fn route<'a>(reads: &ops::Catalog, writes: &writes::Catalog, uri: &'a Uri) -> Option<&'a str> {
    let path = uri.path();
    (read_route(reads, path).is_some() || write_route(writes, path).is_some()).then_some(path)
}

struct EgressRecord {
    request_id: HeaderValue,
    method: &'static str,
    route: Option<String>,
    started: Instant,
    status: Option<StatusCode>,
}

impl Drop for EgressRecord {
    fn drop(&mut self) {
        // Also runs when a disconnected client drops the handler before a response.
        tracing::info!(
            request_id = self.request_id.to_str().unwrap_or("invalid"),
            method = self.method,
            route = self.route.as_deref().unwrap_or("<unmatched>"),
            status = self.status.map(|status| status.as_u16()),
            elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            outcome = if self.status.is_some() {
                "completed"
            } else {
                "cancelled"
            },
            "MCP internal request"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{Arc, Mutex},
    };

    use axum::http::Method;
    use serde_json::Value;

    use super::*;

    #[test]
    fn routes_only_record_known_paths_without_queries() {
        let reads = ops::Catalog::load().expect("read catalog");
        let writes = writes::Catalog::load().expect("write catalog");
        for (input, expected) in [
            (
                "/internal/mcp/v1/ro/principal?query-secret",
                Some("/internal/mcp/v1/ro/principal"),
            ),
            (
                "/internal/mcp/v1/rw/instance/about",
                Some("/internal/mcp/v1/rw/instance/about"),
            ),
            (
                "/internal/mcp/v1/ro/read/obsr_instance_read/about",
                Some("/internal/mcp/v1/ro/read/obsr_instance_read/about"),
            ),
            (
                "/internal/mcp/v1/rw/write/obsr_source_write/put_file",
                Some("/internal/mcp/v1/rw/write/obsr_source_write/put_file"),
            ),
            ("/internal/mcp/v1/ro/read/obsr_instance_read/nope", None),
            ("/internal/mcp/v1/ro/read/nope/about", None),
            (
                "/internal/mcp/v1/ro/read/obsr_instance_read/about/extra",
                None,
            ),
            ("/internal/mcp/v2/ro/principal", None),
            ("/internal/mcp/v1/ro/write/obsr_source_write/put_file", None),
        ] {
            let uri = input.parse().expect("valid fixture URI");
            assert_eq!(route(&reads, &writes, &uri), expected, "{input}");
        }
    }

    #[test]
    fn logs_only_single_valid_request_ids_preserving_case() {
        let mut headers = HeaderMap::new();
        let valid = HeaderValue::from_static("A1234567-1234-1234-1234-123456789ABC");
        assert_eq!(request_id(&headers), "-");
        headers.insert(&REQUEST_ID, HeaderValue::from_static("id-secret"));
        assert_eq!(request_id(&headers), "invalid");
        headers.insert(&REQUEST_ID, valid.clone());
        assert_eq!(request_id(&headers), valid);
        headers.append(&REQUEST_ID, valid);
        assert_eq!(request_id(&headers), "invalid");
    }

    #[test]
    fn dropping_unfinished_record_logs_one_cancellation_without_status() {
        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);

        impl io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().expect("log buffer").extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let logs = Capture::default();
        let output = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || output.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let extension = Method::from_bytes(b"METHOD-SECRET").expect("valid extension method");
            drop(EgressRecord {
                request_id: HeaderValue::from_static("A1234567-1234-1234-1234-123456789ABC"),
                method: bounded_method(&extension),
                route: None,
                started: Instant::now(),
                status: None,
            });
        });
        let logs = logs.0.lock().expect("log buffer");
        let log: Value = serde_json::from_slice(&logs).expect("one JSON event");
        let fields = &log["fields"];
        assert_eq!(fields["message"], "MCP internal request");
        assert_eq!(fields["request_id"], "A1234567-1234-1234-1234-123456789ABC");
        assert_eq!(fields["method"], "OTHER");
        assert_eq!(fields["route"], "<unmatched>");
        assert_eq!(fields["outcome"], "cancelled");
        assert!(fields["status"].is_null());
        assert!(fields["elapsed_ms"].is_number());
    }
}
