use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{Fixture, RO_ABOUT, RO_AUDIENCE, RO_PRINCIPAL};

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("request log buffer").write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn listener_logs_one_redacted_request_event_per_response() {
    const REQUEST_ID: &str = "00112233-4455-4677-8899-AABBCCDDEEFF";
    const UNKNOWN_PATH: &str = "/internal/mcp/v1/ro/unlisted-private-path";
    const QUERY_MARKER: &str = "private-query-value";
    const BODY_MARKER: &str = "private-payload-value";
    const MALFORMED_ID: &str = "private-malformed-request-id";
    const WRITE: &str = "/internal/mcp/v1/rw/write/obsr_project_write/create_project";

    let logs = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter("obsr_api=info")
        .json()
        .with_writer(move || LogWriter(Arc::clone(&writer)))
        .finish();
    // The listener and its spawned connections run on this test's runtime
    // thread, keeping uncorrelatable "-" and "invalid" IDs isolated.
    let _guard = tracing::subscriber::set_default(subscriber);
    let fixture = Fixture::start().await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let token = fixture.token(json!(RO_AUDIENCE));
    let url = |path| format!("{}{path}", fixture.url);
    let get = |path| client.get(url(path)).bearer_auth(&token);

    let mut expected = Vec::new();
    for (request, request_id, method, route, status) in [
        (
            get(RO_PRINCIPAL),
            Some(REQUEST_ID),
            "GET",
            RO_PRINCIPAL,
            StatusCode::OK,
        ),
        (
            get(RO_ABOUT),
            Some(REQUEST_ID),
            "GET",
            RO_ABOUT,
            StatusCode::OK,
        ),
        (
            client
                .get(format!("{}?marker={QUERY_MARKER}", url(UNKNOWN_PATH)))
                .bearer_auth(&token),
            Some(REQUEST_ID),
            "GET",
            "<unmatched>",
            StatusCode::NOT_FOUND,
        ),
        (
            client
                .post(url(RO_ABOUT))
                .bearer_auth(&token)
                .body(BODY_MARKER),
            Some(REQUEST_ID),
            "POST",
            RO_ABOUT,
            StatusCode::NOT_FOUND,
        ),
        (
            client.get(url(RO_PRINCIPAL)),
            None,
            "GET",
            RO_PRINCIPAL,
            StatusCode::UNAUTHORIZED,
        ),
        (
            get(RO_ABOUT),
            Some(MALFORMED_ID),
            "GET",
            RO_ABOUT,
            StatusCode::BAD_REQUEST,
        ),
        (
            client.post(url(WRITE)).bearer_auth(&token).json(&json!({})),
            Some(REQUEST_ID),
            "POST",
            WRITE,
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let request = if let Some(id) = request_id {
            request.header("x-request-id", id)
        } else {
            request
        };
        let response = request.send().await.expect("MCP listener response");
        assert_eq!(response.status(), status, "{method} {route}");
        expected.push(json!({
            "message": "MCP internal request",
            "request_id": match request_id {
                None => "-",
                Some(MALFORMED_ID) => "invalid",
                Some(id) => id,
            },
            "method": method,
            "route": route,
            "status": status.as_u16(),
            "outcome": "completed",
        }));
    }

    let logs = logs.lock().expect("request log buffer");
    let logs = std::str::from_utf8(&logs).expect("UTF-8 request logs");
    for (name, sensitive) in [
        ("unmatched path", UNKNOWN_PATH),
        ("query value", QUERY_MARKER),
        ("bearer token", &token),
        ("body", BODY_MARKER),
        ("malformed request ID", MALFORMED_ID),
    ] {
        assert!(!logs.contains(sensitive), "MCP logs exposed {name}");
    }
    let events: Vec<Value> = logs
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("structured trace event"))
        .filter(|event| event["fields"]["message"] == "MCP internal request")
        .collect();
    assert_eq!(events.len(), expected.len(), "one event per HTTP response");
    for (mut event, fields) in events.into_iter().zip(expected) {
        assert_eq!(event["level"], "INFO");
        let observed = event["fields"]
            .as_object_mut()
            .expect("request event fields");
        assert!(observed.remove("elapsed_ms").is_some_and(|ms| ms.is_u64()));
        assert_eq!(event["fields"], fields);
    }
}
