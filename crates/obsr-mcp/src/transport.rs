use std::{
    borrow::Cow,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context as _, Result};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse as _, Response},
    routing::{get, post},
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        ListToolsResult, PaginatedRequestParams, ProgressNotificationParam, ProtocolVersion,
        ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};
use serde::Serialize;
use serde_json::json;
use tokio::{
    sync::OwnedSemaphorePermit,
    time::{Instant, timeout, timeout_at},
};
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::{
    audit::Audit,
    catalog,
    config::{Config, issuer, origin},
    limits::{Limits, SubjectPermit},
    protocol,
    upstream::{Api, Failure, Mode, ReadOp},
};

const DISCOVERY: &str = "/.well-known/oauth-protected-resource";
const DISCOVERY_RO: &str = "/.well-known/oauth-protected-resource/readonly";
const BODY_BUDGET: Duration = Duration::from_secs(2);
const CALL_BUDGET: Duration = Duration::from_secs(15);
static SUPPORTED: [ProtocolVersion; 1] = [ProtocolVersion::V_2026_07_28];

type Sdk = StreamableHttpService<Arc<Server>, NeverSessionManager>;

struct App {
    api: Arc<Api>,
    edges: Edges,
    limits: Limits,
    sdk: Sdk,
}

struct Edges {
    authority: String,
    origin: String,
    endpoints: [Endpoint; 2],
}

impl Edges {
    fn new(config: &Config) -> Result<Self> {
        let origin = origin(&config.public_origin)?
            .origin()
            .ascii_serialization();
        issuer(&config.issuer)?;
        let authority = origin["https://".len()..].to_owned();
        let rw = Endpoint::new(&origin, "", DISCOVERY, &config.issuer)?;
        let ro = Endpoint::new(&origin, "/readonly", DISCOVERY_RO, &config.issuer)?;
        Ok(Self {
            origin,
            authority,
            endpoints: [rw, ro],
        })
    }

    fn endpoint(&self, mode: Mode) -> &Endpoint {
        match mode {
            Mode::Rw => &self.endpoints[0],
            Mode::Ro => &self.endpoints[1],
        }
    }

    fn sdk(&self, server: Arc<Server>) -> Sdk {
        let origin = if self
            .authority
            .parse::<axum::http::uri::Authority>()
            .is_ok_and(|value| value.port().is_some())
        {
            self.origin.clone()
        } else {
            format!("{}:443", self.origin)
        };
        let options = StreamableHttpServerConfig::default()
            .with_allowed_hosts([self.authority.as_str()])
            .with_allowed_origins([origin])
            .enforce_origin_validation()
            .with_legacy_session_mode(false)
            .with_stateless_protocol_metadata_required(true)
            .with_json_response(true)
            .with_max_request_body_bytes(protocol::MAX_BODY);
        StreamableHttpService::new(move || Ok(server.clone()), Arc::default(), options)
    }
}

struct Endpoint {
    discovery: Metadata,
    challenge: HeaderValue,
    invalid_token: HeaderValue,
}

impl Endpoint {
    fn new(origin: &str, suffix: &str, discovery_path: &str, issuer: &str) -> Result<Self> {
        let challenge =
            format!(r#"Bearer realm="obsr", resource_metadata="{origin}{discovery_path}""#);
        let invalid_token = format!(r#"{challenge}, error="invalid_token""#);
        Ok(Self {
            discovery: Metadata {
                resource: format!("{origin}{suffix}"),
                authorization_servers: [issuer.to_owned()],
                bearer_methods_supported: ["header"],
            },
            challenge: HeaderValue::from_str(&challenge).context("build MCP OAuth challenge")?,
            invalid_token: HeaderValue::from_str(&invalid_token)
                .context("build MCP OAuth challenge")?,
        })
    }

    fn challenge(&self, invalid: bool) -> Response {
        let mut response = StatusCode::UNAUTHORIZED.into_response();
        let header = if invalid {
            &self.invalid_token
        } else {
            &self.challenge
        };
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, header.clone());
        response
    }
}

#[derive(Serialize)]
struct Metadata {
    resource: String,
    authorization_servers: [String; 1],
    bearer_methods_supported: [&'static str; 1],
}

/// Builds the MCP router for the enabled OAuth protected resources.
///
/// # Errors
/// Returns an error for invalid public metadata configuration or private API TLS configuration.
pub fn router(config: Config) -> Result<Router> {
    let edges = Edges::new(&config)?;
    let api = Arc::new(Api::new(&config)?);
    let sdk = edges.sdk(Arc::new(Server {
        tool: catalog::tool()?,
    }));
    let app = Arc::new(App {
        api,
        edges,
        limits: Limits::new(),
        sdk,
    });
    let mut routes = Router::new()
        .route("/readonly", post(ro))
        .route(DISCOVERY_RO, get(discover_ro).head(not_allowed));
    if !config.read_only {
        routes = routes
            .route("/", post(rw))
            .route(DISCOVERY, get(discover_rw).head(not_allowed));
    }
    Ok(routes
        .route_layer(middleware::from_fn_with_state(app.clone(), edge))
        .with_state(app))
}

async fn not_allowed() -> impl axum::response::IntoResponse {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")])
}

async fn edge(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let mut response = match check_edge(&app.edges, &request) {
        Ok(()) => next.run(request).await,
        Err(status) => {
            let response = status.into_response();
            match (request.method(), request.uri().path()) {
                (&Method::POST, "/") => audited(&mut Audit::new(Mode::Rw), response),
                (&Method::POST, "/readonly") => audited(&mut Audit::new(Mode::Ro), response),
                _ => response,
            }
        }
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn check_edge(edges: &Edges, request: &Request) -> Result<(), StatusCode> {
    if request.uri().query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host = protocol::header_value(request.headers(), header::HOST.as_str())
        .map_err(|()| StatusCode::BAD_REQUEST)?;
    let valid = |host: &str| host.eq_ignore_ascii_case(&edges.authority);
    match (host, request.uri().authority()) {
        (Some(host), authority) if valid(host) && authority.is_none_or(|a| valid(a.as_str())) => {}
        (None, Some(authority)) if valid(authority.as_str()) => {}
        _ => return Err(StatusCode::BAD_REQUEST),
    }
    match protocol::header_value(request.headers(), header::ORIGIN.as_str()) {
        Ok(None) => {}
        Ok(Some(origin)) if origin == edges.origin => {}
        _ => return Err(StatusCode::FORBIDDEN),
    }
    if [
        "x-http-method-override",
        "x-method-override",
        "x-http-method",
    ]
    .into_iter()
    .any(|name| request.headers().contains_key(name))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

async fn discover_rw(State(app): State<Arc<App>>) -> Response {
    Json(&app.edges.endpoint(Mode::Rw).discovery).into_response()
}

async fn discover_ro(State(app): State<Arc<App>>) -> Response {
    Json(&app.edges.endpoint(Mode::Ro).discovery).into_response()
}

async fn rw(State(app): State<Arc<App>>, request: Request) -> Response {
    dispatch(&app, Mode::Rw, request).await
}

async fn ro(State(app): State<Arc<App>>, request: Request) -> Response {
    dispatch(&app, Mode::Ro, request).await
}

async fn dispatch(app: &App, mode: Mode, request: Request) -> Response {
    let audit = Arc::new(Mutex::new(Audit::new(mode)));
    let response = post_request(app, mode, request, &audit).await;
    audited(&mut Audit::lock(&audit), response)
}

fn audited(audit: &mut Audit, mut response: Response) -> Response {
    response.headers_mut().insert(
        "x-request-id",
        HeaderValue::from_str(&audit.trace_id.to_string())
            .expect("generated UUID is a valid header value"),
    );
    audit.finish(&response, is_streaming(&response));
    response
}

async fn post_request(
    app: &App,
    mode: Mode,
    request: Request,
    audit: &Arc<Mutex<Audit>>,
) -> Response {
    let source = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    // Only the transport peer is trusted here. The gateway owns end-client source limits.
    let pending = match app.limits.enter(source) {
        Ok(permit) => permit,
        Err(delay) => return rate_limit(delay),
    };
    let endpoint = app.edges.endpoint(mode);
    let authorization = match bearer(request.headers()) {
        Ok(value) => value,
        Err(invalid) => return endpoint.challenge(invalid),
    };
    if let Err(status) = protocol::check_body_headers(request.headers()) {
        return status.into_response();
    }
    let (mut parts, body) = request.into_parts();
    let bytes = match timeout(BODY_BUDGET, to_bytes(body, protocol::MAX_BODY)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    Audit::lock(audit).request_bytes = bytes.len();
    let request = match protocol::validate(&parts.headers, &bytes) {
        Ok(request) => request,
        Err(rejection) => return rejection.response(),
    };
    let trace = {
        let mut audit = Audit::lock(audit);
        audit.rpc = Some(request.rpc.name());
        audit.action = request.action;
        audit.trace_id
    };
    let deadline = Instant::now() + CALL_BUDGET;
    let (principal, principal_bytes) = match timeout_at(
        deadline,
        app.api.principal(mode, authorization.clone(), trace),
    )
    .await
    {
        Ok(Ok(value)) => value,
        Ok(Err(failure)) => {
            Audit::lock(audit).upstream_status = Some(failure.status);
            return match failure.status {
                StatusCode::UNAUTHORIZED => endpoint.challenge(true),
                StatusCode::FORBIDDEN | StatusCode::GATEWAY_TIMEOUT => {
                    failure.status.into_response()
                }
                StatusCode::TOO_MANY_REQUESTS => rate_limit(failure.retry_after.unwrap_or(1)),
                _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
        }
        Err(_) => {
            Audit::lock(audit).upstream_status = Some(StatusCode::GATEWAY_TIMEOUT);
            return StatusCode::GATEWAY_TIMEOUT.into_response();
        }
    };
    {
        let mut audit = Audit::lock(audit);
        audit.subject_id = Some(principal.subject_id);
        audit.upstream_bytes = principal_bytes;
    }
    let subject = match app.limits.subject(principal.subject_id, mode) {
        Ok(permit) => permit,
        Err(delay) => return rate_limit(delay),
    };

    if matches!(request.rpc, protocol::Rpc::Call) {
        parts.extensions.insert(Arc::new(Invocation {
            api: app.api.clone(),
            mode,
            authorization,
            trace,
            deadline,
            action: request.action,
            audit: audit.clone(),
            _pending: pending,
            _subject: subject,
        }));
    }
    // Keep the credential in the authenticated call context, not on the SDK's request headers.
    for key in [header::AUTHORIZATION, header::COOKIE] {
        parts.headers.remove(key);
    }
    let response = app
        .sdk
        .clone()
        .oneshot(Request::from_parts(parts, Body::from(bytes)))
        .await;
    let response = match response {
        Ok(response) => response.into_response(),
        Err(never) => match never {},
    };
    if !is_streaming(&response) {
        match Audit::lock(audit).upstream_status {
            Some(StatusCode::UNAUTHORIZED) => return endpoint.challenge(true),
            Some(StatusCode::FORBIDDEN) => return StatusCode::FORBIDDEN.into_response(),
            _ => {}
        }
    }
    if response.status().is_server_error() {
        return protocol::error(
            StatusCode::SERVICE_UNAVAILABLE,
            Some(&request.id),
            -32603,
            "Service unavailable",
            None,
        );
    }
    response
}

fn is_streaming(response: &Response) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "text/event-stream")
}

fn bearer(headers: &HeaderMap) -> Result<HeaderValue, bool> {
    if headers.contains_key(header::COOKIE) {
        return Err(true);
    }
    let value = protocol::header_value(headers, header::AUTHORIZATION.as_str())
        .map_err(|()| true)?
        .ok_or(false)?;
    let (scheme, token) = value.split_once(' ').ok_or(true)?;
    let token = token.trim_start_matches(' ');
    if !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
    {
        return Err(true);
    }
    let mut value = headers[header::AUTHORIZATION].clone();
    value.set_sensitive(true);
    Ok(value)
}

fn rate_limit(delay: u64) -> Response {
    let mut response = StatusCode::TOO_MANY_REQUESTS.into_response();
    response.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_str(&delay.to_string()).expect("integer is a valid header value"),
    );
    response
}

struct Invocation {
    api: Arc<Api>,
    mode: Mode,
    authorization: HeaderValue,
    trace: Uuid,
    deadline: Instant,
    action: Option<catalog::Action>,
    audit: Arc<Mutex<Audit>>,
    // The SDK owns the invocation until the stream's work completes or cancellation stops it.
    _pending: OwnedSemaphorePermit,
    _subject: SubjectPermit,
}

struct Server {
    tool: Tool,
}

impl ServerHandler for Server {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&SUPPORTED)
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(ProtocolVersion::V_2026_07_28)
            .with_server_info(Implementation::new("obsr-mcp", env!("CARGO_PKG_VERSION")))
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        if request.is_some_and(|request| request.cursor.is_some()) {
            return Err(ErrorData::invalid_params("Invalid cursor", None));
        }
        // The full visible catalog fits one page; no opaque cursor is issued.
        Ok(ListToolsResult::with_all_items(vec![self.tool.clone()]))
    }

    async fn call_tool(
        &self,
        _: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let call = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<Arc<Invocation>>())
            .ok_or_else(|| ErrorData::internal_error("Missing authenticated call context", None))?;
        let action = call
            .action
            .ok_or_else(|| ErrorData::invalid_params("Unknown tool or invalid arguments", None))?;
        if let Some(token) = context.meta.get_progress_token() {
            let progress = ProgressNotificationParam::new(token, 0.0);
            tokio::select! {
                biased;
                () = context.ct.cancelled() => return Err(ErrorData::internal_error("Request cancelled", None)),
                result = context.peer.notify_progress(progress) => {
                    result.map_err(|_| ErrorData::internal_error("Progress stream closed", None))?;
                }
            }
        }
        let operation = async {
            let authorization = call.authorization.clone();
            match action.operation() {
                ReadOp::About => call
                    .api
                    .about(call.mode, authorization, call.trace)
                    .await
                    .map(|(mut value, bytes)| {
                        let truncated = catalog::limit_about(&mut value);
                        (json!(value), truncated, bytes)
                    }),
                ReadOp::Principal => call
                    .api
                    .principal(call.mode, authorization, call.trace)
                    .await
                    .map(|(value, bytes)| (json!(value), false, bytes)),
            }
        };
        let result = tokio::select! {
            biased;
            () = context.ct.cancelled() => return Err(ErrorData::internal_error("Request cancelled", None)),
            result = timeout_at(call.deadline, operation) => result.unwrap_or(Err(Failure {
                status: StatusCode::GATEWAY_TIMEOUT, retry_after: None,
            })),
        };
        let (result, status, bytes) = match result {
            Ok((value, truncated, bytes)) => {
                let mut result =
                    CallToolResult::success(vec![ContentBlock::text(action.summary())]);
                result.structured_content = Some(json!({
                    "data": value, "truncated": truncated, "trace_id": call.trace.to_string(),
                }));
                (result, StatusCode::OK, bytes)
            }
            Err(failure) => {
                let mut value = json!({
                    "code": failure.code(),
                    "upstream_status": failure.status.as_u16(),
                    "trace_id": call.trace.to_string(),
                });
                if let Some(delay) = failure.retry_after {
                    value["retry_after_s"] = json!(delay);
                }
                (CallToolResult::structured_error(value), failure.status, 0)
            }
        };
        let mut audit = Audit::lock(&call.audit);
        audit.upstream_bytes += bytes;
        audit.upstream_status = Some(status);
        Ok(result.into())
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use serde_json::Value;
    use tokio::sync::mpsc;

    use super::*;
    use crate::upstream::tests::serve;

    const HOST: &str = "mcp.example.test";
    const ORIGIN: &str = "https://mcp.example.test";

    #[tokio::test]
    async fn readonly_deployment_removes_rw_transport_and_discovery() {
        let fixture = serve(Router::new()).await;
        for read_only in [false, true] {
            let mut config = fixture.config();
            config.read_only = read_only;
            let app = router(config).expect("MCP routes");
            for (method, uri, active_status) in [
                (
                    if read_only { Method::POST } else { Method::GET },
                    "/",
                    StatusCode::METHOD_NOT_ALLOWED,
                ),
                (Method::GET, DISCOVERY, StatusCode::OK),
                (Method::GET, "/readonly", StatusCode::METHOD_NOT_ALLOWED),
                (Method::GET, DISCOVERY_RO, StatusCode::OK),
            ] {
                let expected = if read_only && matches!(uri, "/" | DISCOVERY) {
                    StatusCode::NOT_FOUND
                } else {
                    active_status
                };
                let mut request = sdk_request("tools/list", json!({}));
                *request.method_mut() = method;
                *request.uri_mut() = uri.parse().expect("MCP path");
                let response = app.clone().oneshot(request).await.expect("MCP response");
                assert_eq!(response.status(), expected, "{uri}, read_only={read_only}");
                if expected == StatusCode::NOT_FOUND {
                    assert!(!response.headers().contains_key("x-request-id"));
                }
            }
        }
    }

    fn edges() -> Edges {
        Edges {
            authority: HOST.into(),
            origin: ORIGIN.into(),
            endpoints: [
                Endpoint::new(ORIGIN, "", DISCOVERY, "https://id.example.test")
                    .expect("rw OAuth fixture"),
                Endpoint::new(ORIGIN, "/readonly", DISCOVERY_RO, "https://id.example.test")
                    .expect("ro OAuth fixture"),
            ],
        }
    }

    fn sdk_request(method: &'static str, mut params: Value) -> Request {
        let meta = params
            .as_object_mut()
            .expect("object params")
            .entry("_meta")
            .or_insert_with(|| json!({}));
        meta["io.modelcontextprotocol/protocolVersion"] = json!(protocol::VERSION);
        meta["io.modelcontextprotocol/clientInfo"] = json!({"name": "fixture", "version": "1"});
        meta["io.modelcontextprotocol/clientCapabilities"] = json!({});
        let mut request = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/readonly")
            .header(header::HOST, HOST)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", protocol::VERSION)
            .header("mcp-method", method);
        if let Some(name) = params.get("name").and_then(Value::as_str) {
            request = request.header("mcp-name", name);
        }
        request
            .body(Body::from(
                json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string(),
            ))
            .expect("MCP fixture request")
    }

    #[tokio::test]
    async fn pinned_sdk_serves_stateless_json_discovery_and_a_single_complete_catalog_page() {
        let edges = edges();
        let sdk = edges.sdk(Arc::new(Server {
            tool: catalog::tool().expect("valid tool catalog"),
        }));
        for (method, params) in [
            ("server/discover", json!({})),
            ("tools/list", json!({})),
            ("tools/list", json!({"cursor": "not-issued"})),
        ] {
            let invalid_cursor = !params["cursor"].is_null();
            let response = sdk
                .clone()
                .oneshot(sdk_request(method, params))
                .await
                .expect("SDK response");
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert!(!response.headers().contains_key("mcp-session-id"));
            let body = to_bytes(Body::new(response.into_body()), protocol::MAX_BODY)
                .await
                .expect("SDK body");
            let envelope: Value = serde_json::from_slice(&body).expect("SDK JSON");
            assert_eq!(envelope["id"], 1);
            if method == "server/discover" {
                assert_eq!(
                    envelope["result"]["supportedVersions"],
                    json!([protocol::VERSION])
                );
                assert_eq!(envelope["result"]["capabilities"], json!({"tools": {}}));
            } else if !invalid_cursor {
                let result = &envelope["result"];
                assert_eq!(result["tools"][0]["name"], catalog::NAME);
                assert_eq!(
                    result["tools"][0]["inputSchema"]["properties"]["action"]["enum"],
                    json!(["about", "current_principal"])
                );
                assert!(result["nextCursor"].is_null());
                assert_eq!(result["cacheScope"], "private");
            } else {
                assert_eq!(envelope["error"]["code"], -32602);
            }
        }
    }

    #[test]
    fn edge_refuses_forwarded_authority_and_foreign_origin() {
        let edges = edges();
        let mut request = sdk_request("tools/list", json!({}));
        request
            .headers_mut()
            .insert(header::HOST, HeaderValue::from_static("wrong.example.test"));
        request
            .headers_mut()
            .insert("x-forwarded-host", HeaderValue::from_static(HOST));
        assert_eq!(check_edge(&edges, &request), Err(StatusCode::BAD_REQUEST));

        request
            .headers_mut()
            .insert(header::HOST, HeaderValue::from_static(HOST));
        request.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_static("https://mcp.example.test:443"),
        );
        assert_eq!(check_edge(&edges, &request), Err(StatusCode::FORBIDDEN));
    }

    async fn principal_fixture() -> Json<Value> {
        Json(json!({"subject_id": 1, "admin": false, "dev_allowed": false}))
    }

    fn tool_request(action: &str, progress: bool) -> Request {
        let mut params = json!({"name": catalog::NAME, "arguments": {"action": action}});
        if progress {
            params["_meta"] = json!({"progressToken": "fixture-progress"});
        }
        let mut request = sdk_request("tools/call", params);
        request.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fixture-token"),
        );
        request
    }

    #[tokio::test]
    async fn cancelled_streams_stop_upstream_and_return_the_subject_budget() {
        struct Dropped(mpsc::UnboundedSender<()>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        let (started, mut starts) = mpsc::unbounded_channel();
        let (cancelled, mut cancellations) = mpsc::unbounded_channel();
        let api = Router::new()
            .route("/internal/mcp/v1/ro/principal", get(principal_fixture))
            .route(
                "/internal/mcp/v1/ro/instance/about",
                get(move || {
                    let started = started.clone();
                    let guard = Dropped(cancelled.clone());
                    async move {
                        let _guard = guard;
                        started.send(()).expect("observe upstream call");
                        std::future::pending::<StatusCode>().await
                    }
                }),
            );
        let fixture = serve(api).await;
        let app = router(fixture.config()).expect("start MCP fixture");
        let mut streams = Vec::new();
        for _ in 0..4 {
            let response = timeout(
                Duration::from_secs(2),
                app.clone().oneshot(tool_request("about", true)),
            )
            .await
            .expect("open SSE before the upstream call completes")
            .expect("SSE response");
            assert_eq!(response.status(), StatusCode::OK);
            assert!(is_streaming(&response));
            timeout(Duration::from_secs(2), starts.recv())
                .await
                .expect("start upstream request")
                .expect("observe started request");
            streams.push(response);
        }
        let limited = app
            .clone()
            .oneshot(tool_request("current_principal", false))
            .await
            .expect("rate limit response");
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()[header::RETRY_AFTER], "1");

        drop(streams.pop().expect("open SSE response"));
        timeout(Duration::from_secs(2), cancellations.recv())
            .await
            .expect("cancel upstream work")
            .expect("observe cancelled request");
        let response = app
            .oneshot(tool_request("current_principal", false))
            .await
            .expect("post-cancellation response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    }

    #[tokio::test]
    async fn denial_after_sse_opens_is_a_sanitized_final_tool_result() {
        #[derive(Clone, Default)]
        struct LogCapture(Arc<Mutex<Vec<u8>>>);
        impl io::Write for LogCapture {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0
                    .lock()
                    .expect("capture writer")
                    .extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let capture = LogCapture::default();
        let logs = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_env_filter("off,obsr_mcp=info")
            .with_writer(move || logs.clone())
            .finish();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        let api = Router::new()
            .route("/internal/mcp/v1/ro/principal", get(principal_fixture))
            .route(
                "/internal/mcp/v1/ro/instance/about",
                get(|| async { (StatusCode::FORBIDDEN, "raw upstream denial marker") }),
            );
        let fixture = serve(api).await;
        let app = router(fixture.config()).expect("start MCP fixture");
        let response = app
            .clone()
            .oneshot(tool_request("about", false))
            .await
            .expect("regular denial response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .oneshot(tool_request("about", true))
            .await
            .expect("streamed denial response");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(is_streaming(&response));
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let trace = response.headers()["x-request-id"]
            .to_str()
            .expect("trace header")
            .to_owned();
        let wire = timeout(
            Duration::from_secs(2),
            to_bytes(response.into_body(), protocol::MAX_BODY),
        )
        .await
        .expect("SSE completes after a final error")
        .expect("read SSE body");
        let wire = std::str::from_utf8(&wire).expect("SSE UTF-8");
        assert!(!wire.contains("raw upstream denial marker"));
        let events: Vec<Value> = wire
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .map(|line| serde_json::from_str(line).expect("SSE JSON data"))
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["method"], "notifications/progress");
        assert_eq!(events[1]["result"]["isError"], true);
        assert_eq!(
            events[1]["result"]["structuredContent"],
            json!({
                "code": "forbidden", "upstream_status": 403, "trace_id": trace
            })
        );
        let bytes = capture.0.lock().expect("capture buffer");
        let logs = std::str::from_utf8(&bytes).expect("JSON audit UTF-8");
        for secret in [
            "fixture-token",
            "fixture-progress",
            "raw upstream denial marker",
        ] {
            assert!(
                !logs.contains(secret),
                "logged sensitive input or upstream text"
            );
        }
        let streamed = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|record| record["fields"]["trace_id"] == trace)
            .expect("correlated audit");
        assert_eq!(streamed["fields"]["subject_id"], 1);
        assert_eq!(streamed["fields"]["mode"], "ro");
        assert_eq!(streamed["fields"]["action"], "about");
        assert_eq!(streamed["fields"]["authorization"], "denied");
        assert_eq!(streamed["fields"]["upstream_status"], 403);
    }
}
