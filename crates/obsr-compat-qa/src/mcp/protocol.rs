use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use reqwest::{Method, RequestBuilder, Response, StatusCode, header};
use serde_json::{Value, json};

use super::client::{Client, Events, Reply, VERSION};

const DISCOVERY: &str = "/.well-known/oauth-protected-resource";
const DISCOVERY_RO: &str = "/.well-known/oauth-protected-resource/readonly";
const PROGRESS: &str = "compat-qa-progress";
pub(super) const INSTANCE: &str = "obsr_instance_read";
pub(super) const PAGE_SIZE: usize = 12;

pub(super) async fn run(client: &Client, write_token: &str, read_token: &str) -> Result<()> {
    routes(client, Some(write_token), Some(read_token)).await?;
    gateway_host(client).await?;
    for (path, token, other_path, other_token) in [
        ("/", write_token, "/readonly", read_token),
        ("/readonly", read_token, "/", write_token),
    ] {
        validation(client, path, token).await?;
        stream(client, path, token).await?;
        let cursor = first_cursor(client, path, token).await?;
        reject_cursor(client, other_path, other_token, &cursor)
            .await
            .context("tools/list accepted a cursor from the other endpoint")?;
        let mut invalid_cursor = cursor;
        let replacement = if invalid_cursor.starts_with('0') {
            "1"
        } else {
            "0"
        };
        let first = invalid_cursor
            .chars()
            .next()
            .context("empty tools/list cursor")?;
        invalid_cursor.replace_range(..first.len_utf8(), replacement);
        reject_cursor(client, path, token, &invalid_cursor)
            .await
            .context("tools/list accepted a modified cursor")?;
    }
    Ok(())
}

pub(super) async fn routes(
    client: &Client,
    write_token: Option<&str>,
    read_token: Option<&str>,
) -> Result<()> {
    let issuer = (write_token.is_some() || read_token.is_some())
        .then(|| std::env::var("OBSR_MCP_ISSUER"))
        .transpose()
        .context("OBSR_MCP_ISSUER is required for discovery checks")?;
    for (path, metadata, token) in [
        ("/", DISCOVERY, write_token),
        ("/readonly", DISCOVERY_RO, read_token),
    ] {
        let discovery_url = client.url(metadata)?;
        let response = client.http().get(discovery_url.clone()).send().await?;
        let Some(token) = token else {
            status(&response, StatusCode::NOT_FOUND, metadata)?;
            let response = client.http().post(client.url(path)?).send().await?;
            status(&response, StatusCode::NOT_FOUND, path)?;
            continue;
        };

        status(&response, StatusCode::OK, metadata)?;
        mime(response.headers(), "application/json", metadata)?;
        let origin = discovery_url.origin().ascii_serialization();
        let resource = if path == "/" {
            origin
        } else {
            format!("{origin}{path}")
        };
        ensure!(
            response.json::<Value>().await?
                == json!({
                    "resource": resource,
                    "authorization_servers": [issuer.as_deref().context("missing MCP issuer")?],
                    "bearer_methods_supported": ["header"],
                }),
            "{metadata}: unexpected protected-resource metadata"
        );

        let response = client.http().post(client.url(path)?).send().await?;
        let challenge = format!(r#"Bearer realm="obsr", resource_metadata="{discovery_url}""#);
        check_challenge(&response, &challenge, path)?;
        let response = request(client, path, "server/discover", VERSION)?
            .bearer_auth("invalid-compat-qa-credential")
            .json(&envelope("server/discover", VERSION, json!({})))
            .send()
            .await?;
        check_challenge(
            &response,
            &format!(r#"{challenge}, error="invalid_token""#),
            path,
        )?;

        let discover = client
            .rpc(path, Some(token), "server/discover", json!({}))
            .await?;
        let discovered = result(&discover, "server/discover")?;
        ensure!(
            discovered["supportedVersions"] == json!([VERSION])
                && discovered["capabilities"] == json!({"tools": {}}),
            "{path}: unexpected protocol discovery result"
        );
        let reply = client.rpc(path, Some(token), "tools/call", about()).await?;
        let body = result(&reply, "tools/call about")?;
        check_about(
            body.get("isError").and_then(Value::as_bool),
            &body["structuredContent"],
        )?;
        let trace = trace_header(&reply.headers)?;
        ensure!(
            body["structuredContent"]["trace_id"].as_str() == Some(trace),
            "{path}: JSON result trace does not match x-request-id"
        );
        catalog(client, path, token).await?;
        if path == "/readonly" {
            let hidden = client.rpc(path, Some(token), "tools/call", json!({
                "name": "obsr_project_write",
                "arguments": {"action": "delete_project", "project": "compat-qa-absent", "if_match": "0"}
            })).await?;
            let unknown = client.rpc(path, Some(token), "tools/call", json!({
                "name": "obsr_unknown_write",
                "arguments": {"action": "delete_project", "project": "compat-qa-absent", "if_match": "0"}
            })).await?;
            code(&hidden, StatusCode::OK, -32602, "hidden write tool")?;
            code(&unknown, StatusCode::OK, -32602, "unknown tool")?;
            ensure!(
                hidden.body["error"] == unknown.body["error"],
                "{path}: hidden tool disclosed"
            );
        }
    }

    for path in [
        "/unmapped",
        "/readonly/",
        "/readonly/extra",
        "/.well-known/oauth-protected-resource/extra",
        "/.well-known/oauth-protected-resource/readonly/extra",
    ] {
        for method in [Method::GET, Method::POST] {
            let response = client
                .http()
                .request(method, client.url(path)?)
                .send()
                .await?;
            status(&response, StatusCode::NOT_FOUND, path)?;
        }
    }
    Ok(())
}

pub(super) async fn cross_subject(
    client: &Client,
    read_token: &str,
    other_token: &str,
) -> Result<()> {
    async fn subject(client: &Client, token: &str) -> Result<i64> {
        let reply = client
            .rpc(
                "/readonly",
                Some(token),
                "tools/call",
                json!({
                    "name": INSTANCE, "arguments": {"action": "current_principal"}
                }),
            )
            .await?;
        result(&reply, "current_principal")?["structuredContent"]["data"]["subject_id"]
            .as_i64()
            .context("current_principal omitted the subject ID")
    }

    ensure!(
        subject(client, read_token).await? != subject(client, other_token).await?,
        "cross-subject cursor check requires different authenticated subjects"
    );
    let cursor = first_cursor(client, "/readonly", read_token).await?;
    reject_cursor(client, "/readonly", other_token, &cursor)
        .await
        .context("tools/list accepted another subject's cursor")
}

pub(super) async fn diagnostic_quota(client: &Client, admin_read_token: &str) -> Result<()> {
    const MAX_DIAGNOSTICS: usize = 10;
    for _ in 0..=MAX_DIAGNOSTICS {
        let reply = client
            .rpc(
                "/readonly",
                Some(admin_read_token),
                "tools/call",
                json!({
                    "name": "obsr_diag_read",
                    "arguments": {"action": "metrics", "component": "queue", "window": "5m"}
                }),
            )
            .await?;
        if reply.status != StatusCode::TOO_MANY_REQUESTS {
            result(&reply, "quota probe diagnostic call")?;
            continue;
        }
        let retry_after = reply
            .headers
            .get(header::RETRY_AFTER)
            .context("diagnostic quota response omitted Retry-After")?
            .to_str()?
            .parse::<u64>()
            .context("Retry-After is not seconds")?;
        ensure!(
            (1..=60).contains(&retry_after),
            "diagnostic quota Retry-After is out of range"
        );
        let control = client
            .rpc(
                "/readonly",
                Some(admin_read_token),
                "tools/call",
                json!({
                    "name": INSTANCE, "arguments": {"action": "current_principal"}
                }),
            )
            .await?;
        ensure!(
            control.data()?["admin"] == true,
            "the diagnostic quota did not leave ordinary reads available to the administrator"
        );
        tokio::time::sleep(Duration::from_secs(retry_after)).await;
        return Ok(());
    }
    bail!(
        "diagnostic quota did not return HTTP 429 within {} calls",
        MAX_DIAGNOSTICS + 1
    )
}

fn status(response: &Response, expected: StatusCode, label: &str) -> Result<()> {
    ensure!(
        response.status() == expected,
        "{label}: expected HTTP {expected}, got {}",
        response.status()
    );
    Ok(())
}

fn mime(headers: &header::HeaderMap, expected: &str, label: &str) -> Result<()> {
    let actual = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    ensure!(
        actual.and_then(|value| value.split(';').next()) == Some(expected),
        "{label}: expected Content-Type {expected}"
    );
    Ok(())
}

fn trace_header(headers: &header::HeaderMap) -> Result<&str> {
    headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .context("missing x-request-id for MCP call")
}

fn check_challenge(response: &Response, expected: &str, path: &str) -> Result<()> {
    status(response, StatusCode::UNAUTHORIZED, path)?;
    ensure!(
        response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            == Some(expected),
        "{path}: unexpected OAuth challenge"
    );
    Ok(())
}

fn request(client: &Client, path: &str, method: &str, version: &str) -> Result<RequestBuilder> {
    Ok(rpc_headers(
        client.http().post(client.url(path)?),
        method,
        version,
    ))
}

fn rpc_headers(request: RequestBuilder, method: &str, version: &str) -> RequestBuilder {
    request
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-protocol-version", version)
        .header("mcp-method", method)
}

fn envelope(method: &str, version: &str, mut params: Value) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientInfo": {"name": "obsr-compat-qa", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
}

fn about() -> Value {
    json!({"name": INSTANCE, "arguments": {"action": "about"}})
}

pub(super) fn check_about(is_error: Option<bool>, structured: &Value) -> Result<()> {
    ensure!(is_error != Some(true), "about returned a tool error");
    ensure!(
        ["title", "description", "revision"]
            .into_iter()
            .all(|key| structured["data"][key]
                .as_str()
                .is_some_and(|value| !value.is_empty())),
        "about omitted title, description, or revision"
    );
    Ok(())
}

fn result<'a>(reply: &'a Reply, label: &str) -> Result<&'a Value> {
    ensure!(
        reply.status == StatusCode::OK,
        "{label}: unexpected HTTP {}",
        reply.status
    );
    mime(&reply.headers, "application/json", label)?;
    ensure!(
        !reply.headers.contains_key("mcp-session-id"),
        "{label}: unexpected MCP session"
    );
    ensure!(
        reply.body["jsonrpc"] == "2.0",
        "{label}: invalid JSON-RPC version"
    );
    ensure!(
        reply.body["error"].is_null(),
        "{label}: unexpected JSON-RPC error"
    );
    reply
        .body
        .get("result")
        .filter(|v| v.is_object())
        .context("missing JSON-RPC result")
}

fn code(reply: &Reply, expected: StatusCode, expected_code: i64, label: &str) -> Result<()> {
    ensure!(
        reply.status == expected,
        "{label}: expected HTTP {expected}, got {}",
        reply.status
    );
    mime(&reply.headers, "application/json", label)?;
    let actual = reply.body["error"]["code"].as_i64();
    ensure!(
        reply.body["jsonrpc"] == "2.0"
            && actual == Some(expected_code)
            && reply.body.get("result").is_none(),
        "{label}: expected JSON-RPC error {expected_code}, got {actual:?}"
    );
    Ok(())
}

async fn wire_reply(request: RequestBuilder) -> Result<Reply> {
    let response = request.send().await?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .json()
        .await
        .context("decode JSON-RPC wire response")?;
    Ok(Reply {
        status,
        headers,
        body,
    })
}

async fn validation(client: &Client, path: &str, token: &str) -> Result<()> {
    let list = || request(client, path, "tools/list", VERSION).map(|r| r.bearer_auth(token));
    let list_body = || envelope("tools/list", VERSION, json!({}));
    let call = || request(client, path, "tools/call", VERSION).map(|r| r.bearer_auth(token));
    let call_body = || envelope("tools/call", VERSION, about());

    for (label, request, expected_status, expected_code) in [
        (
            "method mismatch",
            list()?.json(&envelope("server/discover", VERSION, json!({}))),
            StatusCode::BAD_REQUEST,
            -32020,
        ),
        (
            "missing version header",
            client
                .http()
                .post(client.url(path)?)
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("mcp-method", "tools/list")
                .bearer_auth(token)
                .json(&list_body()),
            StatusCode::BAD_REQUEST,
            -32020,
        ),
        (
            "version mismatch",
            list()?.json(&envelope("tools/list", "2025-11-25", json!({}))),
            StatusCode::BAD_REQUEST,
            -32020,
        ),
        (
            "name mismatch",
            call()?
                .header("mcp-name", "obsr_project_read")
                .json(&call_body()),
            StatusCode::BAD_REQUEST,
            -32020,
        ),
        (
            "noncanonical name encoding",
            call()?
                .header("mcp-name", "=?base64?b2Jzcl9pbnN0YW5jZV9yZWFk?=")
                .json(&call_body()),
            StatusCode::BAD_REQUEST,
            -32020,
        ),
        (
            "missing call name",
            call()?.json(&call_body()),
            StatusCode::BAD_REQUEST,
            -32020,
        ),
        (
            "legacy event ID",
            list()?
                .header("last-event-id", "compat-qa")
                .json(&list_body()),
            StatusCode::BAD_REQUEST,
            -32020,
        ),
        (
            "legacy session ID",
            list()?
                .header("mcp-session-id", "compat-qa")
                .json(&list_body()),
            StatusCode::BAD_REQUEST,
            -32020,
        ),
        (
            "batch request",
            list()?.json(&[list_body()]),
            StatusCode::BAD_REQUEST,
            -32600,
        ),
        (
            "duplicate id",
            list()?.body(r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list","params":{}}"#),
            StatusCode::BAD_REQUEST,
            -32600,
        ),
        (
            "malformed JSON",
            list()?.body("{"),
            StatusCode::BAD_REQUEST,
            -32700,
        ),
    ] {
        code(
            &wire_reply(request)
                .await
                .with_context(|| format!("{path}: {label}"))?,
            expected_status,
            expected_code,
            label,
        )?;
    }

    let old_version = "2025-11-25";
    let unsupported = wire_reply(
        request(client, path, "tools/list", old_version)?
            .bearer_auth(token)
            .json(&envelope("tools/list", old_version, json!({}))),
    )
    .await?;
    code(
        &unsupported,
        StatusCode::BAD_REQUEST,
        -32022,
        "unsupported version",
    )?;
    ensure!(
        unsupported.body["error"]["data"]
            == json!({"requested": old_version, "supported": [VERSION]}),
        "{path}: unsupported version error did not advertise the supported versions"
    );
    for method in [
        "compat-qa/unknown",
        "initialize",
        "notifications/initialized",
        "notifications/cancelled",
    ] {
        let mut body = envelope(method, VERSION, json!({}));
        if method.starts_with("notifications/") {
            body.as_object_mut()
                .context("JSON-RPC envelope")?
                .remove("id");
        }
        let reply = wire_reply(
            request(client, path, method, VERSION)?
                .bearer_auth(token)
                .json(&body),
        )
        .await?;
        code(&reply, StatusCode::NOT_FOUND, -32601, method)?;
    }

    for (name, action) in [
        ("obsr_instance_read_fake", "about"),
        (INSTANCE, "delete_project"),
    ] {
        let reply = client
            .rpc(
                path,
                Some(token),
                "tools/call",
                json!({
                    "name": name, "arguments": {"action": action}
                }),
            )
            .await?;
        code(
            &reply,
            StatusCode::OK,
            -32602,
            "forged tool or wrong action",
        )?;
    }

    for method in [Method::GET, Method::DELETE] {
        let label = format!("{method} {path}");
        let response = client
            .http()
            .request(method, client.url(path)?)
            .bearer_auth(token)
            .header(header::ACCEPT, "text/event-stream")
            .send()
            .await?;
        status(&response, StatusCode::METHOD_NOT_ALLOWED, &label)?;
    }
    let response = client
        .http()
        .post(client.url(path)?)
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json")
        .json(&list_body())
        .send()
        .await?;
    status(&response, StatusCode::NOT_ACCEPTABLE, "missing SSE Accept")?;
    let response = client
        .http()
        .post(client.url(path)?)
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(list_body().to_string())
        .send()
        .await?;
    status(
        &response,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "missing JSON Content-Type",
    )?;
    let response = list()?
        .header(header::ORIGIN, "https://untrusted.example.invalid")
        .json(&list_body())
        .send()
        .await?;
    status(&response, StatusCode::FORBIDDEN, "foreign Origin")?;
    Ok(())
}

pub(super) async fn gateway_host(client: &Client) -> Result<()> {
    // Keep the fixture URL for TLS. For routing, use HTTP/1.1 Host rather
    // than HTTP/2 :authority, which is derived from the URL.
    let http1 = client.http1()?;
    for path in ["/", "/readonly"] {
        let response = rpc_headers(http1.post(client.url(path)?), "tools/list", VERSION)
            .header(header::HOST, "untrusted.example.invalid")
            .json(&envelope("tools/list", VERSION, json!({})))
            .send()
            .await?;
        ensure!(
            matches!(
                response.status(),
                StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND | StatusCode::MISDIRECTED_REQUEST
            ),
            "{path}: untrusted Host was not rejected by the edge (HTTP {})",
            response.status()
        );
    }
    Ok(())
}

async fn list(client: &Client, path: &str, token: &str, cursor: Option<&str>) -> Result<Reply> {
    let params = cursor.map_or_else(|| json!({}), |cursor| json!({"cursor": cursor}));
    client.rpc(path, Some(token), "tools/list", params).await
}

fn next_cursor(page: &Value) -> Result<Option<&str>> {
    page.get("nextCursor")
        .map(|value| {
            value
                .as_str()
                .filter(|cursor| !cursor.is_empty())
                .context("invalid tools/list cursor")
        })
        .transpose()
}

async fn first_cursor(client: &Client, path: &str, token: &str) -> Result<String> {
    let reply = list(client, path, token, None).await?;
    let page = result(&reply, "tools/list")?;
    let cursor = next_cursor(page)?.context("tools/list did not return a second-page cursor")?;
    let continuation = list(client, path, token, Some(cursor)).await?;
    result(&continuation, "tools/list with original cursor")?;
    Ok(cursor.to_owned())
}

async fn reject_cursor(client: &Client, path: &str, token: &str, cursor: &str) -> Result<()> {
    code(
        &list(client, path, token, Some(cursor)).await?,
        StatusCode::OK,
        -32602,
        "cursor scope",
    )
}

async fn catalog(client: &Client, path: &str, token: &str) -> Result<()> {
    let mut last = String::new();
    let mut has_instance = false;
    let mut has_writes = false;
    let mut reply = list(client, path, token, None).await?;
    for index in 0..32 {
        let page = result(&reply, "tools/list")?;
        let tools = page["tools"]
            .as_array()
            .context("tools/list omitted tools")?;
        let next = next_cursor(page)?;
        ensure!(
            page["cacheScope"] == "private"
                && (1..=PAGE_SIZE).contains(&tools.len())
                && (next.is_none() || tools.len() == PAGE_SIZE),
            "{path}: invalid tools/list page scope or size"
        );
        let mut previous = last.as_str();
        for tool in tools {
            let name = tool["name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .context("tool omitted name")?;
            ensure!(
                previous < name,
                "{path}: tools are not strictly sorted at {name}"
            );
            ensure!(
                tool["inputSchema"]["$schema"] == "https://json-schema.org/draft/2020-12/schema"
                    && tool["inputSchema"]["additionalProperties"] == false
                    && tool["annotations"]["readOnlyHint"]
                        == (name.ends_with("_read") || name == "obsr_build_evaluate"),
                "{path}: invalid schema or read-only annotation for {name}"
            );
            previous = name;
            has_instance |= name == INSTANCE;
            has_writes |= name.ends_with("_write") || name == "obsr_build_evaluate";
        }
        let Some(cursor) = next else {
            ensure!(index != 0, "{path}: catalog did not exercise pagination");
            ensure!(has_instance, "{path}: missing instance read tool");
            ensure!(
                has_writes == (path == "/"),
                "{path}: incorrect write-tool visibility"
            );
            return Ok(());
        };
        last = previous.to_owned();
        reply = list(client, path, token, Some(cursor)).await?;
    }
    bail!("{path}: tools/list exceeded the page bound")
}

async fn open_stream(client: &Client, path: &str, token: &str) -> Result<Response> {
    let mut body = envelope("tools/call", VERSION, about());
    body["params"]["_meta"]["progressToken"] = json!(PROGRESS);
    let response = request(client, path, "tools/call", VERSION)?
        .bearer_auth(token)
        .header("mcp-name", INSTANCE)
        .json(&body)
        .send()
        .await?;
    status(&response, StatusCode::OK, "progress SSE")?;
    mime(response.headers(), "text/event-stream", "progress SSE")?;
    ensure!(
        !response.headers().contains_key("mcp-session-id"),
        "{path}: unexpected SSE session"
    );
    Ok(response)
}

async fn stream(client: &Client, path: &str, token: &str) -> Result<()> {
    let mut response = open_stream(client, path, token).await?;
    let trace = trace_header(response.headers())?.to_owned();
    let mut events = Events::default();
    let mut progress = false;
    let mut completed = false;
    while let Some(event) = events.next(&mut response).await? {
        ensure!(
            event["jsonrpc"] == "2.0" && !completed,
            "{path}: invalid or extra SSE message"
        );
        if event["method"] == "notifications/progress" {
            ensure!(
                event.get("id").is_none()
                    && event["params"]["progressToken"] == PROGRESS
                    && event["params"]["progress"]
                        .as_f64()
                        .is_some_and(|progress| progress >= 0.0),
                "{path}: progress event did not match the request"
            );
            progress = true;
        } else {
            ensure!(
                progress && event["id"] == 1 && event["error"].is_null(),
                "{path}: SSE result without matching progress or ID"
            );
            let result = &event["result"];
            check_about(
                result.get("isError").and_then(Value::as_bool),
                &result["structuredContent"],
            )?;
            ensure!(
                result["structuredContent"]["trace_id"].as_str() == Some(trace.as_str()),
                "{path}: SSE result trace does not match x-request-id"
            );
            completed = true;
        }
    }
    ensure!(completed, "{path}: SSE ended without a final result");

    let mut response = open_stream(client, path, token).await?;
    let trace = trace_header(response.headers())?.to_owned();
    let event = Events::default()
        .next(&mut response)
        .await?
        .context("missing progress before disconnect")?;
    ensure!(
        event["method"] == "notifications/progress",
        "{path}: no progress before disconnect"
    );
    drop(response);
    tracing::info!(trace_id = %trace, endpoint = path, "compat-qa disconnected MCP SSE");
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::{Router, extract::Request, routing::post};

    use super::*;

    #[tokio::test]
    async fn host_probe_sends_reserved_host_without_credentials() -> Result<()> {
        let check_host = post(|request: Request| async move {
            if request.version() == reqwest::Version::HTTP_11
                && request.headers().get(header::HOST)
                    == Some(&header::HeaderValue::from_static(
                        "untrusted.example.invalid",
                    ))
                && !request.headers().contains_key(header::AUTHORIZATION)
            {
                StatusCode::MISDIRECTED_REQUEST
            } else {
                StatusCode::UNAUTHORIZED
            }
        });
        let router = Router::new()
            .route("/", check_host.clone())
            .route("/readonly", check_host)
            .fallback(|| async { StatusCode::UNAUTHORIZED });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        let client = Client::new(&origin, None)?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let result = gateway_host(&client).await;
        server.abort();
        result
    }
}
