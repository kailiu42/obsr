use std::{
    env,
    net::{Ipv4Addr, TcpListener},
    process::{Child, Command},
    time::Duration,
};

use axum::{body::Body, http::Request};
use reqwest::{Client, Response, StatusCode, header};
use serde_json::{Value, json};
use tokio::{net::TcpStream, time};
use tower::ServiceExt as _;

use super::{Fixture, RO_AUDIENCE, RW_AUDIENCE};

const VERSION: &str = "2026-07-28";
const TOOL: &str = "obsr_instance_read";
const METADATA: &str = "/.well-known/oauth-protected-resource";
// The browser-facing metadata requires HTTPS. The API's local signed IdP
// fixture serves over HTTP and has a test-only opt-out from that requirement.
const PUBLIC_ISSUER: &str = "https://issuer.example.test/realms/obsr";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn rpc(
    client: &Client,
    target: &str,
    authority: &str,
    token: Option<&str>,
    method: &str,
    mut params: Value,
) -> Response {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "obsr-bridge-test", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    let mut request = client
        .post(target)
        .header(header::HOST, authority)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("MCP-Protocol-Version", VERSION)
        .header("Mcp-Method", method);
    if let Some(name) = params.get("name").and_then(Value::as_str) {
        request = request.header("Mcp-Name", name);
    }
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .expect("MCP HTTP response")
}

async fn result(response: Response) -> Value {
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key("Mcp-Session-Id"));
    let envelope: Value = response.json().await.expect("MCP JSON response");
    assert_eq!(envelope["id"], 1);
    assert!(envelope["error"].is_null(), "{envelope}");
    envelope["result"].clone()
}

#[tokio::test]
#[ignore = "requires the separately built obsr-mcp in OBSR_MCP_TEST_BINARY"]
async fn dual_endpoint_binary() {
    let binary = env::var_os("OBSR_MCP_TEST_BINARY").expect("set OBSR_MCP_TEST_BINARY");
    let fixture = Fixture::start().await;
    let reservation =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve ephemeral loopback port");
    let address = reservation.local_addr().expect("loopback address");
    drop(reservation);
    let mut process = Process(
        Command::new(binary)
            .arg("--listen")
            .arg(address.to_string())
            .arg("--public-origin")
            .arg(RW_AUDIENCE)
            .arg("--issuer")
            .arg(PUBLIC_ISSUER)
            .arg("--api-origin")
            .arg(&fixture.url)
            .arg("--api-ca-file")
            .arg(&fixture.tls.ca)
            .arg("--api-cert-file")
            .arg(&fixture.tls.client_cert)
            .arg("--api-key-file")
            .arg(&fixture.tls.client_key)
            .spawn()
            .expect("start obsr-mcp binary"),
    );
    time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(exit) = process.0.try_wait().expect("query obsr-mcp status") {
                panic!("obsr-mcp exited before listening: {exit}");
            }
            if TcpStream::connect(address).await.is_ok() {
                return;
            }
            time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("obsr-mcp listens within five seconds");

    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .build()
        .expect("test client");
    let authority = RW_AUDIENCE
        .strip_prefix("https://")
        .expect("fixture HTTPS origin");
    let rw_token = fixture.token(json!(RW_AUDIENCE));
    let ro_token = fixture.token(json!(RO_AUDIENCE));
    for token in [&rw_token, &ro_token] {
        let public = fixture
            .public
            .clone()
            .oneshot(
                Request::get("/group")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("public API request"),
            )
            .await
            .expect("public API response");
        assert_eq!(public.status(), StatusCode::UNAUTHORIZED);
    }

    let credentials = [
        ("/", "", RW_AUDIENCE, &rw_token, &ro_token),
        ("/readonly", "/readonly", RO_AUDIENCE, &ro_token, &rw_token),
    ];
    for (path, metadata_suffix, resource, token, other_token) in credentials {
        let metadata = client
            .get(format!("http://{address}{METADATA}{metadata_suffix}"))
            .header(header::HOST, authority)
            .send()
            .await
            .expect("discover OAuth resource");
        assert_eq!(metadata.status(), StatusCode::OK);
        let metadata: Value = metadata.json().await.expect("OAuth metadata JSON");
        assert_eq!(metadata["resource"], resource);
        assert_eq!(metadata["authorization_servers"], json!([PUBLIC_ISSUER]));
        assert_eq!(metadata["bearer_methods_supported"], json!(["header"]));

        let target = format!("http://{address}{path}");
        for invalid in [None, Some(other_token.as_str())] {
            let response = rpc(
                &client,
                &target,
                authority,
                invalid,
                "server/discover",
                json!({}),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            let challenge = response.headers()[header::WWW_AUTHENTICATE]
                .to_str()
                .expect("Bearer challenge");
            assert!(challenge.contains(&format!("{RW_AUDIENCE}{METADATA}{metadata_suffix}")));
        }

        let discovered = result(
            rpc(
                &client,
                &target,
                authority,
                Some(token),
                "server/discover",
                json!({}),
            )
            .await,
        )
        .await;
        assert!(!discovered["capabilities"]["tools"].is_null());
        assert!(discovered["capabilities"]["resources"].is_null());
        assert!(discovered["capabilities"]["prompts"].is_null());

        let listed = result(
            rpc(
                &client,
                &target,
                authority,
                Some(token),
                "tools/list",
                json!({}),
            )
            .await,
        )
        .await;
        let mut tools = listed["tools"].as_array().expect("tools array").clone();
        assert_eq!(tools.len(), 12);
        let cursor = listed["nextCursor"].as_str().expect("next tools page");
        let next = result(
            rpc(
                &client,
                &target,
                authority,
                Some(token),
                "tools/list",
                json!({"cursor": cursor}),
            )
            .await,
        )
        .await;
        tools.extend_from_slice(next["tools"].as_array().expect("final tools page"));
        assert_eq!(tools.len(), 14);
        assert!(next["nextCursor"].is_null());
        assert!(tools.iter().any(|tool| tool["name"] == TOOL));
        assert!(
            tools
                .iter()
                .all(|tool| tool["annotations"]["readOnlyHint"] == true)
        );

        for action in ["about", "current_principal"] {
            let called = result(
                rpc(
                    &client,
                    &target,
                    authority,
                    Some(token),
                    "tools/call",
                    json!({"name": TOOL, "arguments": {"action": action}}),
                )
                .await,
            )
            .await;
            assert_ne!(called["isError"], true, "{called}");
            let output = &called["structuredContent"];
            assert_eq!(output["truncated"], false);
            let trace = output["trace_id"].as_str().expect("audit trace ID");
            assert!(uuid::Uuid::parse_str(trace).is_ok());
            if action == "about" {
                assert_eq!(output["data"]["title"], "Open Build Service API");
                assert_eq!(output["data"]["revision"], "2.10.50");
            } else {
                assert_eq!(output["data"]["subject_id"], fixture.alice_id);
                assert_eq!(output["data"]["dev_allowed"], false);
            }
        }
    }

    fixture.suspend_alice().await;
    for (path, _, _, token, _) in credentials {
        let revoked = rpc(
            &client,
            &format!("http://{address}{path}"),
            authority,
            Some(token),
            "tools/call",
            json!({"name": TOOL, "arguments": {"action": "about"}}),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
    }
}
