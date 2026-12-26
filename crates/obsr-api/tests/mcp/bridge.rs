use std::{
    env,
    net::{Ipv4Addr, TcpListener},
    process::{Child, Command},
    sync::Arc,
    time::Duration,
};

use axum::{body::Body, http::Request};
use obsr_backend::Backend;
use obsr_db::testing::TestDb;
use obsr_model::types::GlobalRole;
use reqwest::{Client, Response, StatusCode, header};
use serde_json::{Value, json};
use tokio::{net::TcpStream, time};
use tower::ServiceExt as _;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_string_contains, method, path},
};

use super::{Fixture, RO_AUDIENCE, RW_AUDIENCE};

const VERSION: &str = "2026-07-28";
const TOOL: &str = "obsr_instance_read";
const DIAGNOSTICS: &str = "obsr_diag_read";
const WRITE_TOOLS: &[&str] = &[
    "obsr_artifact_write",
    "obsr_build_evaluate",
    "obsr_build_write",
    "obsr_key_write",
    "obsr_meta_write",
    "obsr_project_write",
    "obsr_resource_write",
    "obsr_scm_write",
    "obsr_service_write",
    "obsr_source_write",
    "obsr_token_write",
    "obsr_yocto_write",
];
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
    let monitor = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/query"))
        .and(body_string_contains("obsr_scheduler_lookat_queue"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": {"resultType": "vector", "result": [
                {"metric": {"instance": "never-return-this-label"}, "value": [1760000000.0, "3"]}
            ]}
        })))
        .expect(2)
        .mount(&monitor)
        .await;
    let fixture = Fixture::start_on(TestDb::start().await, false, None, |api, db| {
        let backend = Arc::new(Backend::connect(db.db().clone(), "unused").expect("build backend"));
        api.with_diagnostics_backend(backend, db.db())
            .with_diagnostics_metrics(Some(&monitor.uri()))
            .expect("install diagnostics monitor")
    })
    .await;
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
        let rw = resource == RW_AUDIENCE;
        let mut tools = Vec::new();
        let mut page = listed;
        for page_number in 1..=4 {
            let entries = page["tools"].as_array().expect("tools array");
            assert!((1..=12).contains(&entries.len()));
            tools.extend_from_slice(entries);
            let Some(cursor) = page["nextCursor"].as_str() else {
                break;
            };
            assert!(page_number < 4, "catalog did not end");
            assert_eq!(entries.len(), 12);
            page = result(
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
        }
        assert!(tools.iter().any(|tool| tool["name"] == TOOL));
        assert!(tools.iter().all(|tool| tool["name"] != DIAGNOSTICS));
        let names: Vec<_> = tools
            .iter()
            .map(|tool| tool["name"].as_str().expect("tool name"))
            .collect();
        assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
        for tool in &tools {
            let name = tool["name"].as_str().expect("tool name");
            assert_eq!(
                tool["annotations"]["readOnlyHint"],
                !name.ends_with("_write")
            );
            if name == "obsr_build_evaluate" {
                assert_eq!(tool["annotations"]["idempotentHint"], true);
            }
        }
        let write_tools: Vec<_> = names
            .into_iter()
            .filter(|name| name.ends_with("_write") || name.ends_with("_evaluate"))
            .collect();
        assert_eq!(write_tools, if rw { WRITE_TOOLS } else { &[] });

        let conditional = rpc(
            &client,
            &target,
            authority,
            Some(token),
            "tools/call",
            json!({"name":"obsr_meta_write","arguments":{
                "action":"put_project_meta","project":"Bridge","body":"<project/>"
            }}),
        )
        .await;
        if rw {
            let error = result(conditional).await;
            assert_eq!(error["isError"], true);
            assert_eq!(
                error["structuredContent"]["data"]["code"],
                "precondition_required"
            );
        } else {
            assert_eq!(rpc_error(conditional).await, -32602);
        }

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

        let list = |params| {
            rpc(
                &client,
                &target,
                authority,
                Some(token),
                "tools/list",
                params,
            )
        };
        let call = |component: &str| {
            rpc(
                &client,
                &target,
                authority,
                Some(token),
                "tools/call",
                json!({
                    "name": DIAGNOSTICS,
                    "arguments": {"action": "metrics", "component": component, "window": "5m"}
                }),
            )
        };
        assert_eq!(rpc_error(call("queue").await).await, -32602);
        let configure = || {
            rpc(
                &client,
                &target,
                authority,
                Some(token),
                "tools/call",
                json!({"name":"obsr_instance_write","arguments":{
                    "action":"update_configuration","body":"<configuration/>"
                }}),
            )
        };
        assert_eq!(rpc_error(configure().await).await, -32602);

        fixture.set_roles(&[GlobalRole::Admin]).await;
        let admin = result(list(json!({})).await).await;
        let admin_cursor = admin["nextCursor"]
            .as_str()
            .expect("admin catalog continuation");
        let admin_next = result(list(json!({"cursor": admin_cursor})).await).await;
        assert!(
            admin["tools"]
                .as_array()
                .expect("admin tools")
                .iter()
                .chain(
                    admin_next["tools"]
                        .as_array()
                        .expect("remaining admin tools")
                )
                .any(|tool| tool["name"] == DIAGNOSTICS)
        );
        let configuration = configure().await;
        if rw {
            let error = result(configuration).await;
            assert_eq!(error["isError"], true);
            assert_eq!(
                error["structuredContent"]["data"]["code"],
                "precondition_required"
            );
        } else {
            assert_eq!(rpc_error(configuration).await, -32602);
        }
        let evidence = result(call("queue").await).await;
        assert_ne!(evidence["isError"], true, "{evidence}");
        assert_eq!(
            evidence["structuredContent"]["data"]["result"]["value"],
            3.0
        );
        assert!(!evidence.to_string().contains("never-return-this-label"));
        let unavailable = result(call("failure").await).await;
        assert_eq!(unavailable["isError"], true);
        assert_eq!(unavailable["structuredContent"]["upstream_status"], 503);

        fixture.set_roles(&[]).await;
        assert_eq!(
            rpc_error(list(json!({"cursor": admin_cursor})).await).await,
            -32602
        );
        assert_eq!(rpc_error(call("queue").await).await, -32602);
        assert_eq!(rpc_error(configure().await).await, -32602);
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

async fn rpc_error(response: Response) -> i64 {
    assert_eq!(response.status(), StatusCode::OK);
    let envelope: Value = response.json().await.expect("MCP error response");
    envelope["error"]["code"]
        .as_i64()
        .expect("JSON-RPC error code")
}
