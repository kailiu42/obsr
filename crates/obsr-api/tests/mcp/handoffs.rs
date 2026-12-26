use super::*;

const PROJECT: &str = "/source/Handoff/_meta";
const MAINTAINED: &str = r#"<project><person userid="alice" role="maintainer"/><repository name="standard"><arch>x86_64</arch></repository></project>"#;
const UNMAINTAINED: &str =
    r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#;
const MARKER: &str = "synthetic-handoff-secret-marker-xxxxxxxxxxx";

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("trigger configuration directory");
    let key = dir.path().join("trigger");
    fs::write(&key, BASE64_STANDARD.encode([0x59; 32])).expect("fixture trigger key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o400))
        .expect("fixture trigger key permissions");
    let yaml = format!(
        "trigger_tokens:\n  active_kid: 'handoff'\n  keys:\n    - kid: 'handoff'\n      key_file: '{}'\n",
        key.display(),
    );
    Fixture::start_with_config(TestDb::start().await, true, None, &yaml, |api, db| {
        let backend = Backend::connect(db.db().clone(), "unused").expect("build control backend");
        api.with_build_control(Arc::new(backend))
    })
    .await
}

fn builder(fixture: &Fixture, audience: &str) -> String {
    let mut claims = fixture.claims(json!(audience));
    claims["sub"] = json!(MACHINE);
    claims["preferred_username"] = json!("builder");
    claims["azp"] = json!("obsr-builder");
    sign(&fixture.key, &claims)
}

async fn write(
    fixture: &Fixture,
    client: &Client,
    token: &str,
    action: &str,
    args: &Value,
) -> Response {
    let response = client
        .post(format!(
            "{}/internal/mcp/v1/rw/write/obsr_token_write/{action}",
            fixture.url
        ))
        .bearer_auth(token)
        .json(args)
        .send()
        .await
        .expect("handoff MCP response");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    response
}

async fn public(
    fixture: &Fixture,
    method: Method,
    uri: &str,
    authorization: &str,
    body: Option<Value>,
) -> PublicResponse {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, authorization);
    let body = if let Some(body) = body {
        request = request.header(header::CONTENT_TYPE, "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    fixture
        .public
        .clone()
        .oneshot(request.body(body).expect("public request"))
        .await
        .expect("public response")
}

async fn value(response: PublicResponse) -> Value {
    let bytes = to_bytes(response.into_body(), 16384)
        .await
        .expect("response body");
    serde_json::from_slice(&bytes).expect("public handoff JSON")
}

fn path(handoff: &Value) -> &str {
    handoff["client_path"]
        .as_str()
        .expect("trusted client path")
}

async fn start(
    fixture: &Fixture,
    client: &Client,
    token: &str,
    action: &str,
    args: &Value,
) -> Value {
    let response = write(fixture, client, token, action, args).await;
    assert_eq!(response.status(), StatusCode::OK);
    let receipt: Value = response.json().await.expect("pending receipt");
    assert_eq!(receipt["data"]["outcome"], "pending_authorization");
    assert_eq!(
        path(&receipt["data"]["handoff"]),
        format!(
            "/obsr/v1/handoffs/{}",
            receipt["data"]["handoff"]["id"]
                .as_str()
                .expect("handoff ID")
        ),
    );
    receipt
}

fn resume(args: &mut Value, receipt: &Value) {
    args["handoff_id"] = receipt["data"]["handoff"]["id"].clone();
}

async fn take(fixture: &Fixture, bearer: &str, receipt: &Value) -> Value {
    let response = public(
        fixture,
        Method::POST,
        &format!("{}/token", path(&receipt["data"]["handoff"])),
        bearer,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    value(response).await
}

async fn submit(fixture: &Fixture, bearer: &str, receipt: &Value, token: &str) -> PublicResponse {
    public(
        fixture,
        Method::POST,
        &format!("{}/credential", path(&receipt["data"]["handoff"])),
        bearer,
        Some(json!({"token":token})),
    )
    .await
}

async fn invocation_count(fixture: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM trigger_invocations")
        .fetch_one(fixture.db.db().pool())
        .await
        .expect("count invocations")
}

#[tokio::test]
async fn token_and_trigger_handoffs_require_the_trusted_client_once() {
    let audit = super::diagnostics::audit_capture();
    let fixture = fixture().await;
    fixture.put_project_as_admin(PROJECT, MAINTAINED).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let rw = fixture.token(json!(RW_AUDIENCE));
    let bearer = format!("Bearer {}", fixture.token(json!(PUBLIC_AUDIENCE)));
    let other = format!("Bearer {}", builder(&fixture, PUBLIC_AUDIENCE));
    let mut args = json!({"login":"alice","operation":"rebuild","description":"ci rebuild"});
    let create = start(&fixture, &client, &rw, "create_token", &args).await;
    let handoff = &create["data"]["handoff"];
    let url = path(handoff);
    assert_eq!(handoff["purpose"], "token_create");
    let preview = public(&fixture, Method::GET, url, &bearer, None).await;
    assert_eq!(preview.status(), StatusCode::OK);
    let preview = value(preview).await;
    assert_eq!(preview["summary"]["operation"], "rebuild");
    assert_eq!(preview["summary"]["login"], "alice");
    assert_eq!(
        public(&fixture, Method::GET, url, &other, None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        public(&fixture, Method::GET, url, &format!("Bearer {rw}"), None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let collect = format!("{url}/token");
    assert_eq!(
        public(&fixture, Method::POST, &collect, &other, None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        public(
            &fixture,
            Method::POST,
            &collect,
            &format!("Bearer {rw}"),
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let internal = client
        .post(format!("{}{collect}", fixture.url))
        .bearer_auth(&rw)
        .send()
        .await
        .expect("isolated MCP listener");
    assert_eq!(internal.status(), StatusCode::NOT_FOUND);
    resume(&mut args, &create);
    let pending: Value = write(&fixture, &client, &rw, "create_token", &args)
        .await
        .json()
        .await
        .expect("pending poll");
    assert_eq!(&pending["data"]["handoff"], handoff);
    let (a, b) = tokio::join!(
        public(&fixture, Method::POST, &collect, &bearer, None),
        public(&fixture, Method::POST, &collect, &bearer, None),
    );
    let successful = match (a.status(), b.status()) {
        (StatusCode::OK, StatusCode::NOT_FOUND) => a,
        (StatusCode::NOT_FOUND, StatusCode::OK) => b,
        (a, b) => panic!("collection race: {a}, {b}"),
    };
    assert_eq!(successful.headers()[header::CACHE_CONTROL], "no-store");
    let collected = value(successful).await;
    let secret = collected["token"].as_str().expect("trusted credential");
    let id = collected["id"].as_i64().expect("token ID").to_string();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM trigger_tokens")
            .fetch_one(fixture.db.db().pool())
            .await
            .expect("count collected tokens"),
        1,
    );
    let metadata: Value = write(&fixture, &client, &rw, "create_token", &args)
        .await
        .json()
        .await
        .expect("metadata receipt");
    assert_eq!(metadata["data"]["id"], collected["id"]);
    assert_eq!(metadata["data"]["description"], "ci rebuild");
    assert!(!metadata.to_string().contains(secret));
    assert_eq!(
        write(&fixture, &client, &rw, "create_token", &args)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let direct = public(
        &fixture,
        Method::POST,
        "/trigger?project=Handoff",
        &format!("Token {secret}"),
        None,
    )
    .await;
    assert_eq!(direct.status(), StatusCode::OK);
    assert_eq!(invocation_count(&fixture).await, 1);

    let mut trigger_args = json!({"id":id,"project":"Handoff"});
    let trigger = start(&fixture, &client, &rw, "trigger", &trigger_args).await;
    let trigger_path = path(&trigger["data"]["handoff"]);
    let preview = value(public(&fixture, Method::GET, trigger_path, &bearer, None).await).await;
    assert_eq!(preview["summary"]["target"]["project"], "Handoff");
    assert_eq!(preview["summary"]["operation"], "rebuild");
    assert!(!trigger.to_string().contains(secret));
    assert!(!preview.to_string().contains(secret));
    let wrong = submit(&fixture, &bearer, &trigger, MARKER).await;
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
    let request_id = wrong.headers()["x-request-id"]
        .to_str()
        .expect("request ID")
        .to_owned();
    let body = to_bytes(wrong.into_body(), 1024)
        .await
        .expect("credential rejection");
    assert!(!String::from_utf8_lossy(&body).contains(MARKER));
    let records = audit.request_records(&request_id);
    let route = "/obsr/v1/handoffs/{id}/credential";
    assert!(
        records
            .iter()
            .any(|record| record.contains("API access") && record.contains(route))
    );
    assert!(
        records
            .iter()
            .any(|record| record.contains("route=") && record.contains(route))
    );
    assert!(
        records
            .iter()
            .all(|record| !record.contains(MARKER) && !record.contains(secret))
    );
    assert_eq!(
        submit(&fixture, &bearer, &trigger, &id).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        submit(&fixture, &other, &trigger, secret).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        submit(&fixture, &bearer, &trigger, &"x".repeat(1024))
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let accepted = submit(&fixture, &bearer, &trigger, secret).await;
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);
    let records = audit.request_records(
        accepted.headers()["x-request-id"]
            .to_str()
            .expect("request ID"),
    );
    assert!(
        records
            .iter()
            .any(|record| record.contains("API access") && record.contains(route))
    );
    assert!(records.iter().all(|record| !record.contains(secret)));
    assert_eq!(
        submit(&fixture, &bearer, &trigger, secret).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(invocation_count(&fixture).await, 1);
    resume(&mut trigger_args, &trigger);
    let wrong_caller = builder(&fixture, RW_AUDIENCE);
    assert_eq!(
        write(&fixture, &client, &wrong_caller, "trigger", &trigger_args)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let mut mismatch = trigger_args.clone();
    mismatch["repository"] = json!("standard");
    assert_eq!(
        write(&fixture, &client, &rw, "trigger", &mismatch)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let mut injection = trigger_args.clone();
    injection["token"] = json!(MARKER);
    let response = write(&fixture, &client, &rw, "trigger", &injection).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error: Value = response.json().await.expect("MCP error envelope");
    assert!(!error.to_string().contains(MARKER));
    let trace = error["trace_id"].as_str().expect("MCP trace ID");
    let records = audit.write_records(trace);
    assert!(!records.is_empty());
    assert!(
        records
            .iter()
            .all(|record| !record.contains(MARKER) && !record.contains(secret))
    );
    let finished = write(&fixture, &client, &rw, "trigger", &trigger_args).await;
    assert_eq!(finished.status(), StatusCode::OK);
    let receipt = finished.json::<Value>().await.expect("trigger receipt");
    assert_eq!(receipt["data"]["outcome"], "committed");
    assert!(!receipt.to_string().contains(secret));
    assert_eq!(
        write(&fixture, &client, &rw, "trigger", &trigger_args)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(invocation_count(&fixture).await, 2);

    let pending = start(
        &fixture,
        &client,
        &rw,
        "trigger",
        &json!({"id":id,"project":"Handoff"}),
    )
    .await;
    assert_eq!(
        write(
            &fixture,
            &client,
            &rw,
            "revoke_token",
            &json!({"id":id,"login":"alice"})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        submit(&fixture, &bearer, &pending, secret).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn trigger_admission_rechecks_token_state_and_live_target_permissions() {
    let fixture = fixture().await;
    fixture.put_project_as_admin(PROJECT, MAINTAINED).await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let rw = fixture.token(json!(RW_AUDIENCE));
    let bearer = format!("Bearer {}", fixture.token(json!(PUBLIC_AUDIENCE)));
    let alice = start(
        &fixture,
        &client,
        &rw,
        "create_token",
        &json!({"login":"alice","operation":"rebuild"}),
    )
    .await;
    let alice = take(&fixture, &bearer, &alice).await;
    let secret = alice["token"].as_str().expect("Alice operation credential");
    let id = alice["id"].as_i64().expect("Alice ID").to_string();
    let builder_rw = builder(&fixture, RW_AUDIENCE);
    let builder_public = format!("Bearer {}", builder(&fixture, PUBLIC_AUDIENCE));
    let other = start(
        &fixture,
        &client,
        &builder_rw,
        "create_token",
        &json!({"login":"builder","operation":"rebuild"}),
    )
    .await;
    let other = take(&fixture, &builder_public, &other).await;
    let trigger_args = json!({"id":id, "project":"Handoff"});
    assert_eq!(
        write(&fixture, &client, &builder_rw, "trigger", &trigger_args)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let pending = start(&fixture, &client, &rw, "trigger", &trigger_args).await;
    assert_eq!(
        submit(
            &fixture,
            &bearer,
            &pending,
            other["token"].as_str().unwrap()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        submit(&fixture, &bearer, &pending, secret).await.status(),
        StatusCode::NO_CONTENT
    );
    let edit = |enabled| json!({"id":id,"login":"alice","body":format!(r#"<token enabled="{enabled}"/>"#)});
    assert_eq!(
        write(&fixture, &client, &rw, "edit_token", &edit(false))
            .await
            .status(),
        StatusCode::OK
    );
    let mut resumed = trigger_args.clone();
    resume(&mut resumed, &pending);
    let response = write(&fixture, &client, &rw, "trigger", &resumed).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.json::<Value>().await.expect("disabled receipt")["data"]["code"],
        "not_enabled_token"
    );
    assert_eq!(
        write(&fixture, &client, &rw, "edit_token", &edit(true))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        write(&fixture, &client, &rw, "trigger", &resumed)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let pending = start(&fixture, &client, &rw, "trigger", &trigger_args).await;
    assert_eq!(
        submit(&fixture, &bearer, &pending, secret).await.status(),
        StatusCode::NO_CONTENT
    );
    fixture.put_project_as_admin(PROJECT, UNMAINTAINED).await;
    resume(&mut resumed, &pending);
    assert_eq!(
        write(&fixture, &client, &rw, "trigger", &resumed)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        write(&fixture, &client, &rw, "trigger", &trigger_args)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(invocation_count(&fixture).await, 0);
}

#[tokio::test]
async fn expired_handoffs_do_not_create_tokens_and_free_the_subject_quota() {
    let fixture = fixture().await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let rw = fixture.token(json!(RW_AUDIENCE));
    let bearer = format!("Bearer {}", fixture.token(json!(PUBLIC_AUDIENCE)));
    let mut args = json!({"login":"alice"});
    let first = start(&fixture, &client, &rw, "create_token", &args).await;
    for _ in 1..8 {
        start(&fixture, &client, &rw, "create_token", &args).await;
    }
    let quota = write(&fixture, &client, &rw, "create_token", &args).await;
    assert_eq!(quota.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        quota.json::<Value>().await.expect("quota receipt")["data"]["code"],
        "too_many_handoffs"
    );
    start(
        &fixture,
        &client,
        &builder(&fixture, RW_AUDIENCE),
        "create_token",
        &json!({"login":"builder"}),
    )
    .await;
    let id = first["data"]["handoff"]["id"]
        .as_str()
        .expect("handoff UUID");
    sqlx::query("UPDATE mcp_handoffs SET created_at = now() - interval '2 minutes', expires_at = now() - interval '1 minute' WHERE id = $1::text::uuid")
        .bind(id)
        .execute(fixture.db.db().pool())
        .await.expect("expire handoff without waiting");
    let url = path(&first["data"]["handoff"]);
    assert_eq!(
        public(&fixture, Method::GET, url, &bearer, None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        public(
            &fixture,
            Method::POST,
            &format!("{url}/token"),
            &bearer,
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let mut expired = args.clone();
    resume(&mut expired, &first);
    assert_eq!(
        write(&fixture, &client, &rw, "create_token", &expired)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM trigger_tokens")
            .fetch_one(fixture.db.db().pool())
            .await
            .expect("count created tokens"),
        0,
    );
    let fresh = start(&fixture, &client, &rw, "create_token", &args).await;
    resume(&mut args, &fresh);
    let changed = json!({"login":"alice","description":"changed","handoff_id":args["handoff_id"]});
    assert_eq!(
        write(&fixture, &client, &rw, "create_token", &changed)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    take(&fixture, &bearer, &fresh).await;
    assert_eq!(
        write(&fixture, &client, &rw, "create_token", &args)
            .await
            .status(),
        StatusCode::OK
    );
}
