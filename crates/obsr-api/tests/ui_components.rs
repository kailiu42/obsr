//! Public Components API contracts, including partial availability and redaction.

#[path = "support/architecture_readiness.rs"]
mod architecture_readiness;
#[path = "support/backend.rs"]
mod backend;
#[path = "support/ui_session.rs"]
pub mod ui_session;
#[path = "support/workers.rs"]
mod workers;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header, request::Builder},
    response::Response,
};
use obsr_api::Api;
use obsr_backend::Backend;
use obsr_db::{
    build::workers::{PgWorkers, WorkerHello, WorkerRepository as _, next_component_registration},
    config::{ConfigurationRepository as _, PgConfiguration},
    redis::{Redis, RedisOptions, WorkerBuildCrate, WorkerBuildMetadata},
    testing::{TestDb, TestRedis},
};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use tokio::{net::TcpSocket, time::timeout};
use tower::ServiceExt as _;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const COMPONENTS: &str = "/ui-api/v1/components";
const INTERNAL_STATUS: &str = "/internal/status";
const COMMIT: &str = "0abc123def45";
const LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

fn api(db: &TestDb) -> Api {
    Api::new(
        &ui_session::config(),
        db.db().pool().clone(),
        None,
        backend::sources(db),
    )
    .expect("assemble API with the browser session guard")
}

async fn send(router: &Router, request: Builder) -> Response {
    router
        .clone()
        .oneshot(request.body(Body::empty()).expect("valid HTTP request"))
        .await
        .expect("infallible router")
}

async fn inventory(router: &Router, request: Builder) -> Value {
    let response = send(router, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read component inventory");
    serde_json::from_slice(&bytes).expect("component inventory JSON")
}

fn ids(result: &Value) -> Vec<&str> {
    result["components"]
        .as_array()
        .expect("components array")
        .iter()
        .map(|row| row["id"].as_str().expect("public component ID"))
        .collect()
}

fn assert_redacted(result: &Value, markers: &[&str]) {
    let json = result.to_string();
    for marker in markers {
        assert!(
            !json.contains(marker),
            "component inventory exposed {marker}"
        );
    }
}

#[tokio::test]
async fn anonymous_reads_are_no_store_without_opening_other_ui_operations() {
    let db = TestDb::start().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("start configuration edit");
    let mut config = PgConfiguration
        .get(&mut tx)
        .await
        .expect("get configuration");
    config.anonymous = false;
    PgConfiguration
        .update(&mut tx, &config)
        .await
        .expect("disable anonymous project reads");
    tx.commit().await.expect("commit configuration edit");
    let router = api(&db).router();
    assert_eq!(
        send(&router, Request::get("/ui-api/v1/projects"))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let result = inventory(&router, Request::get(COMPONENTS)).await;
    assert_eq!(ids(&result), ["api"]);
    assert_eq!(result["architecture_readiness"], json!([]));
    assert_eq!(
        result["errors"],
        json!(["control_plane_unconfigured", "workers_unavailable"])
    );
    let api = &result["components"][0];
    assert_eq!(api["name"], "API");
    assert_eq!(api["role"], "api");
    assert_eq!(api["status"], "running");
    assert!(api["version"].is_string(), "the API reports its own build");
    assert!(api["git_commit"].is_string(), "missing API build revision");
    assert!(api["crates"].is_array(), "crates is always an array");
    assert_eq!(api.get("reason"), Some(&Value::Null));

    let head = send(
        &router,
        Request::builder().method(Method::HEAD).uri(COMPONENTS),
    )
    .await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()[header::CACHE_CONTROL], "no-store");
    let body = to_bytes(head.into_body(), 1).await.expect("read HEAD body");
    assert!(body.is_empty(), "HEAD must not include the inventory body");
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        let response = send(
            &router,
            Request::builder()
                .method(method.clone())
                .uri(COMPONENTS)
                .header(header::ORIGIN, "https://api.example.test"),
        )
        .await;
        assert!(
            matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::METHOD_NOT_ALLOWED
            ),
            "{method} must not be public: {}",
            response.status(),
        );
    }
    let workers = send(&router, Request::get("/ui-api/v1/workerstatus")).await;
    assert_eq!(workers.status(), StatusCode::UNAUTHORIZED);

    db.close().await;
}

fn targets(rows: &[(&str, &str, &str)]) -> String {
    json!(
        rows.iter()
            .map(|&(id, role, origin)| json!({ "id": id, "role": role, "origin": origin }))
            .collect::<Vec<_>>()
    )
    .to_string()
}

async fn status_server(template: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(INTERNAL_STATUS))
        .respond_with(template)
        .mount(&server)
        .await;
    server
}

fn closed_port() -> TcpSocket {
    // Reserve a port without listening so requests are refused, not routed to another test.
    let socket = TcpSocket::new_v4().expect("create loopback TCP socket");
    socket.bind(LOCAL).expect("reserve unused loopback port");
    socket
}

#[tokio::test]
async fn control_plane_probes_isolate_failures_and_publish_only_safe_metadata() {
    let db = TestDb::start().await;
    let healthy = json!({
        "name": "private-upstream-name",
        "status": "healthy",
        "version": "1.2.3-rc.1+build.1",
        "git_commit": COMMIT,
        "crates": [
            {"name": "obsr-model", "version": "2.3.4"},
            {"name": "obsr-worker", "version": "3.4.5"},
            {"name": "obsr-config", "version": "01.2.3"},
            {"name": "obsr-model", "version": "1.2.3-rc.10.20.30.40"},
            {"name": "obsr-private-not-a-workspace-crate", "version": "1.2.3"},
            {"name": "third-party-dependency", "version": "1.2.3"}
        ],
        "url": "http://private-upstream-origin",
        "detail": "private-upstream-error-detail"
    });
    let healthy_server = status_server(ResponseTemplate::new(200).set_body_json(&healthy)).await;
    let degraded = status_server(ResponseTemplate::new(200).set_body_json(json!({
        "name": "private-degraded-name",
        "status": "degraded",
        "version": "01.2.3",
        "git_commit": "ABCDEF123456",
        "crates": []
    })))
    .await;
    let redirect_location = format!("{}{INTERNAL_STATUS}", healthy_server.uri());
    let redirect = status_server(
        ResponseTemplate::new(307).insert_header("location", redirect_location.as_str()),
    )
    .await;
    let invalid = status_server(ResponseTemplate::new(200).set_body_json(json!({
        "status": "private-not-a-status",
        "crates": [],
    })))
    .await;
    let mut padded_report = vec![b' '; 1 << 20];
    padded_report.extend(serde_json::to_vec(&healthy).expect("encode valid report"));
    let oversize = status_server(ResponseTemplate::new(200).set_body_bytes(padded_report)).await;
    // A listening socket that never responds exercises the request deadline without sleeps.
    let hanging = TcpListener::bind(LOCAL).expect("listen without serving HTTP");
    let closed = closed_port();
    let timeout_origin = format!("http://{}", hanging.local_addr().expect("timeout address"));
    let closed_origin = format!(
        "http://{}",
        closed.local_addr().expect("unavailable address")
    );
    let configured = targets(&[
        ("srcstore-2", "srcstore", &healthy_server.uri()),
        ("signer-1", "signer", &closed_origin),
        (
            "service-runner-proxy-1",
            "service-runner-proxy",
            &redirect.uri(),
        ),
        ("srcstore-10", "srcstore", &degraded.uri()),
        ("scheduler-1", "scheduler", &timeout_origin),
        ("repostore-1", "repostore", &invalid.uri()),
        ("publisher-1", "publisher", &oversize.uri()),
    ]);
    let router = api(&db)
        .with_component_targets(Some(&configured))
        .expect("configure control plane probes")
        .router();
    let result = inventory(
        &router,
        Request::get(COMPONENTS)
            .header(
                header::AUTHORIZATION,
                concat!("Bearer ", "inbound-private-token"),
            )
            .header(header::COOKIE, "__Host-obsr_session=inbound-private-cookie"),
    )
    .await;
    assert_eq!(result["errors"], json!(["workers_unavailable"]));
    assert_eq!(
        ids(&result),
        [
            "api",
            "publisher-1",
            "repostore-1",
            "scheduler-1",
            "service-runner-proxy-1",
            "signer-1",
            "srcstore-10",
            "srcstore-2",
        ]
    );
    let rows = result["components"].as_array().expect("component array");
    for (row, reason) in rows[1..6].iter().zip([
        "invalid_response",
        "invalid_response",
        "timeout",
        "unavailable",
        "unavailable",
    ]) {
        assert_eq!(row["status"], "unreachable", "{}", row["id"]);
        assert_eq!(row["reason"], reason, "{}", row["id"]);
        assert_eq!(row.get("version"), Some(&Value::Null));
        assert_eq!(row.get("git_commit"), Some(&Value::Null));
        assert_eq!(row["crates"], json!([]));
    }
    let (degraded_row, healthy_row) = (&rows[6], &rows[7]);
    assert_eq!(degraded_row["status"], "degraded");
    assert_eq!(degraded_row.get("version"), Some(&Value::Null));
    assert_eq!(degraded_row.get("git_commit"), Some(&Value::Null));
    assert_eq!(healthy_row["status"], "healthy");
    assert_eq!(healthy_row["version"], "1.2.3-rc.1+build.1");
    assert_eq!(healthy_row["git_commit"], COMMIT);
    assert_eq!(
        healthy_row["crates"],
        json!([
            {"name": "obsr-model", "version": "2.3.4"},
            {"name": "obsr-worker", "version": "3.4.5"}
        ])
    );
    for row in [healthy_row, degraded_row] {
        assert_eq!(row["name"], "Source Store");
        assert_eq!(row["role"], "control_plane");
        assert_eq!(row.get("reason"), Some(&Value::Null));
    }
    for row in rows {
        for field in ["host_arch", "last_seen_at", "slots"] {
            assert!(row.get(field).is_none(), "non-worker field {field}");
        }
    }
    assert_redacted(
        &result,
        &[
            "127.0.0.1",
            "10.20.30.40",
            "private-upstream",
            "private-degraded",
            "private-not-a-status",
            "inbound-private",
        ],
    );
    let received = healthy_server
        .received_requests()
        .await
        .expect("recorded probes");
    assert_eq!(received.len(), 1, "the redirect must not be followed");
    assert_eq!(received[0].url.path(), INTERNAL_STATUS);
    for header in ["authorization", "cookie"] {
        assert!(
            !received[0].headers.contains_key(header),
            "forwarded {header}"
        );
    }

    // Enough slow targets for several waves of probes: the whole round must
    // end at its own deadline, rather than waiting on all per-request deadlines.
    let mut queued = vec![json!({
        "id": "publisher-1",
        "role": "publisher",
        "origin": healthy_server.uri()
    })];
    queued.extend((1..=65).map(|index| {
        json!({
            "id": format!("scheduler-{index}"),
            "role": "scheduler",
            "origin": timeout_origin
        })
    }));
    let config = serde_json::to_string(&queued).expect("large configured target set");
    let router = api(&db)
        .with_component_targets(Some(&config))
        .expect("configure several waves of probes")
        .router();
    let result = timeout(
        Duration::from_millis(3_500),
        inventory(&router, Request::get(COMPONENTS)),
    )
    .await
    .expect("probe round must finish within the two-second budget plus scheduling slack");
    let rows = result["components"].as_array().expect("component array");
    assert_eq!(rows[1]["id"], "publisher-1");
    assert_eq!(rows[1]["status"], "healthy", "retain completed probe");
    let mut expected = (1..=65)
        .map(|index| format!("scheduler-{index}"))
        .collect::<Vec<_>>();
    expected.sort_unstable();
    let expected = expected.iter().map(String::as_str).collect::<Vec<_>>();
    assert_eq!(&ids(&result)[2..], expected.as_slice());
    for row in &rows[2..] {
        assert_eq!(row["status"], "unreachable", "{}", row["id"]);
        assert_eq!(row["reason"], "timeout", "{}", row["id"]);
    }
    db.close().await;
}

#[tokio::test]
async fn target_config_rejects_non_origins_credentials_and_invalid_public_ids() {
    let db = TestDb::start().await;
    let api = api(&db);
    let clean = "http://127.0.0.1:9490";
    for rows in [
        vec![("scheduler-0", "scheduler", clean)],
        vec![("scheduler-1", "dispatcher", clean)],
        vec![
            ("scheduler-1", "scheduler", clean),
            ("scheduler-1", "scheduler", clean),
        ],
        vec![("arbitrary-1", "arbitrary", clean)],
        vec![(
            "scheduler-1",
            "scheduler",
            "http://private-user:private-password@127.0.0.1",
        )],
        vec![("scheduler-1", "scheduler", "http://127.0.0.1/private-path")],
        vec![("scheduler-1", "scheduler", "http://127.0.0.1?private-query")],
        vec![(
            "scheduler-1",
            "scheduler",
            "http://127.0.0.1/#private-fragment",
        )],
    ] {
        let error = api
            .clone()
            .with_component_targets(Some(&targets(&rows)))
            .expect_err("invalid configured target must fail before serving");
        assert!(!error.to_string().contains("private-password"));
    }
    db.close().await;
}

async fn register_worker(
    db: &TestDb,
    worker: &str,
    arch: &str,
    slots: u32,
    version: &str,
    reports_components: bool,
) -> Option<i64> {
    let host_arch = arch
        .parse::<obsr_model::types::Arch>()
        .expect("fixture arch");
    let hello = WorkerHello {
        capacity: None,
        execution_class: None,
        capabilities: Default::default(),
        worker_id: worker.to_owned(),
        pool: "private-worker-pool".to_owned(),
        host_labels: vec!["private-worker-label".to_owned()],
        build_arches: vec![host_arch.clone()],
        host_arch,
        hardware: None,
        sandbox: "private-worker-sandbox".to_owned(),
        linux: None,
        worker_version: version.to_owned(),
        protocol_revision: 1,
        slots,
    };
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("start worker registration");
    PgWorkers
        .register(&mut tx, &hello, "private-worker-subject")
        .await
        .expect("register worker");
    let generation = if reports_components {
        Some(
            next_component_registration(&mut tx, worker)
                .await
                .expect("record component registration generation"),
        )
    } else {
        None
    };
    tx.commit().await.expect("commit worker registration");
    generation
}

#[tokio::test]
async fn public_readiness_combines_scheduler_and_worker_inventory() {
    let (db, cache) = tokio::join!(TestDb::start(), TestRedis::start());
    let api = Api::new(
        &ui_session::config(),
        db.db().pool().clone(),
        Some(cache.redis().clone()),
        backend::sources(&db),
    )
    .expect("assemble API with the cache");
    let router = architecture_readiness::configure(api, db.db(), cache.redis())
        .await
        .router();
    let result = inventory(&router, Request::get(COMPONENTS)).await;
    assert_eq!(
        result["architecture_readiness"],
        architecture_readiness::expected()
    );
    drop(router);
    cache.close().await;
    db.close().await;
}

#[tokio::test]
async fn public_readiness_ignores_idle_evidence_from_before_worker_reconnect() {
    let (db, cache) = tokio::join!(TestDb::start(), TestRedis::start());
    let api = Api::new(
        &ui_session::config(),
        db.db().pool().clone(),
        Some(cache.redis().clone()),
        backend::sources(&db),
    )
    .expect("assemble API with the cache");
    let router = architecture_readiness::configure_reconnect(api, db.db(), cache.redis())
        .await
        .router();
    architecture_readiness::assert_reconnect_readiness(
        &inventory(&router, Request::get(COMPONENTS)).await,
    );
    drop(router);
    cache.close().await;
    db.close().await;
}

#[tokio::test]
async fn worker_inventory_uses_registration_order_and_handles_cache_or_registry_loss() {
    let (db, cache) = tokio::join!(TestDb::start(), TestRedis::start());
    let signer = status_server(ResponseTemplate::new(200).set_body_json(json!({
        "status": "healthy",
        "crates": [],
    })))
    .await;
    let configured = targets(&[("signer-1", "signer", &signer.uri())]);
    let base = api(&db)
        .with_component_targets(Some(&configured))
        .expect("configure signer probe");
    let backend = Backend::connect(db.db().clone(), "unused").expect("build backend");
    let router = base
        .clone()
        .with_worker_components(Arc::new(backend.clone().with_redis(cache.redis().clone())))
        .router();
    let empty = inventory(&router, Request::get(COMPONENTS)).await;
    assert_eq!(ids(&empty), ["api", "signer-1"]);
    assert_eq!(empty["errors"], json!([]));

    // Public numbering uses the backend's registration ordering, not insertion order.
    let legacy = "private-worker-zulu";
    let offline = "private-worker-mike";
    let online = "private-worker-alpha";
    let _ = register_worker(
        &db,
        legacy,
        "private_port",
        1,
        "private-worker-version",
        false,
    )
    .await;
    let offline_generation = register_worker(&db, offline, "aarch64", 3, "1.2.3+10.20.30.40", true)
        .await
        .expect("offline generation");
    let online_generation = register_worker(&db, online, "x86_64", 8, "3.0.0", true)
        .await
        .expect("online generation");
    let session = "private-worker-session";
    let metadata = WorkerBuildMetadata {
        git_commit: COMMIT.to_owned(),
        crates: vec![WorkerBuildCrate {
            name: "obsr-proto".to_owned(),
            version: "2.3.4".to_owned(),
        }],
    };
    let redis = cache.redis();
    redis
        .register_worker_build(offline, offline_generation, session, None)
        .await
        .expect("register offline worker's cache snapshot");
    redis
        .register_worker_build(online, online_generation, session, Some(&metadata))
        .await
        .expect("register online worker's cache snapshot");
    assert!(
        redis
            .refresh_worker_build(online, session)
            .await
            .expect("publish heartbeat"),
        "heartbeat belongs to current registration"
    );

    let result = inventory(&router, Request::get(COMPONENTS)).await;
    assert_eq!(
        ids(&result),
        ["api", "signer-1", "worker-1", "worker-2", "worker-3"]
    );
    assert_eq!(result["errors"], json!([]));
    assert_eq!(result["architecture_readiness"][0]["arch"], "aarch64");
    assert_eq!(result["architecture_readiness"][1]["arch"], "x86_64");
    let workers = &result["components"].as_array().expect("component array")[2..];
    let first = &workers[0];
    assert_eq!(first["status"], "online");
    assert_eq!(first["host_arch"], "x86_64");
    assert_eq!(first["slots"], 8);
    assert_eq!(first["version"], "3.0.0");
    assert_eq!(first["git_commit"], COMMIT);
    assert_eq!(
        first["crates"],
        json!([{"name": "obsr-proto", "version": "2.3.4"}])
    );
    let stored = redis
        .worker_build_snapshots(&[online])
        .await
        .expect("read fixture heartbeat");
    let expected_seen = stored[0]
        .as_ref()
        .expect("worker snapshot")
        .last_seen_at
        .expect("cached heartbeat timestamp")
        .format(&Rfc3339)
        .expect("format fixture heartbeat");
    assert_eq!(first["last_seen_at"], expected_seen);

    assert_eq!(workers[1]["status"], "offline");
    assert_eq!(workers[1]["host_arch"], "aarch64");
    assert_eq!(workers[1]["slots"], 3);
    assert_eq!(workers[1].get("version"), Some(&Value::Null));
    assert_eq!(workers[1].get("last_seen_at"), Some(&Value::Null));
    assert_eq!(workers[2]["status"], "unknown");
    assert_eq!(workers[2].get("host_arch"), Some(&Value::Null));
    assert_eq!(workers[2].get("version"), Some(&Value::Null));
    assert_eq!(workers[2].get("last_seen_at"), Some(&Value::Null));
    for worker in workers {
        assert_eq!(worker["name"], "Worker");
        assert_eq!(worker["role"], "worker");
        assert_eq!(worker.get("reason"), Some(&Value::Null));
    }
    assert_redacted(&result, &["private-worker", "private_port", "10.20.30.40"]);

    let closed = closed_port();
    let disconnected = Redis::new(
        format!(
            "redis://{}/",
            closed.local_addr().expect("unavailable cache address")
        ),
        RedisOptions {
            command_timeout: Duration::from_millis(100),
            ..RedisOptions::default()
        },
    )
    .expect("configure disconnected Valkey client");
    for backend in [backend.clone(), backend.with_redis(disconnected)] {
        let standalone = base
            .clone()
            .with_worker_components(Arc::new(backend))
            .router();
        let result = inventory(&standalone, Request::get(COMPONENTS)).await;
        assert_eq!(
            ids(&result),
            ["api", "signer-1", "worker-1", "worker-2", "worker-3"]
        );
        assert_eq!(result["errors"], json!([]));
        for worker in &result["components"].as_array().expect("component array")[2..] {
            assert_eq!(worker["status"], "unknown");
            assert_eq!(worker.get("last_seen_at"), Some(&Value::Null));
            assert_eq!(worker.get("git_commit"), Some(&Value::Null));
            assert_eq!(worker["crates"], json!([]));
        }
        assert_eq!(result["components"][2]["version"], "3.0.0");
        assert_eq!(result["components"][3].get("version"), Some(&Value::Null));
        assert_redacted(&result, &["10.20.30.40"]);
    }

    let mut locked = db.db().pool().begin().await.expect("lock worker registry");
    sqlx::query("LOCK TABLE workers IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locked)
        .await
        .expect("hold worker registry past the deadline");
    let timed_out = timeout(
        Duration::from_millis(3_500),
        inventory(&router, Request::get(COMPONENTS)),
    )
    .await
    .expect("worker registry must not hold up the response");
    assert_eq!(ids(&timed_out), ["api", "signer-1"]);
    assert_eq!(timed_out["errors"], json!(["workers_unavailable"]));
    assert_eq!(timed_out.get("architecture_readiness"), Some(&Value::Null));
    assert_eq!(timed_out["components"][1]["status"], "healthy");
    locked.rollback().await.expect("release worker registry");

    db.db().pool().close().await;
    let unavailable = inventory(&router, Request::get(COMPONENTS)).await;
    assert_eq!(ids(&unavailable), ["api", "signer-1"]);
    assert_eq!(unavailable["errors"], json!(["workers_unavailable"]));
    assert_eq!(
        unavailable.get("architecture_readiness"),
        Some(&Value::Null)
    );
    assert_eq!(unavailable["components"][1]["status"], "healthy");
    cache.close().await;
    db.close().await;
}
