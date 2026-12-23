#[path = "support/source.rs"]
pub mod support;

use std::time::Duration;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_db::{
    build::workers::{PgWorkers, WorkerHello, WorkerRepository as _},
    source::{
        packages::{PackageRepository as _, PgPackages},
        projects::{PgProjects, ProjectRepository as _},
    },
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::timeout;

const PROJECT: &str = "/ui-api/v1/projects/Core/resource-policy";
const PACKAGE: &str = "/ui-api/v1/projects/Core/packages/app/resource-policy";
const PROJECT_XML: &str = "/source/Core/_meta";
const PACKAGE_XML: &str = "/source/Core/app/_meta";
const PACKAGE_SOURCE: &str = "/source/Core/app";
const OPTIONS: &str = "/ui-api/v1/resource-options";
const CAPABILITY: &str = "/ui-api/v1/resource-capabilities/fast-build";
const AUX_CAPABILITY: &str = "/ui-api/v1/resource-capabilities/large-build";
const POOL: &str = "build-pool";
const AUX_POOL: &str = "alternate-pool";

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let response = api
            .send(
                Request::get("/ui-api/v1/session")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("read browser session"),
            )
            .await;
        let csrf = success(&response)["csrf_token"]
            .as_str()
            .expect("CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }
}

fn request(
    method: Method,
    path: &str,
    browser: Option<&Browser>,
    etag: Option<&str>,
    payload: Option<&Value>,
) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(browser) = browser {
        request = request
            .header(header::COOKIE, &browser.cookie)
            .header("x-csrf-token", &browser.csrf);
    }
    if let Some(etag) = etag {
        request = request.header(header::IF_MATCH, etag);
    }
    let body = if let Some(payload) = payload {
        request = request.header(header::CONTENT_TYPE, "application/json");
        Body::from(payload.to_string())
    } else {
        Body::empty()
    };
    request.body(body).expect("resource API request")
}

async fn get(api: &SourceApi, path: &str, browser: Option<&Browser>) -> TestResponse {
    api.send(request(Method::GET, path, browser, None, None))
        .await
}

fn put(path: &str, browser: Option<&Browser>, etag: &str, payload: &Value) -> Request<Body> {
    request(Method::PUT, path, browser, Some(etag), Some(payload))
}

async fn replace(
    api: &SourceApi,
    path: &str,
    browser: &Browser,
    previous: &TestResponse,
    payload: &Value,
) -> TestResponse {
    api.send(put(path, Some(browser), etag(previous), payload))
        .await
}

fn success(response: &TestResponse) -> Value {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/json");
    serde_json::from_slice(&response.body).expect("resource API JSON")
}

fn problem(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_slice(&response.body).expect("resource API Problem");
    assert_eq!(body["status"], status.as_u16());
    body
}

fn etag(response: &TestResponse) -> &str {
    response.headers[header::ETAG]
        .to_str()
        .expect("policy ETag")
}

fn audit_time(policy: &Value, login: &str) -> OffsetDateTime {
    assert_eq!(policy["updated_by"], login);
    OffsetDateTime::parse(
        policy["updated_at"].as_str().expect("policy updated_at"),
        &Rfc3339,
    )
    .expect("RFC3339 audit time")
}

async fn set_meta(api: &SourceApi, path: &str, xml: &'static str) {
    api.call(Method::PUT, path, Some(ADMIN), xml)
        .await
        .assert_ok();
}

async fn meta(api: &SourceApi, path: &str) -> axum::body::Bytes {
    let response = api.call(Method::GET, path, Some(ADMIN), "").await;
    response.assert_status(StatusCode::OK);
    response.body
}

async fn fixture() -> (SourceApi, Browser, Browser, Browser) {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    let maintainer = Browser::login(&api, ALICE).await;
    let reader = Browser::login(&api, BOB).await;
    set_meta(
        &api,
        PROJECT_XML,
        r#"<project><title>Keep project metadata</title><person userid="alice" role="maintainer"/><person userid="bob" role="reader"/></project>"#,
    )
    .await;
    set_meta(
        &api,
        PACKAGE_XML,
        "<package><title>Keep package metadata</title></package>",
    )
    .await;
    (api, admin, maintainer, reader)
}

async fn register_pools(api: &SourceApi) {
    register_workers(api, &[(POOL, POOL), (AUX_POOL, AUX_POOL)]).await;
}

async fn register_workers(api: &SourceApi, registrations: &[(&str, &str)]) {
    let mut tx = api
        .db()
        .pool()
        .begin()
        .await
        .expect("worker fixture transaction");
    for &(id, pool) in registrations {
        let host_arch = "x86_64"
            .parse::<obsr_model::types::Arch>()
            .expect("fixture arch");
        PgWorkers
            .register(
                &mut tx,
                &WorkerHello {
                    capacity: None,
                    execution_class: None,
                    capabilities: Default::default(),
                    worker_id: id.to_owned(),
                    pool: pool.to_owned(),
                    host_labels: vec![],
                    build_arches: vec![host_arch.clone()],
                    host_arch,
                    hardware: None,
                    sandbox: "test".to_owned(),
                    linux: None,
                    worker_version: "1.0.0".to_owned(),
                    protocol_revision: 1,
                    slots: 1,
                },
                id,
            )
            .await
            .expect("register fixture worker");
    }
    tx.commit().await.expect("commit test workers");
}

#[tokio::test]
async fn vanished_worker_pool_can_only_be_preserved_at_its_stored_scope() {
    const UNSET_PACKAGE: &str = "/ui-api/v1/projects/Core/packages/unset/resource-policy";
    const WORKER: &str = "policy-worker";

    let (api, admin, maintainer, _) = fixture().await;
    set_meta(&api, "/source/Core/unset/_meta", "<package/>").await;
    register_workers(&api, &[(WORKER, POOL)]).await;

    let initial = json!({
        "worker_pool": POOL,
        "isolation_policy": "vm",
        "max_jobs": 8,
        "capabilities": [],
        "cap_cpu": null,
        "cap_memory": null,
        "cap_disk": null,
    });
    for path in [PROJECT, PACKAGE] {
        let unset = get(&api, path, Some(&admin)).await;
        let saved = replace(&api, path, &admin, &unset, &initial).await;
        assert_eq!(success(&saved)["policy"], initial, "{path}");
    }
    register_workers(&api, &[(WORKER, AUX_POOL)]).await;
    let options = success(&get(&api, OPTIONS, Some(&admin)).await);
    assert_eq!(options["worker_pools"], json!([AUX_POOL]));

    let unset = get(&api, UNSET_PACKAGE, Some(&admin)).await;
    let unset_view = success(&unset);
    assert_eq!(unset_view.get("policy"), Some(&Value::Null));
    assert_eq!(unset_view["effective"]["worker_pool"], POOL);
    problem(
        &replace(
            &api,
            UNSET_PACKAGE,
            &admin,
            &unset,
            &json!({"worker_pool": POOL}),
        )
        .await,
        StatusCode::BAD_REQUEST,
    );

    // Tighten the package first so the project's isolation does not mask that change.
    for path in [PACKAGE, PROJECT] {
        let current = get(&api, path, Some(&maintainer)).await;
        assert_eq!(success(&current)["effective"]["isolation_policy"], "vm");
        let mut updated = initial.clone();
        updated["max_jobs"] = json!(4);
        let saved = replace(&api, path, &maintainer, &current, &updated).await;
        assert_eq!(success(&saved)["policy"], updated, "{path}: change limit");

        updated["isolation_policy"] = json!("kvm");
        let saved = replace(&api, path, &maintainer, &saved, &updated).await;
        let view = success(&saved);
        assert_eq!(view["policy"], updated, "{path}: tighten isolation");
        assert_eq!(view["effective"]["isolation_policy"], "kvm", "{path}");

        updated["worker_pool"] = json!(AUX_POOL);
        problem(
            &replace(&api, path, &maintainer, &saved, &updated).await,
            StatusCode::FORBIDDEN,
        );
        updated["worker_pool"] = json!("unknown-pool");
        problem(
            &replace(&api, path, &admin, &saved, &updated).await,
            StatusCode::BAD_REQUEST,
        );
    }
    api.close().await;
}

#[tokio::test]
async fn policy_fields_are_enforced_for_each_role_at_both_scopes() {
    let (api, admin, maintainer, reader) = fixture().await;
    register_pools(&api).await;
    for cap in [CAPABILITY, AUX_CAPABILITY] {
        api.send(request(Method::PUT, cap, Some(&admin), None, None))
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }
    let initial_policy = json!({
        "isolation_policy": "vm",
        "worker_pool": POOL,
        "capabilities": ["fast-build"],
        "max_jobs": 8,
        "cap_cpu": 3000,
        "cap_memory": 8589934592_u64,
        "cap_disk": 21474836480_u64,
    });
    for path in [PROJECT, PACKAGE] {
        let initial = get(&api, path, Some(&admin)).await;
        let body = success(&initial);
        assert_eq!(body.get("policy"), Some(&Value::Null));
        assert_eq!(body.get("updated_by"), Some(&Value::Null));
        assert_eq!(body.get("updated_at"), Some(&Value::Null));
        assert_eq!(body["effective"]["isolation_policy"], "vm");
        for (browser, edit, admin_fields) in [
            (Some(&admin), true, true),
            (Some(&maintainer), true, false),
            (Some(&reader), false, false),
            (None, false, false),
        ] {
            let read = get(&api, path, browser).await;
            let read_body = success(&read);
            assert_eq!(read_body["permissions"]["edit"], edit, "{path}");
            assert_eq!(
                read_body["permissions"]["admin_fields"], admin_fields,
                "{path}",
            );
            assert_eq!(
                etag(&read),
                etag(&initial),
                "permissions are not part of the ETag",
            );
        }
        let seeded = replace(&api, path, &admin, &initial, &initial_policy).await;
        assert_eq!(success(&seeded)["policy"], initial_policy);

        for (field, value, admin_only) in [
            ("isolation_policy", json!("kvm"), false),
            ("worker_pool", json!(AUX_POOL), true),
            ("capabilities", json!(["large-build"]), false),
            ("max_jobs", json!(2), false),
            ("cap_cpu", json!(2000), true),
            ("cap_memory", json!(4294967296_u64), true),
            ("cap_disk", json!(10737418240_u64), true),
        ] {
            let mut replacement = initial_policy.clone();
            replacement[field] = value;
            let mut clear = initial_policy.clone();
            clear[field] = if field == "capabilities" {
                json!([])
            } else {
                Value::Null
            };
            let current = get(&api, path, Some(&admin)).await;
            let tag = etag(&current);
            for (browser, status) in [
                (Some(&reader), StatusCode::FORBIDDEN),
                (None, StatusCode::UNAUTHORIZED),
            ] {
                for body in [&replacement, &clear] {
                    problem(&api.send(put(path, browser, tag, body)).await, status);
                }
            }
            let attempt = replace(&api, path, &maintainer, &current, &replacement).await;
            let changed = if admin_only {
                let rejection = problem(&attempt, StatusCode::FORBIDDEN);
                assert!(rejection.to_string().contains(field), "{path}: {rejection}");
                replace(&api, path, &admin, &current, &replacement).await
            } else {
                attempt
            };
            assert_eq!(success(&changed)["policy"], replacement, "{path}: {field}");
            let attempt = replace(&api, path, &maintainer, &changed, &clear).await;
            let cleared = if admin_only || field == "isolation_policy" {
                let rejection = problem(&attempt, StatusCode::FORBIDDEN);
                assert!(rejection.to_string().contains(field), "{path}: {rejection}");
                replace(&api, path, &admin, &changed, &clear).await
            } else {
                attempt
            };
            let cleared_body = success(&cleared);
            assert_eq!(cleared_body["policy"], clear, "{path}: clear {field}");
            if path == PACKAGE {
                assert_eq!(
                    cleared_body["effective"][field], initial_policy[field],
                    "clearing the package {field} restores inheritance",
                );
            }
            let reset = replace(&api, path, &admin, &cleared, &initial_policy).await;
            assert_eq!(
                success(&reset)["policy"],
                initial_policy,
                "{path}: reset {field}",
            );
        }

        let current = get(&api, path, Some(&admin)).await;
        for (browser, status) in [
            (Some(&maintainer), StatusCode::FORBIDDEN),
            (Some(&reader), StatusCode::FORBIDDEN),
            (None, StatusCode::UNAUTHORIZED),
        ] {
            problem(
                &api.send(put(path, browser, etag(&current), &json!({})))
                    .await,
                status,
            );
        }
        assert_eq!(
            success(&get(&api, path, Some(&admin)).await)["policy"],
            initial_policy,
        );
    }
    api.close().await;
}

#[tokio::test]
async fn clearing_isolation_cannot_relax_an_inheriting_package() {
    let (api, admin, maintainer, _) = fixture().await;
    let project = get(&api, PROJECT, Some(&admin)).await;
    let project = replace(
        &api,
        PROJECT,
        &admin,
        &project,
        &json!({"isolation_policy":"vm"}),
    )
    .await;
    let package = get(&api, PACKAGE, Some(&admin)).await;
    let package = replace(
        &api,
        PACKAGE,
        &admin,
        &package,
        &json!({"isolation_policy":"any"}),
    )
    .await;
    let inherited = success(&package);
    assert_eq!(inherited["policy"]["isolation_policy"], "any");
    assert_eq!(inherited["project_policy"]["isolation_policy"], "vm");
    assert_eq!(inherited["effective"]["isolation_policy"], "vm");
    let allowed = success(&get(&api, PROJECT, Some(&maintainer)).await);
    let allowed = allowed["permissions"]["allowed_isolation"]
        .as_array()
        .expect("isolation choices");
    assert_eq!(allowed.len(), 2);
    assert!(allowed.contains(&json!("vm")) && allowed.contains(&json!("kvm")));

    let clear = json!({});
    problem(
        &replace(&api, PROJECT, &maintainer, &project, &clear).await,
        StatusCode::FORBIDDEN,
    );
    let cleared = replace(&api, PROJECT, &admin, &project, &clear).await;
    assert_eq!(success(&cleared)["effective"]["isolation_policy"], "vm");
    let package = get(&api, PACKAGE, Some(&maintainer)).await;
    assert_eq!(success(&package)["effective"]["isolation_policy"], "any");

    let tightened = replace(
        &api,
        PACKAGE,
        &maintainer,
        &package,
        &json!({"isolation_policy":"kvm"}),
    )
    .await;
    assert_eq!(success(&tightened)["effective"]["isolation_policy"], "kvm");
    problem(
        &replace(&api, PACKAGE, &maintainer, &tightened, &clear).await,
        StatusCode::FORBIDDEN,
    );
    let cleared = replace(&api, PACKAGE, &admin, &tightened, &clear).await;
    assert_eq!(success(&cleared)["effective"]["isolation_policy"], "vm");
    api.close().await;
}

#[tokio::test]
async fn capability_registry_and_policy_validate_references_and_bounds() {
    let (api, admin, maintainer, reader) = fixture().await;
    register_pools(&api).await;
    problem(&get(&api, OPTIONS, None).await, StatusCode::UNAUTHORIZED);
    let invalid = "/ui-api/v1/resource-capabilities/bad%00name";
    for method in [Method::PUT, Method::DELETE] {
        problem(
            &api.send(request(method.clone(), invalid, Some(&admin), None, None))
                .await,
            StatusCode::BAD_REQUEST,
        );
        for (browser, status) in [
            (Some(&maintainer), StatusCode::FORBIDDEN),
            (Some(&reader), StatusCode::FORBIDDEN),
            (None, StatusCode::UNAUTHORIZED),
        ] {
            let response = api
                .send(request(method.clone(), CAPABILITY, browser, None, None))
                .await;
            problem(&response, status);
        }
    }
    let project = get(&api, PROJECT, Some(&maintainer)).await;
    let package = get(&api, PACKAGE, Some(&maintainer)).await;
    let capability = json!({"capabilities":["fast-build"]});
    problem(
        &replace(&api, PROJECT, &maintainer, &project, &capability).await,
        StatusCode::BAD_REQUEST,
    );
    for invalid in [
        json!({"worker_pool":"unknown-pool"}),
        json!({"worker_pool":"bad\0pool"}),
        json!({"max_jobs":0}),
        json!({"max_jobs":i32::MAX as u64 + 1}),
        json!({"cap_cpu":0}),
        json!({"cap_cpu":i64::MAX as u64 + 1}),
        json!({"cap_memory":0}),
        json!({"cap_memory":i64::MAX as u64 + 1}),
        json!({"cap_disk":0}),
        json!({"cap_disk":i64::MAX as u64 + 1}),
    ] {
        problem(
            &replace(&api, PROJECT, &admin, &project, &invalid).await,
            StatusCode::BAD_REQUEST,
        );
    }
    for _ in 0..2 {
        api.send(request(Method::PUT, CAPABILITY, Some(&admin), None, None))
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }
    for browser in [&maintainer, &reader] {
        let options = success(&get(&api, OPTIONS, Some(browser)).await);
        assert_eq!(options["capabilities"], json!(["fast-build"]));
        assert!(options.get("worker_pools").is_none());
    }
    let options = success(&get(&api, OPTIONS, Some(&admin)).await);
    assert_eq!(options["capabilities"], json!(["fast-build"]));
    assert_eq!(options["worker_pools"], json!([AUX_POOL, POOL]));

    let package = replace(&api, PACKAGE, &maintainer, &package, &capability).await;
    assert_eq!(
        success(&package)["effective"]["capabilities"],
        capability["capabilities"],
    );
    let unregister = || request(Method::DELETE, CAPABILITY, Some(&admin), None, None);
    problem(&api.send(unregister()).await, StatusCode::CONFLICT);
    let project = replace(&api, PROJECT, &maintainer, &project, &capability).await;
    assert_eq!(
        success(&project)["policy"]["capabilities"],
        capability["capabilities"],
    );
    let package = get(&api, PACKAGE, Some(&maintainer)).await;
    let cleared = replace(&api, PACKAGE, &maintainer, &package, &json!({})).await;
    let cleared = success(&cleared);
    assert_eq!(cleared["policy"]["capabilities"], json!([]));
    assert_eq!(
        cleared["effective"]["capabilities"],
        capability["capabilities"],
    );
    problem(&api.send(unregister()).await, StatusCode::CONFLICT);
    let cleared = replace(&api, PROJECT, &maintainer, &project, &json!({})).await;
    assert_eq!(success(&cleared)["effective"]["capabilities"], json!([]));

    for _ in 0..2 {
        api.send(unregister())
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }
    assert_eq!(
        success(&get(&api, OPTIONS, Some(&reader)).await)["capabilities"],
        json!([]),
    );
    problem(
        &replace(&api, PROJECT, &maintainer, &cleared, &capability).await,
        StatusCode::BAD_REQUEST,
    );
    api.close().await;
}

#[tokio::test]
async fn stale_writers_cannot_change_policy_audit_or_obs_metadata() {
    let (api, admin, maintainer, _) = fixture().await;
    let project_xml = meta(&api, PROJECT_XML).await;
    let package_xml = meta(&api, PACKAGE_XML).await;
    let original_project = get(&api, PROJECT, Some(&admin)).await;
    let original_package = get(&api, PACKAGE, Some(&admin)).await;
    problem(
        &api.send(request(
            Method::PUT,
            PROJECT,
            Some(&admin),
            None,
            Some(&json!({"max_jobs": 4})),
        ))
        .await,
        StatusCode::PRECONDITION_REQUIRED,
    );
    let tag = etag(&original_project);
    let (left, right) = tokio::join!(
        api.send(put(PROJECT, Some(&admin), tag, &json!({"max_jobs": 4}))),
        api.send(put(
            PROJECT,
            Some(&maintainer),
            tag,
            &json!({"max_jobs": 6}),
        )),
    );
    let (winner, loser, login, max_jobs) = if left.status == StatusCode::OK {
        (left, right, "admin", 4)
    } else {
        (right, left, "alice", 6)
    };
    problem(&loser, StatusCode::PRECONDITION_FAILED);
    let saved = success(&winner);
    let updated_at = audit_time(&saved, login);
    assert_eq!(saved["policy"]["max_jobs"], max_jobs);
    assert_ne!(etag(&winner), tag);
    problem(
        &replace(
            &api,
            PACKAGE,
            &maintainer,
            &original_package,
            &json!({"max_jobs": 2}),
        )
        .await,
        StatusCode::PRECONDITION_FAILED,
    );

    let package = get(&api, PACKAGE, Some(&maintainer)).await;
    let view = success(&package);
    assert_eq!(view.get("policy"), Some(&Value::Null));
    assert_eq!(view["project_policy"], saved["policy"]);
    assert_eq!(view["effective"]["max_jobs"], max_jobs);
    let package_limit = json!({"max_jobs": 2});
    let package = replace(&api, PACKAGE, &maintainer, &package, &package_limit).await;
    let package_policy = success(&package);
    let package_updated_at = audit_time(&package_policy, "alice");
    assert_eq!(package_policy["effective"]["max_jobs"], 2);

    let (other, other_login) = if login == "admin" {
        (&maintainer, "alice")
    } else {
        (&admin, "admin")
    };
    let unchanged = replace(
        &api,
        PROJECT,
        other,
        &winner,
        &json!({"max_jobs": max_jobs}),
    )
    .await;
    let unchanged_body = success(&unchanged);
    assert_eq!(audit_time(&unchanged_body, login), updated_at);
    assert_eq!(etag(&unchanged), etag(&winner));
    let cleared = replace(&api, PROJECT, other, &unchanged, &json!({})).await;
    let clear_body = success(&cleared);
    assert!(audit_time(&clear_body, other_login) >= updated_at);
    assert_eq!(clear_body["policy"]["max_jobs"], Value::Null);
    assert_ne!(etag(&cleared), etag(&unchanged));
    let persisted = get(&api, PROJECT, Some(other)).await;
    assert_eq!(success(&persisted), clear_body);
    assert_eq!(etag(&persisted), etag(&cleared));
    let package_read = get(&api, PACKAGE, Some(&maintainer)).await;
    assert_eq!(success(&package_read)["effective"]["max_jobs"], 2);

    let cleared = replace(&api, PACKAGE, &admin, &package_read, &json!({})).await;
    let clear_body = success(&cleared);
    let cleared_at = audit_time(&clear_body, "admin");
    assert!(cleared_at >= package_updated_at);
    assert_eq!(clear_body["effective"]["max_jobs"], Value::Null);
    assert_ne!(etag(&cleared), etag(&package_read));
    let noop_clear = replace(&api, PACKAGE, &maintainer, &cleared, &json!({})).await;
    assert_eq!(audit_time(&success(&noop_clear), "admin"), cleared_at);
    assert_eq!(etag(&noop_clear), etag(&cleared));
    assert_eq!(meta(&api, PROJECT_XML).await, project_xml);
    assert_eq!(meta(&api, PACKAGE_XML).await, package_xml);

    let parent = replace(&api, PROJECT, &admin, &persisted, &json!({"max_jobs": 4})).await;
    parent.assert_status(StatusCode::OK);
    let package = get(&api, PACKAGE, Some(&maintainer)).await;
    let package = replace(&api, PACKAGE, &maintainer, &package, &package_limit).await;
    assert_eq!(success(&package)["effective"]["max_jobs"], 2);
    api.call(Method::DELETE, PACKAGE_SOURCE, Some(ADMIN), "")
        .await
        .assert_ok();
    set_meta(&api, PACKAGE_XML, "<package/>").await;
    let recreated = success(&get(&api, PACKAGE, Some(&admin)).await);
    assert_eq!(recreated.get("policy"), Some(&Value::Null));
    assert_eq!(recreated.get("updated_at"), Some(&Value::Null));
    assert_eq!(recreated["effective"]["max_jobs"], 4);
    api.close().await;
}

#[tokio::test]
async fn policy_reads_do_not_wait_for_row_locks_and_return_write_etags() {
    const NESTED_PROJECT: &str = "/ui-api/v1/projects/Core:Nested/resource-policy";
    const NESTED_PACKAGE: &str = "/ui-api/v1/projects/Core:Nested/packages/app/resource-policy";

    let (api, admin, maintainer, _) = fixture().await;
    set_meta(&api, "/source/Core:Nested/_meta", "<project/>").await;
    set_meta(&api, "/source/Core:Nested/app/_meta", "<package/>").await;
    let project = get(&api, NESTED_PROJECT, Some(&admin)).await;
    let package = get(&api, NESTED_PACKAGE, Some(&admin)).await;
    let project_view = success(&project);
    let package_view = success(&package);

    let pool = api.db().pool();
    let mut locks = pool.begin().await.expect("begin competing transaction");
    let ancestor = PgProjects
        .get_by_name(&mut locks, &"Core".parse().expect("ancestor name"))
        .await
        .expect("look up ancestor")
        .expect("live ancestor");
    let nested = PgProjects
        .get_by_name(&mut locks, &"Core:Nested".parse().expect("project name"))
        .await
        .expect("look up nested project")
        .expect("live nested project");
    let app = PgPackages
        .get_by_name(&mut locks, nested.id, &"app".parse().expect("package name"))
        .await
        .expect("look up nested package")
        .expect("live nested package");
    PgProjects
        .lock(&mut locks, ancestor.id)
        .await
        .expect("lock ancestor project row");
    PgProjects
        .lock(&mut locks, nested.id)
        .await
        .expect("lock nested project row");
    PgPackages
        .lock(&mut locks, app.id)
        .await
        .expect("lock nested package row");

    let (public_project, editor_project, public_package, editor_package) =
        timeout(Duration::from_secs(5), async {
            tokio::join!(
                get(&api, NESTED_PROJECT, None),
                get(&api, NESTED_PROJECT, Some(&maintainer)),
                get(&api, NESTED_PACKAGE, None),
                get(&api, NESTED_PACKAGE, Some(&maintainer)),
            )
        })
        .await
        .expect("project and package GETs must finish while row locks are held");
    for (public, editor, before, view, path) in [
        (
            &public_project,
            &editor_project,
            &project,
            &project_view,
            NESTED_PROJECT,
        ),
        (
            &public_package,
            &editor_package,
            &package,
            &package_view,
            NESTED_PACKAGE,
        ),
    ] {
        for (read, can_edit) in [(public, false), (editor, true)] {
            let body = success(read);
            assert_eq!(body["permissions"]["edit"], can_edit, "{path}");
            assert_eq!(body["effective"], view["effective"], "{path}");
            assert_eq!(etag(read), etag(before), "{path}");
        }
    }
    locks.rollback().await.expect("release competing row locks");

    // Use the package tag before the project write invalidates it.
    let saved_package = replace(
        &api,
        NESTED_PACKAGE,
        &maintainer,
        &editor_package,
        &json!({"max_jobs": 2}),
    )
    .await;
    assert_eq!(success(&saved_package)["policy"]["max_jobs"], 2);
    let stale_change = json!({"max_jobs": 3});
    problem(
        &replace(
            &api,
            NESTED_PACKAGE,
            &maintainer,
            &public_package,
            &stale_change,
        )
        .await,
        StatusCode::PRECONDITION_FAILED,
    );

    let saved_project = replace(
        &api,
        NESTED_PROJECT,
        &maintainer,
        &public_project,
        &json!({"max_jobs": 4}),
    )
    .await;
    assert_eq!(success(&saved_project)["policy"]["max_jobs"], 4);

    for (path, stale) in [
        (NESTED_PACKAGE, &saved_package),
        (NESTED_PROJECT, &editor_project),
    ] {
        problem(
            &replace(&api, path, &maintainer, stale, &stale_change).await,
            StatusCode::PRECONDITION_FAILED,
        );
    }
    api.close().await;
}

#[tokio::test]
async fn locks_block_policy_writes_and_hidden_targets_look_missing() {
    let (api, admin, maintainer, reader) = fixture().await;
    set_meta(
        &api,
        "/source/Core/locked/_meta",
        "<package><lock><enable/></lock></package>",
    )
    .await;
    let locked_package = "/ui-api/v1/projects/Core/packages/locked/resource-policy";
    async fn assert_locked(api: &SourceApi, path: &str, browsers: [&Browser; 2]) {
        for browser in browsers {
            let read = get(api, path, Some(browser)).await;
            assert_eq!(success(&read)["permissions"]["edit"], false);
            problem(
                &replace(api, path, browser, &read, &json!({"max_jobs": 2})).await,
                StatusCode::FORBIDDEN,
            );
        }
    }
    assert_locked(&api, locked_package, [&admin, &maintainer]).await;
    set_meta(
        &api,
        PROJECT_XML,
        r#"<project><person userid="alice" role="maintainer"/><lock><enable/></lock></project>"#,
    )
    .await;
    for path in [PROJECT, PACKAGE] {
        assert_locked(&api, path, [&admin, &maintainer]).await;
    }

    set_meta(
        &api,
        "/source/Hidden/_meta",
        "<project><access><disable/></access></project>",
    )
    .await;
    set_meta(&api, "/source/Hidden/app/_meta", "<package/>").await;
    for path in [PROJECT, PACKAGE] {
        let valid = get(&api, path, Some(&admin)).await;
        valid.assert_status(StatusCode::OK);
        let hidden = path.replace("/Core/", "/Hidden/");
        let missing = path.replace("/Core/", "/Missing/");
        let payload = json!({"max_jobs": 2});
        let read = |path: &str| request(Method::GET, path, Some(&reader), None, None);
        let write = |path: &str| put(path, Some(&reader), etag(&valid), &payload);
        for (hidden_req, missing_req) in [
            (read(&hidden), read(&missing)),
            (write(&hidden), write(&missing)),
        ] {
            let body = problem(&api.send(hidden_req).await, StatusCode::NOT_FOUND);
            let absent = problem(&api.send(missing_req).await, StatusCode::NOT_FOUND);
            // Problems may name the target from the URL, but not reveal if it exists.
            assert_eq!(
                body.to_string().replace("Hidden", "Missing"),
                absent.to_string(),
                "{path}",
            );
        }
    }
    api.close().await;
}
