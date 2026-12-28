#[path = "support/build_control.rs"]
mod build_control;
#[path = "support/source.rs"]
pub mod support;
#[path = "support/ui_builds.rs"]
pub mod ui_builds;

use std::{sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{HeaderValue, Method, Request, StatusCode, header},
};
use build_control::{Call, FakeBuildControl};
use obsr_api::SseOptions;
use obsr_backend::BuildControlQuery;
use obsr_model::{
    types::PackageCode,
    xml::{self, Directory, directory::DirectoryItem},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse, ui_session};
use ui_builds::{EVENTS, Events, RESULTS, build_reads::FakeBuildReads, snapshot};

const REBUILD: &str = "/ui-api/v1/projects/Example/rebuild";
const ARCHITECTURES: &str = "/ui-api/v1/architectures";
const CSRF: &str = "x-csrf-token";

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = api.send(get("/ui-api/v1/session", &cookie)).await;
        session.assert_status(StatusCode::OK);
        let csrf = body(&session)["csrf_token"]
            .as_str()
            .expect("session CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    fn rebuild(&self, path: &str, payload: Value) -> Request<Body> {
        Request::post(path)
            .header(header::COOKIE, &self.cookie)
            .header(CSRF, &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .expect("browser rebuild request")
    }
}

fn get(path: &str, cookie: &str) -> Request<Body> {
    Request::get(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("browser GET")
}

fn body(response: &TestResponse) -> Value {
    serde_json::from_slice(&response.body).expect("JSON response")
}

fn problem(response: &TestResponse, status: StatusCode, code: &str) {
    response.assert_status(status);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let problem = body(response);
    assert_eq!(problem["status"], status.as_u16());
    assert_eq!(problem["code"], code, "{problem}");
}

async fn seed(api: &SourceApi) -> (Browser, Browser) {
    let alice = Browser::login(api, ALICE).await;
    let bob = Browser::login(api, BOB).await;
    api.call(
        Method::PUT,
        "/source/Example/_meta",
        Some(ADMIN),
        r#"<project>
            <person userid="alice" role="maintainer"/>
            <repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository>
            <repository name="extra"><arch>x86_64</arch></repository>
        </project>"#,
    )
    .await
    .assert_ok();
    for (package, meta) in [
        (
            "pkg",
            r#"<package><person userid="bob" role="maintainer"/></package>"#,
        ),
        ("other", "<package/>"),
    ] {
        api.call(
            Method::PUT,
            &format!("/source/Example/{package}/_meta"),
            Some(ADMIN),
            meta,
        )
        .await
        .assert_ok();
    }
    (alice, bob)
}

#[tokio::test]
async fn dispatches_package_and_target_selections_and_wakes_results() {
    let control = Arc::new(FakeBuildControl::default());
    let reads = Arc::new(FakeBuildReads::default());
    reads.set_results(snapshot(PackageCode::Building));
    let api = SourceApi::configured(None, |api, _| {
        api.with_build_control(control.clone())
            .with_build_reads(reads.clone())
            .with_sse_options(SseOptions {
                poll_interval: Duration::from_secs(300),
                ..SseOptions::default()
            })
    })
    .await;
    let (alice, bob) = seed(&api).await;
    let mut stream = Events::new(api.send_raw(get(EVENTS, &alice.cookie)).await);
    let initial = stream.next("reset").await;
    reads.set_results(snapshot(PackageCode::Scheduled));

    let mut package = BuildControlQuery::new("Example".parse().expect("fixture project"));
    package.packages = vec![
        "pkg".parse().expect("fixture package"),
        "pkg:debug".parse().expect("fixture package flavor"),
    ];
    let response = api
        .send(bob.rebuild(REBUILD, json!({"packages": ["pkg", "pkg:debug"]})))
        .await;
    response.assert_status(StatusCode::ACCEPTED);
    assert!(response.body.is_empty());
    assert_eq!(control.take_calls(), [Call::Rebuild(package)]);

    let changed = stream.next("result").await;
    assert_ne!(changed.id, initial.id);
    assert_eq!(
        changed.data,
        json!({
            "repository": "standard",
            "arch": "x86_64",
            "package": "pkg",
            "code": "scheduled",
            "details": null
        })
    );
    let results = api.send(get(RESULTS, &alice.cookie)).await;
    results.assert_status(StatusCode::OK);
    assert_eq!(body(&results)["rows"][0]["codes"], json!(["scheduled"]));

    for (payload, repository, arch) in [
        (
            json!({"repository": "extra", "arch": "x86_64"}),
            Some("extra"),
            Some("x86_64"),
        ),
        (json!({"arch": "aarch64"}), None, Some("aarch64")),
        (json!({"repository": "extra"}), Some("extra"), None),
        (json!({}), None, None),
    ] {
        let mut expected = BuildControlQuery::new("Example".parse().expect("fixture project"));
        expected.repository = repository.map(|value| value.parse().expect("fixture repository"));
        expected.arch = arch.map(|value| value.parse().expect("fixture architecture"));
        let response = api.send(alice.rebuild(REBUILD, payload)).await;
        response.assert_status(StatusCode::ACCEPTED);
        assert!(response.body.is_empty());
        assert_eq!(control.take_calls(), [Call::Rebuild(expected)]);
    }
    drop(stream);
    api.close().await;
}

#[tokio::test]
async fn validates_targets_and_rejects_unauthorized_rebuilds_without_dispatching() {
    let control = Arc::new(FakeBuildControl::default());
    let api = SourceApi::configured(None, |api, _| api.with_build_control(control.clone())).await;
    let (alice, bob) = seed(&api).await;
    api.call(
        Method::PUT,
        "/source/Example/locked/_meta",
        Some(ADMIN),
        r#"<package><person userid="bob" role="maintainer"/><lock><enable/></lock></package>"#,
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Locked/_meta",
        Some(ADMIN),
        r#"<project><person userid="alice" role="maintainer"/><lock><enable/></lock></project>"#,
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Hidden/_meta",
        Some(ADMIN),
        "<project><access><disable/></access></project>",
    )
    .await
    .assert_ok();
    let mut anonymous = alice.rebuild(REBUILD, json!({}));
    anonymous.headers_mut().remove(header::COOKIE);
    problem(
        &api.send(anonymous).await,
        StatusCode::UNAUTHORIZED,
        "authentication_required",
    );
    let mut csrf_missing = alice.rebuild(REBUILD, json!({}));
    csrf_missing.headers_mut().remove(CSRF);
    let mut csrf_wrong = alice.rebuild(REBUILD, json!({}));
    csrf_wrong.headers_mut().insert(
        CSRF,
        HeaderValue::from_str(&bob.csrf).expect("other session CSRF"),
    );
    let mut cross_origin = alice.rebuild(REBUILD, json!({}));
    cross_origin.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://cross.example"),
    );
    for request in [csrf_missing, csrf_wrong, cross_origin] {
        problem(
            &api.send(request).await,
            StatusCode::FORBIDDEN,
            "csrf_failed",
        );
    }

    for payload in [
        json!({}),
        json!({"packages": []}),
        json!({"packages": ["pkg", "other"]}),
        json!({"packages": ["locked"]}),
        json!({"packages": ["pkg", "missing"]}),
        json!({"repository": "missing", "packages": ["other"]}),
    ] {
        problem(
            &api.send(bob.rebuild(REBUILD, payload)).await,
            StatusCode::FORBIDDEN,
            "permission_denied",
        );
    }
    for (request, status, code) in [
        (
            alice.rebuild(REBUILD, json!({"repository": "missing"})),
            StatusCode::NOT_FOUND,
            "unknown_repository",
        ),
        (
            alice.rebuild(REBUILD, json!({"arch": "s390x"})),
            StatusCode::BAD_REQUEST,
            "unknown_arch",
        ),
        (
            alice.rebuild(REBUILD, json!({"repository": "extra", "arch": "aarch64"})),
            StatusCode::BAD_REQUEST,
            "unknown_arch",
        ),
        (
            alice.rebuild(REBUILD, json!({"packages": ["pkg", "missing"]})),
            StatusCode::NOT_FOUND,
            "unknown_package",
        ),
        (
            alice.rebuild("/ui-api/v1/projects/Locked/rebuild", json!({})),
            StatusCode::FORBIDDEN,
            "locked",
        ),
        (
            alice.rebuild("/ui-api/v1/projects/Hidden/rebuild", json!({})),
            StatusCode::NOT_FOUND,
            "unknown_project",
        ),
    ] {
        problem(&api.send(request).await, status, code);
    }
    assert!(control.take_calls().is_empty());
    api.close().await;
}

#[tokio::test]
async fn rebuild_requires_build_control() {
    let api = SourceApi::start().await;
    let (alice, _) = seed(&api).await;
    problem(
        &api.send(alice.rebuild(REBUILD, json!({}))).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "build_service_unavailable",
    );
    api.close().await;
}

#[tokio::test]
async fn architecture_catalog_matches_xml_and_reports_scheduler_availability() {
    let api = SourceApi::configured(None, |api, _| {
        api.with_scheduler_arches(vec!["riscv64".parse().expect("valid test architecture")])
    })
    .await;
    let alice = Browser::login(&api, ALICE).await;
    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<configuration><schedulers><arch>x86_64</arch></schedulers></configuration>",
    )
    .await
    .assert_status(StatusCode::OK);
    let xml = api
        .call(Method::GET, "/architectures", Some(ALICE), "")
        .await;
    xml.assert_status(StatusCode::OK);
    let directory: Directory = xml::from_str(xml.text()).expect("XML architecture catalog");
    let names: Vec<_> = directory
        .items
        .iter()
        .filter_map(|item| match item {
            DirectoryItem::Entry(entry) => entry.name.as_deref(),
            _ => None,
        })
        .collect();

    let response = api.send(get(ARCHITECTURES, &alice.cookie)).await;
    response.assert_status(StatusCode::OK);
    let catalog = body(&response);
    let catalog = catalog.as_array().expect("architecture catalog rows");
    assert_eq!(catalog.len(), names.len());
    for (entry, name) in catalog.iter().zip(names) {
        assert_eq!(
            entry,
            &json!({"name": name, "available": name == "riscv64"})
        );
    }
    assert!(catalog.iter().any(|entry| entry["name"] == "riscv64"));
    api.close().await;
}
