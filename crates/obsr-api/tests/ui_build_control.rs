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
use obsr_model::types::PackageCode;
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse, ui_session};
use ui_builds::{EVENTS, Events, build_reads::FakeBuildReads, snapshot};

const CSRF: &str = "x-csrf-token";
type RecordedCall = fn(BuildControlQuery) -> Call;
const ACTIONS: [(&str, RecordedCall); 3] = [
    ("abortbuild", Call::AbortRunning),
    ("restartbuild", Call::Restart),
    ("wipebinaries", Call::Wipe),
];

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

    fn control(
        &self,
        project: &str,
        package: &str,
        action: &str,
        payload: &'static str,
    ) -> Request<Body> {
        let path = format!("/ui-api/v1/projects/{project}/packages/{package}/{action}");
        Request::post(path)
            .header(header::COOKIE, &self.cookie)
            .header(CSRF, &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload))
            .expect("browser build control request")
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

async fn put_meta(api: &SourceApi, path: &str, meta: &'static str) {
    api.call(Method::PUT, path, Some(ADMIN), meta)
        .await
        .assert_ok();
}

async fn seed(api: &SourceApi) -> (Browser, Browser) {
    let alice = Browser::login(api, ALICE).await;
    let bob = Browser::login(api, BOB).await;
    put_meta(
        api,
        "/source/Example/_meta",
        r#"<project>
            <person userid="alice" role="maintainer"/>
            <person userid="bob" role="reader"/>
            <repository name="standard"><arch>x86_64</arch><arch>aarch64</arch></repository>
            <repository name="extra"><arch>x86_64</arch></repository>
        </project>"#,
    )
    .await;
    for (package, meta) in [
        (
            "pkg",
            r#"<package><person userid="bob" role="maintainer"/></package>"#,
        ),
        ("other", "<package/>"),
        (
            "locked",
            r#"<package><person userid="bob" role="maintainer"/><lock><enable/></lock></package>"#,
        ),
    ] {
        put_meta(api, &format!("/source/Example/{package}/_meta"), meta).await;
    }
    (alice, bob)
}

fn selection(package: &str, repository: Option<&str>, arch: Option<&str>) -> BuildControlQuery {
    let mut query = BuildControlQuery::new("Example".parse().expect("fixture project"));
    query.packages = vec![package.parse().expect("fixture package or flavor")];
    query.repository = repository.map(|value| value.parse().expect("fixture repository"));
    query.arch = arch.map(|value| value.parse().expect("fixture architecture"));
    query
}

#[tokio::test]
async fn dispatches_exact_package_build_controls_and_wakes_results() {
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
    let mut events = Events::new(api.send_raw(get(EVENTS, &alice.cookie)).await);
    let mut event = events.next("reset").await;

    for ((action, record), (code, code_name)) in ACTIONS.into_iter().zip([
        (PackageCode::Failed, "failed"),
        (PackageCode::Scheduled, "scheduled"),
        (PackageCode::Succeeded, "succeeded"),
    ]) {
        reads.set_results(snapshot(code));
        let response = api.send(bob.control("Example", "pkg", action, "{}")).await;
        response.assert_status(StatusCode::ACCEPTED);
        assert!(response.body.is_empty());
        assert_eq!(control.take_calls(), [record(selection("pkg", None, None))]);

        let changed = events.next("result").await;
        assert_ne!(changed.id, event.id);
        assert_eq!(
            changed.data,
            json!({
                "repository": "standard",
                "arch": "x86_64",
                "package": "pkg",
                "code": code_name,
                "details": null
            })
        );
        event = changed;
    }
    drop(events);

    for (action, record) in ACTIONS {
        for (browser, package, payload, repository, arch) in [
            (&bob, "pkg:debug", "{}", None, None),
            (
                &alice,
                "other",
                r#"{"repository":"extra"}"#,
                Some("extra"),
                None,
            ),
            (
                &alice,
                "other",
                r#"{"arch":"aarch64"}"#,
                None,
                Some("aarch64"),
            ),
            (
                &bob,
                "pkg:debug",
                r#"{"repository":"extra","arch":"x86_64"}"#,
                Some("extra"),
                Some("x86_64"),
            ),
            // The project maintainer may build a locked package without using
            // the package-maintainer authorization fallback.
            (&alice, "locked", "{}", None, None),
        ] {
            let response = api
                .send(browser.control("Example", package, action, payload))
                .await;
            response.assert_status(StatusCode::ACCEPTED);
            assert!(response.body.is_empty());
            assert_eq!(
                control.take_calls(),
                [record(selection(package, repository, arch))],
                "{action} {package} {payload}"
            );
        }
    }
    api.close().await;
}

#[tokio::test]
async fn rejects_unauthorized_or_invalid_package_build_controls_without_dispatching() {
    let control = Arc::new(FakeBuildControl::default());
    let api = SourceApi::configured(None, |api, _| api.with_build_control(control.clone())).await;
    let (alice, bob) = seed(&api).await;
    put_meta(&api, "/source/Locked/_meta", "<project/>").await;
    put_meta(
        &api,
        "/source/Locked/pkg/_meta",
        r#"<package><person userid="bob" role="maintainer"/></package>"#,
    )
    .await;
    put_meta(
        &api,
        "/source/Locked/_meta",
        r#"<project><person userid="alice" role="maintainer"/><lock><enable/></lock></project>"#,
    )
    .await;

    for (action, _) in ACTIONS {
        let mut anonymous = alice.control("Example", "pkg", action, "{}");
        anonymous.headers_mut().remove(header::COOKIE);
        problem(
            &api.send(anonymous).await,
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        );
        let mut csrf_missing = alice.control("Example", "pkg", action, "{}");
        csrf_missing.headers_mut().remove(CSRF);
        let mut csrf_wrong = alice.control("Example", "pkg", action, "{}");
        csrf_wrong.headers_mut().insert(
            CSRF,
            HeaderValue::from_str(&bob.csrf).expect("other session CSRF"),
        );
        for request in [csrf_missing, csrf_wrong] {
            problem(
                &api.send(request).await,
                StatusCode::FORBIDDEN,
                "csrf_failed",
            );
        }

        for (browser, project, package, status, code) in [
            (
                &bob,
                "Example",
                "other",
                StatusCode::FORBIDDEN,
                "permission_denied",
            ),
            (
                &bob,
                "Example",
                "locked",
                StatusCode::FORBIDDEN,
                "permission_denied",
            ),
            (&alice, "Locked", "pkg", StatusCode::FORBIDDEN, "locked"),
            (&bob, "Locked", "pkg", StatusCode::FORBIDDEN, "locked"),
            (
                &alice,
                "Missing",
                "pkg",
                StatusCode::NOT_FOUND,
                "unknown_project",
            ),
            (
                &alice,
                "Example",
                "missing:debug",
                StatusCode::NOT_FOUND,
                "unknown_package",
            ),
        ] {
            problem(
                &api.send(browser.control(project, package, action, "{}"))
                    .await,
                status,
                code,
            );
        }

        for payload in [
            "",
            "{",
            "[null,null]",
            r#"{"repository":42}"#,
            r#"{"arch":"invalid arch"}"#,
            r#"{"repo":"extra"}"#,
            r#"{"package":"other"}"#,
            r#"{"packages":["other"]}"#,
        ] {
            problem(
                &api.send(bob.control("Example", "pkg", action, payload))
                    .await,
                StatusCode::BAD_REQUEST,
                "invalid_request",
            );
        }

        for (payload, status, code) in [
            (
                r#"{"repository":"missing"}"#,
                StatusCode::NOT_FOUND,
                "unknown_repository",
            ),
            (
                r#"{"arch":"s390x"}"#,
                StatusCode::BAD_REQUEST,
                "unknown_arch",
            ),
            (
                r#"{"repository":"extra","arch":"aarch64"}"#,
                StatusCode::BAD_REQUEST,
                "unknown_arch",
            ),
        ] {
            problem(
                &api.send(alice.control("Example", "pkg", action, payload))
                    .await,
                status,
                code,
            );
        }
        assert!(
            control.take_calls().is_empty(),
            "{action} dispatched on rejection"
        );
    }
    api.close().await;
}

#[tokio::test]
async fn package_build_controls_require_build_service() {
    let api = SourceApi::start().await;
    let (alice, _) = seed(&api).await;
    for (action, _) in ACTIONS {
        problem(
            &api.send(alice.control("Example", "pkg", action, "{}"))
                .await,
            StatusCode::SERVICE_UNAVAILABLE,
            "build_service_unavailable",
        );
    }
    api.close().await;
}
