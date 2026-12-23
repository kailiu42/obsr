#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const PRIVATE: &str = "/obsr/v1/projects/Private%3ATools/packages/app/build-isolation";
const PROTECTED: &str = "/obsr/v1/projects/Core/packages/protected/build-isolation";
const OPEN: &str = "/obsr/v1/projects/Core/packages/app/build-isolation";
const MISSING_PACKAGE: &str = "/obsr/v1/projects/Core/packages/missing/build-isolation";
const MISSING_PROJECT: &str = "/obsr/v1/projects/Missing/packages/app/build-isolation";

const PACKAGE_META: &str = "/source/Core/app/_meta";
const PROJECT_POLICY: &str = "/ui-api/v1/projects/Core/resource-policy";
const PACKAGE_POLICY: &str = "/ui-api/v1/projects/Core/packages/app/resource-policy";
const BEARER_CHALLENGE: &str = "Bearer realm=\"obsr\", resource_metadata=\"https://api.example.test/.well-known/oauth-protected-resource\"";

async fn set_meta(api: &SourceApi, path: &str, xml: &'static str) {
    api.call(Method::PUT, path, Some(ADMIN), xml)
        .await
        .assert_ok();
}

async fn browser_session(api: &SourceApi, token: &str) -> (String, Value) {
    let cookie = api.session(token).await;
    let response = api
        .send(
            Request::get("/ui-api/v1/session")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("browser session request"),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let session = serde_json::from_slice(&response.body).expect("browser session JSON");
    (cookie, session)
}

fn assert_isolation(response: &TestResponse, expected: &str) {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(response.headers[header::CACHE_CONTROL], "private, no-store");
    assert!(!response.headers.contains_key(header::ETAG));
    let body: Value = serde_json::from_slice(&response.body).expect("build isolation JSON");
    assert_eq!(body, json!({"isolation_policy": expected}));
}

#[tokio::test]
async fn build_isolation_requires_bearer_and_conceals_inaccessible_targets() {
    let api = SourceApi::start().await;
    let (cookie, session) = browser_session(&api, ALICE).await;
    assert_eq!(session["user"]["login"], "alice");

    set_meta(&api, "/source/Private/_meta", "<project/>").await;
    set_meta(
        &api,
        "/source/Private:Tools/_meta",
        r#"<project><person userid="alice" role="reader"/><access><disable/></access></project>"#,
    )
    .await;
    set_meta(&api, "/source/Private:Tools/app/_meta", "<package/>").await;
    set_meta(&api, "/source/Core/_meta", "<project/>").await;
    set_meta(&api, PACKAGE_META, "<package/>").await;
    set_meta(
        &api,
        "/source/Core/protected/_meta",
        r#"<package><person userid="alice" role="reader"/><sourceaccess><disable/></sourceaccess></package>"#,
    )
    .await;

    for (target, reader) in [(PRIVATE, ALICE), (PROTECTED, ALICE), (OPEN, BOB)] {
        assert_isolation(&api.call(Method::GET, target, Some(reader), "").await, "vm");
    }

    let absent = api.call(Method::GET, MISSING_PACKAGE, Some(BOB), "").await;
    absent.assert_error_summary(StatusCode::NOT_FOUND, "not_found", "Not found");
    for target in [PRIVATE, PROTECTED, MISSING_PROJECT] {
        let response = api.call(Method::GET, target, Some(BOB), "").await;
        response.assert_error_summary(StatusCode::NOT_FOUND, "not_found", "Not found");
        assert_eq!(response.body, absent.body, "{target} must look absent");
    }

    let anonymous = api.call(Method::GET, OPEN, None, "").await;
    anonymous.assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    assert_eq!(
        anonymous.headers[header::WWW_AUTHENTICATE],
        BEARER_CHALLENGE
    );

    // A compact token with an empty JSON header is invalid without calling the fixture IdP.
    let invalid = api.call(Method::GET, OPEN, Some("e30.e30.AA"), "").await;
    invalid.assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    let challenge = invalid.headers[header::WWW_AUTHENTICATE]
        .to_str()
        .expect("invalid-token challenge");
    assert!(challenge.starts_with(BEARER_CHALLENGE), "{challenge}");
    assert!(
        challenge.contains(r#"error="invalid_token""#),
        "{challenge}"
    );

    let cookie_only = api
        .send(
            Request::get(PRIVATE)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("cookie-only build isolation request"),
        )
        .await;
    cookie_only.assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    assert_eq!(
        cookie_only.headers[header::WWW_AUTHENTICATE],
        BEARER_CHALLENGE
    );

    let conditional = api
        .send(
            Request::get(PRIVATE)
                .header(header::AUTHORIZATION, format!("Bearer {ALICE}"))
                .header(header::IF_NONE_MATCH, "*")
                .body(Body::empty())
                .expect("conditional build isolation request"),
        )
        .await;
    assert_isolation(&conditional, "vm");
    api.close().await;
}

async fn replace_policy(api: &SourceApi, path: &str, cookie: &str, csrf: &str, payload: Value) {
    let current = api
        .send(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("read policy version"),
        )
        .await;
    current.assert_status(StatusCode::OK);
    api.send(
        Request::put(path)
            .header(header::COOKIE, cookie)
            .header("x-csrf-token", csrf)
            .header(header::IF_MATCH, &current.headers[header::ETAG])
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .expect("replace resource policy"),
    )
    .await
    .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn build_isolation_reads_live_project_and_package_policy() {
    let api = SourceApi::start().await;
    let (cookie, session) = browser_session(&api, ADMIN).await;
    let csrf = session["csrf_token"].as_str().expect("admin CSRF token");
    set_meta(&api, "/source/Core/_meta", "<project/>").await;
    set_meta(&api, PACKAGE_META, "<package/>").await;

    assert_isolation(&api.call(Method::GET, OPEN, Some(BOB), "").await, "vm");
    for (path, payload, expected) in [
        (
            PROJECT_POLICY,
            json!({"isolation_policy": "any", "max_jobs": 7}),
            "any",
        ),
        (
            PROJECT_POLICY,
            json!({"isolation_policy": "vm", "max_jobs": 7}),
            "vm",
        ),
        (PACKAGE_POLICY, json!({"isolation_policy": "any"}), "vm"),
        (PACKAGE_POLICY, json!({"isolation_policy": "kvm"}), "kvm"),
    ] {
        replace_policy(&api, path, &cookie, csrf, payload).await;
        assert_isolation(&api.call(Method::GET, OPEN, Some(BOB), "").await, expected);
    }

    api.call(Method::DELETE, "/source/Core/app", Some(ADMIN), "")
        .await
        .assert_ok();
    api.call(Method::GET, OPEN, Some(BOB), "")
        .await
        .assert_error_summary(StatusCode::NOT_FOUND, "not_found", "Not found");
    set_meta(&api, PACKAGE_META, "<package/>").await;
    assert_isolation(&api.call(Method::GET, OPEN, Some(BOB), "").await, "vm");
    api.close().await;
}
