#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_model::xml::{self, RevisionList};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const PROJECT: &str = "/ui-api/v1/projects/Core/meta";
const PACKAGE: &str = "/ui-api/v1/projects/Core/packages/sources/meta";
const CONFIG: &str = "/ui-api/v1/projects/Core/prjconf";
const PROJECT_XML: &str = "/source/Core/_meta";
const PACKAGE_XML: &str = "/source/Core/sources/_meta";
const CONFIG_XML: &str = "/source/Core/_config";

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = get(api, &cookie, "/ui-api/v1/session").await;
        session.assert_status(StatusCode::OK);
        let csrf = body(&session)["csrf_token"]
            .as_str()
            .expect("session CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    fn put(&self, path: &str, content: &str, tag: &str) -> Request<Body> {
        Request::put(path)
            .header(header::COOKIE, &self.cookie)
            .header(header::IF_MATCH, tag)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"content": content, "comment": "browser edit"}).to_string(),
            ))
            .expect("conditional metadata edit")
    }
}

async fn get(api: &SourceApi, cookie: &str, path: &str) -> TestResponse {
    api.send(
        Request::get(path)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .expect("browser GET"),
    )
    .await
}

fn body(response: &TestResponse) -> Value {
    serde_json::from_slice(&response.body).expect("JSON response")
}

fn problem(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let problem = body(response);
    assert_eq!(problem["status"], status.as_u16());
    problem
}

fn document(response: &TestResponse) -> (String, String) {
    response.assert_status(StatusCode::OK);
    let content = body(response)["content"]
        .as_str()
        .expect("document text")
        .to_owned();
    let tag = response.headers[header::ETAG].to_str().expect("ETag");
    let digest = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(content.as_bytes()));
    assert_eq!(tag, format!("\"{digest}\""));
    (content, tag.to_owned())
}

async fn seed(api: &SourceApi) -> Browser {
    let alice = Browser::login(api, ALICE).await;
    api.call(
        Method::PUT,
        PROJECT_XML,
        Some(ADMIN),
        r#"<project><person userid="alice" role="maintainer"/></project>"#,
    )
    .await
    .assert_ok();
    api.call(Method::PUT, PACKAGE_XML, Some(ALICE), "<package/>")
        .await
        .assert_ok();
    alice
}

#[tokio::test]
async fn conditional_edits_require_csrf_and_visibility_and_share_the_xml_documents() {
    let api = SourceApi::start().await;
    let alice = seed(&api).await;
    let bob = Browser::login(&api, BOB).await;
    for (path, xml_path, valid, invalid) in [
        (
            PROJECT,
            PROJECT_XML,
            r#"<project><title>Release</title><person userid="alice" role="maintainer"/></project>"#,
            "<project>",
        ),
        (
            PACKAGE,
            PACKAGE_XML,
            "<package><title>Release</title></package>",
            r#"<package name="other"/>"#,
        ),
        (
            CONFIG,
            CONFIG_XML,
            "Macros:\n%name Release\n:Macros\n",
            "invalid\0config",
        ),
    ] {
        let (initial, tag) = document(&get(&api, &alice.cookie, path).await);
        let xml = api.call(Method::GET, xml_path, Some(ALICE), "").await;
        xml.assert_status(StatusCode::OK);
        assert_eq!(initial, xml.text());

        let mut request = alice.put(path, valid, &tag);
        request.headers_mut().remove("x-csrf-token");
        assert_eq!(
            problem(&api.send(request).await, StatusCode::FORBIDDEN)["code"],
            "csrf_failed"
        );
        let mut request = alice.put(path, valid, &tag);
        request.headers_mut().remove(header::IF_MATCH);
        problem(&api.send(request).await, StatusCode::PRECONDITION_REQUIRED);
        problem(
            &api.send(bob.put(path, valid, &tag)).await,
            StatusCode::FORBIDDEN,
        );
        let validation = problem(
            &api.send(alice.put(path, invalid, &tag)).await,
            StatusCode::BAD_REQUEST,
        );
        assert!(
            validation["detail"]
                .as_str()
                .is_some_and(|detail| !detail.is_empty()),
            "{validation}"
        );

        let (saved, next) = document(&api.send(alice.put(path, valid, &tag)).await);
        assert_ne!(next, tag);
        assert!(saved.contains("Release"), "{saved}");
        let stale = api.send(alice.put(path, &initial, &tag)).await;
        problem(&stale, StatusCode::PRECONDITION_FAILED);
        assert!(!stale.headers.contains_key(header::ETAG));
        let xml = api.call(Method::GET, xml_path, Some(ALICE), "").await;
        xml.assert_status(StatusCode::OK);
        assert_eq!(saved, xml.text());
        assert_eq!(
            document(&get(&api, &alice.cookie, path).await),
            (saved, next)
        );
    }

    for path in [
        "/source/Core/sources/_history?meta=1&limit=1",
        "/source/Core/_project/_history?limit=1",
    ] {
        let response = api.call(Method::GET, path, Some(ALICE), "").await;
        response.assert_backend_wire_xml(StatusCode::OK);
        let revisions = xml::from_str::<RevisionList>(response.text())
            .expect("metadata history")
            .revisions;
        let head = revisions.first().expect("saved metadata revision");
        assert_eq!(head.user.as_str(), "alice");
        assert_eq!(head.comment.as_deref(), Some("browser edit"));
    }

    api.call(
        Method::PUT,
        PROJECT_XML,
        Some(ADMIN),
        "<project><access><disable/></access></project>",
    )
    .await
    .assert_ok();
    for (path, content) in [
        (PROJECT, "<project/>"),
        (PACKAGE, "<package/>"),
        (CONFIG, "Macros:\n"),
    ] {
        problem(&get(&api, &bob.cookie, path).await, StatusCode::NOT_FOUND);
        problem(
            &api.send(bob.put(path, content, "\"stale\"")).await,
            StatusCode::NOT_FOUND,
        );
    }
    api.close().await;
}

#[tokio::test]
async fn concurrent_replacements_have_one_winner_and_xml_updates_invalidate_the_tag() {
    let api = SourceApi::start().await;
    let alice = seed(&api).await;
    for (path, xml_path, one, two) in [
        (
            PROJECT,
            PROJECT_XML,
            r#"<project><title>One</title><person userid="alice" role="maintainer"/></project>"#,
            r#"<project><title>Two</title><person userid="alice" role="maintainer"/></project>"#,
        ),
        (
            PACKAGE,
            PACKAGE_XML,
            "<package><title>One</title></package>",
            "<package><title>Two</title></package>",
        ),
        (
            CONFIG,
            CONFIG_XML,
            "Macros:\n%name One\n:Macros\n",
            "Macros:\n%name Two\n:Macros\n",
        ),
    ] {
        let (original, tag) = document(&get(&api, &alice.cookie, path).await);
        let (first, second) = tokio::join!(
            api.send(alice.put(path, one, &tag)),
            api.send(alice.put(path, two, &tag)),
        );
        let (winner, loser, expected) = if first.status == StatusCode::OK {
            (first, second, "One")
        } else {
            (second, first, "Two")
        };
        problem(&loser, StatusCode::PRECONDITION_FAILED);
        let saved = document(&winner);
        assert!(saved.0.contains(expected), "{}", saved.0);
        assert_eq!(document(&get(&api, &alice.cookie, path).await), saved);
        let restored = api.call(Method::PUT, xml_path, Some(ALICE), original).await;
        if xml_path == CONFIG_XML {
            restored.assert_backend_ok();
        } else {
            restored.assert_ok();
        }
        problem(
            &api.send(alice.put(path, one, &saved.1)).await,
            StatusCode::PRECONDITION_FAILED,
        );
    }
    api.close().await;
}
