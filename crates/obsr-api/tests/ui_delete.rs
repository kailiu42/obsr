#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_model::xml::{self, RevisionList};
use serde_json::Value;
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const PROJECT: &str = "/ui-api/v1/projects/Core";
const PACKAGE: &str = "/ui-api/v1/projects/Core/packages/sources";
const PROJECT_HISTORY: &str = "/source/Core/_project/_history?meta=1&limit=1";
const PACKAGE_HISTORY: &str = "/source/Core/sources/_history?meta=1&limit=1";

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
                    .expect("browser session request"),
            )
            .await;
        response.assert_status(StatusCode::OK);
        let body: Value = serde_json::from_slice(&response.body).expect("session JSON");
        let csrf = body["csrf_token"].as_str().expect("CSRF token").to_owned();
        Self { cookie, csrf }
    }

    fn delete(&self, uri: &str) -> Request<Body> {
        Request::delete(uri)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .body(Body::empty())
            .expect("browser deletion")
    }
}

async fn put(api: &SourceApi, uri: &str, xml: &'static str) {
    api.call(Method::PUT, uri, Some(ADMIN), xml)
        .await
        .assert_ok();
}

async fn core(api: &SourceApi) -> Browser {
    let alice = Browser::login(api, ALICE).await;
    put(
        api,
        "/source/Core/_meta",
        r#"<project><person userid="alice" role="maintainer"/>
            <repository name="standard"><arch>x86_64</arch></repository>
        </project>"#,
    )
    .await;
    put(api, "/source/Core/sources/_meta", "<package/>").await;
    alice
}

fn problem(reply: &TestResponse, status: StatusCode, code: &str) {
    reply.assert_status(status);
    assert_eq!(
        reply.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_slice(&reply.body).expect("Problem JSON");
    assert_eq!(body["status"], status.as_u16());
    assert_eq!(body["code"], code);
}

fn no_content(reply: &TestResponse) {
    reply.assert_status(StatusCode::NO_CONTENT);
    assert!(reply.body.is_empty());
}

async fn assert_audit(api: &SourceApi, uri: &str, comment: &str) {
    let reply = api.call(Method::GET, uri, Some(ADMIN), "").await;
    reply.assert_backend_wire_xml(StatusCode::OK);
    let history: RevisionList = xml::from_str(reply.text()).expect("metadata history");
    let revision = history.revisions.last().expect("deletion revision");
    assert_eq!(revision.user.as_str(), "alice");
    assert_eq!(revision.comment.as_deref(), Some(comment));
}

#[tokio::test]
async fn nul_in_a_deletion_comment_leaves_the_target_and_history_intact() {
    let api = SourceApi::start().await;
    let alice = core(&api).await;
    for (uri, history) in [(PACKAGE, PACKAGE_HISTORY), (PROJECT, PROJECT_HISTORY)] {
        let before = api.call(Method::GET, history, Some(ADMIN), "").await;
        before.assert_status(StatusCode::OK);
        problem(
            &api.send(alice.delete(&format!("{uri}?force=true&comment=a%00b")))
                .await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
        let after = api.call(Method::GET, history, Some(ADMIN), "").await;
        after.assert_status(StatusCode::OK);
        assert_eq!(before.body, after.body);
        api.send(
            Request::get(uri)
                .header(header::COOKIE, &alice.cookie)
                .body(Body::empty())
                .expect("read target"),
        )
        .await
        .assert_status(StatusCode::OK);
    }
    api.close().await;
}

#[tokio::test]
async fn delete_enforces_cookie_csrf_visibility_permissions_and_locks() {
    let api = SourceApi::start().await;
    let alice = core(&api).await;
    let admin = Browser::login(&api, ADMIN).await;
    let bob = Browser::login(&api, BOB).await;
    put(
        &api,
        "/source/Private/_meta",
        "<project><access><disable/></access></project>",
    )
    .await;
    for (uri, denial) in [
        (PROJECT, "delete_project_no_permission"),
        (PACKAGE, "delete_package_no_permission"),
    ] {
        for token in [None, Some(ADMIN)] {
            problem(
                &api.call(Method::DELETE, uri, token, "").await,
                StatusCode::UNAUTHORIZED,
                "authentication_required",
            );
        }
        let mut request = alice.delete(uri);
        request.headers_mut().remove("x-csrf-token");
        problem(
            &api.send(request).await,
            StatusCode::FORBIDDEN,
            "csrf_failed",
        );
        let mut request = alice.delete(uri);
        request
            .headers_mut()
            .insert(header::ORIGIN, "https://offsite.example".parse().unwrap());
        problem(
            &api.send(request).await,
            StatusCode::FORBIDDEN,
            "csrf_failed",
        );
        problem(
            &api.send(bob.delete(&format!("{uri}?force=true"))).await,
            StatusCode::FORBIDDEN,
            denial,
        );
        problem(
            &api.send(alice.delete(&format!("{uri}?force=maybe"))).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    for uri in [
        "/ui-api/v1/projects/Private",
        "/ui-api/v1/projects/Private/packages/_project",
    ] {
        problem(
            &api.send(alice.delete(uri)).await,
            StatusCode::NOT_FOUND,
            "unknown_project",
        );
    }
    problem(
        &api.send(admin.delete("/ui-api/v1/projects/Core/packages/_project?force=true"))
            .await,
        StatusCode::FORBIDDEN,
        "delete_package_no_permission",
    );
    api.call(Method::POST, "/source/Core?cmd=lock", Some(ADMIN), "")
        .await
        .assert_ok();
    for (uri, denial) in [
        (PROJECT, "delete_project_no_permission"),
        (PACKAGE, "delete_package_no_permission"),
    ] {
        problem(
            &api.send(admin.delete(&format!("{uri}?force=true"))).await,
            StatusCode::FORBIDDEN,
            denial,
        );
    }
    api.close().await;
}

#[tokio::test]
async fn project_deletion_always_blocks_devel_but_force_rewrites_paths_and_hostsystems() {
    let api = SourceApi::start().await;
    let alice = core(&api).await;
    const REFERRER: &str = "/source/PrivateReferrer/_meta";
    put(
        &api,
        REFERRER,
        r#"<project><access><disable/></access>
            <repository name="build"><path project="Core" repository="standard"/><arch>x86_64</arch></repository>
            <repository name="host"><hostsystem project="Core" repository="standard"/><arch>x86_64</arch></repository>
        </project>"#,
    )
    .await;
    put(
        &api,
        "/source/PrivateReferrer/private-app/_meta",
        r#"<package><devel project="Core" package="sources"/></package>"#,
    )
    .await;
    for query in ["", "?force=true"] {
        let reply = api.send(alice.delete(&format!("{PROJECT}{query}"))).await;
        problem(&reply, StatusCode::BAD_REQUEST, "delete_error");
        assert!(!reply.text().contains("PrivateReferrer"));
        assert!(!reply.text().contains("private-app"));
    }
    put(
        &api,
        "/source/PrivateReferrer/private-app/_meta",
        "<package/>",
    )
    .await;
    let reply = api.send(alice.delete(PROJECT)).await;
    problem(&reply, StatusCode::BAD_REQUEST, "repo_dependency");
    assert!(!reply.text().contains("PrivateReferrer"));

    api.call(Method::GET, PROJECT, None, "")
        .await
        .assert_status(StatusCode::OK);
    no_content(
        &api.send(alice.delete(&format!("{PROJECT}?force=true&comment=retire+builds")))
            .await,
    );
    problem(
        &api.call(Method::GET, PROJECT, None, "").await,
        StatusCode::NOT_FOUND,
        "unknown_project",
    );
    let meta = api.call(Method::GET, REFERRER, Some(ADMIN), "").await;
    meta.assert_status(StatusCode::OK);
    assert!(
        meta.text()
            .contains(r#"<path project="deleted" repository="deleted""#)
    );
    assert!(
        meta.text()
            .contains(r#"<hostsystem project="deleted" repository="deleted""#)
    );
    assert!(!meta.text().contains(r#"project="Core""#));
    assert_audit(
        &api,
        "/source/PrivateReferrer/_project/_history?meta=1&limit=1",
        "retire builds",
    )
    .await;

    api.call(Method::POST, "/source/Core?cmd=undelete", Some(ADMIN), "")
        .await
        .assert_ok();
    assert_audit(&api, PROJECT_HISTORY, "retire builds").await;
    no_content(&api.send(alice.delete(PROJECT)).await);
    api.close().await;
}

#[tokio::test]
async fn forced_package_deletion_detaches_devel_and_preserves_the_audit_snapshot() {
    let api = SourceApi::start().await;
    let alice = core(&api).await;
    const REFERRER: &str = "/source/Core/linked/_meta";
    put(
        &api,
        REFERRER,
        r#"<package><title>Preserved</title><devel project="Core" package="sources"/></package>"#,
    )
    .await;
    for query in ["", "?force=false"] {
        problem(
            &api.send(alice.delete(&format!("{PACKAGE}{query}"))).await,
            StatusCode::BAD_REQUEST,
            "delete_error",
        );
    }
    no_content(
        &api.send(alice.delete(&format!("{PACKAGE}?force=true&comment=retire+source")))
            .await,
    );
    problem(
        &api.call(Method::GET, PACKAGE, None, "").await,
        StatusCode::NOT_FOUND,
        "unknown_package",
    );
    let meta = api.call(Method::GET, REFERRER, Some(ADMIN), "").await;
    meta.assert_status(StatusCode::OK);
    assert!(meta.text().contains("<title>Preserved</title>"));
    assert!(!meta.text().contains("<devel"));
    assert_audit(
        &api,
        "/source/Core/linked/_history?meta=1&limit=1",
        "retire source",
    )
    .await;

    api.call(
        Method::POST,
        "/source/Core/sources?cmd=undelete",
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
    assert_audit(&api, PACKAGE_HISTORY, "retire source").await;
    no_content(&api.send(alice.delete(PACKAGE)).await);
    api.close().await;
}
