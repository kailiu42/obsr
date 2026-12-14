#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = api
            .send(
                Request::get("/ui-api/v1/session")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("session request"),
            )
            .await;
        let csrf = json_body(&session)["csrf_token"]
            .as_str()
            .expect("CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    async fn get(&self, api: &SourceApi, path: &str) -> TestResponse {
        let response = api
            .send(
                Request::get(path)
                    .header(header::COOKIE, &self.cookie)
                    .body(Body::empty())
                    .expect("metadata request"),
            )
            .await;
        response.assert_status(StatusCode::OK);
        response
    }

    fn put(&self, path: &str, tag: &str, body: &Value) -> Request<Body> {
        Request::put(path)
            .header(header::COOKIE, &self.cookie)
            .header(header::IF_MATCH, tag)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("conditional PUT")
    }
}

fn json_body(response: &TestResponse) -> Value {
    serde_json::from_slice(&response.body).expect("JSON response")
}
fn tag(response: &TestResponse) -> &str {
    response.headers[header::ETAG].to_str().expect("ETag")
}
fn problem(response: &TestResponse, status: StatusCode) {
    response.assert_status(status);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    assert_eq!(json_body(response)["status"], status.as_u16());
}

#[tokio::test]
async fn canonical_sections_are_identical_on_put_and_get_for_the_same_etag() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    api.session(ALICE).await;
    api.session(BOB).await;
    let bindings = json!({
        "users":[{"login":"bob","role":"reader"},{"login":"alice","role":"reader"},{"login":"admin","role":"maintainer"}],
        "groups":[{"title":"release_team","role":"reader"},{"title":"release_team","role":"bugowner"}]
    });
    let build = json!({"kind":"build","state":"disable","repository":"standard","arch":null});
    let fallback = json!({"kind":"build","state":"enable","repository":null,"arch":null});
    let publish = json!({"kind":"publish","state":"disable","repository":null,"arch":null});
    for (base, xml_path, document) in [
        (
            "/ui-api/v1/projects/Core",
            "/source/Core/_meta",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        (
            "/ui-api/v1/projects/Core/packages/pkg",
            "/source/Core/pkg/_meta",
            "<package/>",
        ),
    ] {
        api.call(Method::PUT, xml_path, Some(ADMIN), document)
            .await
            .assert_ok();
        let roles = format!("{base}/roles");
        let flags = format!("{base}/flags");
        let initial = admin.get(&api, &roles).await;
        let saved = api.send(admin.put(&roles, tag(&initial), &bindings)).await;
        saved.assert_status(StatusCode::OK);
        let read = admin.get(&api, &roles).await;
        assert_eq!(tag(&saved), tag(&read));
        assert_eq!(saved.body, read.body);
        assert_eq!(
            json_body(&read),
            json!({
                "users":[bindings["users"][2], bindings["users"][1], bindings["users"][0]],
                "groups":[bindings["groups"][1], bindings["groups"][0]]
            })
        );
        let mixed = json!({"flags":[build,publish,fallback]});
        let grouped = json!({"flags":[publish,build,fallback]});
        let first = api.send(admin.put(&flags, tag(&read), &mixed)).await;
        first.assert_status(StatusCode::OK);
        assert_eq!(json_body(&first), json!({"flags":[build,fallback,publish]}));
        let second = api.send(admin.put(&flags, tag(&first), &grouped)).await;
        second.assert_status(StatusCode::OK);
        for response in [second, admin.get(&api, &flags).await] {
            assert_eq!(tag(&first), tag(&response));
            assert_eq!(first.body, response.body);
        }
    }
    api.close().await;
}

#[tokio::test]
async fn structured_edits_preserve_other_sections_and_share_the_full_meta_tag() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    let bob = Browser::login(&api, BOB).await;
    let _alice = Browser::login(&api, ALICE).await;
    for (base, xml_path, document) in [
        (
            "/ui-api/v1/projects/Core",
            "/source/Core/_meta",
            r#"<project><title>Keep</title><person userid="alice" role="reviewer"/><binarydownload><disable/></binarydownload><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        (
            "/ui-api/v1/projects/Core/packages/pkg",
            "/source/Core/pkg/_meta",
            r#"<package><title>Keep</title><person userid="alice" role="reviewer"/><binarydownload><disable/></binarydownload></package>"#,
        ),
    ] {
        api.call(Method::PUT, xml_path, Some(ADMIN), document)
            .await
            .assert_ok();
        let roles = format!("{base}/roles");
        let flags = format!("{base}/flags");
        let meta = format!("{base}/meta");
        let original = admin.get(&api, &roles).await;
        let initial = tag(&original);
        assert_eq!(initial, tag(&admin.get(&api, &meta).await));
        assert!(!original.text().contains("reviewer"));
        let bindings = json!({"users":[{"login":"alice","role":"maintainer"}],"groups":[{"title":"release_team","role":"reader"}]});
        let rules = json!({"flags":[{"kind":"build","state":"disable","repository":null,"arch":null},{"kind":"build","state":"enable","repository":"standard","arch":"x86_64"}]});
        let mut missing = admin.put(&roles, initial, &bindings);
        missing.headers_mut().remove(header::IF_MATCH);
        problem(&api.send(missing).await, StatusCode::PRECONDITION_REQUIRED);
        let mut csrf = admin.put(&flags, initial, &rules);
        csrf.headers_mut().remove("x-csrf-token");
        problem(&api.send(csrf).await, StatusCode::FORBIDDEN);
        problem(
            &api.send(bob.put(&roles, initial, &bindings)).await,
            StatusCode::FORBIDDEN,
        );
        for (path, invalid) in [
            (
                &roles,
                json!({"users":[{"login":"alice","role":"reviewer"}],"groups":[]}),
            ),
            (
                &flags,
                json!({"flags":[{"kind":"access","state":"enable"}]}),
            ),
        ] {
            problem(
                &api.send(admin.put(path, initial, &invalid)).await,
                StatusCode::BAD_REQUEST,
            );
        }
        let (a, b) = tokio::join!(
            api.send(admin.put(&roles, initial, &bindings)),
            api.send(admin.put(&flags, initial, &rules))
        );
        let (winner, loser, path, body) = if a.status == StatusCode::OK {
            (a, b, &flags, &rules)
        } else {
            (b, a, &roles, &bindings)
        };
        winner.assert_status(StatusCode::OK);
        problem(&loser, StatusCode::PRECONDITION_FAILED);
        let saved = api.send(admin.put(path, tag(&winner), body)).await;
        saved.assert_status(StatusCode::OK);
        assert_eq!(json_body(&admin.get(&api, &roles).await), bindings);
        assert_eq!(json_body(&admin.get(&api, &flags).await), rules);
        let updated = admin.get(&api, &meta).await;
        assert_eq!(tag(&saved), tag(&updated));
        let xml = json_body(&updated);
        let content = xml["content"].as_str().expect("XML metadata");
        let root = roxmltree::Document::parse(content).expect("canonical metadata");
        let mut children = root.root_element().children();
        assert!(
            children
                .clone()
                .any(|n| n.has_tag_name("title") && n.text() == Some("Keep"))
        );
        assert!(children.clone().any(|n| n.has_tag_name("person")
            && n.attribute("role") == Some("reviewer")
            && n.attribute("userid") == Some("alice")));
        assert!(children.any(|n| n.has_tag_name("binarydownload")
            && n.children().any(|rule| rule.has_tag_name("disable"))));
        let cleared = api
            .send(admin.put(&flags, tag(&updated), &json!({"flags":[]})))
            .await;
        cleared.assert_status(StatusCode::OK);
        assert!(
            !api.call(Method::GET, xml_path, Some(ADMIN), "")
                .await
                .text()
                .contains("<build>")
        );
        api.call(Method::PUT, xml_path, Some(ADMIN), document)
            .await
            .assert_ok();
        problem(
            &api.send(admin.put(&flags, tag(&cleared), &rules)).await,
            StatusCode::PRECONDITION_FAILED,
        );
    }
    api.close().await;
}
