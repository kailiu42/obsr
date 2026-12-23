#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const DOMAINS: &str = "/ui-api/v1/yocto/domains";
const ROOT: &str = "/ui-api/v1/yocto/domains/root";
const CHILD: &str = "/ui-api/v1/yocto/domains/child";
const ORIGINS: &str = "/ui-api/v1/egress/origins";
const CREDENTIALS: &str = "/ui-api/v1/scm/credentials";
const GIT_CREDENTIAL: &str = "/ui-api/v1/scm/credentials/git";
const PROJECT_GRANT: &str = "/ui-api/v1/scm/credentials/git/grants/projects/Core";
const DOMAIN_GRANT: &str = "/ui-api/v1/scm/credentials/git/grants/domains/root";
const PROJECT_DOMAIN: &str = "/ui-api/v1/projects/Core/yocto/domain";

struct Session {
    cookie: String,
    csrf: String,
}

impl Session {
    async fn open(api: &SourceApi, actor: &str) -> Self {
        let cookie = api.session(actor).await;
        let request = Request::get("/ui-api/v1/session")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("session request");
        let body = response_json(&api.send(request).await);
        Self {
            cookie,
            csrf: body["csrf_token"].as_str().expect("CSRF token").into(),
        }
    }

    async fn request(
        &self,
        api: &SourceApi,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> TestResponse {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf);
        let body = if let Some(body) = body {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        } else {
            Body::empty()
        };
        api.send(req.body(body).expect("admin request")).await
    }
}

fn response_json(response: &TestResponse) -> Value {
    response.assert_status(StatusCode::OK);
    serde_json::from_slice(&response.body).expect("JSON response")
}

async fn core(api: &SourceApi) {
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    api.call(
        Method::PUT,
        "/source/Core/_meta",
        Some(ADMIN),
        r#"<project><person userid="alice" role="maintainer"/></project>"#,
    )
    .await
    .assert_ok();
}

#[tokio::test]
async fn administration_requires_site_admin_not_project_maintainer() {
    let api = SourceApi::start().await;
    core(&api).await;
    let maintainer = Session::open(&api, ALICE).await;
    for path in [DOMAINS, CREDENTIALS, ORIGINS] {
        api.call(Method::GET, path, None, Body::empty())
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        maintainer
            .request(&api, Method::GET, path, None)
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    for (method, path, body) in [
        (Method::POST, DOMAINS, Some(json!({"name": "root"}))),
        (Method::PUT, ROOT, Some(json!({}))),
        (Method::DELETE, ROOT, None),
        (
            Method::POST,
            CREDENTIALS,
            Some(json!({"name":"git","host":"git.example.com","port":443,"path_prefix":"/"})),
        ),
        (Method::DELETE, GIT_CREDENTIAL, None),
        (Method::PUT, PROJECT_GRANT, None),
        (Method::DELETE, PROJECT_GRANT, None),
        (Method::PUT, DOMAIN_GRANT, None),
        (Method::DELETE, DOMAIN_GRANT, None),
        (
            Method::POST,
            ORIGINS,
            Some(json!({"host":"git.example.com","port":443})),
        ),
        (
            Method::DELETE,
            "/ui-api/v1/egress/origins?host=git.example.com&port=443",
            None,
        ),
        (Method::PUT, PROJECT_DOMAIN, Some(json!({"domain":"root"}))),
    ] {
        maintainer
            .request(&api, method, path, body)
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    api.close().await;
}

#[tokio::test]
async fn trust_domain_edits_reject_cycles_and_preserve_quota() {
    let api = SourceApi::start().await;
    let admin = Session::open(&api, ADMIN).await;
    for body in [
        json!({"name":"root","quota_bytes":42}),
        json!({"name":"child","parent":"root"}),
    ] {
        admin
            .request(&api, Method::POST, DOMAINS, Some(body))
            .await
            .assert_status(StatusCode::CREATED);
    }
    admin
        .request(&api, Method::POST, DOMAINS, Some(json!({"name":"root"})))
        .await
        .assert_status(StatusCode::CONFLICT);
    admin
        .request(
            &api,
            Method::PUT,
            ROOT,
            Some(json!({"parent":"child","quota_bytes":512})),
        )
        .await
        .assert_status(StatusCode::CONFLICT);
    admin
        .request(&api, Method::PUT, ROOT, Some(json!({"quota_bytes":0})))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    admin
        .request(&api, Method::DELETE, ROOT, None)
        .await
        .assert_status(StatusCode::CONFLICT);
    assert_eq!(
        response_json(&admin.request(&api, Method::GET, DOMAINS, None).await),
        json!([
            {"name":"child", "parent":"root", "quota_bytes":null, "active_project_count":0, "archived_project_count":0},
            {"name":"root", "parent":null, "quota_bytes":42, "active_project_count":0, "archived_project_count":0}
        ])
    );
    for path in [CHILD, ROOT] {
        admin
            .request(&api, Method::DELETE, path, None)
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }
    api.close().await;
}

#[tokio::test]
async fn archived_project_assignments_count_and_block_domain_deletion() {
    let api = SourceApi::start().await;
    core(&api).await;
    api.call(
        Method::POST,
        "/source/Core/_yocto?cmd=setrole&role=composition",
        Some(ALICE),
        Body::empty(),
    )
    .await
    .assert_ok();
    let admin = Session::open(&api, ADMIN).await;
    admin
        .request(&api, Method::POST, DOMAINS, Some(json!({"name":"root"})))
        .await
        .assert_status(StatusCode::CREATED);
    assert_eq!(
        response_json(
            &admin
                .request(
                    &api,
                    Method::PUT,
                    PROJECT_DOMAIN,
                    Some(json!({"domain":"root"}))
                )
                .await
        )["domain"],
        "root",
    );
    for (actor, expected) in [(ALICE, json!("root")), (BOB, Value::Null)] {
        let session = Session::open(&api, actor).await;
        let body = response_json(
            &session
                .request(&api, Method::GET, "/ui-api/v1/projects/Core/yocto", None)
                .await,
        );
        assert_eq!(body["domain"], expected);
    }
    let active = response_json(&admin.request(&api, Method::GET, DOMAINS, None).await);
    assert_eq!(active[0]["active_project_count"], 1);
    assert_eq!(active[0]["archived_project_count"], 0);
    api.call(Method::DELETE, "/source/Core", Some(ALICE), Body::empty())
        .await
        .assert_ok();
    let archived = response_json(&admin.request(&api, Method::GET, DOMAINS, None).await);
    assert_eq!(archived[0]["active_project_count"], 0);
    assert_eq!(archived[0]["archived_project_count"], 1);
    let deletion = admin.request(&api, Method::DELETE, ROOT, None).await;
    deletion.assert_status(StatusCode::CONFLICT);
    assert!(deletion.text().contains("archived project"));
    api.close().await;
}

#[tokio::test]
async fn only_credential_metadata_and_exact_grants_are_exposed() {
    let api = SourceApi::start().await;
    core(&api).await;
    let admin = Session::open(&api, ADMIN).await;
    admin
        .request(&api, Method::POST, DOMAINS, Some(json!({"name":"root"})))
        .await
        .assert_status(StatusCode::CREATED);
    let metadata =
        json!({"name": "git", "host": "git.example.com", "port": 443, "path_prefix": "/team"});
    let mut unknown = metadata.clone();
    unknown["password"] = json!("must-not-be-reflected");
    let rejected = admin
        .request(&api, Method::POST, CREDENTIALS, Some(unknown))
        .await;
    rejected.assert_status(StatusCode::BAD_REQUEST);
    assert!(!rejected.text().contains("must-not-be-reflected"));
    admin
        .request(&api, Method::POST, CREDENTIALS, Some(metadata.clone()))
        .await
        .assert_status(StatusCode::CREATED);
    for path in [PROJECT_GRANT, DOMAIN_GRANT, DOMAIN_GRANT] {
        admin
            .request(&api, Method::PUT, path, None)
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }
    let mut expected = metadata;
    expected["project_grants"] = json!(["Core"]);
    expected["domain_grants"] = json!(["root"]);
    assert_eq!(
        response_json(&admin.request(&api, Method::GET, CREDENTIALS, None).await),
        json!([expected])
    );
    admin
        .request(&api, Method::DELETE, PROJECT_GRANT, None)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    expected["project_grants"] = json!([]);
    assert_eq!(
        response_json(&admin.request(&api, Method::GET, CREDENTIALS, None).await),
        json!([expected])
    );
    admin
        .request(&api, Method::DELETE, DOMAIN_GRANT, None)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    expected["domain_grants"] = json!([]);
    assert_eq!(
        response_json(&admin.request(&api, Method::GET, CREDENTIALS, None).await),
        json!([expected])
    );
    admin
        .request(&api, Method::DELETE, GIT_CREDENTIAL, None)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert_eq!(
        response_json(&admin.request(&api, Method::GET, CREDENTIALS, None).await),
        json!([])
    );
    api.close().await;
}

#[tokio::test]
async fn egress_allowlist_is_exact_and_validated() {
    let api = SourceApi::start().await;
    let admin = Session::open(&api, ADMIN).await;
    for (host, port) in [
        ("*.example.com", 443),
        ("127.0.0.1", 443),
        ("git.example.com", 0),
        ("https://git.example.com", 443),
    ] {
        admin
            .request(
                &api,
                Method::POST,
                ORIGINS,
                Some(json!({"host":host,"port":port})),
            )
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    let origin = json!({"host":"git.example.com","port":443});
    for status in [StatusCode::CREATED, StatusCode::NO_CONTENT] {
        admin
            .request(&api, Method::POST, ORIGINS, Some(origin.clone()))
            .await
            .assert_status(status);
    }
    let rows = response_json(&admin.request(&api, Method::GET, ORIGINS, None).await);
    assert_eq!(rows[0]["host"], origin["host"]);
    assert_eq!(rows[0]["port"], origin["port"]);
    admin
        .request(
            &api,
            Method::DELETE,
            "/ui-api/v1/egress/origins?host=git.example.com&port=443",
            None,
        )
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert_eq!(
        response_json(&admin.request(&api, Method::GET, ORIGINS, None).await),
        json!([])
    );
    api.close().await;
}
