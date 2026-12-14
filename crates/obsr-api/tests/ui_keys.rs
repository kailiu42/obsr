//! Browser contracts for reading and administering project signing keys.

#[path = "support/signing.rs"]
mod signing;
#[path = "support/source.rs"]
pub mod support;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{HeaderValue, Method, Request, StatusCode, header},
};
use obsr_backend::{KeyOwner, ProjectKey, PublicKeyInfo, SigningError};
use obsr_model::types::ProjectName;
use serde_json::{Value, json};
use signing::{Call, FakeProjectKeys};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const FACTORY: &str = "Factory";
const CHILD: &str = "Factory:Child";
const ELSEWHERE: &str = "Elsewhere";
const ARMOR: &str = include_str!("data/keys/project.asc");
const GLOBAL_ARMOR: &str = include_str!("data/keys/global.asc");
const ALICE_MAINTAINER: &str = r#"<person userid="alice" role="maintainer"/>"#;
const BOB_MAINTAINER: &str = r#"<person userid="bob" role="maintainer"/>"#;
const CREATE: &str = r#"{"action":"create"}"#;
const EXTEND: &str = r#"{"action":"extend"}"#;

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = get(api, "/ui-api/v1/session", Some(&cookie)).await;
        session.assert_status(StatusCode::OK);
        Self {
            cookie,
            csrf: body(&session)["csrf_token"]
                .as_str()
                .expect("CSRF token")
                .to_owned(),
        }
    }

    async fn key(&self, api: &SourceApi, project: &str) -> Value {
        let response = get(api, &key_path(project), Some(&self.cookie)).await;
        response.assert_status(StatusCode::OK);
        body(&response)
    }

    fn mutation(&self, method: Method, project: &str, body: &'static str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(key_path(project))
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("key mutation")
    }

    async fn change(&self, api: &SourceApi, project: &str, body: &'static str) -> TestResponse {
        api.send(self.mutation(Method::POST, project, body)).await
    }

    async fn retire(&self, api: &SourceApi, project: &str) -> TestResponse {
        api.send(self.mutation(Method::DELETE, project, "")).await
    }
}

fn key_path(project: &str) -> String {
    format!("/ui-api/v1/projects/{project}/key")
}

fn project(name: &str) -> ProjectName {
    name.parse().expect("fixture project name")
}

fn public_key(owner: KeyOwner) -> ProjectKey {
    let global = owner == KeyOwner::Global;
    ProjectKey {
        owner,
        armored: if global { GLOBAL_ARMOR } else { ARMOR }.into(),
        info: PublicKeyInfo {
            algo: "RSA".into(),
            keysize: 2048,
            keyid: "4DDB28EAF9237E5C".into(),
            fingerprint: "B227 E1C8 428E 41E6 7E16 8550 4DDB 28EA F923 7E5C".into(),
            userid: "OBSR Test project <project@example.test>".into(),
            expires: (!global).then_some(2_019_427_200),
        },
    }
}

async fn fixture(keys: FakeProjectKeys) -> (SourceApi, Arc<FakeProjectKeys>) {
    let keys = Arc::new(keys);
    let api = SourceApi::configured(None, |api, _| api.with_signing_keys(keys.clone())).await;
    (api, keys)
}

async fn put_project(api: &SourceApi, name: &str, content: &str) {
    api.call(
        Method::PUT,
        &format!("/source/{name}/_meta"),
        Some(ADMIN),
        format!("<project>{content}</project>"),
    )
    .await
    .assert_ok();
}

async fn get(api: &SourceApi, path: &str, cookie: Option<&str>) -> TestResponse {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    api.send(request.body(Body::empty()).expect("browser GET"))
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

fn permissions(create: bool, extend: bool, delete: bool) -> Value {
    json!({"create": create, "extend": extend, "delete": delete})
}

#[tokio::test]
async fn exposes_only_the_effective_public_key_of_visible_projects() {
    let (api, keys) = fixture(FakeProjectKeys::new(public_key(KeyOwner::Project(
        project(FACTORY),
    ))))
    .await;
    for name in [FACTORY, CHILD, ELSEWHERE] {
        put_project(&api, name, "").await;
    }
    let absent = get(&api, &key_path(ELSEWHERE), None).await;
    absent.assert_status(StatusCode::OK);
    assert_eq!(
        body(&absent),
        json!({"key": null, "permissions": permissions(false, false, false)})
    );

    keys.insert(public_key(KeyOwner::Project(project(FACTORY))));
    keys.insert(public_key(KeyOwner::Global));
    for (name, source, owner, armored, expires) in [
        (
            FACTORY,
            "project",
            Some(FACTORY),
            ARMOR,
            Some(2_019_427_200),
        ),
        (CHILD, "ancestor", Some(FACTORY), ARMOR, Some(2_019_427_200)),
        (ELSEWHERE, "global", None, GLOBAL_ARMOR, None),
    ] {
        let response = get(&api, &key_path(name), None).await;
        response.assert_status(StatusCode::OK);
        assert_eq!(
            body(&response),
            json!({
                "key": {
                    "fingerprint": "b227 e1c8 428e 41e6 7e16 8550 4ddb 28ea f923 7e5c",
                    "algorithm": "rsa",
                    "expires_at": expires,
                    "armored": armored,
                    "source": source,
                    "source_project": owner,
                },
                "permissions": permissions(false, false, false),
            }),
            "{name}"
        );
    }

    keys.take_calls();
    let shadow = key_path("Shadow");
    let missing = get(&api, &shadow, None).await;
    problem(&missing, StatusCode::NOT_FOUND);
    put_project(&api, "Shadow", "<access><disable/></access>").await;
    keys.insert(public_key(KeyOwner::Project(project("Shadow"))));
    let hidden = get(&api, &shadow, None).await;
    problem(&hidden, StatusCode::NOT_FOUND);
    assert_eq!(missing.body, hidden.body);
    assert!(keys.take_calls().is_empty(), "invisible keys were queried");
    api.close().await;
}

#[tokio::test]
async fn creation_and_extension_check_cookie_csrf_project_lock_and_duration() {
    let (api, keys) = fixture(FakeProjectKeys::new(public_key(KeyOwner::Project(
        project(CHILD),
    ))))
    .await;
    let alice = Browser::login(&api, ALICE).await;
    let admin = Browser::login(&api, ADMIN).await;
    let bob = Browser::login(&api, BOB).await;
    put_project(&api, FACTORY, "").await;
    put_project(&api, CHILD, ALICE_MAINTAINER).await;
    put_project(&api, "Locked", "<lock><enable/></lock>").await;
    keys.insert(public_key(KeyOwner::Project(project(FACTORY))));

    let without_cookie = api
        .call(Method::POST, &key_path(CHILD), Some(ADMIN), CREATE)
        .await;
    problem(&without_cookie, StatusCode::UNAUTHORIZED);
    let mut no_csrf = alice.mutation(Method::POST, CHILD, CREATE);
    no_csrf.headers_mut().remove("x-csrf-token");
    assert_eq!(
        problem(&api.send(no_csrf).await, StatusCode::FORBIDDEN)["code"],
        "csrf_failed"
    );
    let mut cross_origin = alice.mutation(Method::POST, CHILD, CREATE);
    cross_origin.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://other.example.test"),
    );
    assert_eq!(
        problem(&api.send(cross_origin).await, StatusCode::FORBIDDEN)["code"],
        "csrf_failed"
    );
    problem(
        &bob.change(&api, CHILD, CREATE).await,
        StatusCode::FORBIDDEN,
    );
    assert_eq!(
        problem(
            &admin.change(&api, "Locked", EXTEND).await,
            StatusCode::FORBIDDEN
        )["code"],
        "locked"
    );
    for invalid in [
        r#"{"action":"revoke"}"#,
        r#"{"action":"create","days":42}"#,
        r#"{"action":"create","days":null}"#,
        r#"{"action":"extend","days":-1}"#,
        r#"{"action":"extend","days":"42"}"#,
        r#"{"action":"extend","days":100000}"#,
    ] {
        problem(
            &alice.change(&api, CHILD, invalid).await,
            StatusCode::BAD_REQUEST,
        );
    }
    assert!(
        keys.take_calls().is_empty(),
        "invalid requests reached signing"
    );

    assert_eq!(
        alice.key(&api, CHILD).await["permissions"],
        permissions(true, false, false)
    );
    keys.take_calls();
    assert_eq!(
        problem(
            &alice.change(&api, CHILD, EXTEND).await,
            StatusCode::BAD_REQUEST,
        )["detail"],
        "project does not have a key"
    );
    assert_eq!(keys.take_calls(), [Call::ExtendKey(project(CHILD), None)]);

    keys.fail_create(SigningError::Conflict);
    assert_eq!(
        problem(
            &alice.change(&api, CHILD, CREATE).await,
            StatusCode::CONFLICT
        )["code"],
        "signing_key_conflict"
    );
    alice
        .change(&api, CHILD, CREATE)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let xml_key = api
        .call(
            Method::GET,
            "/source/Factory:Child/_pubkey",
            Some(ALICE),
            "",
        )
        .await;
    xml_key.assert_status(StatusCode::OK);
    assert_eq!(xml_key.text(), ARMOR);
    assert_eq!(
        alice.key(&api, CHILD).await["permissions"],
        permissions(true, true, false)
    );
    keys.take_calls();
    for (body, expected_days) in [
        (EXTEND, None),
        (r#"{"action":"extend","days":0}"#, None),
        (r#"{"action":"extend","days":1}"#, Some(1)),
        (r#"{"action":"extend","days":99999}"#, Some(99_999)),
    ] {
        alice
            .change(&api, CHILD, body)
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(
            keys.take_calls(),
            [Call::ExtendKey(project(CHILD), expected_days)]
        );
    }
    api.close().await;
}

#[tokio::test]
async fn retirement_reuses_ancestor_authority_and_excludes_the_global_fallback() {
    let (api, keys) = fixture(FakeProjectKeys::new(public_key(KeyOwner::Project(
        project(CHILD),
    ))))
    .await;
    let alice = Browser::login(&api, ALICE).await;
    let bob = Browser::login(&api, BOB).await;
    let admin = Browser::login(&api, ADMIN).await;
    put_project(&api, FACTORY, BOB_MAINTAINER).await;
    put_project(
        &api,
        CHILD,
        &format!("{ALICE_MAINTAINER}<lock><enable/></lock>"),
    )
    .await;
    keys.insert(public_key(KeyOwner::Project(project(CHILD))));
    keys.insert(public_key(KeyOwner::Global));
    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<configuration><enforce_project_keys>on</enforce_project_keys></configuration>",
    )
    .await
    .assert_status(StatusCode::OK);

    problem(
        &api.call(Method::DELETE, &key_path(CHILD), None, "").await,
        StatusCode::UNAUTHORIZED,
    );
    let mut no_csrf = bob.mutation(Method::DELETE, CHILD, "");
    no_csrf.headers_mut().remove("x-csrf-token");
    assert_eq!(
        problem(&api.send(no_csrf).await, StatusCode::FORBIDDEN)["code"],
        "csrf_failed"
    );
    assert_eq!(
        problem(&alice.retire(&api, CHILD).await, StatusCode::FORBIDDEN)["code"],
        "permission_denied"
    );
    assert_eq!(
        bob.key(&api, CHILD).await["permissions"],
        permissions(false, false, false)
    );
    assert_eq!(
        problem(&bob.retire(&api, CHILD).await, StatusCode::BAD_REQUEST)["detail"],
        "must have a key for signing in this or upper project"
    );
    assert!(
        keys.take_calls()
            .iter()
            .all(|call| matches!(call, Call::Lookup(_)))
    );

    keys.insert(public_key(KeyOwner::Project(project(FACTORY))));
    assert_eq!(
        alice.key(&api, CHILD).await["permissions"],
        permissions(false, false, false)
    );
    assert_eq!(
        bob.key(&api, CHILD).await["permissions"],
        permissions(false, false, true)
    );
    assert_eq!(
        admin.key(&api, FACTORY).await["permissions"],
        permissions(true, true, false)
    );
    problem(&admin.retire(&api, FACTORY).await, StatusCode::BAD_REQUEST);
    keys.take_calls();
    for _ in 0..2 {
        bob.retire(&api, CHILD)
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }
    let writes: Vec<_> = keys
        .take_calls()
        .into_iter()
        .filter(|call| !matches!(call, Call::Lookup(_)))
        .collect();
    assert_eq!(
        writes,
        [
            Call::DeleteKey(project(CHILD)),
            Call::DeleteKey(project(CHILD))
        ]
    );
    let fallback = bob.key(&api, CHILD).await;
    assert_eq!(fallback["key"]["source"], "ancestor");
    assert_eq!(fallback["key"]["source_project"], FACTORY);
    assert_eq!(fallback["permissions"], permissions(false, false, false));
    api.close().await;
}

#[tokio::test]
async fn read_only_instances_serve_keys_without_allowing_signer_operations() {
    let (api, keys) = fixture(
        FakeProjectKeys::new(public_key(KeyOwner::Project(project(FACTORY)))).lookup_only(),
    )
    .await;
    let admin = Browser::login(&api, ADMIN).await;
    put_project(&api, FACTORY, "").await;
    keys.insert(public_key(KeyOwner::Project(project(FACTORY))));
    let before = admin.key(&api, FACTORY).await;
    assert_eq!(before["key"]["armored"], ARMOR);
    assert_eq!(before["permissions"], permissions(false, false, false));
    for reply in [
        admin.change(&api, FACTORY, CREATE).await,
        admin.change(&api, FACTORY, EXTEND).await,
        admin.retire(&api, FACTORY).await,
    ] {
        assert_eq!(
            problem(&reply, StatusCode::SERVICE_UNAVAILABLE)["code"],
            "signing_service_unavailable"
        );
    }
    assert_eq!(admin.key(&api, FACTORY).await, before);

    keys.fail_next(SigningError::Unavailable);
    let unavailable = get(&api, &key_path(FACTORY), Some(&admin.cookie)).await;
    assert_eq!(
        problem(&unavailable, StatusCode::SERVICE_UNAVAILABLE)["code"],
        "signing_service_unavailable"
    );
    api.close().await;
}
