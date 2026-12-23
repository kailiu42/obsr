#[path = "support/source.rs"]
pub mod support;

use axum::{
    body::Body,
    http::{HeaderValue, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const ROLE: &str = "/ui-api/v1/projects/Compose/yocto";
const DOMAIN: &str = "/ui-api/v1/projects/Compose/yocto/domain";
const CONFIG: &str = "/ui-api/v1/projects/Compose/yocto/config";
const REVISIONS: &str = "/ui-api/v1/projects/Compose/yocto/config/revisions";
const YAML: &str = "\
version: 1
release: kirkstone
bitbake: { project: Tool }
distro: poky
repositories: { standard: { machine: qemux86 } }
targets: [core-image-minimal]
";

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
        let session = json_body(&session, StatusCode::OK);
        let csrf = session["csrf_token"]
            .as_str()
            .expect("CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    async fn write(
        &self,
        api: &SourceApi,
        method: Method,
        path: &str,
        payload: Value,
        tag: Option<&HeaderValue>,
    ) -> TestResponse {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(tag) = tag {
            request = request.header(header::IF_MATCH, tag);
        }
        api.send(
            request
                .body(Body::from(payload.to_string()))
                .expect("JSON request"),
        )
        .await
    }
}

async fn get(api: &SourceApi, path: &str, browser: Option<&Browser>) -> TestResponse {
    let mut request = Request::get(path);
    if let Some(browser) = browser {
        request = request.header(header::COOKIE, &browser.cookie);
    }
    api.send(request.body(Body::empty()).expect("GET request"))
        .await
}

fn json_body(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    serde_json::from_slice(&response.body).expect("JSON response")
}

async fn seed(api: &SourceApi) -> (Browser, Browser, Browser) {
    let alice = Browser::login(api, ALICE).await;
    let bob = Browser::login(api, BOB).await;
    let admin = Browser::login(api, ADMIN).await;
    api.call(
        Method::PUT,
        "/source/Compose/_meta",
        Some(ADMIN),
        r#"<project><person userid="alice" role="maintainer"/><person userid="bob" role="reader"/></project>"#,
    ).await.assert_ok();
    (alice, bob, admin)
}

#[tokio::test]
async fn project_domain_is_assignable_only_by_admin_and_visible_only_to_admin_or_maintainer() {
    let api = SourceApi::start().await;
    let (alice, bob, admin) = seed(&api).await;
    let unassigned = get(&api, ROLE, None).await;
    assert_eq!(
        json_body(&unassigned, StatusCode::OK),
        json!({"role": null})
    );
    bob.write(
        &api,
        Method::PUT,
        ROLE,
        json!({"role": "composition"}),
        None,
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);
    alice
        .write(
            &api,
            Method::PUT,
            ROLE,
            json!({"role": "composition"}),
            None,
        )
        .await
        .assert_status(StatusCode::OK);
    admin
        .write(
            &api,
            Method::POST,
            "/ui-api/v1/yocto/domains",
            json!({"name": "restricted"}),
            None,
        )
        .await
        .assert_status(StatusCode::CREATED);
    alice
        .write(
            &api,
            Method::PUT,
            DOMAIN,
            json!({"domain": "restricted"}),
            None,
        )
        .await
        .assert_status(StatusCode::FORBIDDEN);
    admin
        .write(
            &api,
            Method::PUT,
            DOMAIN,
            json!({"domain": "missing"}),
            None,
        )
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let attached = admin
        .write(
            &api,
            Method::PUT,
            DOMAIN,
            json!({"domain": "restricted"}),
            None,
        )
        .await;
    let visible = json!({"role": "composition", "domain": "restricted"});
    assert_eq!(json_body(&attached, StatusCode::OK), visible);
    for browser in [&alice, &admin] {
        assert_eq!(
            json_body(&get(&api, ROLE, Some(browser)).await, StatusCode::OK),
            visible
        );
    }
    let public_view = json!({"role": "composition"});
    for browser in [None, Some(&bob)] {
        assert_eq!(
            json_body(&get(&api, ROLE, browser).await, StatusCode::OK),
            public_view
        );
    }
    api.call(
        Method::PUT,
        "/source/Compose/_meta",
        Some(ADMIN),
        "<project/>",
    )
    .await
    .assert_ok();
    assert_eq!(
        json_body(&get(&api, ROLE, Some(&alice)).await, StatusCode::OK),
        public_view
    );
    let cleared = admin
        .write(&api, Method::PUT, DOMAIN, json!({"domain": null}), None)
        .await;
    assert_eq!(json_body(&cleared, StatusCode::OK), public_view);
    api.close().await;
}

#[tokio::test]
async fn configuration_editors_require_a_current_etag_and_history_omits_yaml() {
    let api = SourceApi::start().await;
    let (alice, bob, _) = seed(&api).await;
    alice
        .write(
            &api,
            Method::PUT,
            ROLE,
            json!({"role": "composition"}),
            None,
        )
        .await
        .assert_status(StatusCode::OK);
    api.call(Method::PUT, "/source/Tool/_meta", Some(ADMIN), "<project/>")
        .await
        .assert_ok();
    api.call(
        Method::POST,
        "/source/Tool/_yocto?cmd=setrole&role=bitbake",
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
    get(&api, CONFIG, Some(&alice))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let config = json!({"content": YAML, "comment": "first revision"});
    alice
        .write(&api, Method::PUT, CONFIG, config.clone(), None)
        .await
        .assert_status(StatusCode::PRECONDITION_REQUIRED);
    let initial = HeaderValue::from_static("\"0\"");
    bob.write(&api, Method::PUT, CONFIG, config.clone(), Some(&initial))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let first = alice
        .write(&api, Method::PUT, CONFIG, config.clone(), Some(&initial))
        .await;
    let first_document = json_body(&first, StatusCode::OK);
    assert_eq!(first_document["rev"], 1);
    assert_eq!(first_document["content"], YAML);
    let first_tag = &first.headers[header::ETAG];
    let current = get(&api, CONFIG, None).await;
    assert_eq!(json_body(&current, StatusCode::OK), first_document);
    assert_eq!(&current.headers[header::ETAG], first_tag);
    alice
        .write(&api, Method::PUT, CONFIG, config, Some(&initial))
        .await
        .assert_status(StatusCode::PRECONDITION_FAILED);
    let edited_a = format!("# edit A\n{YAML}");
    let edited_b = format!("# edit B\n{YAML}");
    let (a, b) = tokio::join!(
        alice.write(
            &api,
            Method::PUT,
            CONFIG,
            json!({"content": edited_a}),
            Some(first_tag)
        ),
        alice.write(
            &api,
            Method::PUT,
            CONFIG,
            json!({"content": edited_b}),
            Some(first_tag)
        ),
    );
    let (winner, stale) = if a.status == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    stale.assert_status(StatusCode::PRECONDITION_FAILED);
    let latest = json_body(&winner, StatusCode::OK);
    assert_eq!(latest["rev"], 2);
    let latest_read = get(&api, CONFIG, Some(&bob)).await;
    assert_eq!(json_body(&latest_read, StatusCode::OK), latest);
    assert_ne!(&latest_read.headers[header::ETAG], first_tag);
    let original = get(&api, &format!("{CONFIG}?rev=1"), Some(&bob)).await;
    assert_eq!(json_body(&original, StatusCode::OK), first_document);
    let page = get(&api, &format!("{REVISIONS}?limit=1"), Some(&bob)).await;
    let page = json_body(&page, StatusCode::OK);
    assert_eq!(page["items"][0]["rev"], 2);
    assert_eq!(page["items"][0]["sha256"], latest["sha256"]);
    assert!(page["items"][0].get("content").is_none());
    assert_eq!(page["next_before"], 2);
    let older = get(&api, &format!("{REVISIONS}?limit=1&before=2"), Some(&alice)).await;
    let older = json_body(&older, StatusCode::OK);
    assert_eq!(older["items"][0]["rev"], 1);
    assert_eq!(older["items"][0]["comment"], "first revision");
    assert!(older["next_before"].is_null());
    api.close().await;
}
