//! Browser contracts for instance configuration and worker status.

#[path = "support/source.rs"]
pub mod support;
#[path = "support/workers.rs"]
mod workers;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_model::xml::{self, WorkerStatus};
use serde_json::{Value, json};
use support::{ADMIN, BOB, SourceApi, TestResponse};
use workers::Workers;

const CONFIGURATION: &str = "/ui-api/v1/configuration";
const WORKERS: &str = "/ui-api/v1/workerstatus";

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = get(api, "/ui-api/v1/session", Some(&cookie)).await;
        session.assert_status(StatusCode::OK);
        let csrf = body(&session)["csrf_token"]
            .as_str()
            .expect("CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    async fn get(&self, api: &SourceApi, path: &str) -> Value {
        let response = get(api, path, Some(&self.cookie)).await;
        response.assert_status(StatusCode::OK);
        body(&response)
    }

    async fn put(&self, api: &SourceApi, value: Value, csrf: Option<&str>) -> TestResponse {
        let mut request = Request::builder()
            .method(Method::PUT)
            .uri(CONFIGURATION)
            .header(header::COOKIE, &self.cookie)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(csrf) = csrf {
            request = request.header("x-csrf-token", csrf);
        }
        api.send(
            request
                .body(Body::from(value.to_string()))
                .expect("configuration request"),
        )
        .await
    }
}

async fn get(api: &SourceApi, path: &str, cookie: Option<&str>) -> TestResponse {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    api.send(request.body(Body::empty()).expect("browser request"))
        .await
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
    assert_eq!(body(response)["code"], code);
}

#[tokio::test]
async fn nullable_settings_distinguish_omission_from_clearing_and_reject_nul() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    let proxy = "http://proxy.example.test";
    for edit in [
        json!({"http_proxy":proxy,"theme":"dark"}),
        json!({"title":"Updated"}),
    ] {
        admin
            .put(&api, edit, Some(&admin.csrf))
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }
    let saved = admin.get(&api, CONFIGURATION).await;
    assert_eq!(saved["http_proxy"], proxy);
    assert_eq!(saved["theme"], "dark");
    let xml = api
        .call(Method::GET, "/configuration", Some(ADMIN), "")
        .await;
    xml.assert_status(StatusCode::OK);
    assert!(xml.text().contains("<http_proxy>"));
    for edit in [
        json!({"title":"a\0b","theme":null}),
        json!({"title":"Rejected","http_proxy":"a\0b"}),
    ] {
        problem(
            &admin.put(&api, edit, Some(&admin.csrf)).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
        assert_eq!(admin.get(&api, CONFIGURATION).await, saved);
    }
    admin
        .put(
            &api,
            json!({"http_proxy":null, "theme":null}),
            Some(&admin.csrf),
        )
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let cleared = admin.get(&api, CONFIGURATION).await;
    assert_eq!(cleared.get("http_proxy"), Some(&Value::Null));
    assert_eq!(cleared.get("theme"), Some(&Value::Null));
    let xml = api
        .call(Method::GET, "/configuration", Some(ADMIN), "")
        .await;
    xml.assert_status(StatusCode::OK);
    assert!(!xml.text().contains("<http_proxy"));
    assert!(!xml.text().contains("<theme"));
    api.close().await;
}

#[tokio::test]
async fn configuration_requires_session_and_admin_with_valid_csrf() {
    let api = SourceApi::start().await;
    let bob = Browser::login(&api, BOB).await;
    let admin = Browser::login(&api, ADMIN).await;
    for path in [CONFIGURATION, WORKERS] {
        get(&api, path, None)
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        api.call(Method::GET, path, Some(ADMIN), "")
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }
    let before = admin.get(&api, CONFIGURATION).await;
    assert_eq!(bob.get(&api, CONFIGURATION).await, before);
    api.call(Method::PUT, CONFIGURATION, None, "{}")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    problem(
        &bob.put(&api, json!({"title": "forbidden"}), Some(&bob.csrf))
            .await,
        StatusCode::FORBIDDEN,
        "admin_required",
    );
    for csrf in [None, Some("invalid")] {
        problem(
            &admin.put(&api, json!({"title": "forbidden"}), csrf).await,
            StatusCode::FORBIDDEN,
            "csrf_failed",
        );
    }
    assert_eq!(admin.get(&api, CONFIGURATION).await, before);
    api.close().await;
}

#[tokio::test]
async fn configuration_partial_updates_read_only_identity_settings_and_rolls_back() {
    let api = SourceApi::start().await;
    let admin = Browser::login(&api, ADMIN).await;
    let before = admin.get(&api, CONFIGURATION).await;
    let edit = json!({"title": "New title", "anonymous": false, "cleanup_after_days": 30,
        "schedulers": ["riscv64"], "registration": "allow", "change_password": "on"});
    admin
        .put(&api, edit, Some(&admin.csrf))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let updated = admin.get(&api, CONFIGURATION).await;
    assert_eq!(updated["title"], "New title");
    assert_eq!(updated["anonymous"], false);
    assert_eq!(updated["cleanup_after_days"], 30);
    assert_eq!(updated["schedulers"], json!(["riscv64"]));
    assert_eq!(updated["registration"], "deny");
    assert_eq!(updated["change_password"], "off");
    assert_eq!(updated["description"], before["description"]);
    let rejected = admin
        .put(
            &api,
            json!({"title": "Should roll back", "schedulers": ["i586", "not_in_catalog"]}),
            Some(&admin.csrf),
        )
        .await;
    problem(&rejected, StatusCode::BAD_REQUEST, "unknown_architecture");
    assert_eq!(admin.get(&api, CONFIGURATION).await, updated);
    admin
        .put(
            &api,
            json!({"cleanup_after_days": null, "schedulers": []}),
            Some(&admin.csrf),
        )
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let cleared = admin.get(&api, CONFIGURATION).await;
    assert_eq!(cleared["cleanup_after_days"], Value::Null);
    assert_eq!(cleared["schedulers"], json!([]));
    assert_eq!(cleared["title"], "New title");
    api.close().await;
}

fn snapshot() -> WorkerStatus {
    xml::from_str(r#"<workerstatus clients="5">
        <idle workerid="multi" hostarch="x86_64" uri="http://private-idle"/>
        <idle workerid="idle" hostarch="x86_64"/>
        <building workerid="multi" hostarch="x86_64" arch="i586" starttime="11" project="Core" repository="standard" package="core" uri="http://private-job"/>
        <building workerid="multi" hostarch="x86_64" arch="i586" starttime="12" project="Hidden" repository="secret-repo" package="secret-pkg"/>
        <building workerid="offline" hostarch="x86_64" arch="i586" starttime="13" project="Gone" repository="old-repo" package="old-pkg"/>
        <down workerid="offline" hostarch="x86_64"/>
        <dead workerid="dead" hostarch="x86_64"/>
        <away workerid="away" hostarch="x86_64"/>
        <waiting arch="i586" jobs="5"/><blocked arch="i586" jobs="2"/>
        <partition name="primary"><daemon type="srcserver" state="dead"/>
          <daemon type="scheduler" arch="i586" state="running" starttime="123"><queue high="1" med="2" low="3" next="4"/></daemon>
        </partition>
    </workerstatus>"#).expect("worker snapshot")
}

#[tokio::test]
async fn worker_overview_counts_workers_and_masks_inaccessible_jobs() {
    let api = SourceApi::configured(None, |api, _| {
        api.with_workers(Arc::new(Workers(snapshot())))
    })
    .await;
    let bob = Browser::login(&api, BOB).await;
    let admin = Browser::login(&api, ADMIN).await;
    for (name, meta) in [
        ("Core", "<project/>"),
        ("Hidden", "<project><access><disable/></access></project>"),
    ] {
        api.call(
            Method::PUT,
            &format!("/source/{name}/_meta"),
            Some(ADMIN),
            meta,
        )
        .await
        .assert_ok();
    }
    let overview = bob.get(&api, WORKERS).await;
    assert_eq!(
        overview["workers"],
        json!({"online": 2, "building": 1, "available": 2, "down": 1, "dead": 1, "away": 1})
    );
    assert_eq!(overview["building_job_count"], 3);
    assert_eq!(
        overview["building_jobs"][0]["target"],
        json!({"project": "Core", "repository": "standard", "package": "core"})
    );
    assert_eq!(overview["building_jobs"][1]["target"], Value::Null);
    assert_eq!(overview["building_jobs"][2]["target"], Value::Null);
    assert_eq!(overview["waiting"], json!([{"arch": "i586", "jobs": 5}]));
    assert_eq!(overview["blocked"], json!([{"arch": "i586", "jobs": 2}]));
    assert_eq!(
        overview["schedulers"],
        json!([{"partition": "primary", "arch": "i586", "state": "running", "start_time": 123, "queue": {"high": 1, "medium": 2, "low": 3, "next": 4}}])
    );
    let serialized = overview.to_string();
    for secret in [
        "Hidden",
        "secret-repo",
        "secret-pkg",
        "Gone",
        "old-repo",
        "old-pkg",
        "http://private",
    ] {
        assert!(
            !serialized.contains(secret),
            "worker overview exposed {secret}"
        );
    }
    let privileged = admin.get(&api, WORKERS).await;
    assert_eq!(
        privileged["building_jobs"][1]["target"],
        json!({"project": "Hidden", "repository": "secret-repo", "package": "secret-pkg"})
    );
    assert_eq!(privileged["building_jobs"][2]["target"], Value::Null);
    assert_eq!(privileged["workers"], overview["workers"]);
    api.close().await;
}
