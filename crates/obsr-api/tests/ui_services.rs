#[path = "support/source.rs"]
pub mod support;
#[path = "support/ui_builds.rs"]
pub mod ui_builds;

use std::time::Duration;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header, request::Builder},
};
use obsr_api::SseOptions;
use obsr_db::{
    lease::Claim,
    source::{
        revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry},
        services::{self, Failure, Outcome, Receipt, RunSelector, ServiceRun},
    },
    tasks::{PgTaskQueue, Task},
};
use obsr_model::{service::ServiceRunId, types::Rev};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse, ui_session};
use time::OffsetDateTime;
use tokio::time::timeout;
use ui_builds::Events;

const APP: &str = "/ui-api/v1/projects/Core/packages/app";
const OTHER: &str = "/ui-api/v1/projects/Core/packages/other";
const SERVICE: &str = r#"<services>
  <service name="set_version"><param name="basename">private-service-parameter</param></service>
  <service name="set_version" mode="localonly"/>
</services>"#;
const RUNNER: &str = "test-runner";

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = request(
            api,
            Request::get("/ui-api/v1/session").header(header::COOKIE, &cookie),
        )
        .await;
        let csrf = json_response(&session, StatusCode::OK)["csrf_token"]
            .as_str()
            .expect("session CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    fn get(&self, path: &str) -> Builder {
        Request::get(path).header(header::COOKIE, &self.cookie)
    }

    fn write(&self, method: Method, path: &str) -> Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
    }
}

async fn request(api: &SourceApi, request: Builder) -> TestResponse {
    api.send(request.body(Body::empty()).expect("HTTP request"))
        .await
}

async fn write_json(api: &SourceApi, request: Builder, body: Value) -> TestResponse {
    api.send(
        request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("JSON request"),
    )
    .await
}

fn json_response(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
    serde_json::from_slice(&response.body).expect("JSON response")
}

async fn seed(api: &SourceApi) -> Browser {
    let alice = Browser::login(api, ALICE).await;
    api.call(
        Method::PUT,
        "/source/Core/_meta",
        Some(ADMIN),
        r#"<project><person userid="alice" role="maintainer"/></project>"#,
    )
    .await
    .assert_ok();
    for package in ["app", "other"] {
        api.call(
            Method::PUT,
            &format!("/source/Core/{package}/_meta"),
            Some(ADMIN),
            "<package/>",
        )
        .await
        .assert_ok();
    }
    alice
}

async fn commit_service(api: &SourceApi, browser: &Browser, package: &str) {
    let mut entries = Vec::new();
    for (name, bytes) in [("_service", SERVICE), ("plain.txt", "checked-in source")] {
        let uploaded = api
            .send(
                browser
                    .write(Method::PUT, &format!("{package}/blobs/{name}"))
                    .body(Body::from(bytes))
                    .expect("source blob upload"),
            )
            .await;
        let blob = json_response(&uploaded, StatusCode::OK);
        entries.push(json!({"name":name, "md5":blob["md5"]}));
    }
    let committed = write_json(
        api,
        browser.write(Method::POST, &format!("{package}/commits")),
        json!({"base_rev":0, "upsert":entries, "delete":[]}),
    )
    .await;
    assert_eq!(
        json_response(&committed, StatusCode::OK)["revision"]["rev"],
        1
    );
}

async fn status(api: &SourceApi, package: &str, browser: &Browser) -> Value {
    let response = request(api, browser.get(&format!("{package}/services"))).await;
    assert!(!response.text().contains("private-service-parameter"));
    json_response(&response, StatusCode::OK)
}

async fn read_run(api: &SourceApi, status: &Value) -> ServiceRun {
    let id = ServiceRunId::new(status["runId"].as_i64().expect("run ID")).expect("nonzero ID");
    let mut conn = api.db().pool().acquire().await.expect("connection");
    services::get(&mut conn, RunSelector::Id(id))
        .await
        .expect("read run")
        .expect("recorded run")
}

async fn claim(api: &SourceApi) -> Claim<Task> {
    PgTaskQueue::new(api.db())
        .claim(services::QUEUE, 1, Duration::from_secs(60), RUNNER)
        .await
        .expect("claim source service task")
        .pop()
        .expect("queued run")
}

async fn finish(api: &SourceApi, run: &ServiceRun, claim: &Claim<Task>, outcome: Outcome<'_>) {
    assert_eq!(Some(claim.id), run.task_id, "the worker claimed this run");
    let mut tx = api.db().pool().begin().await.expect("transaction");
    services::finish(
        &mut tx,
        Receipt {
            run_id: run.id,
            mark: &run.mark,
            plan_digest: &run.plan_digest,
            task_id: claim.id,
            attempt: claim.attempt,
            owner: RUNNER,
        },
        outcome,
    )
    .await
    .expect("settle service run");
    tx.commit().await.expect("publish service result");
}

async fn finish_success(api: &SourceApi, run: &ServiceRun, claim: &Claim<Task>) {
    let mut files = {
        let mut conn = api.db().pool().acquire().await.expect("connection");
        PgSources
            .get_tree(&mut conn, run.package_id, &run.srcmd5)
            .await
            .expect("read committed tree")
            .expect("input tree")
    };
    files.retain(|entry| entry.name() != "/SERVICE");
    files.push(TreeEntry::Pseudo {
        kind: PseudoEntry::LService,
        md5: run.srcmd5.as_str().parse().expect("valid MD5"),
    });
    files.sort_unstable_by(|left, right| left.name().cmp(right.name()));
    finish(api, run, claim, Outcome::Success(&files)).await;
}

#[tokio::test]
async fn browser_commands_use_csrf_and_merge_only_the_current_package_result() {
    let api = SourceApi::start().await;
    let alice = seed(&api).await;
    let bob = Browser::login(&api, BOB).await;
    let runs = format!("{APP}/services/runs");
    let merge = format!("{APP}/services/merge");

    assert_eq!(
        status(&api, APP, &alice).await,
        json!({
            "revision":null, "runId":null, "mark":null, "state":"idle",
            "steps":[], "error":null, "canRun":false, "canMerge":false
        })
    );
    assert_eq!(
        json_response(
            &request(
                &api,
                Request::post(&runs).header(header::COOKIE, &alice.cookie),
            )
            .await,
            StatusCode::FORBIDDEN,
        )["code"],
        "csrf_failed"
    );
    request(
        &api,
        Request::post(&runs).header(header::AUTHORIZATION, format!("Bearer {ALICE}")),
    )
    .await
    .assert_status(StatusCode::UNAUTHORIZED);
    request(&api, bob.write(Method::POST, &runs))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    request(&api, alice.write(Method::POST, &runs))
        .await
        .assert_status(StatusCode::NOT_FOUND);

    commit_service(&api, &alice, APP).await;
    let queued = status(&api, APP, &alice).await;
    assert_eq!(queued["revision"], 1);
    assert_eq!(queued["state"], "queued");
    assert_eq!(queued["canRun"], true);
    assert_eq!(queued["canMerge"], false);
    assert_eq!(status(&api, APP, &bob).await["canRun"], false);
    assert_eq!(
        queued["steps"],
        json!([{"name":"set_version","mode":null},{"name":"set_version","mode":"localonly"}])
    );
    let first = read_run(&api, &queued).await;
    let first_claim = claim(&api).await;
    assert_eq!(status(&api, APP, &alice).await["state"], "running");
    finish(
        &api,
        &first,
        &first_claim,
        Outcome::Failure(Failure::Policy),
    )
    .await;
    let failed = status(&api, APP, &alice).await;
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["error"], "source service policy rejected the run");
    assert_eq!(failed["canMerge"], false);

    let accepted = request(&api, alice.write(Method::POST, &runs)).await;
    accepted.assert_status(StatusCode::ACCEPTED);
    assert!(
        accepted.body.is_empty(),
        "a receipt must not guess a run ID"
    );
    let rerun = status(&api, APP, &alice).await;
    assert_eq!(rerun["revision"], 2);
    assert_ne!(rerun["runId"], queued["runId"]);
    assert_ne!(rerun["mark"], queued["mark"]);
    assert!(rerun["error"].is_null());
    let run = read_run(&api, &rerun).await;
    assert_eq!(run.rev, Rev::new(2));
    let current_claim = claim(&api).await;
    finish_success(&api, &run, &current_claim).await;
    let succeeded = status(&api, APP, &alice).await;
    assert_eq!(succeeded["state"], "succeeded");
    assert_eq!(succeeded["canMerge"], true);
    assert_eq!(status(&api, APP, &bob).await["canMerge"], false);

    commit_service(&api, &alice, OTHER).await;
    let other = status(&api, OTHER, &alice).await;
    for (path, rev, mark) in [
        (merge.as_str(), 2, &queued["mark"]),
        (merge.as_str(), 1, &succeeded["mark"]),
        (
            "/ui-api/v1/projects/Core/packages/other/services/merge",
            1,
            &succeeded["mark"],
        ),
    ] {
        let response = write_json(
            &api,
            alice.write(Method::POST, path),
            json!({"expectedRev":rev, "expectedMark":mark}),
        )
        .await;
        assert_eq!(
            json_response(&response, StatusCode::CONFLICT)["code"],
            "source_service_stale"
        );
    }
    assert_eq!(status(&api, OTHER, &alice).await, other);
    assert_eq!(status(&api, APP, &alice).await, succeeded);

    let merge_body = json!({"expectedRev":2, "expectedMark":succeeded["mark"]});
    let csrf_failure = write_json(
        &api,
        Request::post(&merge).header(header::COOKIE, &alice.cookie),
        merge_body.clone(),
    )
    .await;
    assert_eq!(
        json_response(&csrf_failure, StatusCode::FORBIDDEN)["code"],
        "csrf_failed"
    );
    write_json(
        &api,
        alice.write(Method::POST, &merge),
        json!({"expectedRev":2}),
    )
    .await
    .assert_status(StatusCode::BAD_REQUEST);
    api.call(
        Method::PUT,
        "/source/Core/app/pending.txt?rev=upload",
        Some(ALICE),
        "pending upload",
    )
    .await
    .assert_status(StatusCode::OK);
    let staged = status(&api, APP, &alice).await;
    assert_eq!(staged["revision"], 2, "an upload does not advance HEAD");
    assert_eq!(staged["canMerge"], false);
    assert_eq!(staged["canRun"], false);
    let blocked = write_json(&api, alice.write(Method::POST, &merge), merge_body.clone()).await;
    assert_eq!(
        json_response(&blocked, StatusCode::CONFLICT)["code"],
        "upload_pending"
    );
    api.call(
        Method::POST,
        "/source/Core/app?cmd=deleteuploadrev",
        Some(ALICE),
        "",
    )
    .await
    .assert_backend_ok();
    let merged = write_json(&api, alice.write(Method::POST, &merge), merge_body).await;
    assert_eq!(
        json_response(&merged, StatusCode::OK),
        json!({"revision":3})
    );
    let current = status(&api, APP, &alice).await;
    assert_eq!(current["revision"], 3);
    assert_eq!(current["state"], "idle");
    assert!(
        current["runId"].is_null(),
        "do not fall back to the prior successful run"
    );
    api.close().await;
}

#[tokio::test]
async fn service_actions_require_current_access_to_inherited_definitions() {
    let api = SourceApi::configured(None, |api, _| {
        api.with_sse_options(SseOptions {
            poll_interval: Duration::from_millis(30),
            ..SseOptions::default()
        })
    })
    .await;
    let alice = seed(&api).await;
    let app_events = format!("{APP}/services/events");
    let mut app = events(&api, alice.get(&app_events)).await;
    assert_eq!(app.next("reset").await.data, json!({}));
    let idle = status(&api, APP, &alice).await;
    assert_eq!(idle["canRun"], false);
    for (path, content) in [
        (
            "/source/Inherited/_meta",
            r#"<project><sourceaccess><disable/></sourceaccess><person userid="alice" role="reader"/></project>"#,
        ),
        ("/source/Inherited/app/_meta", "<package/>"),
        ("/source/Inherited/other/_meta", "<package/>"),
        ("/source/Inherited/_project/_service", SERVICE),
        (
            "/source/Core/_project/_service",
            r#"<services><link project="Inherited"/></services>"#,
        ),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), content)
            .await
            .assert_status(StatusCode::OK);
    }
    assert_eq!(app.next("invalidate").await.data, json!({}));
    let inherited = status(&api, APP, &alice).await;
    assert_eq!(inherited["revision"], idle["revision"]);
    assert_eq!(inherited["state"], "idle");
    assert_eq!(inherited["canRun"], true);
    drop(app);
    commit_service(&api, &alice, APP).await;
    let run = read_run(&api, &status(&api, APP, &alice).await).await;
    let task = claim(&api).await;
    finish_success(&api, &run, &task).await;
    let succeeded = status(&api, APP, &alice).await;
    assert_eq!(succeeded["canMerge"], true);

    api.call(
        Method::PUT,
        "/source/Core/other/input",
        Some(ALICE),
        "source",
    )
    .await
    .assert_status(StatusCode::OK);
    let mut other = events(&api, alice.get(&format!("{OTHER}/services/events"))).await;
    assert_eq!(other.next("reset").await.data, json!({}));
    let before_delete = status(&api, OTHER, &alice).await;
    assert_eq!(before_delete["canRun"], true);
    api.call(
        Method::DELETE,
        "/source/Core/_project/_service",
        Some(ALICE),
        "",
    )
    .await
    .assert_status(StatusCode::OK);
    assert_eq!(other.next("invalidate").await.data, json!({}));
    let old = status(&api, OTHER, &alice).await;
    assert_eq!(old["revision"], before_delete["revision"]);
    assert_eq!(old["runId"], before_delete["runId"]);
    assert_eq!(old["state"], "queued");
    assert_eq!(
        old["canRun"], false,
        "a frozen run is not a current definition"
    );
    api.call(
        Method::PUT,
        "/source/Core/_project/_service",
        Some(ALICE),
        r#"<services><link project="Inherited"/></services>"#,
    )
    .await
    .assert_status(StatusCode::OK);
    assert_eq!(other.next("invalidate").await.data, json!({}));
    let restored = status(&api, OTHER, &alice).await;
    assert_eq!(restored["revision"], old["revision"]);
    assert_eq!(restored["canRun"], true);
    drop(other);

    let mut app = events(&api, alice.get(&app_events)).await;
    assert_eq!(app.next("reset").await.data, json!({}));
    api.call(
        Method::PUT,
        "/source/Inherited/_meta",
        Some(ADMIN),
        "<project><sourceaccess><disable/></sourceaccess></project>",
    )
    .await
    .assert_ok();
    assert_eq!(app.next("invalidate").await.data, json!({}));
    let denied = status(&api, APP, &alice).await;
    assert_eq!(denied["revision"], succeeded["revision"]);
    assert_eq!(denied["mark"], succeeded["mark"]);
    assert_eq!(denied["state"], "succeeded");
    assert_eq!(denied["canRun"], false);
    assert_eq!(denied["canMerge"], false);
    request(
        &api,
        alice.write(Method::POST, &format!("{APP}/services/runs")),
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);
    write_json(
        &api,
        alice.write(Method::POST, &format!("{APP}/services/merge")),
        json!({"expectedRev":1, "expectedMark":denied["mark"]}),
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);
    drop(app);
    api.close().await;
}

#[tokio::test]
async fn service_events_reset_on_reconnect_and_stop_on_source_or_session_revocation() {
    let poll = Duration::from_millis(30);
    let api = SourceApi::configured(None, |api, _| {
        api.with_sse_options(SseOptions {
            poll_interval: poll,
            ..SseOptions::default()
        })
    })
    .await;
    let alice = seed(&api).await;
    let bob = Browser::login(&api, BOB).await;
    let changed = format!("{APP}/services/events");
    let unaffected = format!("{OTHER}/services/events");
    let pool = api.db().pool();
    let old: OffsetDateTime = sqlx::query_scalar(
        "UPDATE ui_sessions SET last_seen_at = now() - interval '2 minutes'
         WHERE user_id = (SELECT id FROM users WHERE login = 'bob') RETURNING last_seen_at",
    )
    .fetch_one(pool)
    .await
    .expect("age Bob's browser session");

    let mut app = events(&api, bob.get(&changed)).await;
    let mut other = events(&api, bob.get(&unaffected)).await;
    assert_eq!(app.next("reset").await.data, json!({}));
    assert_eq!(other.next("reset").await.data, json!({}));
    commit_service(&api, &alice, APP).await;
    assert_eq!(app.next("invalidate").await.data, json!({}));
    let _claim = claim(&api).await;
    // Claiming a task changes the joined state without a source outbox event.
    assert_eq!(app.next("invalidate").await.data, json!({}));
    assert!(
        timeout(poll * 5, other.next("invalidate")).await.is_err(),
        "a different package must not see this package's changes"
    );
    drop(app);

    let mut reconnected = events(&api, bob.get(&changed).header("last-event-id", "old")).await;
    let reset = reconnected.next("reset").await;
    assert_eq!(reset.data, json!({}));
    assert!(reset.id.is_empty(), "there is no replay cursor");
    let last_seen: OffsetDateTime = sqlx::query_scalar(
        "SELECT last_seen_at FROM ui_sessions
         WHERE user_id = (SELECT id FROM users WHERE login = 'bob')",
    )
    .fetch_one(pool)
    .await
    .expect("read Bob's session activity");
    assert_eq!(last_seen, old, "service SSE is passive");

    api.call(
        Method::PUT,
        "/source/Core/app/_meta",
        Some(ADMIN),
        "<package><sourceaccess><disable/></sourceaccess></package>",
    )
    .await
    .assert_ok();
    reconnected.closed().await;
    request(&api, bob.get(&changed))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    request(&api, bob.write(Method::POST, "/ui-api/v1/auth/logout"))
        .await
        .assert_status(StatusCode::OK);
    other.closed().await;
    api.close().await;
}

async fn events(api: &SourceApi, request: Builder) -> Events {
    Events::new(
        api.send_raw(request.body(Body::empty()).expect("SSE request"))
            .await,
    )
}
