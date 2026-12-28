//! Browser contracts for resource telemetry, visibility, and profile reset.

#[path = "support/source.rs"]
pub mod support;

use std::time::Duration;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_backend::testing::TestRepoShard;
use obsr_db::{
    build::{
        ReaperEpoch, SchedulerEpoch,
        jobs::{
            BuildJobRepository, BuildJobSelector, JobLease, MatchCursor, NewBuildJob,
            PgBuildJobQueue, PgBuildJobs,
        },
        meta::meta_md5,
        profiles, resolve_target,
    },
    dispatch::DispatchQueue as _,
    leader::LeaderElector,
};
use obsr_model::types::{
    BuildOutcome, ExecutionClass, FailureClass, GrantRecord, Prpa, ResourceGrant, ResourceProfile,
    ResourceTelemetry, ResourceVector, SizingDecision, SizingMode,
};
use serde_json::{Value, json};
use support::{ADMIN, BOB, SourceApi, TestResponse};

const RESOURCES: &str =
    "/ui-api/v1/projects/Core/packages/app:debug/repositories/standard/x86_64/resources";
const PROFILE: &str =
    "/ui-api/v1/projects/Core/packages/app:debug/repositories/standard/x86_64/resources/profile";
const LEASE: Duration = Duration::from_secs(60);
const EVIDENCE: &str = "<failed> executor log excerpt";
const OTHER_PROJECT: &str = "Private:Other";

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, token: &str) -> Self {
        let cookie = api.session(token).await;
        let session = get(api, "/ui-api/v1/session", &cookie).await;
        let csrf = session["csrf_token"].as_str().expect("CSRF token").into();
        Self { cookie, csrf }
    }

    async fn reset(&self, api: &SourceApi, csrf: Option<&str>) -> TestResponse {
        let mut request = Request::delete(PROFILE).header(header::COOKIE, &self.cookie);
        if let Some(csrf) = csrf {
            request = request.header("x-csrf-token", csrf);
        }
        api.send(request.body(Body::empty()).expect("reset request"))
            .await
    }
}

async fn get_reply(api: &SourceApi, path: &str, cookie: &str) -> TestResponse {
    api.send(
        Request::get(path)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .expect("browser request"),
    )
    .await
}

async fn get(api: &SourceApi, path: &str, cookie: &str) -> Value {
    let reply = get_reply(api, path, cookie).await;
    reply.assert_status(StatusCode::OK);
    serde_json::from_slice(&reply.body).expect("response JSON")
}

fn problem(reply: &TestResponse, status: StatusCode) {
    reply.assert_status(status);
    assert_eq!(
        reply.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
}

async fn put_meta(api: &SourceApi, path: &str, xml: &str) {
    api.call(Method::PUT, path, Some(ADMIN), xml.to_owned())
        .await
        .assert_ok();
}

fn selector(prpa: &Prpa, worker: &str) -> BuildJobSelector {
    BuildJobSelector {
        worker_incarnation: None,
        arch: prpa.arch().clone(),
        host_arch: prpa.arch().clone(),
        session_id: format!("session-{worker}"),
    }
}

fn grant() -> GrantRecord {
    let actual = ResourceGrant {
        charged: ResourceVector {
            cpu_millis: 2_000,
            memory_bytes: 2 << 30,
            disk_bytes: 4 << 30,
        },
        jobs: 2,
        cpu_limit_millis: 3_000,
    };
    GrantRecord {
        attempt: -1, // The dispatcher stamps the actual attempt.
        pool: "default".into(),
        mode: SizingMode::Shadow,
        actual,
        shadow: Some(ResourceGrant { jobs: 1, ..actual }),
        decision: Some(SizingDecision {
            inputs: json!({"other_project": OTHER_PROJECT, "pressure": 0.5}),
            reasons: vec!["memory cap".into()],
        }),
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Kvm,
    }
}

async fn finish(
    api: &SourceApi,
    lease: JobLease,
    outcome: &BuildOutcome,
    observations: ResourceTelemetry,
) {
    let mut tx = api.db().pool().begin().await.expect("begin result commit");
    PgBuildJobs
        .commit_result_with_telemetry(&mut tx, lease, outcome, &[], Some(observations), None)
        .await
        .expect("commit observations with fenced result");
    tx.commit().await.expect("publish attempt telemetry");
}

async fn fold(api: &SourceApi, epoch: &ReaperEpoch) -> u64 {
    let mut tx = api.db().pool().begin().await.expect("begin profile fold");
    let count = profiles::fold_pending(&mut tx, epoch, 100, |_| ResourceProfile {
        model_version: 1,
        samples: Vec::new(),
        serial_ms: Some(42.5),
        parallel_ms: None,
        mem_base: None,
        mem_per_job: None,
        disk_bound: None,
        mem_floor: None,
        race_cap: None,
        confidence: None,
    })
    .await
    .expect("fold stored observations");
    tx.commit().await.expect("publish profile");
    count
}

#[tokio::test]
async fn grants_and_retry_history_have_separate_admin_and_log_visibility() {
    let api = SourceApi::start().await;
    let repo = TestRepoShard::start(api.db()).await;
    let admin = Browser::login(&api, ADMIN).await;
    let bob = Browser::login(&api, BOB).await;
    put_meta(
        &api,
        "/source/Core/_meta",
        r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    put_meta(&api, "/source/Core/app/_meta", "<package/>").await;

    let empty = get(&api, RESOURCES, &bob.cookie).await;
    assert_eq!(
        empty,
        json!({"profile": null, "current": null, "builds": []})
    );
    let prpa: Prpa = "Core/standard/x86_64".parse().expect("build target");
    let elector = LeaderElector::new(api.db());
    let scheduler = elector
        .acquire(&SchedulerEpoch::election_name(prpa.arch()), "resources")
        .await
        .expect("acquire scheduler leadership")
        .expect("scheduler elected");
    let epoch = SchedulerEpoch {
        arch: prpa.arch().clone(),
        epoch: scheduler.epoch(),
    };
    let mut tx = api.db().pool().begin().await.expect("begin scheduling");
    let target = resolve_target(&mut tx, &prpa)
        .await
        .expect("resolve target")
        .expect("configured target");
    let job = PgBuildJobs
        .create(
            &mut tx,
            &epoch,
            NewBuildJob {
                recipe_type: None,
                recipe_max_jobs: None,
                target: &target,
                package_name: &"app:debug".parse().expect("package flavor"),
                job_name: "app:debug-1",
                srcmd5: &"0123456789abcdef0123456789abcdef"
                    .parse()
                    .expect("source checksum"),
                meta: "",
                meta_md5: &meta_md5(""),
                verifymd5: None,
                rev: None,
                versrel: "1-1",
                bcnt: 1,
                reason: None,
                buildinfo: "<buildinfo/>",
                sign: false,
                dispatch_score: 0.0,
            },
        )
        .await
        .expect("schedule flavor");
    tx.commit().await.expect("publish scheduled job");

    let queue = PgBuildJobQueue::new(api.db());
    let first = queue
        .claim_priced(
            &selector(&prpa, "worker-one"),
            LEASE,
            "worker-one",
            &mut MatchCursor::default(),
            |_| Some((job, grant())),
        )
        .await
        .expect("priced claim")
        .expect("first attempt")
        .item
        .lease;
    let mut tx = api.db().pool().begin().await.expect("begin build start");
    PgBuildJobs
        .mark_started(&mut tx, first)
        .await
        .expect("report running build");
    tx.commit().await.expect("publish running build");
    let running = get(&api, RESOURCES, &admin.cookie).await;
    assert_eq!(running["current"]["attempt"], 1);
    assert_eq!(running["current"]["worker_id"], "worker-one");
    assert_eq!(running["current"]["inputs"]["other_project"], OTHER_PROJECT);
    assert_eq!(running["current"]["grant"]["jobs"], 2);
    assert_eq!(running["current"]["shadow_grant"]["jobs"], 1);
    let public = get(&api, RESOURCES, &bob.cookie).await;
    assert!(public["current"].get("worker_id").is_none());
    assert!(public["current"].get("inputs").is_none());
    assert_eq!(public["current"]["reasons"], json!(["memory cap"]));
    assert!(!public.to_string().contains(OTHER_PROJECT));

    finish(
        &api,
        first,
        &BuildOutcome::BadHost,
        ResourceTelemetry::default(),
    )
    .await;
    let second = queue
        .claim(&selector(&prpa, "worker-two"), 1, LEASE, "worker-two")
        .await
        .expect("unpriced retry claim")
        .pop()
        .expect("second attempt")
        .item
        .lease;
    let retry = get(&api, RESOURCES, &admin.cookie).await;
    assert_eq!(retry["current"]["job_id"], job.get());
    assert_eq!(retry["current"]["attempt"], 2);
    assert_eq!(retry["current"]["worker_id"], "worker-two");
    for key in ["grant", "shadow_grant", "reasons", "inputs"] {
        assert_eq!(retry["current"].get(key), Some(&Value::Null), "{key}");
    }
    finish(
        &api,
        second,
        &BuildOutcome::Failed,
        ResourceTelemetry {
            recipe_type: Some("spec".into()),
            execution_class: Some(ExecutionClass::Kvm),
            failure_class: Some(FailureClass::MemoryWeak),
            evidence: Some(EVIDENCE.into()),
            oom_kills: Some(0),
            ..ResourceTelemetry::default()
        },
    )
    .await;

    let reaper = elector
        .acquire(ReaperEpoch::ELECTION_NAME, "resources")
        .await
        .expect("acquire reaper leadership")
        .expect("reaper elected");
    let reaper_epoch = ReaperEpoch {
        epoch: reaper.epoch(),
    };
    assert_eq!(fold(&api, &reaper_epoch).await, 2);

    let before = get(&api, RESOURCES, &admin.cookie).await;
    assert_eq!(before["profile"]["sample_count"], 1);
    assert_eq!(before["profile"]["serial_ms"], 42.5);
    assert!(before["profile"].get("samples").is_none());
    assert_eq!(before.get("current"), Some(&Value::Null));
    let [newest, first] = before["builds"]
        .as_array()
        .expect("builds array")
        .as_slice()
    else {
        panic!("expected two attempts for the same job: {before}");
    };
    assert_eq!(newest["job_id"], job.get());
    assert_eq!(first["job_id"], job.get());
    assert_eq!(newest["attempt"], 2);
    assert_eq!(newest["outcome"], "failed");
    assert_eq!(newest["failure_class"], "memory_weak");
    assert_eq!(newest["worker_id"], "worker-two");
    assert_eq!(newest["evidence"], EVIDENCE);
    assert_eq!(newest["oom_kills"], 0);
    assert_eq!(newest.get("memory_peak"), Some(&Value::Null));
    assert_eq!(newest.get("main_wall_ms"), Some(&Value::Null));
    assert_eq!(newest.get("grant"), Some(&Value::Null));
    assert_eq!(first["attempt"], 1);
    assert_eq!(first["outcome"], "badhost");
    assert_eq!(first["inputs"]["other_project"], OTHER_PROJECT);
    assert_eq!(first["worker_id"], "worker-one");
    assert_eq!(first["shadow_grant"]["jobs"], 1);

    let open = get(&api, &format!("{RESOURCES}?limit=1"), &bob.cookie).await;
    assert_eq!(open["builds"].as_array().expect("limited builds").len(), 1);
    assert_eq!(open["builds"][0]["evidence"], EVIDENCE);
    assert!(open["builds"][0].get("worker_id").is_none());
    assert!(open["builds"][0].get("inputs").is_none());
    put_meta(
        &api,
        "/source/Core/app/_meta",
        "<package><sourceaccess><disable/></sourceaccess></package>",
    )
    .await;
    let protected = get(&api, RESOURCES, &bob.cookie).await;
    for attempt in protected["builds"].as_array().expect("builds array") {
        assert!(attempt.get("evidence").is_none());
        assert!(attempt.get("worker_id").is_none());
        assert!(attempt.get("inputs").is_none());
    }
    assert_eq!(protected["builds"][1]["reasons"], json!(["memory cap"]));
    assert!(!protected.to_string().contains(OTHER_PROJECT));
    assert_eq!(get(&api, RESOURCES, &admin.cookie).await, before);
    assert_eq!(
        get(&api, &RESOURCES.replace("app:debug", "app"), &admin.cookie).await,
        empty,
        "resource identities include the multibuild flavor"
    );

    problem(
        &bob.reset(&api, Some(&bob.csrf)).await,
        StatusCode::FORBIDDEN,
    );
    problem(&admin.reset(&api, None).await, StatusCode::FORBIDDEN);
    assert_eq!(get(&api, RESOURCES, &admin.cookie).await, before);
    for _ in 0..2 {
        let reset = admin.reset(&api, Some(&admin.csrf)).await;
        reset.assert_status(StatusCode::NO_CONTENT);
        assert!(reset.body.is_empty());
        let after = get(&api, RESOURCES, &admin.cookie).await;
        assert_eq!(after.get("profile"), Some(&Value::Null));
        assert_eq!(after["builds"], before["builds"]);
    }
    assert_eq!(fold(&api, &reaper_epoch).await, 0);
    drop((scheduler, reaper, repo));
    api.close().await;
}

#[tokio::test]
async fn resource_limits_and_target_validation_do_not_disclose_hidden_projects() {
    let api = SourceApi::start().await;
    let bob = Browser::login(&api, BOB).await;
    put_meta(
        &api,
        "/source/Core/_meta",
        r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    put_meta(&api, "/source/Core/app/_meta", "<package/>").await;
    for limit in ["0", "101", "-1", "invalid"] {
        problem(
            &get_reply(&api, &format!("{RESOURCES}?limit={limit}"), &bob.cookie).await,
            StatusCode::BAD_REQUEST,
        );
    }
    get(&api, &format!("{RESOURCES}?limit=100"), &bob.cookie).await;
    for invalid in [
        RESOURCES.replace("standard", "missing"),
        RESOURCES.replace("x86_64", "aarch64"),
        RESOURCES.replace("app:debug", "missing"),
    ] {
        problem(
            &get_reply(&api, &invalid, &bob.cookie).await,
            StatusCode::NOT_FOUND,
        );
    }
    let hidden = RESOURCES.replace("Core", "Secret");
    let nonexistent = get_reply(&api, &hidden, &bob.cookie).await;
    problem(&nonexistent, StatusCode::NOT_FOUND);
    put_meta(
        &api,
        "/source/Secret/_meta",
        r#"<project><access><disable/></access><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    put_meta(&api, "/source/Secret/app/_meta", "<package/>").await;
    let invisible = get_reply(&api, &hidden, &bob.cookie).await;
    problem(&invisible, StatusCode::NOT_FOUND);
    assert_eq!(invisible.body, nonexistent.body);
    api.close().await;
}
