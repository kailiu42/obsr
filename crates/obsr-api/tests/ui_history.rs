#[path = "support/source.rs"]
pub mod support;

use std::{sync::Arc, time::UNIX_EPOCH};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_backend::{Backend, LogSelect, testing::TestRepoShard};
use obsr_db::build::jobs::JobAttempt;
use obsr_model::types::{Attempt, JobId};
use serde_json::{Value, json};
use support::{ADMIN, BOB, SourceApi, TestResponse};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::form_urlencoded;

const JOBS: &str = "/ui-api/v1/projects/Core/job-history";
const BUILDS: &str = "/ui-api/v1/projects/Core/packages/app/build-history";
const FLAVOR: &str = "/ui-api/v1/projects/Core/packages/app:debug/build-history";
const LOG: &str =
    "/ui-api/v1/projects/Core/packages/app:debug/repositories/standard/x86_64/jobs/20/attempts";
const SRCMD5: &str = "0123456789abcdef0123456789abcdef";
const STAMP: &str = "2026-01-01T00:00:00.123456Z";
const REPOSITORIES: &str = r#"
    <repository name="standard"><arch>x86_64</arch></repository>
    <repository name="updates"><arch>aarch64</arch></repository>"#;

async fn put(api: &SourceApi, path: &str, meta: &str) {
    api.call(Method::PUT, path, Some(ADMIN), meta.to_owned())
        .await
        .assert_ok();
}

async fn configure_sources(api: &SourceApi) {
    put(
        api,
        "/source/Core/_meta",
        &format!("<project>{REPOSITORIES}</project>"),
    )
    .await;
    put(api, "/source/Core/app/_meta", "<package/>").await;
    put(api, "/source/Core/other/_meta", "<package/>").await;
}

fn request(path: &str, cookie: &str) -> Request<Body> {
    Request::get(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("UI history request")
}

async fn get(api: &SourceApi, path: &str, cookie: &str) -> TestResponse {
    api.send(request(path, cookie)).await
}

fn page(reply: TestResponse) -> Value {
    reply.assert_status(StatusCode::OK);
    assert_eq!(reply.headers[header::CONTENT_TYPE], "application/json");
    serde_json::from_slice(&reply.body).expect("UI history JSON")
}

fn problem(reply: &TestResponse, status: StatusCode) {
    reply.assert_status(status);
    assert_eq!(
        reply.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_slice(&reply.body).expect("problem JSON");
    assert_eq!(body["status"], status.as_u16());
}

fn attempts(page: &Value) -> Vec<(i64, u64)> {
    page["items"]
        .as_array()
        .expect("history items")
        .iter()
        .map(|item| {
            (
                item["job_id"].as_i64().expect("numeric job ID"),
                item["attempt"].as_u64().expect("numeric attempt"),
            )
        })
        .collect()
}

fn stamp() -> OffsetDateTime {
    OffsetDateTime::parse(STAMP, &Rfc3339).expect("fixture timestamp")
}

#[tokio::test]
async fn project_history_filters_and_continues_below_the_full_attempt_key() {
    let api = SourceApi::start().await;
    configure_sources(&api).await;
    let bob = api.session(BOB).await;
    let pool = api.db().pool();
    // Three attempts finish at the same microsecond across two targets.
    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt,
            srcmd5, versrel, bcnt, ready_at, started_at, finished_at, code, worker_id, reason
         )
         SELECT 'Core', repo, arch, package, job, attempt, $2, '7-3', 1, $1::timestamptz,
                $1::timestamptz + us * interval '1 microsecond' - elapsed * interval '1 millisecond',
                $1::timestamptz + us * interval '1 microsecond', code, worker, reason
         FROM (VALUES
            ('updates',  'aarch64', 'app:debug', 30, 1,  0, 3900, 'failed',    'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 20, 2,  0, 4900, 'failed',    'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 20, 1,  0, 2900, 'failed',    'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 99, 1, -1, 3000, 'failed',    'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 90, 1, -2, 3000, 'failed',    'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 91, 1,  2, 3000, 'failed',    'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 92, 1,  0, 1999, 'failed',    'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 93, 1,  0, 5000, 'failed',    'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 94, 1,  0, 3000, 'failed',    'workerXY', 'changed %_ source'),
            ('standard', 'x86_64',  'app:debug', 95, 1,  0, 3000, 'failed',    'worker%_', 'changed xy source'),
            ('standard', 'x86_64',  'app:debug', 96, 1,  0, 3000, 'succeeded', 'worker%_', 'changed %_ source'),
            ('standard', 'x86_64',  'app',       97, 1,  0, 3000, 'failed',    'worker%_', 'changed %_ source')
         ) AS fixtures(repo, arch, package, job, attempt, us, elapsed, code, worker, reason)",
    )
    .bind(stamp())
    .bind(SRCMD5)
    .execute(pool)
    .await
    .expect("seed tied attempts and a near miss for each filter");

    let filters = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("package", "app:debug"),
            ("since", "2026-01-01T00:00:00.123455Z"),
            ("before", "2026-01-01T00:00:00.123458Z"),
            ("code", "failed"),
            ("min_duration", "2"),
            ("max_duration", "4"),
            ("worker", "worker%_"),
            ("reason", "%_"),
        ])
        .finish();
    let query = format!("{JOBS}?{filters}&limit=2");
    let first = page(get(&api, &query, &bob).await);
    assert_eq!(attempts(&first), [(30, 1), (20, 2)]);
    assert_eq!(
        first["items"][0]["target"],
        json!({"project":"Core","repository":"updates","arch":"aarch64"})
    );
    assert_eq!(
        first["items"][1]["target"],
        json!({"project":"Core","repository":"standard","arch":"x86_64"})
    );
    assert_eq!(first["items"][1]["finished_at"], STAMP);
    assert_eq!(first["items"][1]["duration_seconds"], 4);
    let cursor = first["next_cursor"].as_str().expect("first-page cursor");
    let continuation = form_urlencoded::Serializer::new(String::new())
        .append_pair("cursor", cursor)
        .finish();

    let all_jobs = format!("{JOBS}?limit=10");
    let first_all = page(get(&api, &all_jobs, &bob).await);
    assert_eq!(
        attempts(&first_all),
        [
            (91, 1),
            (97, 1),
            (96, 1),
            (95, 1),
            (94, 1),
            (93, 1),
            (92, 1),
            (30, 1),
            (20, 2),
            (20, 1)
        ]
    );
    let all_cursor = first_all["next_cursor"].as_str().expect("all-jobs cursor");

    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt,
            srcmd5, versrel, bcnt, ready_at, started_at, finished_at, code, worker_id, reason
         )
         SELECT project_name, repository_name, arch, inserted.package, inserted.job, 1,
                srcmd5, versrel, bcnt, ready_at, started_at,
                finished_at + inserted.us * interval '1 microsecond',
                code, worker_id, reason
         FROM build_job_history
         CROSS JOIN (VALUES ('app:debug', 10, 1), ('other', 40, 3)) AS inserted(package, job, us)
         WHERE job_id = 20 AND attempt = 2",
    )
    .execute(pool)
    .await
    .expect("insert newer rows, including the first job for an authorized package");
    let second = page(get(&api, &format!("{query}&{continuation}"), &bob).await);
    assert_eq!(attempts(&second), [(20, 1), (99, 1)]);
    assert_eq!(second["next_cursor"], Value::Null);
    let second_all = page(get(&api, &format!("{all_jobs}&cursor={all_cursor}"), &bob).await);
    assert_eq!(attempts(&second_all), [(99, 1), (90, 1)]);
    assert_eq!(second_all["next_cursor"], Value::Null);
    assert_eq!(
        attempts(&page(get(&api, &query, &bob).await)),
        [(10, 1), (30, 1)]
    );
    for restriction in ["repository=updates", "arch=aarch64"] {
        let filtered = format!("{JOBS}?{filters}&{restriction}");
        assert_eq!(
            attempts(&page(get(&api, &filtered, &bob).await)),
            [(30, 1)],
            "{restriction}"
        );
    }
    for invalid in [
        format!("{query}&cursor=not-a-history-cursor"),
        format!("{query}&repository=standard&{continuation}"),
        format!("{FLAVOR}?{continuation}"),
        format!("{FLAVOR}?package=app:debug"),
        format!("{JOBS}?since=not-a-time"),
        format!("{JOBS}?min_duration=5&max_duration=4"),
        format!("{JOBS}?limit=0"),
    ] {
        problem(&get(&api, &invalid, &bob).await, StatusCode::BAD_REQUEST);
    }
    api.close().await;
}

#[tokio::test]
async fn build_history_is_exactly_successes_for_the_requested_package_or_flavor() {
    let api = SourceApi::start().await;
    configure_sources(&api).await;
    let bob = api.session(BOB).await;
    let pool = api.db().pool();
    sqlx::query(
        "INSERT INTO build_history (
            repository_id, arch, package_name, job_id, attempt, versrel,
            bcnt, srcmd5, rev, finished_at, duration_seconds
         )
         SELECT r.id, 'x86_64', package, job, 1, '7-3', 3, $2, 'source-rev',
                $1::timestamptz + us * interval '1 microsecond', duration
         FROM repositories r JOIN projects p ON p.id = r.project_id
         CROSS JOIN (VALUES ('app',       10, 0, 2),
                            ('app:debug', 20, 1, 4),
                            ('app:debug', 30, 2, 8),
                            ('removed',   40, 3, 9)) AS fixtures(package, job, us, duration)
         WHERE p.name = 'Core' AND r.name = 'standard'",
    )
    .bind(stamp())
    .bind(SRCMD5)
    .execute(pool)
    .await
    .expect("seed durable successes");
    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt,
            srcmd5, versrel, bcnt, ready_at, started_at, finished_at, code, worker_id, reason
         )
         SELECT 'Core', 'standard', 'x86_64', 'app:debug', job, attempt, $2, '7-3', 3,
                $1::timestamptz, $1::timestamptz - interval '4 seconds',
                $1::timestamptz + us * interval '1 microsecond', code, worker, reason
         FROM (VALUES (20, 1, 1, 'succeeded', 'matched worker', 'matched reason'),
                      (30, 2, 2, 'failed',    'decoy worker',   'decoy reason'),
                      (50, 1, 4, 'failed',    'failed worker',  'failed reason'))
              AS fixtures(job, attempt, us, code, worker, reason)",
    )
    .bind(stamp())
    .bind(SRCMD5)
    .execute(pool)
    .await
    .expect("seed exact metadata, a different attempt, and a failure");
    sqlx::query(
        "INSERT INTO build_jobs (
            id, repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
            versrel, bcnt, buildinfo, epoch, state, attempt, finished_at, failure_reason
         ) OVERRIDING SYSTEM VALUE
         SELECT h.job_id, r.id, h.arch, h.package_name, p.repo_shard_id, h.package_name, h.srcmd5,
                h.versrel, h.bcnt, '<buildinfo/>', 1, 'failed', h.attempt, h.finished_at,
                'worker lease expired'
         FROM build_job_history h
         JOIN projects p ON p.name = h.project_name
         JOIN repositories r ON r.project_id = p.id AND r.name = h.repository_name
         WHERE h.job_id = 50",
    )
    .execute(pool)
    .await
    .expect("retain the exact job's terminal failure detail");

    let base = page(get(&api, BUILDS, &bob).await);
    assert_eq!(attempts(&base), [(10, 1)]);
    assert_eq!(base["items"][0]["flavor"], Value::Null);
    let successful = page(get(&api, FLAVOR, &bob).await);
    assert_eq!(attempts(&successful), [(30, 1), (20, 1)]);
    let retained = &successful["items"][0];
    assert_eq!(retained["package"], "app:debug");
    assert_eq!(retained["base_package"], "app");
    assert_eq!(retained["flavor"], "debug");
    assert_eq!(retained["code"], "succeeded");
    assert_eq!(retained["rev"], "source-rev");
    assert_eq!(retained["srcmd5"], SRCMD5);
    assert_eq!(retained["versrel"], "7-3");
    assert_eq!(retained["bcnt"], 3);
    assert_eq!(retained["duration_seconds"], 8);
    for field in ["started_at", "worker", "reason", "failure_reason"] {
        assert_eq!(retained[field], Value::Null, "{field}");
    }
    let matched = &successful["items"][1];
    assert_eq!(matched["worker"], "matched worker");
    assert_eq!(matched["reason"], "matched reason");
    assert_eq!(matched["duration_seconds"], 4);
    assert_eq!(matched["started_at"], "2025-12-31T23:59:56.123456Z");

    let settled = page(get(&api, JOBS, &bob).await);
    assert_eq!(attempts(&settled), [(50, 1), (30, 2), (20, 1)]);
    assert_eq!(settled["items"][0]["code"], "failed");
    assert_eq!(
        settled["items"][0]["failure_reason"],
        "worker lease expired"
    );
    let filtered = format!(
        "{FLAVOR}?repository=standard&arch=x86_64&code=succeeded\
         &min_duration=4&max_duration=4&worker=matched+worker&reason=matched"
    );
    assert_eq!(attempts(&page(get(&api, &filtered, &bob).await)), [(20, 1)]);
    problem(
        &get(&api, &BUILDS.replace("/app/", "/removed/"), &bob).await,
        StatusCode::NOT_FOUND,
    );
    api.close().await;
}

#[tokio::test]
async fn history_visibility_and_exact_attempt_logs_are_authorized_independently() {
    let api = SourceApi::start().await;
    let shard = TestRepoShard::start(api.db()).await;
    configure_sources(&api).await;
    put(
        &api,
        "/source/Core/_meta",
        &format!(
            r#"<project><binarydownload><disable repository="updates" arch="aarch64"/></binarydownload>{REPOSITORIES}</project>"#,
        ),
    )
    .await;
    put(
        &api,
        "/source/Core/other/_meta",
        "<package><sourceaccess><disable/></sourceaccess></package>",
    )
    .await;
    put(
        &api,
        "/source/Core/nolog/_meta",
        "<package><binarydownload><disable/></binarydownload></package>",
    )
    .await;
    put(
        &api,
        "/source/Hidden/_meta",
        &format!("<project><access><disable/></access>{REPOSITORIES}</project>"),
    )
    .await;
    put(&api, "/source/Hidden/app/_meta", "<package/>").await;
    let bob = api.session(BOB).await;
    let admin = api.session(ADMIN).await;
    let pool = api.db().pool();
    sqlx::query(
        "INSERT INTO build_job_history (
            project_name, repository_name, arch, package_name, job_id, attempt,
            srcmd5, versrel, bcnt, ready_at, finished_at, code
         )
         SELECT project, repo, arch, package, job, attempt, $2, '7-3', 1, $1::timestamptz,
                $1::timestamptz + us * interval '1 microsecond', 'failed'
         FROM (VALUES
            ('Core',   'standard', 'x86_64',  'app:debug',   20, 1, 0),
            ('Core',   'standard', 'x86_64',  'app:debug',   20, 2, 1),
            ('Core',   'standard', 'x86_64',  'app:debug',   20, 3, 2),
            ('Core',   'standard', 'x86_64',  'other:debug', 30, 1, 3),
            ('Core',   'standard', 'x86_64',  'nolog:debug', 40, 1, 4),
            ('Core',   'updates',  'aarch64', 'app:debug',   50, 1, 5),
            ('Core',   'standard', 'aarch64', 'app:debug',   60, 1, 6),
            ('Core',   'standard', 'x86_64',  'removed',     70, 1, 7),
            ('Hidden', 'standard', 'x86_64',  'app:debug',   80, 1, 8)
         ) AS fixtures(project, repo, arch, package, job, attempt, us)",
    )
    .bind(stamp())
    .bind(SRCMD5)
    .execute(pool)
    .await
    .expect("seed visible, protected, and orphan history");
    let backend = Arc::new(
        Backend::connect(api.db().clone(), shard.token_path()).expect("connect repository shard"),
    );
    let router = api
        .replica(&api.trigger_config(None))
        .with_worker_components(backend)
        .router();

    let visible = page(get(&api, JOBS, &bob).await);
    assert_eq!(attempts(&visible), [(40, 1), (20, 3), (20, 2), (20, 1)]);
    let first = page(get(&api, &format!("{JOBS}?limit=1"), &bob).await);
    assert_eq!(
        attempts(&first),
        [(40, 1)],
        "filter protected rows before paging"
    );
    assert!(first["next_cursor"].is_string());
    assert_eq!(visible["items"][0]["log"], Value::Null);
    let locator = &visible["items"][3]["log"];
    assert_eq!(
        locator,
        &json!({
            "project": "Core", "repository": "standard", "arch": "x86_64",
            "package": "app:debug", "job_id": 20, "attempt": 1,
        })
    );
    assert_eq!(
        attempts(&page(get(&api, JOBS, &admin).await)),
        [(50, 1), (40, 1), (30, 1), (20, 3), (20, 2), (20, 1)]
    );
    for path in [
        JOBS.replace("Core", "Hidden"),
        FLAVOR.replace("Core", "Hidden"),
        FLAVOR.replace("/app:debug/", "/other:debug/"),
    ] {
        problem(&get(&api, &path, &bob).await, StatusCode::NOT_FOUND);
    }

    let target = "Core/standard/x86_64".parse().expect("configured target");
    let package = "app:debug".parse().expect("multibuild name");
    for (attempt, content) in [
        (1, &b"old: snow \xe9\x9b\xaa\n"[..]),
        (2, &b"new build\n"[..]),
    ] {
        shard.put_attempt_log(
            &target,
            &package,
            JobAttempt {
                id: JobId::new(20),
                attempt: Attempt::new(attempt),
            },
            content,
            UNIX_EPOCH,
        );
    }
    shard.put_package_log(
        &target,
        &package,
        LogSelect::Last,
        "new build\n",
        UNIX_EPOCH,
    );
    shard.put_job_log(
        JobAttempt {
            id: JobId::new(20),
            attempt: Attempt::new(3),
        },
        "staged only\n",
        UNIX_EPOCH,
    );
    let old = format!("{LOG}/1/log");
    let newest = format!("{LOG}/2/log");
    let reply = SourceApi::send_to(&router, request(&format!("{old}?tail_bytes=4"), &bob)).await;
    assert_eq!(
        page(reply),
        json!({
            "state": "archived", "attempt": 1, "start_offset": 10, "end_offset": 14,
            "text": "雪\n", "truncated_before": true,
            "job": {"code": null, "details": null, "worker": null, "started_at": null},
        })
    );
    let reply = SourceApi::send_to(&router, request(&format!("{old}?offset=5"), &bob)).await;
    let offset = page(reply);
    assert_eq!(offset["start_offset"], 5);
    assert_eq!(offset["end_offset"], 14);
    assert_eq!(offset["text"], "snow 雪\n");
    let reply = SourceApi::send_to(&router, request(&newest, &bob)).await;
    let new = page(reply);
    assert_eq!(new["state"], "archived");
    assert_eq!(new["attempt"], 2);
    assert_eq!(new["text"], "new build\n");
    problem(
        &get(&api, &old, &bob).await,
        StatusCode::SERVICE_UNAVAILABLE,
    );

    for path in [
        format!("{LOG}/3/log"), // Retained row and staged bytes, but no archive.
        old.replace("/app:debug/", "/app/"),
        old.replace("/x86_64/", "/aarch64/"),
        old.replace("/jobs/20/", "/jobs/999/"),
        old.replace("/Core/", "/Hidden/"),
    ] {
        let reply = SourceApi::send_to(&router, request(&path, &bob)).await;
        problem(&reply, StatusCode::NOT_FOUND);
    }
    for path in [
        old.replace("/app:debug/", "/other:debug/")
            .replace("/jobs/20/", "/jobs/30/"),
        old.replace("/app:debug/", "/nolog:debug/")
            .replace("/jobs/20/", "/jobs/40/"),
        old.replace("/standard/x86_64/", "/updates/aarch64/")
            .replace("/jobs/20/", "/jobs/50/"),
    ] {
        let reply = SourceApi::send_to(&router, request(&path, &bob)).await;
        problem(&reply, StatusCode::FORBIDDEN);
    }
    let reply = SourceApi::send_to(
        &router,
        request(&format!("{old}?offset=0&tail_bytes=4"), &bob),
    )
    .await;
    problem(&reply, StatusCode::BAD_REQUEST);

    sqlx::query("DELETE FROM build_job_history WHERE job_id = 20 AND attempt = 1")
        .execute(pool)
        .await
        .expect("expire the history row while the old blob still exists");
    let reply = SourceApi::send_to(&router, request(&old, &bob)).await;
    problem(&reply, StatusCode::NOT_FOUND);
    drop((router, shard));
    api.close().await;
}
