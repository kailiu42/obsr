//! Browser contracts for live pool capacity and resource-sizing statistics.

#[path = "support/source.rs"]
pub mod support;
#[path = "support/workers.rs"]
mod workers;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_db::build::workers::WorkerHardware;
use obsr_model::{
    types::{ExecutionClass, GrantRecord, ResourceGrant, ResourceVector, SizingMode},
    xml::{self, WorkerStatus},
};
use serde_json::{Value, json};
use sqlx::types::Json;
use support::{ADMIN, BOB, SourceApi, TestResponse};
use time::OffsetDateTime;
use workers::Workers;

const POOLS: &str = "/ui-api/v1/resource-pools";
const STATISTICS: &str = "/ui-api/v1/resource-statistics";
const PROJECT: &str = "Private:PoolProject";
const PACKAGE: &str = "private-pool-package";
const DAY: i64 = 86_400;
const GIB: u64 = 1 << 30;

async fn get(api: &SourceApi, path: &str, cookie: Option<&str>) -> TestResponse {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    api.send(request.body(Body::empty()).expect("browser request"))
        .await
}

fn body(reply: &TestResponse) -> Value {
    serde_json::from_slice(&reply.body).expect("JSON response")
}

async fn get_json(api: &SourceApi, path: &str, cookie: &str) -> Value {
    let reply = get(api, path, Some(cookie)).await;
    reply.assert_status(StatusCode::OK);
    body(&reply)
}

fn problem(reply: &TestResponse, status: StatusCode) {
    reply.assert_status(status);
    assert_eq!(
        reply.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    assert_eq!(body(reply)["status"], status.as_u16());
}

fn assert_private(response: &Value) {
    let serialized = response.to_string();
    for private in [PROJECT, PACKAGE, "private-worker-"] {
        assert!(!serialized.contains(private), "response exposed {private}");
    }
}

#[tokio::test]
async fn both_endpoints_require_an_admin_session_before_validating_input() {
    let api = SourceApi::configured(None, |api, _| {
        api.with_workers(Arc::new(Workers(
            xml::from_str("<workerstatus/>").expect("empty worker snapshot"),
        )))
    })
    .await;
    let admin = api.session(ADMIN).await;
    let bob = api.session(BOB).await;

    for path in [POOLS, STATISTICS] {
        problem(&get(&api, path, None).await, StatusCode::UNAUTHORIZED);
        problem(&get(&api, path, Some(&bob)).await, StatusCode::FORBIDDEN);
        get(&api, path, Some(&admin))
            .await
            .assert_status(StatusCode::OK);
    }

    for days in ["0", "31", "not-a-number"] {
        let path = format!("{STATISTICS}?days={days}");
        problem(&get(&api, &path, None).await, StatusCode::UNAUTHORIZED);
        problem(&get(&api, &path, Some(&bob)).await, StatusCode::FORBIDDEN);
        problem(
            &get(&api, &path, Some(&admin)).await,
            StatusCode::BAD_REQUEST,
        );
    }
    for days in [1, 30] {
        let response = get_json(&api, &format!("{STATISTICS}?days={days}"), &admin).await;
        assert_window(&response, days);
    }
    api.close().await;
}

async fn seed_target(api: &SourceApi) -> i64 {
    api.call(
        Method::PUT,
        &format!("/source/{PROJECT}/_meta"),
        Some(ADMIN),
        r#"<project><access><disable/></access><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        &format!("/source/{PROJECT}/{PACKAGE}/_meta"),
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_ok();
    sqlx::query_scalar(
        "SELECT r.id FROM repositories r JOIN projects p ON p.id = r.project_id
         WHERE p.name = $1 AND r.name = 'standard'",
    )
    .bind(PROJECT)
    .fetch_one(api.db().pool())
    .await
    .expect("find fixture repository")
}

fn worker_snapshot() -> WorkerStatus {
    xml::from_str(&format!(
        r#"<workerstatus clients="8">
        <building workerid="private-worker-vm" hostarch="x86_64" arch="x86_64" starttime="11" project="{PROJECT}" repository="standard" package="{PACKAGE}"/>
        <building workerid="private-worker-down" hostarch="x86_64" arch="x86_64" starttime="12" project="{PROJECT}" repository="standard" package="{PACKAGE}"/>
        <down workerid="private-worker-down" hostarch="x86_64"/>
        <idle workerid="private-worker-peer" hostarch="x86_64"/>
        <idle workerid="private-worker-disabled" hostarch="x86_64"/>
        <idle workerid="private-worker-unpriced" hostarch="x86_64"/>
        <idle workerid="private-worker-known" hostarch="x86_64"/>
        <idle workerid="private-worker-unknown" hostarch="x86_64"/>
        <idle workerid="private-worker-idle" hostarch="x86_64"/>
    </workerstatus>"#
    ))
    .expect("worker snapshot")
}

fn assigned_grant(cpu_millis: u64, memory_bytes: u64, disk_bytes: u64) -> GrantRecord {
    GrantRecord {
        attempt: 1,
        // Capacity uses current registration rather than the pool at dispatch.
        pool: "pool-at-dispatch".into(),
        mode: SizingMode::Shadow,
        actual: ResourceGrant {
            charged: ResourceVector {
                cpu_millis,
                memory_bytes,
                disk_bytes,
            },
            jobs: 1,
            cpu_limit_millis: cpu_millis,
        },
        shadow: None,
        decision: None,
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Kvm,
    }
}

async fn seed_in_flight(api: &SourceApi, repository: i64) {
    let hardware = WorkerHardware {
        processors: 4,
        jobs: 4,
        memory: 4 * GIB,
        disk: 8 * GIB,
        ..WorkerHardware::default()
    };
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, hardware,
                              sandbox, host_labels, worker_version, protocol_revision, slots,
                              disabled_at)
         SELECT 'private-worker-' || name, 'fixture', pool, 'x86_64', ARRAY['x86_64'],
                CASE WHEN name <> 'unknown' THEN $1::jsonb END,
                sandbox, '{}', 'test', 2, slots,
                CASE WHEN name = 'disabled' THEN statement_timestamp() END
         FROM (VALUES
             ('idle',     'z-idle',     'podman', 3),
             ('vm',       'a-mixed',    'kvm',    2),
             ('peer',     'a-mixed',    'podman', 3),
             ('disabled', 'a-mixed',    'kvm',    1),
             ('unpriced', 'b-unpriced', 'podman', 1),
             ('down',     'c-offline',  'kvm',    1),
             ('absent',   'c-offline',  'kvm',    1),
             ('known',    'd-unknown',  'podman', 1),
             ('unknown',  'd-unknown',  'kvm',    1)
         ) AS fixture(name, pool, sandbox, slots)",
    )
    .bind(Json(hardware))
    .execute(api.db().pool())
    .await
    .expect("register workers in the fixture pools");

    sqlx::query(
        "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name,
                                 srcmd5, versrel, bcnt, buildinfo, epoch, state, attempt,
                                 lease_id, lease_expires_at, worker_id, session_id, host_arch,
                                 resource_grant)
         SELECT r.id, 'x86_64', $2::text || ':' || fixture.name, p.repo_shard_id, fixture.name,
                '0123456789abcdef0123456789abcdef', '1-1', 1, '<buildinfo/>', 1, fixture.state, 1,
                nextval('build_job_lease_seq'), statement_timestamp() + interval '1 hour',
                'private-worker-' || fixture.name, 'session-' || fixture.name, 'x86_64',
                CASE WHEN fixture.priced THEN $3::jsonb END
         FROM repositories r JOIN projects p ON p.id = r.project_id
         CROSS JOIN (VALUES
             ('vm',       'building',   true),
             ('peer',     'dispatched', false),
             ('disabled', 'building',   true),
             ('unpriced', 'building',   false),
             ('down',     'building',   true),
             ('absent',   'dispatched', false)
         ) AS fixture(name, state, priced)
         WHERE r.id = $1",
    )
    .bind(repository)
    .bind(PACKAGE)
    .bind(Json(assigned_grant(8_000, 3 * GIB, 6 * GIB)))
    .execute(api.db().pool())
    .await
    .expect("publish a mix of priced and unpriced assignments");
}

fn charge(cpu_millis: u64, memory_bytes: u64, disk_bytes: u64) -> Value {
    json!({"cpu_millis": cpu_millis, "memory_bytes": memory_bytes, "disk_bytes": disk_bytes})
}

fn in_flight(charged: Value, priced_jobs: u64, unpriced_jobs: u64) -> Value {
    json!({"charged": charged, "priced_jobs": priced_jobs, "unpriced_jobs": unpriced_jobs})
}

#[tokio::test]
async fn live_capacity_and_charges_keep_offline_work_and_unknown_values_separate() {
    let api = SourceApi::configured(None, |api, _| {
        api.with_workers(Arc::new(Workers(worker_snapshot())))
    })
    .await;
    let admin = api.session(ADMIN).await;
    let repository = seed_target(&api).await;
    seed_in_flight(&api, repository).await;

    let response = get_json(&api, POOLS, &admin).await;
    let priced = charge(8_000, 3 * GIB, 6 * GIB);
    let empty = in_flight(charge(0, 0, 0), 0, 0);
    let host = charge(4_000, 4 * GIB, 8 * GIB);
    assert_eq!(
        response["pools"],
        json!([
            {
                "pool": "a-mixed",
                "online": {
                    "workers": 2, "workers_without_capacity": 0,
                    "capacity": charge(8_000, 12 * GIB, 24 * GIB),
                    "in_flight": in_flight(priced.clone(), 1, 1), "utilization": null
                },
                "offline": {"workers": 1, "in_flight": in_flight(priced.clone(), 1, 0)}
            },
            {
                "pool": "b-unpriced",
                "online": {
                    "workers": 1, "workers_without_capacity": 0, "capacity": host,
                    "in_flight": in_flight(Value::Null, 0, 1), "utilization": null
                },
                "offline": {"workers": 0, "in_flight": empty}
            },
            {
                "pool": "c-offline",
                "online": {
                    "workers": 0, "workers_without_capacity": 0, "capacity": null,
                    "in_flight": empty, "utilization": null
                },
                "offline": {"workers": 2, "in_flight": in_flight(priced, 1, 1)}
            },
            {
                "pool": "d-unknown",
                "online": {
                    "workers": 2, "workers_without_capacity": 1, "capacity": host,
                    "in_flight": empty, "utilization": null
                },
                "offline": {"workers": 0, "in_flight": empty}
            },
            {
                "pool": "z-idle",
                "online": {
                    "workers": 1, "workers_without_capacity": 0, "capacity": host,
                    "in_flight": empty, "utilization": {"cpu": 0.0, "memory": 0.0, "disk": 0.0}
                },
                "offline": {"workers": 0, "in_flight": empty}
            }
        ])
    );
    assert_private(&response);

    sqlx::query(
        "UPDATE build_jobs SET resource_grant = $1 WHERE worker_id = 'private-worker-peer'",
    )
    .bind(Json(assigned_grant(4_000, 3 * GIB, 6 * GIB)))
    .execute(api.db().pool())
    .await
    .expect("stage fully priced in-flight work");
    sqlx::query("UPDATE workers SET capacity = $1 WHERE worker_id = 'private-worker-vm'")
        .bind(Json(ResourceVector {
            cpu_millis: 12_000,
            memory_bytes: 12 * GIB,
            disk_bytes: 24 * GIB,
        }))
        .execute(api.db().pool())
        .await
        .expect("advertise explicit capacity for the KVM worker");
    let response = get_json(&api, POOLS, &admin).await;
    let online = &response["pools"][0]["online"];
    assert_eq!(online["capacity"], charge(16_000, 16 * GIB, 32 * GIB));
    assert_eq!(
        online["in_flight"],
        in_flight(charge(12_000, 6 * GIB, 12 * GIB), 2, 0)
    );
    assert_eq!(
        online["utilization"],
        json!({"cpu": 0.75, "memory": 0.375, "disk": 0.375})
    );
    api.close().await;
}

async fn seed_statistics(api: &SourceApi, repository: i64, latest: OffsetDateTime) {
    sqlx::query(
        "WITH samples(id, seconds_before_latest, pool, mode, attempt, outcome, failure, peak) AS (
             VALUES (1, 777600, 'observed', 'shadow',  1, 'succeeded', NULL,            64),
                    (2,  86400, 'observed', 'shadow',  1, 'succeeded', NULL,          NULL),
                    (3,      0, 'observed', 'shadow',  1, 'succeeded', NULL,           256),
                    (4,    400, 'observed', 'enforce', 1, 'failed',    'memory_strong', 512),
                    (5,    300, 'observed', 'enforce', 1, 'failed',    'memory_weak', NULL),
                    (6,    200, 'observed', 'enforce', 1, 'failed',    'memory_weak',   128),
                    (7,    100, 'observed', 'enforce', 1, 'succeeded', NULL,           128),
                    (8,     50, 'retry',    'off',     2, 'failed',    'memory_strong', 512)
         )
         INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, worker_pool, sizing_mode, outcome, failure_class,
             working_set_peak, resource_grant, shadow_grant
         )
         SELECT $1::timestamptz - seconds_before_latest * interval '1 second', id, attempt,
                $2, 'x86_64', $3, '0123456789abcdef0123456789abcdef', '1-1',
                'private-worker-history', pool, mode, outcome, failure, peak,
                $4::jsonb, CASE WHEN mode = 'shadow' THEN $5::jsonb END
         FROM samples",
    )
    .bind(latest)
    .bind(repository)
    .bind(PACKAGE)
    .bind(Json(assigned_grant(1_000, 256, 0).actual))
    .bind(Json(assigned_grant(500, 128, 10).actual))
    .execute(api.db().pool())
    .await
    .expect("store timestamped telemetry with mixed evidence and sizing modes");
}

fn assert_window(response: &Value, days: i64) {
    let start = response["window"]["start"]
        .as_i64()
        .expect("window start in Unix seconds");
    let end = response["window"]["end"]
        .as_i64()
        .expect("window end in Unix seconds");
    assert_eq!(end - start, days * DAY);
}

fn mode<'a>(pool: &'a Value, name: &str) -> &'a Value {
    pool["modes"]
        .as_array()
        .expect("modes array")
        .iter()
        .find(|mode| mode["mode"] == name)
        .unwrap_or_else(|| panic!("missing {name} mode in {pool}"))
}

#[tokio::test]
async fn statistics_report_thresholds_and_group_observed_attempts_by_pool_and_mode() {
    // Statistics do not need the live worker status service.
    let api = SourceApi::start().await;
    let admin = api.session(ADMIN).await;
    problem(
        &get(&api, POOLS, Some(&admin)).await,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    let empty = get_json(&api, STATISTICS, &admin).await;
    assert_eq!(empty["pools"], json!([]));
    assert_eq!(
        empty["thresholds"],
        json!({
            "min_samples": 500,
            "min_span_seconds": 604_800,
            "min_memory_coverage": 0.99,
            "max_memory_ratio_median": 1.6,
            "min_replay_makespan_reduction": 0.15,
            "max_first_attempt_oom_rate": 0.01,
            "rollback_first_attempt_oom_rate": 0.03
        })
    );

    let repository = seed_target(&api).await;
    // Keep samples well away from the window edges; the oldest is ten days old.
    let latest = OffsetDateTime::now_utc().unix_timestamp() - DAY;
    seed_statistics(
        &api,
        repository,
        OffsetDateTime::from_unix_timestamp(latest).expect("fixture finish time"),
    )
    .await;

    let response = get_json(&api, STATISTICS, &admin).await;
    assert_window(&response, 14);
    let pools = response["pools"].as_array().expect("pools array");
    assert_eq!(pools.len(), 2);
    let pool = pools
        .iter()
        .find(|pool| pool["pool"] == "observed")
        .expect("observed pool");
    assert_eq!(pool["latest_observed_mode"], "shadow");
    assert_eq!(pool["modes"].as_array().expect("modes array").len(), 2);
    assert_eq!(
        mode(pool, "shadow"),
        &json!({
            "mode": "shadow", "samples": 3,
            "first_finished_at": latest - 9 * DAY, "last_finished_at": latest,
            "span_seconds": 9 * DAY,
            "memory_coverage": {"covered": 1, "known": 2, "rate": 0.5},
            "memory_ratio_median": 1.25,
            "first_attempts": {"total": 3, "oom_strong": 0, "oom_weak": 0, "oom_rate": 0.0},
            "shadow": {
                "samples": 3,
                "recommended": charge(1_500, 384, 30), "actual": charge(3_000, 768, 0),
                "ratio": {"cpu": 0.5, "memory": 0.5, "disk": null}
            },
            "replay_makespan_reduction": null
        })
    );
    assert_eq!(
        mode(pool, "enforce"),
        &json!({
            "mode": "enforce", "samples": 4,
            "first_finished_at": latest - 400, "last_finished_at": latest - 100,
            "span_seconds": 300,
            "memory_coverage": {"covered": 1, "known": 2, "rate": 0.5},
            "memory_ratio_median": 1.25,
            "first_attempts": {"total": 4, "oom_strong": 1, "oom_weak": 2, "oom_rate": 0.75},
            "shadow": null, "replay_makespan_reduction": null
        })
    );
    let retry = pools
        .iter()
        .find(|pool| pool["pool"] == "retry")
        .expect("retry-only pool");
    assert_eq!(
        retry,
        &json!({
            "pool": "retry", "latest_observed_mode": "off",
            "modes": [{
                "mode": "off", "samples": 1,
                "first_finished_at": latest - 50, "last_finished_at": latest - 50,
                "span_seconds": 0, "memory_coverage": null, "memory_ratio_median": null,
                "first_attempts": null, "shadow": null, "replay_makespan_reduction": null
            }]
        })
    );
    assert_private(&response);

    let shorter = get_json(&api, &format!("{STATISTICS}?days=7"), &admin).await;
    assert_window(&shorter, 7);
    let pool = shorter["pools"]
        .as_array()
        .expect("pools array")
        .iter()
        .find(|pool| pool["pool"] == "observed")
        .expect("observed pool in shortened window");
    let shadow = mode(pool, "shadow");
    assert_eq!(shadow["samples"], 2);
    assert_eq!(shadow["first_finished_at"], latest - DAY);
    assert_eq!(shadow["span_seconds"], DAY);
    api.close().await;
}
