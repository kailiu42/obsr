use std::{
    collections::BTreeMap,
    fmt::Write as _,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use ::time::{OffsetDateTime, format_description::well_known::Rfc3339};
use anyhow::{Context as _, Result};
use axum::{body::Body, http::Request};
use obsr_backend::{Backend, testing::TestRepoShard};
use obsr_db::{
    build::{
        SchedulerEpoch,
        diagnostics::{DecisionEvidence, DecisionInput, SchedulerReason, store_decisions},
        jobs::{BuildJobSelector, JobAttempt, PgBuildJobQueue},
        prpa_state::{PackStatusSnapshot, PackageStatus, PrpaStateUpdate},
        resolve_target,
        workers::next_component_registration,
    },
    dispatch::DispatchQueue,
    leader::LeaderElector,
    redis::{DaemonHeartbeat, DaemonKind, DaemonState, Redis, RedisOptions, SchedulerStats},
    testing::{TestDb, TestRedis},
};
use obsr_model::types::{
    Attempt, GlobalRole, JobId, MultibuildName, PackageCode, Prpa, RepoStateCode, Rev,
};
use reqwest::{Client, Response, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpSocket, time};
use tower::ServiceExt as _;
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_string_contains, method, path},
};

use super::{Fixture, PUBLIC_AUDIENCE, RO_AUDIENCE, RO_PRINCIPAL, RW_AUDIENCE, RW_PRINCIPAL};

pub(super) const TOOL: &str = "obsr_diag_read";
const ARCH: &str = "x86_64";
const EXPLAIN: &str = "scheduler_explain?project=Build&repository=standard&arch=x86_64&package=app";
const PRIVATE_SHARD: &str = "diagnostic-private-shard";
const PRIVATE_PROBE: &str = "diagnostic-private-volume";
const PRIVATE_PROMETHEUS: &str = "diagnostic-private-metric-label";
const MISSING_DEPENDENCY: &str = "obsr-diag-missing-provider";
const UNSAFE_DEPENDENCY: &str = "https://user:pw@example.org/x?signature=s";
const PRIVATE_WORKER: &str = "worker.example.test/private-listener";
const PRIVATE_TOKEN: &str = "diagnostic-private-log-token";
const PRIVATE_SIGNATURE: &str = "diagnostic-private-url-signature";
const PRIVATE_LOG_PATH: &str = "/diagnostic/private/rpm-script";
const PRIVATE_EMAIL: &str = "diagnostic-log@example.test";

fn route(mode: &str, action: &str) -> String {
    format!("/internal/mcp/v1/{mode}/read/{TOOL}/{action}")
}

fn backend(db: &TestDb, repo: &TestRepoShard, redis: &Redis) -> Result<Arc<Backend>> {
    Ok(Arc::new(
        Backend::connect(db.db().clone(), repo.token_path())?.with_redis(redis.clone()),
    ))
}

struct Reads<'a> {
    fixture: &'a Fixture,
    client: Client,
    token: String,
}

impl<'a> Reads<'a> {
    async fn admin(fixture: &'a Fixture) -> Self {
        fixture.set_roles(&[GlobalRole::Admin]).await;
        Self {
            client: fixture.tls.client(Some(fixture.tls.identity())),
            token: fixture.token(json!(RO_AUDIENCE)),
            fixture,
        }
    }

    async fn get(&self, action: &str, status: StatusCode) -> Value {
        diagnostic_body(
            self.fixture
                .read(&self.client, &route("ro", action), &self.token)
                .await,
            status,
        )
        .await
    }
}

async fn diagnostic_body(response: Response, status: StatusCode) -> Value {
    let actual = response.status();
    let text = response.text().await.expect("read diagnosis response");
    assert_eq!(actual, status, "{text}");
    let wire: Value = serde_json::from_str(&text).expect("diagnosis envelope");
    assert!(uuid::Uuid::parse_str(wire["trace_id"].as_str().expect("trace ID")).is_ok());
    let as_of = wire["data"]["as_of"].as_str().expect("as_of");
    assert!(OffsetDateTime::parse(as_of, &Rfc3339).is_ok());
    wire
}

fn assert_source(wire: &Value, name: &str, state: &str) {
    assert!(
        wire["data"]["sources"]
            .as_array()
            .expect("sources")
            .iter()
            .any(|source| source["name"] == name && source["state"] == state),
        "expected {name}: {state}, got {wire}"
    );
}

fn assert_redacted(text: &str, markers: &[&str]) {
    for marker in markers {
        assert!(!text.contains(marker), "diagnostic output leaked {marker}");
    }
}

#[tokio::test]
async fn jwt_mtls_admin_gate_precedes_cursor_and_observes_downgrade() -> Result<()> {
    let fixture = Fixture::start_with_diagnostics().await;
    let client = fixture.tls.client(Some(fixture.tls.identity()));
    let ro = fixture.token(json!(RO_AUDIENCE));
    let rw = fixture.token(json!(RW_AUDIENCE));
    let credentials = [
        ("ro", RO_PRINCIPAL, &ro, &rw),
        ("rw", RW_PRINCIPAL, &rw, &ro),
    ];
    let action = "dispatcher_queue";
    let malformed = "dispatcher_queue?cursor=invalid!";

    for (mode, _, token, _) in credentials {
        for query in [action, malformed] {
            assert_eq!(
                fixture
                    .read(&client, &route(mode, query), token)
                    .await
                    .status(),
                StatusCode::FORBIDDEN,
            );
        }
    }
    fixture.set_roles(&[GlobalRole::Admin]).await;
    for (mode, _, token, wrong_token) in credentials {
        let path = route(mode, action);
        let wire = diagnostic_body(fixture.read(&client, &path, token).await, StatusCode::OK).await;
        assert_eq!(wire["data"]["result"]["waiting"], 0);
        assert_eq!(
            fixture.read(&client, &path, wrong_token).await.status(),
            StatusCode::UNAUTHORIZED,
        );
        assert_eq!(
            fixture
                .read(&client, &route(mode, malformed), token)
                .await
                .status(),
            StatusCode::BAD_REQUEST,
        );
    }
    let unauthenticated_tls = fixture
        .tls
        .client(None)
        .get(format!("{}{}", fixture.url, route("ro", action)))
        .bearer_auth(&ro)
        .send()
        .await;
    assert!(unauthenticated_tls.is_err(), "no client certificate");

    let public = fixture.token(json!(PUBLIC_AUDIENCE));
    for path in [
        "/admin/debug/v1/scheduler/queues",
        "/admin/debug/v1/scheduler/explain",
        "/admin/debug/v1/dispatcher/queue",
        "/admin/debug/v1/workers",
        "/admin/debug/v1/daemons",
        "/admin/debug/v1/storage",
        "/admin/debug/v1/failures",
        "/admin/debug/v1/metrics",
        &route("ro", action),
        &route("rw", action),
    ] {
        let response = fixture
            .public
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::AUTHORIZATION, format!("Bearer {public}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }

    fixture.set_roles(&[]).await;
    for (mode, principal, token, _) in credentials {
        assert_eq!(
            fixture
                .read(&client, &route(mode, action), token)
                .await
                .status(),
            StatusCode::FORBIDDEN,
        );
        let principal: Value = fixture.read(&client, principal, token).await.json().await?;
        assert_eq!(principal["admin"], false);
    }
    Ok(())
}

async fn seed_target(pool: &PgPool, repo_shard: i64) -> Result<(i64, i64)> {
    Ok(sqlx::query_as(
        "WITH src AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
             VALUES ('src', $1, 'http://source.test', 'https://source.test', true)
             RETURNING id
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Build', src.id, $2 FROM src RETURNING id, src_shard_id
         ), packages AS (
             INSERT INTO packages (project_id, name)
             SELECT project.id, names.name FROM project CROSS JOIN
                 (VALUES ('app'), ('base'), ('assigned')) AS names(name)
         ), repo AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         ), arches AS (
             INSERT INTO repository_architectures
             SELECT repo.id, arches.arch, arches.position FROM repo CROSS JOIN
                 (VALUES ('x86_64', 0), ('aarch64', 1)) AS arches(arch, position)
         )
         SELECT repo.id, project.src_shard_id FROM repo, project",
    )
    .bind(PRIVATE_SHARD)
    .bind(repo_shard)
    .fetch_one(pool)
    .await?)
}

async fn seed_job(
    pool: &PgPool,
    repository: i64,
    shard: i64,
    arch: &str,
    package: &str,
    age: f64,
) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "INSERT INTO build_jobs (
             repository_id, repo_shard_id, arch, package_name, job_name, srcmd5,
             versrel, bcnt, buildinfo, epoch, ready_at
         ) VALUES (
             $1, $2, $3, $4, $4, 'd41d8cd98f00b204e9800998ecf8427e',
             '1-1', 1, '<buildinfo/>', 1, statement_timestamp() - make_interval(secs => $5)
         ) RETURNING id",
    )
    .bind(repository)
    .bind(shard)
    .bind(arch)
    .bind(package)
    .bind(age)
    .fetch_one(pool)
    .await?)
}

async fn require_read_only(pool: &PgPool) -> Result<()> {
    // A sequence survives transaction rollbacks, so even a swallowed write error
    // trips this guard without relying on asynchronously flushed pg_stat counters.
    sqlx::raw_sql(
        "CREATE SEQUENCE diagnostic_write_attempts;
         CREATE FUNCTION forbid_diagnostic_write() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             PERFORM nextval('diagnostic_write_attempts');
             RAISE EXCEPTION 'diagnostic request attempted to modify %', TG_TABLE_NAME;
         END;
         $$;
         DO $$
         DECLARE relation record;
         BEGIN
             FOR relation IN SELECT schemaname, tablename FROM pg_tables WHERE schemaname = 'public'
             LOOP
                 EXECUTE format(
                     'CREATE TRIGGER forbid_diagnostic_write BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
                      ON %I.%I FOR EACH STATEMENT EXECUTE FUNCTION forbid_diagnostic_write()',
                     relation.schemaname, relation.tablename);
             END LOOP;
         END;
         $$;",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn assert_read_only(pool: &PgPool) -> Result<()> {
    let attempted_write: bool =
        sqlx::query_scalar("SELECT is_called FROM diagnostic_write_attempts")
            .fetch_one(pool)
            .await?;
    assert!(
        !attempted_write,
        "a diagnostic request attempted a database write"
    );
    Ok(())
}

#[tokio::test]
async fn scheduler_drill_distinguishes_current_decision_from_stale_evidence() -> Result<()> {
    let audit = audit_capture();
    let (db, cache) = tokio::join!(TestDb::start(), TestRedis::start());
    let repo = TestRepoShard::start(db.db()).await;
    let pool = db.db().pool().clone();
    let (repository, source_shard) = seed_target(&pool, repo.shard_id()).await?;
    let prpa: Prpa = "Build/standard/x86_64".parse()?;
    let package: MultibuildName = "app".parse()?;
    let target = resolve_target(&mut *pool.acquire().await?, &prpa)
        .await?
        .context("target")?;
    let leader = LeaderElector::new(db.db())
        .acquire(
            &SchedulerEpoch::election_name(prpa.arch()),
            "diagnostic-scheduler",
        )
        .await?
        .context("scheduler leadership")?;
    let epoch = SchedulerEpoch {
        arch: prpa.arch().clone(),
        epoch: leader.epoch(),
    };
    let input = DecisionInput {
        rev: Rev::new(2),
        version: "a".repeat(64).parse()?,
    };
    let reasons = [
        SchedulerReason::BlockedBy {
            repository_id: repository,
            package: "base".parse()?,
        },
        SchedulerReason::MissingProvider {
            capability: MISSING_DEPENDENCY.into(),
            constraint: Some(">= 2".into()),
        },
        SchedulerReason::MissingProvider {
            capability: UNSAFE_DEPENDENCY.into(),
            constraint: None,
        },
    ];
    let update = PrpaStateUpdate {
        state: RepoStateCode::Building,
        details: None,
        dirty: false,
        packstatus: PackStatusSnapshot {
            format: 1,
            packages: BTreeMap::from([(
                package.clone(),
                PackageStatus {
                    code: PackageCode::Unresolvable,
                    details: None,
                },
            )]),
        },
        lastcheck: Some(json!({
            "diagnostics_v1": { (package.as_str()): { "rev": input.rev, "version": input.version } }
        })),
    };
    let mut tx = pool.begin().await?;
    store_decisions(
        &mut tx,
        &epoch,
        &target,
        None,
        &update,
        &BTreeMap::from([(
            package,
            DecisionEvidence {
                input: &input,
                reasons: &reasons,
                job: None,
            },
        )]),
    )
    .await?;
    tx.commit().await?;
    let redis = cache.redis();
    redis
        .set_daemon_heartbeat(&DaemonHeartbeat {
            kind: DaemonKind::Scheduler,
            arch: Some(prpa.arch().clone()),
            instance: "scheduler-test".into(),
            started_at: 1,
            state: DaemonState::Running,
            scheduler: Some(SchedulerStats {
                epoch: epoch.epoch,
                high: 3,
                med: 0,
                low: 0,
                next: 0,
                notready: 2,
                buildavg: 0.0,
            }),
        })
        .await?;

    let scheduler = MockServer::start().await;
    let observed_at = OffsetDateTime::now_utc().unix_timestamp();
    Mock::given(method("GET"))
        .and(path("/internal/status"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "obsr-scheduler-queue-age",
                    json!({
                        "arch": ARCH, "epoch": epoch.epoch, "observed_at_unix_seconds": observed_at,
                        "oldest_queued_age_seconds": 8,
                    })
                    .to_string()
                    .as_str(),
                )
                .set_body_json(
                    json!({"name": "scheduler", "status": "healthy", "version": "1.2.3"}),
                ),
        )
        .mount(&scheduler)
        .await;
    let storage = MockServer::start().await;
    Mock::given(method("GET")).and(path("/internal/status"))
        .respond_with(ResponseTemplate::new(200)
            .insert_header("obsr-storage-volume", json!({
                "shard_id": source_shard, "role": "srcstore", "observed_at_unix_seconds": observed_at,
                "available_bytes": 10, "reserve_bytes": 11, "private_path": PRIVATE_PROBE,
            }).to_string().as_str())
            .set_body_json(json!({"name": "srcstore", "status": "healthy", "version": "1.2.3"})))
        .mount(&storage).await;
    let prometheus = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/query"))
        .and(body_string_contains(
            "query=sum%28avg_over_time%28obsr_scheduler_lookat_queue%5B5m%5D%29%29",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "data": {"resultType": "vector", "result": [{
                "value": [observed_at, "4.5"], "metric": {"instance": PRIVATE_PROMETHEUS}
            }]}
        })))
        .expect(1)
        .mount(&prometheus)
        .await;
    let backend = backend(&db, &repo, redis)?;
    let configured = json!([
        {"id":"scheduler-1","role":"scheduler","origin":scheduler.uri()},
        {"id":"srcstore-1","role":"srcstore","origin":storage.uri()},
    ])
    .to_string();
    let fixture = Fixture::start_on(db, false, Some(redis.clone()), |api, db| {
        api.with_diagnostics_backend(backend, db.db())
            .with_component_targets(Some(&configured))
            .expect("management probe targets")
            .with_diagnostics_metrics(Some(&prometheus.uri()))
            .expect("Prometheus endpoint")
    })
    .await;
    let read = Reads::admin(&fixture).await;
    require_read_only(&pool).await?;

    let wire = read.get(&format!("{EXPLAIN}&rev=2"), StatusCode::OK).await;
    assert_source(&wire, "scheduler_decision", "fresh");
    assert_source(&wire, "current_buildinfo", "unavailable");
    assert_eq!(wire["data"]["partial"], true);
    assert_eq!(wire["data"]["result"]["rev"], 2);
    assert_eq!(
        wire["data"]["result"]["input_version"],
        json!(input.version)
    );
    assert_eq!(wire["data"]["result"]["result_code"], "unresolvable");
    assert_eq!(
        wire["data"]["result"]["reasons"],
        json!([
            {"kind":"blocked_by", "repository_id":repository, "package":"base"},
            {"kind":"missing_provider", "capability":MISSING_DEPENDENCY, "constraint":">= 2"},
            {
                "kind":"missing_provider",
                "capability":"capability-k4GAiNbTPG2ergXXpxgA1UWHORh3PfIRE0g1cR4S88g",
                "constraint":null,
            },
        ])
    );
    assert_redacted(&wire.to_string(), &[UNSAFE_DEPENDENCY]);
    audit.assert_safe(&wire, &[MISSING_DEPENDENCY, UNSAFE_DEPENDENCY]);
    assert!(wire["data"]["result"]["current_buildinfo"].is_null());
    let stale = read.get(&format!("{EXPLAIN}&rev=3"), StatusCode::OK).await;
    assert_source(&stale, "scheduler_decision", "stale");
    assert_eq!(stale["data"]["partial"], true);
    assert_eq!(stale["data"]["result"]["reasons"], json!([]));
    assert!(stale["data"]["result"]["result_code"].is_null());

    let queues = read
        .get("scheduler_queues?arch=x86_64", StatusCode::OK)
        .await;
    assert_source(&queues, "scheduler_heartbeat", "fresh");
    assert_source(&queues, "scheduler_queue_age", "fresh");
    assert_eq!(queues["data"]["result"]["high"], 3);
    assert_eq!(queues["data"]["result"]["oldest_wait_seconds"], 8);
    assert_eq!(queues["data"]["partial"], false);

    let daemons = read.get("daemons?role=scheduler", StatusCode::OK).await;
    assert_source(&daemons, "daemon_heartbeat", "fresh");
    assert_source(&daemons, "internal_status", "fresh");
    assert_eq!(daemons["data"]["result"][0]["status_probes"]["healthy"], 1);
    assert_eq!(daemons["data"]["result"][0]["heartbeats"][0]["running"], 1);

    let storage_result = read.get("storage?kind=source", StatusCode::OK).await;
    let volume = &storage_result["data"]["result"][0];
    assert_eq!(volume["shard_id"], source_shard);
    assert_eq!(volume["volume"]["pressure"], "below_reserve");
    let sensitive = [PRIVATE_SHARD, PRIVATE_PROBE];
    assert_redacted(&storage_result.to_string(), &sensitive);
    audit.assert_safe(&storage_result, &sensitive);
    assert_redacted(&storage_result.to_string(), &[&storage.uri()]);

    let metrics = read
        .get("metrics?component=queue&window=5m", StatusCode::OK)
        .await;
    assert_source(&metrics, "prometheus", "fresh");
    assert_eq!(metrics["data"]["result"]["value"], 4.5);
    assert_redacted(
        &metrics.to_string(),
        &[PRIVATE_PROMETHEUS, &prometheus.uri()],
    );
    assert_read_only(&pool).await?;
    drop(fixture);
    cache.close().await;
    Ok(())
}

#[tokio::test]
async fn dispatcher_drill_keeps_queue_evidence_when_heartbeat_and_probes_fail() -> Result<()> {
    let audit = audit_capture();
    let db = TestDb::start().await;
    let repo = TestRepoShard::start(db.db()).await;
    let pool = db.db().pool().clone();
    let shard = repo.shard_id();
    let (repository, _) = seed_target(&pool, shard).await?;
    let assigned = seed_job(&pool, repository, shard, ARCH, "assigned", 300.0).await?;
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO workers (
             worker_id, auth_subject, pool, host_arch, build_arches, sandbox, host_labels,
             worker_version, protocol_revision, slots
         ) VALUES ($1, 'worker-subject', 'standard', 'aarch64', ARRAY['x86_64'],
                   'kvm', '{}', '1.0.0', 1, 2)",
    )
    .bind(PRIVATE_WORKER)
    .execute(&mut *tx)
    .await?;
    next_component_registration(&mut tx, PRIVATE_WORKER).await?;
    tx.commit().await?;
    let claims = PgBuildJobQueue::new(db.db())
        .claim(
            &BuildJobSelector {
                worker_incarnation: None,
                arch: ARCH.parse()?,
                host_arch: "aarch64".parse()?,
                session_id: "diagnostic-test-session".into(),
            },
            1,
            Duration::from_secs(600),
            PRIVATE_WORKER,
        )
        .await?;
    assert_eq!(claims[0].item.lease.job.id, JobId::new(assigned));
    let oldest = seed_job(&pool, repository, shard, ARCH, "app", 120.0).await?;
    let newer = seed_job(&pool, repository, shard, ARCH, "base", 60.0).await?;
    seed_job(&pool, repository, shard, "aarch64", "app", 600.0).await?;
    sqlx::query("UPDATE build_jobs SET wait_reason = 'capacity' WHERE id = $1")
        .bind(oldest)
        .execute(&pool)
        .await?;

    // Reserve a port without listening so Valkey connections fail even when the
    // test suite uses an external service shared across tests.
    let closed = TcpSocket::new_v4()?;
    closed.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let disconnected = Redis::new(
        format!("redis://{}/", closed.local_addr()?),
        RedisOptions {
            command_timeout: Duration::from_millis(100),
            ..RedisOptions::default()
        },
    )?;
    let backend = backend(&db, &repo, &disconnected)?;
    let fixture = Fixture::start_on(db, false, Some(disconnected), |api, db| {
        api.with_diagnostics_backend(backend, db.db())
    })
    .await;
    let read = Reads::admin(&fixture).await;
    require_read_only(&pool).await?;

    let page = read
        .get("dispatcher_queue?arch=x86_64&page_limit=1", StatusCode::OK)
        .await;
    assert_source(&page, "dispatcher_queue", "fresh");
    assert_eq!(page["data"]["partial"], false);
    let queue = &page["data"]["result"];
    assert_eq!(queue["waiting"], 2);
    assert!((120..300).contains(&queue["oldest_wait_seconds"].as_i64().context("wait age")?));
    assert_eq!(queue["jobs"][0]["job"]["id"], assigned);
    let alias = queue["jobs"][0]["worker_id"]
        .as_str()
        .context("worker alias")?;
    assert!(alias.starts_with("worker-"));
    assert_redacted(
        &page.to_string(),
        &[PRIVATE_WORKER, "diagnostic-test-session"],
    );
    let cursor = page["next_cursor"].as_str().context("dispatcher cursor")?;
    let page = read
        .get(
            &format!("dispatcher_queue?arch=x86_64&page_limit=1&cursor={cursor}"),
            StatusCode::OK,
        )
        .await;
    assert_eq!(page["data"]["result"]["jobs"][0]["job"]["id"], oldest);
    assert_eq!(
        page["data"]["result"]["jobs"][0]["last_wait_reason"],
        "capacity"
    );
    let cursor = page["next_cursor"].as_str().context("dispatcher cursor")?;
    let tail = read
        .get(
            &format!("dispatcher_queue?arch=x86_64&page_limit=1&cursor={cursor}"),
            StatusCode::OK,
        )
        .await;
    assert_eq!(tail["data"]["result"]["jobs"][0]["job"]["id"], newer);
    assert!(tail["next_cursor"].is_null());
    assert_eq!(
        fixture
            .read(
                &read.client,
                &route(
                    "ro",
                    &format!("dispatcher_queue?arch=aarch64&page_limit=1&cursor={cursor}")
                ),
                &read.token
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST,
        "a cursor from one architecture must not open another query",
    );

    let workers = read.get("workers?arch=x86_64", StatusCode::OK).await;
    assert_source(&workers, "worker_registry", "fresh");
    assert_source(&workers, "worker_heartbeats", "unavailable");
    assert_eq!(workers["data"]["partial"], true);
    assert_eq!(workers["data"]["result"][0]["worker_id"], alias);
    assert_eq!(workers["data"]["result"][0]["reachability"], "unknown");
    assert!(workers["data"]["result"][0]["available_capacity"].is_null());
    assert_redacted(&workers.to_string(), &[PRIVATE_WORKER]);
    audit.assert_safe(&workers, &[PRIVATE_WORKER]);

    for (action, source) in [
        ("daemons?role=dispatcher", "daemon_heartbeat"),
        ("metrics?component=queue&window=5m", "prometheus"),
        ("scheduler_queues?arch=x86_64", "scheduler_heartbeat"),
    ] {
        let failed = read.get(action, StatusCode::SERVICE_UNAVAILABLE).await;
        assert_eq!(failed["data"]["partial"], true);
        assert_source(&failed, source, "unavailable");
    }
    assert_read_only(&pool).await?;
    Ok(())
}

#[tokio::test]
async fn failure_drill_reports_sealed_offsets_and_expires_only_the_requested_attempt() -> Result<()>
{
    let audit = audit_capture();
    let (db, cache) = tokio::join!(TestDb::start(), TestRedis::start());
    let repo = TestRepoShard::start(db.db()).await;
    let pool = db.db().pool().clone();
    let shard = repo.shard_id();
    let (repository, _) = seed_target(&pool, shard).await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO build_jobs (
             repository_id, repo_shard_id, arch, package_name, job_name, srcmd5,
             versrel, bcnt, buildinfo, epoch, state, attempt, result, committed_lease_id,
             finished_at, committed_at, manifest, manifest_digest
         ) VALUES (
            $1, $2, 'x86_64', 'app', 'app', 'd41d8cd98f00b204e9800998ecf8427e',
            '1-1', 1, '<buildinfo/>', 1, 'finished', 2, 'failed', 1,
            statement_timestamp(), statement_timestamp(), '[]', decode(repeat('00', 32), 'hex')
         ) RETURNING id",
    )
    .bind(repository)
    .bind(shard)
    .fetch_one(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO build_job_history (
             project_name, repository_name, arch, package_name, job_id, attempt,
             srcmd5, versrel, bcnt, ready_at, finished_at, code, worker_id
         ) SELECT 'Build', 'standard', arch, package_name, id, 1, srcmd5, versrel,
                  bcnt, ready_at, statement_timestamp(), 'failed', 'first-worker'
           FROM build_jobs WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await?;

    let prefix = format!("Authorization: Bearer {PRIVATE_TOKEN}\n");
    let oom =
        format!("Out of memory: Killed process 42 (https://log.test/?sig={PRIVATE_SIGNATURE})\n");
    let rpm = format!("error: Bad exit status from {PRIVATE_LOG_PATH}/{PRIVATE_EMAIL} (%build)\n");
    let bytes = format!("{prefix}{oom}{rpm}");
    let log_end = bytes.len();
    repo.put_job_log(
        JobAttempt {
            id: JobId::new(id),
            attempt: Attempt::new(2),
        },
        bytes,
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    );
    let redis = cache.redis();
    let id_text = id.to_string();
    redis
        .append_log(&id_text, 1, 0, b"No space left on device\n")
        .await?;
    let backend = backend(&db, &repo, redis)?;
    let fixture = Fixture::start_on(db, false, Some(redis.clone()), |api, db| {
        api.with_diagnostics_backend(backend, db.db())
    })
    .await;
    let read = Reads::admin(&fixture).await;
    require_read_only(&pool).await?;
    let attempt = |n| format!("failures?job_id={id}&attempt={n}");

    let first = read.get(&attempt(1), StatusCode::OK).await;
    assert_eq!(first["data"]["result"]["log_source"], "valkey");
    assert_eq!(
        first["data"]["result"]["markers"]
            .as_array()
            .context("live markers")?
            .len(),
        1
    );
    assert_eq!(first["data"]["result"]["markers"][0]["kind"], "no_space");

    let sealed = read.get(&attempt(2), StatusCode::OK).await;
    assert_source(&sealed, "repostore", "fresh");
    let result = &sealed["data"]["result"];
    assert_eq!(result["state"], "eof");
    assert_eq!(result["outcome"], "failed");
    assert_eq!(result["scanned_to"], log_end);
    assert_eq!(
        result["markers"],
        json!([
            {"kind":"out_of_memory", "stage":null, "line_number":2,
             "offset":prefix.len(), "end_offset":prefix.len() + oom.len()},
            {"kind":"rpm_script_exit", "stage":"%build", "line_number":3,
             "offset":prefix.len() + oom.len(), "end_offset":log_end}
        ])
    );
    let markers = [
        PRIVATE_TOKEN,
        PRIVATE_SIGNATURE,
        PRIVATE_LOG_PATH,
        PRIVATE_EMAIL,
    ];
    assert_redacted(&sealed.to_string(), &markers);
    audit.assert_safe(&sealed, &markers);

    let filtered = read
        .get(&format!("{}&q=%25build", attempt(2)), StatusCode::OK)
        .await;
    assert_eq!(
        filtered["data"]["result"]["markers"],
        json!([result["markers"][1]])
    );

    let page = read
        .get(&format!("{}&page_limit=1", attempt(2)), StatusCode::OK)
        .await;
    let boundary = prefix.len() + oom.len();
    assert_eq!(page["data"]["result"]["scanned_to"], boundary);
    assert_eq!(
        page["data"]["result"]["markers"],
        json!([result["markers"][0]])
    );
    let cursor = page["next_cursor"].as_str().context("failure cursor")?;
    let tail = read
        .get(
            &format!("{}&page_limit=1&cursor={cursor}", attempt(2)),
            StatusCode::OK,
        )
        .await;
    assert_eq!(tail["data"]["result"]["offset"], boundary);
    assert_eq!(tail["data"]["result"]["markers"][0]["stage"], "%build");
    assert!(tail["next_cursor"].is_null());

    let invalid = fixture
        .read(
            &read.client,
            &route("ro", &format!("{}&q={PRIVATE_TOKEN}", attempt(2))),
            &read.token,
        )
        .await;
    assert_eq!(
        invalid.status(),
        StatusCode::BAD_REQUEST,
        "not a raw log search"
    );
    let rejected = invalid.text().await?;
    assert_redacted(&rejected, &markers);

    let expirer = Redis::new(
        cache.url(),
        RedisOptions {
            key_prefix: cache.key_prefix().to_owned(),
            log_ttl: Duration::from_millis(10),
            ..RedisOptions::default()
        },
    )?;
    assert!(expirer.finish_log(&id_text, 1).await?);
    time::timeout(Duration::from_secs(2), async {
        while redis.log_end(&id_text, 1).await?.is_some() {
            time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let expired = read.get(&attempt(1), StatusCode::OK).await;
    assert_eq!(expired["data"]["partial"], true);
    assert_eq!(expired["data"]["result"]["state"], "expired");
    assert_eq!(expired["data"]["result"]["markers"], json!([]));
    assert_eq!(
        fixture
            .read(&read.client, &route("ro", &attempt(3)), &read.token)
            .await
            .status(),
        StatusCode::NOT_FOUND,
    );
    audit.assert_safe(&expired, &markers);
    assert_read_only(&pool).await?;
    drop(fixture);
    cache.close().await;
    Ok(())
}

#[derive(Clone, Default)]
pub(super) struct AuditCapture(Arc<Mutex<String>>);

pub(super) fn audit_capture() -> &'static AuditCapture {
    static CAPTURE: OnceLock<AuditCapture> = OnceLock::new();
    CAPTURE.get_or_init(|| {
        let capture = AuditCapture::default();
        tracing::subscriber::set_global_default(capture.clone())
            .expect("install test audit listener");
        capture
    })
}

impl AuditCapture {
    pub(super) fn request_records(&self, request_id: &str) -> Vec<String> {
        self.records_matching(|line| line.contains(request_id))
    }

    pub(super) fn write_records(&self, trace: &str) -> Vec<String> {
        self.records_matching(|line| line.contains(trace) && line.contains("MCP internal write"))
    }

    fn records_matching(&self, predicate: impl Fn(&str) -> bool) -> Vec<String> {
        self.0
            .lock()
            .expect("audit capture")
            .lines()
            .filter(|line| predicate(line))
            .map(str::to_owned)
            .collect()
    }

    fn assert_safe(&self, response: &Value, markers: &[&str]) {
        let trace = response["trace_id"].as_str().expect("trace ID");
        let log = self.0.lock().expect("audit capture");
        assert!(
            log.lines()
                .any(|line| line.contains(trace) && line.contains("MCP internal read")),
            "trace ID must correlate with an audit event"
        );
        assert_redacted(&log, markers);
    }

    fn append(&self, record: impl FnOnce(&mut AuditFields<'_>)) {
        let mut log = self.0.lock().expect("audit capture");
        record(&mut AuditFields(&mut log));
        log.push('\n');
    }
}

impl Subscriber for AuditCapture {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("obsr_api")
    }

    fn new_span(&self, attributes: &Attributes<'_>) -> Id {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        self.append(|fields| attributes.record(fields));
        Id::from_u64(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _: &Id, fields: &Record<'_>) {
        self.append(|visitor| fields.record(visitor));
    }

    fn event(&self, event: &Event<'_>) {
        self.append(|fields| event.record(fields));
    }

    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

struct AuditFields<'a>(&'a mut String);

impl Visit for AuditFields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        write!(self.0, "{}={value:?} ", field.name()).expect("write trace field");
    }
}
