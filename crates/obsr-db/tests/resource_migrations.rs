#![cfg(feature = "testing")]

use obsr_db::build::Target;
use obsr_db::build::scheduling::list_target_jobs;
use obsr_db::migrate;
use obsr_db::testing::TestDb;
use obsr_model::types::WaitReason;
use sqlx::PgPool;
use sqlx::migrate::Migrator;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

#[tokio::test]
async fn pricing_inputs_upgrade_accepts_legacy_jobs_and_worker_registration() {
    const CHECKS: &str = "SELECT convalidated FROM pg_constraint
                          WHERE conrelid = 'build_jobs'::regclass AND conname IN
                          ('build_jobs_recipe_max_jobs_check', 'build_jobs_wait_reason_check')";
    let fixture = TestDb::empty().await;
    let db = fixture.db();
    let pool = db.pool();
    MIGRATOR
        .run_to(20261222000400, pool)
        .await
        .expect("apply the last pre-pricing migration");
    let (repository_id, shard) = seed_repository(pool).await;
    let previous = legacy_create(pool, repository_id, shard, "pre-upgrade").await;
    legacy_register_worker(pool, "legacy", 1).await;

    MIGRATOR
        .run_to(20261223000400, pool)
        .await
        .expect("expand build_jobs without scanning it");
    let checks: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read new checks before validation");
    assert_eq!(checks, [false, false]);
    assert_pricing_checks(pool, previous).await;
    migrate::run(db)
        .await
        .expect("complete the pricing upgrade");
    let checks: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read new checks after validation");
    assert_eq!(checks, [true, true]);

    let scheduled = legacy_create(pool, repository_id, shard, "legacy-insert").await;
    let null_inputs: Vec<bool> = sqlx::query_scalar(
        "SELECT recipe_type IS NULL AND recipe_max_jobs IS NULL AND wait_reason IS NULL
         FROM build_jobs ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .expect("inspect pricing defaults on old and new job rows");
    assert_eq!(null_inputs, [true, true]);
    assert_pricing_checks(pool, scheduled).await;

    sqlx::query("UPDATE build_jobs SET wait_reason = 'no_worker' WHERE id IN ($1, $2)")
        .bind(previous)
        .bind(scheduled)
        .execute(pool)
        .await
        .expect("persist a wait reason on both scheduled jobs");
    legacy_claim(pool, previous).await;
    let persisted: Option<String> =
        sqlx::query_scalar("SELECT wait_reason FROM build_jobs WHERE id = $1")
            .bind(previous)
            .fetch_one(pool)
            .await
            .expect("read wait reason left behind by legacy dispatcher");
    assert_eq!(persisted.as_deref(), Some("no_worker"));

    let target = Target {
        repository_id,
        arch: "x86_64".parse().expect("valid architecture"),
    };
    let mut conn = pool.acquire().await.expect("connect to upgraded database");
    let jobs = list_target_jobs(&mut conn, &target)
        .await
        .expect("read target projection after legacy claim");
    assert_eq!(
        jobs.iter()
            .map(|job| (job.job.id.get(), job.wait_reason))
            .collect::<Vec<_>>(),
        [(scheduled, Some(WaitReason::NoWorker)), (previous, None)],
    );
    drop(conn);

    legacy_register_worker(pool, "legacy", 2).await;
    legacy_register_worker(pool, "new-legacy", 3).await;
    let workers: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT slots, capacity IS NULL AND execution_class IS NULL AND capabilities = '{}'
         FROM workers ORDER BY worker_id",
    )
    .fetch_all(pool)
    .await
    .expect("check legacy worker re-registration and additive defaults");
    assert_eq!(workers, [(2, true), (3, true)]);
    fixture.close().await;
}

async fn assert_pricing_checks(pool: &PgPool, job: i64) {
    for (max_jobs, wait_reason, constraint) in [
        (Some(0), None, "build_jobs_recipe_max_jobs_check"),
        (Some(-1), None, "build_jobs_recipe_max_jobs_check"),
        (None, Some("unsupported"), "build_jobs_wait_reason_check"),
    ] {
        let error = sqlx::query(
            "UPDATE build_jobs SET recipe_max_jobs = $1, wait_reason = $2 WHERE id = $3",
        )
        .bind(max_jobs)
        .bind(wait_reason)
        .bind(job)
        .execute(pool)
        .await
        .expect_err("invalid pricing inputs must be rejected");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(constraint),
        );
    }
}

async fn legacy_register_worker(pool: &PgPool, worker: &str, slots: i64) {
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
                             host_labels, worker_version, protocol_revision, slots)
         VALUES ($1, $1, 'default', 'x86_64', ARRAY['x86_64'], 'kvm', '{}', 'test', 2, $2)
         ON CONFLICT (worker_id) DO UPDATE
         SET slots = excluded.slots, registered_at = statement_timestamp()",
    )
    .bind(worker)
    .bind(slots)
    .execute(pool)
    .await
    .expect("register a worker using pre-upgrade columns");
}

#[tokio::test]
async fn upgrade_preserves_a_live_legacy_attempt_and_accepts_legacy_writes() {
    const CHECKS: &str = "SELECT convalidated FROM pg_constraint
                          WHERE conrelid = 'build_jobs'::regclass AND conname IN
                          ('build_jobs_tail_seconds_check', 'build_jobs_resource_retries_check')";
    let fixture = TestDb::empty().await;
    let db = fixture.db();
    let pool = db.pool();
    MIGRATOR
        .run_to(20261222000100, pool)
        .await
        .expect("apply the last pre-resource migration");
    let (repository, shard) = seed_repository(pool).await;
    let in_flight = legacy_create(pool, repository, shard, "in-flight").await;
    let old_claim = legacy_claim(pool, in_flight).await;

    MIGRATOR
        .run_to(20261222000200, pool)
        .await
        .expect("expand build_jobs without validating the new checks");
    let checks: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read checks before validation");
    assert_eq!(checks, [false, false]);
    migrate::run(db)
        .await
        .expect("complete the resource upgrade");
    let checks: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read checks after validation");
    assert_eq!(checks, [true, true]);

    let new_job = legacy_create(pool, repository, shard, "new").await;
    let new_claim = legacy_claim(pool, new_job).await;
    legacy_commit(pool, in_flight, old_claim).await;
    legacy_commit(pool, new_job, new_claim).await;
    let settled: Vec<(String, i64, i32, bool)> = sqlx::query_as(
        "SELECT state, committed_lease_id, resource_retries,
                tail_seconds IS NULL AND resource_grant IS NULL AND resource_floor IS NULL
         FROM build_jobs WHERE id IN ($1, $2) ORDER BY id",
    )
    .bind(in_flight)
    .bind(new_job)
    .fetch_all(pool)
    .await
    .expect("read completed legacy attempts");
    assert_eq!(
        settled,
        [
            ("finished".into(), old_claim.1, 0, true),
            ("finished".into(), new_claim.1, 0, true),
        ]
    );
    let observations: i64 = sqlx::query_scalar("SELECT count(*) FROM build_resource_telemetry")
        .fetch_one(pool)
        .await
        .expect("legacy commits do not generate resource telemetry");
    assert_eq!(observations, 0);

    for (tail, retries, constraint) in [
        (-1_i64, 0, "build_jobs_tail_seconds_check"),
        (0, -1, "build_jobs_resource_retries_check"),
        (0, 4, "build_jobs_resource_retries_check"),
    ] {
        let error = sqlx::query(
            "UPDATE build_jobs SET tail_seconds = $1, resource_retries = $2 WHERE id = $3",
        )
        .bind(tail)
        .bind(retries)
        .bind(in_flight)
        .execute(pool)
        .await
        .expect_err("reject invalid resource bounds");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(constraint),
        );
    }

    sqlx::query(
        "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name,
             srcmd5, versrel, worker_id, outcome, oom_kills
         )
         SELECT finished_at, id, attempt, repository_id, arch, package_name,
                srcmd5, versrel, worker_id, 'badhost', 0
         FROM build_jobs WHERE id = $1",
    )
    .bind(in_flight)
    .execute(pool)
    .await
    .expect("record an observation with zero OOM kills and unspecified sample metrics");
    sqlx::query(
        "INSERT INTO package_resource_profiles (
             repository_id, arch, package_name, model_version, samples, confidence
         ) VALUES ($1, 'x86_64', 'in-flight', 1, '[]', 0.0)",
    )
    .bind(repository)
    .execute(pool)
    .await
    .expect("create the package profile");
    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(repository)
        .execute(pool)
        .await
        .expect("delete the repository while telemetry refers to it");
    let remaining: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM build_jobs),
                (SELECT count(*) FROM build_resource_telemetry),
                (SELECT count(*) FROM package_resource_profiles)",
    )
    .fetch_one(pool)
    .await
    .expect("check repository cleanup");
    assert_eq!(remaining, (0, 0, 0));
    fixture.close().await;
}

#[tokio::test]
async fn telemetry_attribution_upgrade_keeps_legacy_rows_and_survives_default_repair() {
    type Observation = (i64, i64, Option<String>, Option<String>, bool);

    const LEGACY_INSERT: &str = "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, outcome, working_set_peak
         ) VALUES ($2::text::timestamptz, $1::bigint, 1, 1, 'x86_64', 'pkg',
                   '0123456789abcdef0123456789abcdef', '1-1', 'worker', 'succeeded', $1 + 100)";
    const REPAIR: &str = "SELECT build_resource_telemetry_maintain_partitions(NULL)";
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(20261222000301, pool)
        .await
        .expect("apply migrations before telemetry gains pool attribution");
    sqlx::query(LEGACY_INSERT)
        .bind(1_i64)
        .bind("2000-02-03 00:00:00+00")
        .execute(pool)
        .await
        .expect("write a pre-upgrade observation");
    sqlx::query(REPAIR)
        .execute(pool)
        .await
        .expect("create the pre-upgrade row's partition");

    MIGRATOR
        .run_to(20261222000400, pool)
        .await
        .expect("upgrade the telemetry table");
    sqlx::query(LEGACY_INSERT)
        .bind(2_i64)
        .bind("2000-03-03 00:00:00+00")
        .execute(pool)
        .await
        .expect("legacy writers can still omit the new columns");
    sqlx::query(
        "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, outcome, working_set_peak, worker_pool, sizing_mode
         ) VALUES ('2000-03-04 00:00:00+00', 3, 1, 1, 'x86_64', 'pkg',
                   '0123456789abcdef0123456789abcdef', '1-1', 'worker', 'succeeded', 103,
                   'large', 'shadow')",
    )
    .execute(pool)
    .await
    .expect("write an attributed row to DEFAULT after the upgrade");
    let default_rows: Vec<i64> =
        sqlx::query_scalar("SELECT job_id FROM build_resource_telemetry_default ORDER BY job_id")
            .fetch_all(pool)
            .await
            .expect("verify the rows waiting for partition repair");
    assert_eq!(default_rows, [2, 3]);
    sqlx::query(REPAIR)
        .execute(pool)
        .await
        .expect("move DEFAULT observations to their monthly partition");
    let rows: Vec<Observation> = sqlx::query_as(
        "SELECT job_id, working_set_peak, worker_pool, sizing_mode,
                tableoid::regclass::text =
                    'build_resource_telemetry_' || to_char(finished_at AT TIME ZONE 'UTC', 'YYYYMM')
         FROM build_resource_telemetry ORDER BY job_id",
    )
    .fetch_all(pool)
    .await
    .expect("read legacy and attributed telemetry after repair");
    assert_eq!(
        rows,
        [
            (1, 101, None, None, true),
            (2, 102, None, None, true),
            (3, 103, Some("large".into()), Some("shadow".into()), true),
        ],
    );
    fixture.close().await;
}

#[tokio::test]
async fn maintenance_routes_default_rows_by_utc_and_prunes_only_when_requested() {
    let fixture = TestDb::empty().await;
    let db = fixture.db();
    let pool = db.pool();
    MIGRATOR
        .run_to(20261222000202, pool)
        .await
        .expect("install the table with only its DEFAULT partition");
    sqlx::query(
        "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, outcome
         )
         SELECT stamp, id, 1, 1, 'x86_64', 'pkg:flavor',
                '0123456789abcdef0123456789abcdef', '1-1', 'worker', 'succeeded'
         FROM (VALUES (1, timestamptz '2000-02-01 08:00:00+09'),
                      (2, statement_timestamp()),
                      (3, statement_timestamp() + interval '2 years')) AS fixtures(id, stamp)",
    )
    .execute(pool)
    .await
    .expect("insert past, current, and future observations without matching partitions");
    migrate::run(db).await.expect("prebuild without pruning");

    // Insert an expired observation that still lands in DEFAULT and another
    // month boundary observation after switching the session away from UTC.
    let mut connection = pool.acquire().await.expect("connect for partition checks");
    sqlx::query("SET TIME ZONE 'Asia/Tokyo'")
        .execute(&mut *connection)
        .await
        .expect("use an offset session timezone");
    sqlx::query(
        "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, outcome
         )
         SELECT stamp, id, 1, 1, 'x86_64', 'pkg:flavor',
                '0123456789abcdef0123456789abcdef', '1-1', 'worker', 'succeeded'
         FROM (VALUES (4, timestamptz '1999-01-02 00:00:00+00'),
                      (5, date_trunc('month', statement_timestamp(), 'UTC')
                          + interval '3 years' - interval '1 hour')) AS fixtures(id, stamp)",
    )
    .execute(&mut *connection)
    .await
    .expect("insert rows outside all prebuilt months");
    let dropped: i32 = sqlx::query_scalar("SELECT build_resource_telemetry_maintain_partitions()")
        .fetch_one(&mut *connection)
        .await
        .expect("repair DEFAULT and apply the default 90-day retention");
    assert_eq!(
        dropped, 1,
        "prune the partition prebuilt for old observations",
    );
    let retained: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT job_id, tableoid::regclass::text =
                 'build_resource_telemetry_' || to_char(finished_at AT TIME ZONE 'UTC', 'YYYYMM')
         FROM build_resource_telemetry ORDER BY job_id",
    )
    .fetch_all(&mut *connection)
    .await
    .expect("inspect surviving partition routes");
    assert_eq!(retained, [(2, true), (3, true), (5, true)]);

    sqlx::query(
        "INSERT INTO build_resource_telemetry_default (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, outcome
         ) VALUES ('1999-01-02 00:00:00+00', 6, 1, 1, 'x86_64', 'pkg:flavor',
                   '0123456789abcdef0123456789abcdef', '1-1', 'worker', 'succeeded')",
    )
    .execute(&mut *connection)
    .await
    .expect("leave only an expired observation in DEFAULT");
    let dropped: i32 = sqlx::query_scalar("SELECT build_resource_telemetry_maintain_partitions()")
        .fetch_one(&mut *connection)
        .await
        .expect("prune expired DEFAULT rows without partition DDL");
    assert_eq!(dropped, 0);
    let remaining: Vec<i64> =
        sqlx::query_scalar("SELECT job_id FROM build_resource_telemetry ORDER BY job_id")
            .fetch_all(&mut *connection)
            .await
            .expect("read observations after pruning DEFAULT");
    assert_eq!(remaining, [2, 3, 5]);

    let mut writer = pool.begin().await.expect("begin writer transaction");
    sqlx::query("LOCK TABLE ONLY build_resource_telemetry IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("hold a writer's lock");
    sqlx::query("LOCK TABLE build_resource_telemetry_default IN SHARE MODE")
        .execute(&mut *writer)
        .await
        .expect("allow checking DEFAULT but block redundant writes");
    let repeat: i32 = sqlx::query_scalar("SELECT build_resource_telemetry_maintain_partitions()")
        .fetch_one(&mut *connection)
        .await
        .expect("maintenance with nothing to do must not wait for write locks");
    assert_eq!(repeat, 0);
    writer.rollback().await.expect("release writer lock");
    drop(connection);
    fixture.close().await;
}

async fn seed_repository(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id, repo_shard_id
         ), repository AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         )
         SELECT repository.id, project.repo_shard_id FROM repository CROSS JOIN project",
    )
    .fetch_one(pool)
    .await
    .expect("seed the legacy repository target")
}

// These writes deliberately use only columns understood by the pre-upgrade
// binaries, rather than calling the new queue and commit implementation.
async fn legacy_create(pool: &PgPool, repository: i64, shard: i64, package: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO build_jobs (
             repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
             versrel, bcnt, buildinfo, epoch, constraints
         ) VALUES ($1, 'x86_64', $3, $2, $3, '0123456789abcdef0123456789abcdef',
                   '1-1', 1, '<buildinfo/>', 1, '<constraints/>')
         RETURNING id",
    )
    .bind(repository)
    .bind(shard)
    .bind(package)
    .fetch_one(pool)
    .await
    .expect("schedule a job using pre-upgrade columns")
}

async fn legacy_claim(pool: &PgPool, job: i64) -> (i32, i64) {
    sqlx::query_as(
        "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
             lease_id = nextval('build_job_lease_seq'),
             lease_expires_at = clock_timestamp() + interval '1 hour',
             worker_id = 'worker', session_id = 'session', host_arch = 'x86_64',
             dispatched_at = clock_timestamp(), updated_at = clock_timestamp()
         WHERE id = $1 AND state = 'scheduled' AND attempt < max_attempts
         RETURNING attempt, lease_id",
    )
    .bind(job)
    .fetch_one(pool)
    .await
    .expect("claim a job using pre-upgrade columns")
}

async fn legacy_commit(pool: &PgPool, job: i64, (attempt, lease): (i32, i64)) {
    let result = sqlx::query(
        "UPDATE build_jobs SET state = 'finished', result = 'succeeded', manifest = '[]',
             manifest_digest = sha256(convert_to(jsonb_build_array('succeeded'::text, '[]'::jsonb)::text, 'UTF8')),
             committed_lease_id = $3, committed_at = statement_timestamp(),
             finished_at = statement_timestamp(), updated_at = statement_timestamp(),
             lease_id = NULL, session_id = NULL, lease_expires_at = NULL,
             cancel_requested_at = NULL, cancel_mode = NULL
         WHERE id = $1 AND attempt = $2 AND lease_id = $3 AND lease_expires_at > clock_timestamp()
             AND state IN ('dispatched', 'building')",
    )
    .bind(job)
    .bind(attempt)
    .bind(lease)
    .execute(pool)
    .await
    .expect("commit a fenced result using pre-upgrade columns");
    assert_eq!(result.rows_affected(), 1);
}
