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
async fn retry_state_upgrade_preserves_in_flight_attempt_and_legacy_writes() {
    const CHECKS: &str = "SELECT convalidated FROM pg_constraint
                          WHERE conrelid = 'build_jobs'::regclass AND conname IN
                          ('build_jobs_retry_jobs_cap_check', 'build_jobs_wait_reason_check')";
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(20261223000601, pool)
        .await
        .expect("apply the last pre-retry migration");
    let (repository, _) = seed_repository(pool).await;
    let in_flight = enqueue_before_retry_state(pool, repository, "in-flight").await;
    let old_claim = claim_before_retry_state(pool, in_flight).await;

    MIGRATOR
        .run_to(20261223000700, pool)
        .await
        .expect("add retry state without validating the checks");
    let checks: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read retry checks before validation");
    assert_eq!(checks, [false, false]);

    let scheduled = enqueue_before_retry_state(pool, repository, "scheduled").await;
    let defaults: Vec<(bool, bool, Option<i32>)> = sqlx::query_as(
        "SELECT weak_retry_used, race_retry_used, retry_jobs_cap FROM build_jobs ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .expect("read retry defaults on existing and legacy-enqueued rows");
    assert_eq!(defaults, [(false, false, None); 2]);
    assert_retry_checks(pool, scheduled).await;
    let capacity = sqlx::query(
        "UPDATE build_jobs SET retry_jobs_cap = 1, wait_reason = 'capacity' WHERE id = $1",
    )
    .bind(scheduled)
    .execute(pool)
    .await
    .expect("persist a positive cap and a capacity wait before validation");
    assert_eq!(capacity.rows_affected(), 1);

    MIGRATOR
        .run_to(20261223000701, pool)
        .await
        .expect("validate retry state with an existing capacity wait");
    let checks: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read retry checks after validation");
    assert_eq!(checks, [true, true]);
    assert_retry_checks(pool, scheduled).await;
    let waiting: (Option<i32>, Option<String>) =
        sqlx::query_as("SELECT retry_jobs_cap, wait_reason FROM build_jobs WHERE id = $1")
            .bind(scheduled)
            .fetch_one(pool)
            .await
            .expect("read the validated capacity wait");
    assert_eq!(waiting, (Some(1), Some("capacity".into())));

    let new_claim = claim_before_retry_state(pool, scheduled).await;
    commit_before_retry_state(pool, in_flight, old_claim).await;
    commit_before_retry_state(pool, scheduled, new_claim).await;
    let settled: Vec<(String, i64, Option<i32>, Option<String>)> = sqlx::query_as(
        "SELECT state, committed_lease_id, retry_jobs_cap, wait_reason FROM build_jobs ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .expect("read the finished legacy attempts and their retry state");
    assert_eq!(
        settled,
        [
            ("finished".into(), old_claim.1, None, None),
            ("finished".into(), new_claim.1, Some(1), None),
        ],
    );
    fixture.close().await;
}

async fn assert_retry_checks(pool: &PgPool, job: i64) {
    for (cap, wait_reason, constraint) in [
        (Some(0), None, "build_jobs_retry_jobs_cap_check"),
        (Some(-1), None, "build_jobs_retry_jobs_cap_check"),
        (None, Some("unsupported"), "build_jobs_wait_reason_check"),
    ] {
        let error = sqlx::query(
            "UPDATE build_jobs SET retry_jobs_cap = $1, wait_reason = $2 WHERE id = $3",
        )
        .bind(cap)
        .bind(wait_reason)
        .bind(job)
        .execute(pool)
        .await
        .expect_err("reject invalid retry state");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(constraint),
        );
    }
    for sql in [
        "UPDATE build_jobs SET weak_retry_used = NULL WHERE id = $1",
        "UPDATE build_jobs SET race_retry_used = NULL WHERE id = $1",
    ] {
        let error = sqlx::query(sql)
            .bind(job)
            .execute(pool)
            .await
            .expect_err("reject missing retry flag");
        let code = error.as_database_error().and_then(|db| db.code());
        assert_eq!(code.as_deref(), Some("23502"), "{sql}");
    }
}

// SQL snapshots from the last pre-retry build queue. Calling the current queue
// here would not exercise older binaries against the expanded schema.
async fn enqueue_before_retry_state(pool: &PgPool, repository: i64, package: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO build_jobs
             (repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
              verifymd5, rev, versrel, bcnt, reason, buildinfo, constraints, sign, epoch,
              dispatch_score, meta, meta_md5, recipe_type, recipe_max_jobs)
         SELECT r.id, $2, $3, p.repo_shard_id, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                $14, $15, $16, $17, $18, $19
         FROM repositories r JOIN projects p ON p.id = r.project_id
         WHERE r.id = $1 AND p.deleted_at IS NULL
         RETURNING id",
    )
    .bind(repository)
    .bind("x86_64")
    .bind(package)
    .bind(package)
    .bind("0123456789abcdef0123456789abcdef")
    .bind(Option::<&str>::None)
    .bind(Option::<&str>::None)
    .bind("1-1")
    .bind(1_i32)
    .bind(Option::<&str>::None)
    .bind("<buildinfo/>")
    .bind("<constraints/>")
    .bind(false)
    .bind(1_i64)
    .bind(0_f64)
    .bind("")
    .bind("d41d8cd98f00b204e9800998ecf8427e")
    .bind("spec")
    .bind(4_i32)
    .fetch_one(pool)
    .await
    .expect("enqueue a job using the pre-retry query")
}

async fn claim_before_retry_state(pool: &PgPool, job: i64) -> (i32, i64) {
    let (claimed, attempt, lease): (i64, i32, i64) = sqlx::query_as(
        r#"WITH picked AS (
               SELECT id FROM build_jobs WHERE arch = $1 AND state = 'scheduled'
                   AND attempt < max_attempts
                   AND ((badhosts ->> $4::text)::timestamptz > clock_timestamp()) IS NOT TRUE
                   AND ($6::bigint[] IS NULL OR id = ANY($6))
               ORDER BY dispatch_score DESC, id LIMIT $2 FOR UPDATE SKIP LOCKED
           ), assigned AS (
               UPDATE build_jobs j SET state = 'dispatched', attempt = attempt + 1,
                   lease_id = nextval('build_job_lease_seq'),
                   lease_expires_at = clock_timestamp() + $3::bigint * interval '1 microsecond',
                   worker_id = $4, session_id = $5, host_arch = $7,
                   dispatched_at = clock_timestamp(), started_at = NULL, finished_at = NULL,
                   manifest = NULL, manifest_digest = NULL, committed_lease_id = NULL, committed_at = NULL,
                   resource_grant = jsonb_set($8::jsonb, '{attempt}', to_jsonb(j.attempt + 1)),
                   wait_reason = NULL,
                   updated_at = clock_timestamp()
               FROM picked WHERE j.id = picked.id
               RETURNING j.id, j.attempt, j.lease_id, j.lease_expires_at, j.job_name, j.buildinfo, j.dispatch_score
           ), released AS (
               DELETE FROM dispatch_reservations r USING assigned WHERE r.job_id = assigned.id
           )
           SELECT id, attempt, lease_id AS "lease_id!", lease_expires_at AS "lease_expires_at!",
               job_name, buildinfo FROM assigned ORDER BY dispatch_score DESC, id"#,
    )
    .bind("x86_64")
    .bind(1_i64)
    .bind(3_600_000_000_i64)
    .bind("worker")
    .bind("session")
    .bind(&[job][..])
    .bind("x86_64")
    .bind(Option::<serde_json::Value>::None)
    .fetch_one(pool)
    .await
    .expect("assign a lease using the pre-retry claim query");
    assert_eq!(claimed, job);
    (attempt, lease)
}

async fn commit_before_retry_state(pool: &PgPool, job: i64, (attempt, lease): (i32, i64)) {
    let manifest = serde_json::json!([]);
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT sha256(convert_to(jsonb_build_array($1::text, $2::jsonb)::text, 'UTF8'))",
    )
    .bind("succeeded")
    .bind(&manifest)
    .fetch_one(pool)
    .await
    .expect("compute the digest of the legacy commit manifest");
    let result = sqlx::query(
        "WITH live AS MATERIALIZED (
                 SELECT id, attempt, repo_shard_id, checked_at FROM build_jobs,
                     (SELECT clock_timestamp() AS checked_at) AS clock
                 WHERE id = $1 AND attempt = $2 AND lease_id = $3 AND lease_expires_at > checked_at
                     AND state IN ('dispatched', 'building')
             ), enqueued AS (
                 INSERT INTO sign_tasks (job_id, job_attempt, repo_shard_id)
                 SELECT id, attempt, repo_shard_id FROM live WHERE $4::text = 'signing'
                 RETURNING job_id
             )
             UPDATE build_jobs j SET state = $4, result = $5, manifest = $6, manifest_digest = $7,
                 committed_lease_id = $3, committed_at = live.checked_at,
                 badhosts = CASE WHEN $4 = 'scheduled' THEN j.badhosts || jsonb_build_object(
                     j.worker_id, live.checked_at + $8::bigint * interval '1 microsecond')
                     ELSE j.badhosts END,
                 finished_at = CASE WHEN $4 <> 'scheduled' THEN live.checked_at END,
                 updated_at = live.checked_at, lease_id = NULL, session_id = NULL,
                 lease_expires_at = NULL, cancel_requested_at = NULL, cancel_mode = NULL
             FROM live WHERE j.id = live.id
                 AND ($4 <> 'signing' OR EXISTS (SELECT FROM enqueued WHERE job_id = j.id))",
    )
    .bind(job)
    .bind(attempt)
    .bind(lease)
    .bind("finished")
    .bind("succeeded")
    .bind(manifest)
    .bind(digest)
    .bind(0_i64)
    .execute(pool)
    .await
    .expect("write the result using the pre-retry commit query");
    assert_eq!(result.rows_affected(), 1);
}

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
