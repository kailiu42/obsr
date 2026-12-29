#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::migrate::{self, SchemaError};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::search::backfill::{self, IndexState};
use obsr_db::testing::TestDb;
use sqlx::migrate::{Migrate, Migrator};
use sqlx::{AssertSqlSafe, PgPool, PgTransaction};
use tokio::time;

#[tokio::test]
async fn check_flags_upgrade_preserves_existing_rules() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_CHECK: i64 = 20261228120100;
    const CHECK: i64 = 20261229000100;
    const SCC_MIGRATIONS: [i64; 3] = [20261229000101, 20261229000200, 20261229000300];
    let fixture = TestDb::empty().await;
    let db = fixture.db();
    let pool = db.pool();
    MIGRATOR
        .run_to(BEFORE_CHECK, pool)
        .await
        .expect("schema before check support");
    let (project, package): (i64, i64) = sqlx::query_as(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Legacy', s.id, r.id FROM shards s, shards r
             WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         )
         INSERT INTO packages (project_id, name)
         SELECT id, 'package' FROM project RETURNING project_id, id",
    )
    .fetch_one(pool)
    .await
    .expect("legacy package");
    sqlx::query(
        "INSERT INTO flags (project_id, package_id, kind, state, repository, arch, position)
         VALUES ($1, NULL, 'build', 'enable', NULL, NULL, 1),
                ($1, $2, 'publish', 'disable', NULL, 'x86_64', 2)",
    )
    .bind(project)
    .bind(package)
    .execute(pool)
    .await
    .expect("legacy flags");

    MIGRATOR.run_to(CHECK, pool).await.expect("check migration");
    let old: Vec<(String, String, i32)> = sqlx::query_as(
        "SELECT kind, state, position FROM flags WHERE project_id = $1 ORDER BY position",
    )
    .bind(project)
    .fetch_all(pool)
    .await
    .expect("read flags after upgrade");
    assert_eq!(
        old,
        [
            ("build".into(), "enable".into(), 1),
            ("publish".into(), "disable".into(), 2)
        ]
    );
    let insert_check = "INSERT INTO flags (project_id, package_id, kind, state, position)
                         VALUES ($1, $2, 'check', 'disable', 3)";
    for owner in [None, Some(package)] {
        sqlx::query(insert_check)
            .bind(project)
            .bind(owner)
            .execute(pool)
            .await
            .expect("write a check rule for each metadata layer");
        let error = sqlx::query(insert_check)
            .bind(project)
            .bind(owner)
            .execute(pool)
            .await
            .expect_err("duplicate scope must remain invalid");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some("flags_scope_key")
        );
    }

    let check_checksum = "SELECT checksum FROM _sqlx_migrations WHERE version = $1";
    let checksum: Vec<u8> = sqlx::query_scalar(check_checksum)
        .bind(CHECK)
        .fetch_one(pool)
        .await
        .expect("record the deployed check migration checksum");
    let policy_exists: bool =
        sqlx::query_scalar("SELECT to_regclass('scc_project_policy') IS NOT NULL")
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(!policy_exists);

    let report = migrate::run(db).await.expect("upgrade to the SCC schema");
    assert_eq!(report.previously_applied.last(), Some(&CHECK));
    assert!(report.newly_applied.starts_with(&SCC_MIGRATIONS));
    let upgraded_checksum: Vec<u8> = sqlx::query_scalar(check_checksum)
        .bind(CHECK)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(upgraded_checksum, checksum);

    let checks: Vec<(Option<i64>, String, i32)> = sqlx::query_as(
        "SELECT package_id, state, position FROM flags
         WHERE project_id = $1 AND kind = 'check' ORDER BY package_id NULLS FIRST",
    )
    .bind(project)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        checks,
        [
            (None, "disable".into(), 3),
            (Some(package), "disable".into(), 3),
        ]
    );
    sqlx::query("SELECT 1 FROM scc_project_policy, repo_view, scc_generation LIMIT 0")
        .execute(pool)
        .await
        .expect("query the SCC policy, views, and ledger");
    db.check_schema().await.expect("SCC schema is current");
    let rerun = migrate::run(db).await.expect("rerun the full migrator");
    assert!(rerun.newly_applied.is_empty());
    fixture.close().await;
}

#[tokio::test]
async fn yocto_payload_migrations_preserve_legacy_job_writes() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BASE: i64 = 20261224000400;
    const EXPAND: i64 = 20261225000100;
    const VALIDATE: i64 = 20261225000101;
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR.run_to(BASE, pool).await.expect("pre-Yocto schema");

    let (repository, shard): (i64, i64) = sqlx::query_as(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Legacy', s.id, r.id FROM shards s, shards r
             WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id, repo_shard_id
         )
         INSERT INTO repositories (project_id, name)
         SELECT id, 'standard' FROM project
         RETURNING id, (SELECT repo_shard_id FROM project)",
    )
    .fetch_one(pool)
    .await
    .expect("legacy target");
    const LEGACY_INSERT: &str = "INSERT INTO build_jobs (
            repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel,
            bcnt, buildinfo, epoch
         ) VALUES ($1, 'x86_64', $2, $3, $2, repeat('0', 32), '1-1', 1, '<buildinfo/>', 1)";
    sqlx::query(LEGACY_INSERT)
        .bind(repository)
        .bind("before")
        .bind(shard)
        .execute(pool)
        .await
        .expect("write pre-Yocto job");
    MIGRATOR.run_to(EXPAND, pool).await.expect("expand payload");
    sqlx::query(LEGACY_INSERT)
        .bind(repository)
        .bind("during")
        .bind(shard)
        .execute(pool)
        .await
        .expect("old producer can still write during upgrade");

    const INSERT: &str = "INSERT INTO build_jobs (
            repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel,
            bcnt, epoch, kind, buildinfo, task_spec
         ) VALUES ($1, 'x86_64', $2, $3, $2, repeat('0', 32), '1-1', 1, 1, $4, $5, $6)";
    let spec = serde_json::json!({"version": 1, "plan_id": 1, "mode": "batch"});
    for (kind, xml, json) in [
        ("package", None, None),
        ("package", Some("<buildinfo/>"), Some(&spec)),
        ("yocto_build", None, None),
        ("yocto_build", None, Some(&serde_json::Value::Null)),
        ("yocto_build", Some("<buildinfo/>"), Some(&spec)),
        ("unexpected", Some("<buildinfo/>"), None),
    ] {
        let error = sqlx::query(INSERT)
            .bind(repository)
            .bind("_yocto_build:1")
            .bind(shard)
            .bind(kind)
            .bind(xml)
            .bind(json)
            .execute(pool)
            .await
            .expect_err("mismatched payload must fail even before validation");
        assert_eq!(
            error.as_database_error().and_then(|e| e.constraint()),
            Some("build_jobs_payload_check"),
            "{kind} {xml:?} {json:?}",
        );
    }
    sqlx::query(INSERT)
        .bind(repository)
        .bind("_yocto_build:1")
        .bind(shard)
        .bind("yocto_build")
        .bind(None::<&str>)
        .bind(&spec)
        .execute(pool)
        .await
        .expect("Yocto job does not need XML");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ('cache', 'yocto', 'https://cache.test', 'https://cache.test')",
    )
    .execute(pool)
    .await
    .expect("cache shard coexists with src and repo");
    MIGRATOR
        .run_to(VALIDATE, pool)
        .await
        .expect("validate mixed rows");
    let package_info: Vec<String> =
        sqlx::query_scalar("SELECT buildinfo FROM build_jobs WHERE kind = 'package' ORDER BY id")
            .fetch_all(pool)
            .await
            .expect("read legacy jobs");
    assert_eq!(package_info, ["<buildinfo/>", "<buildinfo/>"]);
    fixture.close().await;
}

#[tokio::test]
async fn pooled_and_dedicated_sessions_share_the_operator_policy() {
    let fixture = TestDb::empty().await;
    let db = Db::connect(
        &DbOptions::new(fixture.url())
            .application_name("obsr-test-session-policy")
            .statement_timeout(Duration::from_secs(2)),
    )
    .await
    .expect("connect with custom session policy");
    let mut pooled = db.pool().acquire().await.expect("acquire pooled session");
    let mut direct = db
        .connect_direct()
        .await
        .expect("connect dedicated session");
    for connection in [&mut *pooled, &mut direct] {
        let actual: (String, String, String, String) = sqlx::query_as(
            "SELECT current_setting('TimeZone'), current_setting('statement_timeout'),
                    current_setting('idle_in_transaction_session_timeout'),
                    current_setting('application_name')",
        )
        .fetch_one(connection)
        .await
        .expect("read session policy");
        assert_eq!(
            (&*actual.0, &*actual.1, &*actual.2, &*actual.3),
            ("UTC", "2s", "1min", "obsr-test-session-policy")
        );
    }
    drop((pooled, direct));
    db.pool().close().await;
    fixture.close().await;
}

#[tokio::test]
async fn migrate_waits_for_a_concurrent_migrator_beyond_statement_timeout() {
    let fixture = TestDb::empty().await;
    let statement_timeout = Duration::from_millis(200);
    let db = Db::connect(
        &DbOptions::new(fixture.url())
            .application_name("obsr-test-waiting-migrator")
            .statement_timeout(statement_timeout),
    )
    .await
    .expect("connect with a short statement timeout");
    let mut first = fixture
        .db()
        .connect_direct()
        .await
        .expect("connect first migrator");
    first.lock().await.expect("hold SQLx migration lock");

    let mut migration = std::pin::pin!(migrate::run(&db));
    tokio::select! {
        result = &mut migration => panic!("migration returned before waiting for the lock: {result:?}"),
        waited = time::timeout(Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT FROM pg_stat_activity
                         WHERE datname = current_database() AND pid <> pg_backend_pid()
                           AND application_name = 'obsr-test-waiting-migrator'
                           AND query LIKE 'SELECT pg_try_advisory_lock(%'
                     )",
                )
                .fetch_one(fixture.db().pool())
                .await
                .expect("inspect migration lock wait");
                if waiting {
                    break;
                }
                time::sleep(Duration::from_millis(10)).await;
            }
        }) => waited.expect("second migrator did not start waiting"),
    }
    assert!(
        time::timeout(statement_timeout * 3, &mut migration)
            .await
            .is_err(),
        "migration stopped waiting while the first migrator still held the lock",
    );

    first.unlock().await.expect("release SQLx migration lock");
    let report = time::timeout(Duration::from_secs(5), migration)
        .await
        .expect("migration finishes after lock release")
        .expect("apply pending migrations");
    assert!(!report.newly_applied.is_empty());
    drop(first);
    db.pool().close().await;
    fixture.close().await;
}

#[tokio::test]
async fn dispatch_fencing_migrates_jobs_above_the_default_attempt_limit() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_DISPATCH_FENCING: i64 = 20261212130000;
    const EXPAND_DISPATCH_FENCING: i64 = 20261212140000;
    const CHECKS: &str = "SELECT convalidated FROM pg_constraint
                         WHERE conrelid = 'build_jobs'::regclass
                           AND conname IN ('build_jobs_attempt_limit_check', 'build_jobs_badhosts_check')";

    let fixture = TestDb::empty().await;
    let db = fixture.db();
    MIGRATOR
        .run_to(BEFORE_DISPATCH_FENCING, db.pool())
        .await
        .expect("apply migrations before dispatch fencing");
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id, repo_shard_id
         ), repo AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         )
         INSERT INTO build_jobs (
             repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
             versrel, bcnt, buildinfo, epoch, attempt
         )
         SELECT repo.id, 'x86_64', job.name, project.repo_shard_id, job.name,
                '0123456789abcdef0123456789abcdef', '1-1', 1, '<buildinfo/>', 1, job.attempt
         FROM repo CROSS JOIN project CROSS JOIN (VALUES ('legacy', 9), ('retryable', 2)) job(name, attempt)",
    )
    .execute(db.pool())
    .await
    .expect("seed historical jobs before attempts are capped");

    MIGRATOR
        .run_to(EXPAND_DISPATCH_FENCING, db.pool())
        .await
        .expect("backfill and add the dispatch fencing constraints");
    let unvalidated: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(db.pool())
        .await
        .expect("read dispatch fencing constraints after expansion");
    assert_eq!(unvalidated, [false, false]);

    sqlx::query(
        "UPDATE build_jobs SET badhosts = jsonb_build_object(
             'worker', '2030-01-02T00:00:00Z',
             'earlier-worker', '2029-12-31T23:00:00Z'
         ) WHERE package_name = 'retryable'",
    )
    .execute(db.pool())
    .await
    .expect("seed deadlines written before worker generations");
    migrate::run(db)
        .await
        .expect("validate constraints and build the exhausted jobs index");
    let jobs: Vec<(String, String, i32, i32, bool)> = sqlx::query_as(
        "SELECT package_name, state, attempt, max_attempts, badhosts = '{}'::jsonb
         FROM build_jobs ORDER BY package_name",
    )
    .fetch_all(db.pool())
    .await
    .expect("read migrated jobs");
    assert_eq!(
        jobs,
        [
            (
                String::from("legacy"),
                String::from("scheduled"),
                9,
                9,
                true
            ),
            (
                String::from("retryable"),
                String::from("scheduled"),
                2,
                5,
                false
            ),
        ]
    );
    let deadlines: (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT (badhosts ->> 'worker')::timestamptz = '2030-01-02T00:00:00Z'::timestamptz,
                badhost_deadline(badhosts, badhost_generations, 'worker', 0)
                    = '2030-01-01T00:15:00Z'::timestamptz,
                badhost_deadline(badhosts, badhost_generations, 'earlier-worker', 0)
                    < '2030-01-01T00:00:00Z'::timestamptz,
                badhost_deadline(badhosts, badhost_generations, 'worker', 1) IS NULL
         FROM build_jobs WHERE package_name = 'retryable'",
    )
    .fetch_one(db.pool())
    .await
    .expect("check effective deadlines across the migration");
    assert_eq!(deadlines, (true, true, true, true));
    let validated: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(db.pool())
        .await
        .expect("read dispatch fencing constraints after validation");
    assert_eq!(validated, [true, true]);
    let index_valid: bool = sqlx::query_scalar(
        "SELECT indisvalid FROM pg_index WHERE indexrelid = 'build_jobs_exhausted_idx'::regclass",
    )
    .fetch_one(db.pool())
    .await
    .expect("read exhausted jobs index status");
    assert!(index_valid, "exhausted jobs index must be usable");
    fixture.close().await;
}

#[tokio::test]
async fn followup_migration_does_not_guess_bindings_for_existing_signing_jobs() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(20261223001200, pool)
        .await
        .expect("apply pre-pesign migrations");
    let job: i64 = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Legacy', s.id, r.id FROM shards s, shards r
             WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id, repo_shard_id
         ), repo AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         ), job AS (
             INSERT INTO build_jobs (
                 repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel,
                 bcnt, buildinfo, epoch, sign, state, attempt, result, manifest, manifest_digest,
                 committed_lease_id, committed_at, finished_at
             )
             SELECT repo.id, 'x86_64', 'kernel', project.repo_shard_id, 'legacy',
                    repeat('0', 32), '1-1', 1, '<buildinfo/>', 1, true, 'signing',
                    1, 'succeeded', '[]', sha256('[]'::bytea), nextval('build_job_lease_seq'), now(), now()
             FROM repo CROSS JOIN project
             RETURNING id, attempt, repo_shard_id
         )
         INSERT INTO sign_tasks (job_id, job_attempt, repo_shard_id)
         SELECT id, attempt, repo_shard_id FROM job RETURNING job_id",
    )
    .fetch_one(pool)
    .await
    .expect("seed a legacy signing job");
    let report = migrate::run(fixture.db())
        .await
        .expect("apply pesign schema");
    assert!(report.newly_applied.contains(&20261224000100));
    let state: (String, String, bool, bool) = sqlx::query_as(
        "SELECT j.state, t.state,
                EXISTS (SELECT FROM build_pesign_bindings WHERE job_id = j.id),
                EXISTS (SELECT FROM build_followups WHERE job_id = j.id)
         FROM build_jobs j JOIN sign_tasks t ON t.job_id = j.id WHERE j.id = $1",
    )
    .bind(job)
    .fetch_one(pool)
    .await
    .expect("read migrated signing job");
    assert_eq!(state, ("signing".into(), "pending".into(), false, false));
    fixture.close().await;
}

#[tokio::test]
async fn binary_origins_migrate_existing_jobs_and_allow_uploads() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_UPLOAD_ORIGIN: i64 = 20261212160000;
    const EXPAND_UPLOAD_ORIGIN: i64 = 20261212170000;
    const VALIDATE_UPLOAD_ORIGIN: i64 = 20261212170100;
    const ORIGIN_CHECK: &str = "SELECT convalidated FROM pg_constraint
                               WHERE conrelid = 'binaries'::regclass
                                 AND conname = 'binaries_origin_check'";

    let fixture = TestDb::empty().await;
    let db = fixture.db();
    MIGRATOR
        .run_to(BEFORE_UPLOAD_ORIGIN, db.pool())
        .await
        .expect("apply migrations before upload origins");
    let legacy_id: i64 = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         ), repo AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         )
         INSERT INTO binaries (
             repository_id, arch, package_name, filename, kind, sha256, size, mtime, job_id, job_attempt
         )
         SELECT id, 'x86_64', 'legacy', 'result.log', 'other', repeat('a', 64), 1, now(), 11, 2
         FROM repo
         RETURNING id",
    )
    .fetch_one(db.pool())
    .await
    .expect("seed a binary from a historical job");

    MIGRATOR
        .run_to(EXPAND_UPLOAD_ORIGIN, db.pool())
        .await
        .expect("expand binary origins without validating existing rows");
    let validated: bool = sqlx::query_scalar(ORIGIN_CHECK)
        .fetch_one(db.pool())
        .await
        .expect("read binary origin constraint after expansion");
    assert!(
        !validated,
        "the expand migration must not validate the constraint"
    );

    let report = migrate::run(db)
        .await
        .expect("apply binary origin validation");
    assert!(report.newly_applied.contains(&VALIDATE_UPLOAD_ORIGIN));
    let validated: bool = sqlx::query_scalar(ORIGIN_CHECK)
        .fetch_one(db.pool())
        .await
        .expect("read binary origin constraint after validation");
    assert!(
        validated,
        "the validation migration must validate the constraint"
    );

    let legacy: (String, Option<i64>, Option<i32>) =
        sqlx::query_as("SELECT package_name, job_id, job_attempt FROM binaries WHERE id = $1")
            .bind(legacy_id)
            .fetch_one(db.pool())
            .await
            .expect("read the preserved job origin");
    assert_eq!(legacy, (String::from("legacy"), Some(11), Some(2)));

    let uploaded: (Option<i64>, Option<i32>) = sqlx::query_as(
        "INSERT INTO binaries (
             repository_id, arch, package_name, filename, kind, sha256, size, mtime, job_id, job_attempt
         )
         SELECT repository_id, arch, '_volatile', 'upload.log', kind, sha256, size, mtime, NULL, NULL
         FROM binaries WHERE id = $1
         RETURNING job_id, job_attempt",
    )
    .bind(legacy_id)
    .fetch_one(db.pool())
    .await
    .expect("insert an upload without any job origin after validation");
    assert_eq!(uploaded, (None, None));
    fixture.close().await;
}

#[tokio::test]
async fn sign_task_deferrals_preserve_existing_tasks() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_DEFERRALS: i64 = 20261213120000;
    const EXPAND_DEFERRALS: i64 = 20261213130000;
    const VALIDATE_DEFERRALS: i64 = 20261213130100;
    const ATTEMPT_CHECK: &str = "SELECT convalidated FROM pg_constraint
                                WHERE conrelid = 'sign_tasks'::regclass
                                  AND conname = 'sign_tasks_attempt_check'";
    const MIGRATED_TASKS: &str =
        "SELECT (to_jsonb(t) - 'deferrals')::text, deferrals FROM sign_tasks t ORDER BY id";

    let fixture = TestDb::empty().await;
    let db = fixture.db();
    MIGRATOR
        .run_to(BEFORE_DEFERRALS, db.pool())
        .await
        .expect("apply migrations before signing deferrals");
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id, repo_shard_id
         ), repo AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         ), jobs AS (
             INSERT INTO build_jobs (
                 repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel,
                 bcnt, buildinfo, epoch, sign, state, attempt, result, manifest, manifest_digest,
                 committed_lease_id, committed_at, finished_at
             )
             SELECT repo.id, 'x86_64', task.state, project.repo_shard_id, task.state,
                    repeat('0', 32), '1-1', 1, '<buildinfo/>', 1, true,
                    CASE WHEN task.state = 'failed' THEN 'finished' ELSE 'signing' END, 3,
                    CASE WHEN task.state = 'failed' THEN 'failed' ELSE 'succeeded' END,
                    '[]', sha256('[]'::bytea), nextval('build_job_lease_seq'), now(), now()
             FROM repo CROSS JOIN project CROSS JOIN (VALUES ('pending'), ('running'), ('failed')) task(state)
             RETURNING id, attempt, repo_shard_id, job_name
         )
         INSERT INTO sign_tasks (
             job_id, job_attempt, repo_shard_id, state, attempt, max_attempts,
             lease_owner, lease_expires_at, last_error, finished_at
         )
         SELECT id, attempt, repo_shard_id, job_name, CASE WHEN job_name = 'pending' THEN 2 ELSE 3 END, 3,
                CASE WHEN job_name = 'running' THEN 'signer' END,
                CASE WHEN job_name = 'running' THEN now() + interval '1 minute' END,
                CASE WHEN job_name = 'failed' THEN 'lease expired' END,
                CASE WHEN job_name = 'failed' THEN now() END
         FROM jobs",
    )
    .execute(db.pool())
    .await
    .expect("seed pending, running, and failed signing tasks");
    let legacy: Vec<String> =
        sqlx::query_scalar("SELECT to_jsonb(t)::text FROM sign_tasks t ORDER BY id")
            .fetch_all(db.pool())
            .await
            .expect("read signing tasks before expansion");
    let expected: Vec<_> = legacy.into_iter().map(|task| (task, 0)).collect();

    MIGRATOR
        .run_to(EXPAND_DEFERRALS, db.pool())
        .await
        .expect("add deferrals without validating existing rows");
    let validated: bool = sqlx::query_scalar(ATTEMPT_CHECK)
        .fetch_one(db.pool())
        .await
        .expect("read signing attempt constraint after expansion");
    assert!(
        !validated,
        "expansion must leave the attempt check unvalidated"
    );
    let expanded: Vec<(String, i32)> = sqlx::query_as(MIGRATED_TASKS)
        .fetch_all(db.pool())
        .await
        .expect("read signing tasks after expansion");
    assert_eq!(expanded, expected, "expansion must only add zero deferrals");

    MIGRATOR
        .run_to(VALIDATE_DEFERRALS, db.pool())
        .await
        .expect("apply signing deferral validation");
    let validated: bool = sqlx::query_scalar(ATTEMPT_CHECK)
        .fetch_one(db.pool())
        .await
        .expect("read signing attempt constraint after validation");
    assert!(validated, "validation must validate the attempt check");
    let migrated: Vec<(String, i32)> = sqlx::query_as(MIGRATED_TASKS)
        .fetch_all(db.pool())
        .await
        .expect("read signing tasks after validation");
    assert_eq!(migrated, expected, "validation must preserve signing tasks");

    let update_budget = "UPDATE sign_tasks SET attempt = $2, deferrals = $3 WHERE state = $1";
    for (reason, state, attempt, deferrals) in [
        ("deferrals exceed the fencing token", "pending", 2, 3),
        ("pending task has no retry left", "pending", 4, 1),
        ("running task has no charged attempt", "running", 3, 3),
        ("failed task exceeds its retry budget", "failed", 5, 1),
        ("deferrals are negative", "pending", 1, -1),
    ] {
        let error = sqlx::query(update_budget)
            .bind(state)
            .bind(attempt)
            .bind(deferrals)
            .execute(db.pool())
            .await
            .expect_err(reason);
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some("sign_tasks_attempt_check"),
            "{reason}: {error}",
        );
    }

    let updated = sqlx::query(update_budget)
        .bind("pending")
        .bind(4)
        .bind(2)
        .execute(db.pool())
        .await
        .expect("allow a fencing token above the cap when retry budget remains");
    assert_eq!(updated.rows_affected(), 1, "update the legacy pending task");
    fixture.close().await;
}

#[tokio::test]
async fn served_empty_migrations_preserve_legacy_publications() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_SERVED_EMPTY: i64 = 20261213130100;
    const EXPAND_SERVED_EMPTY: i64 = 20261213140000;
    const VALIDATE_SERVED_EMPTY: i64 = 20261213140100;
    const SERVED_EMPTY_CHECK: &str = "SELECT convalidated FROM pg_constraint
                                     WHERE conrelid = 'published_repos'::regclass
                                       AND conname = 'published_repos_served_empty_check'";

    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(BEFORE_SERVED_EMPTY, pool)
        .await
        .expect("apply migrations before served_empty");
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         ), repos AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, repo.name FROM project CROSS JOIN (VALUES ('standard'), ('updates')) repo(name)
             RETURNING id, name
         )
         INSERT INTO published_repos (repository_id, current_snapshot, generation, state, published_at)
         SELECT id, CASE name WHEN 'standard' THEN 'snapshot-1' END, 1,
                CASE name WHEN 'standard' THEN 'published' ELSE 'publishing' END,
                CASE name WHEN 'standard' THEN now() END
         FROM repos",
    )
    .execute(pool)
    .await
    .expect("seed publication rows with and without a current snapshot");

    MIGRATOR
        .run_to(EXPAND_SERVED_EMPTY, pool)
        .await
        .expect("add served_empty without validating existing rows");
    let validated: bool = sqlx::query_scalar(SERVED_EMPTY_CHECK)
        .fetch_one(pool)
        .await
        .expect("read served-empty constraint after expansion");
    assert!(!validated, "expansion must leave the check unvalidated");

    let error = sqlx::query(
        "UPDATE published_repos SET served_empty = true WHERE current_snapshot IS NULL",
    )
    .execute(pool)
    .await
    .expect_err("cannot mark a missing snapshot as served empty");
    assert_eq!(
        error.as_database_error().and_then(|e| e.constraint()),
        Some("published_repos_served_empty_check")
    );

    MIGRATOR
        .run_to(VALIDATE_SERVED_EMPTY, pool)
        .await
        .expect("validate the served-empty constraint");
    let validated: bool = sqlx::query_scalar(SERVED_EMPTY_CHECK)
        .fetch_one(pool)
        .await
        .expect("read served-empty constraint after validation");
    assert!(validated, "the separate migration must validate the check");
    let publications: Vec<(Option<String>, bool)> = sqlx::query_as(
        "SELECT current_snapshot, served_empty FROM published_repos ORDER BY current_snapshot NULLS LAST",
    )
    .fetch_all(pool)
    .await
    .expect("read migrated publication rows");
    assert_eq!(
        publications,
        [(Some("snapshot-1".to_owned()), false), (None, false)]
    );
    fixture.close().await;
}

#[tokio::test]
async fn publication_artifacts_migrate_legacy_signing_and_publication_rows() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_ARTIFACTS: i64 = 20261213140100;
    const EXPAND_ARTIFACTS: i64 = 20261214120000;
    const VALIDATE_ARTIFACTS: i64 = 20261214120100;
    const CHECKS: &str = "SELECT convalidated FROM pg_constraint
                         WHERE (conrelid = 'sign_tasks'::regclass
                                AND conname = 'sign_tasks_signed_outputs_check')
                            OR (conrelid = 'published_repos'::regclass
                                AND conname = 'published_repos_policy_digest_check')";
    const LEGACY_ROWS: &str = "SELECT
        (SELECT jsonb_agg(to_jsonb(t) - 'signed_outputs' ORDER BY id)::text FROM sign_tasks t),
        (SELECT jsonb_agg(to_jsonb(p) - 'policy_digest' ORDER BY repository_id)::text
         FROM published_repos p)";
    const SET_OUTPUTS: &str =
        "UPDATE sign_tasks SET signed_outputs = $2::text::jsonb WHERE state = $1
         RETURNING signed_outputs::text";
    const SET_DIGEST: &str =
        "UPDATE published_repos SET policy_digest = $2 WHERE state = $1 RETURNING policy_digest";

    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(BEFORE_ARTIFACTS, pool)
        .await
        .expect("apply migrations before publication artifacts");
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id, repo_shard_id
         ), repos AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, repo.name FROM project CROSS JOIN (VALUES ('standard'), ('updates')) repo(name)
             RETURNING id, name
         ), jobs AS (
             INSERT INTO build_jobs (
                 repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel,
                 bcnt, buildinfo, epoch, sign, state, attempt, result, manifest, manifest_digest,
                 committed_lease_id, committed_at, finished_at
             )
             SELECT repos.id, 'x86_64', task.state, project.repo_shard_id, task.state,
                    repeat('0', 32), '1-1', 1, '<buildinfo/>', 1, true,
                    CASE WHEN task.state = 'pending' THEN 'signing' ELSE 'finished' END,
                    3, 'succeeded', '[]', sha256('[]'::bytea), nextval('build_job_lease_seq'), now(), now()
             FROM repos CROSS JOIN project CROSS JOIN (VALUES ('pending'), ('succeeded')) task(state)
             WHERE repos.name = 'standard'
             RETURNING id, attempt, repo_shard_id, job_name
         ), tasks AS (
             INSERT INTO sign_tasks (
                 job_id, job_attempt, repo_shard_id, state, attempt, key_fingerprint, finished_at
             )
             SELECT id, attempt, repo_shard_id, job_name,
                    CASE WHEN job_name = 'succeeded' THEN 1 ELSE 0 END,
                    CASE WHEN job_name = 'succeeded' THEN repeat('a', 40) END,
                    CASE WHEN job_name = 'succeeded' THEN now() END
             FROM jobs
         )
         INSERT INTO published_repos (
             repository_id, current_snapshot, generation, state, published_at, inputs, served_empty
         )
         SELECT id, CASE name WHEN 'standard' THEN 'snapshot-1' END, 1,
                CASE name WHEN 'standard' THEN 'published' ELSE 'publishing' END,
                CASE name WHEN 'standard' THEN now() END,
                CASE name WHEN 'standard' THEN '{\"x86_64\":7}'::jsonb ELSE '{}'::jsonb END,
                name = 'standard'
         FROM repos",
    )
    .execute(pool)
    .await
    .expect("seed legacy signing tasks and publications");
    let legacy: (String, String) = sqlx::query_as(LEGACY_ROWS)
        .fetch_one(pool)
        .await
        .expect("read legacy rows before expansion");

    MIGRATOR
        .run_to(EXPAND_ARTIFACTS, pool)
        .await
        .expect("add artifact columns without validating existing rows");
    let unvalidated: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read artifact constraints after expansion");
    assert_eq!(unvalidated, [false, false]);

    for (state, outputs) in [
        ("pending", "{}"),
        ("succeeded", "[]"),
        ("succeeded", "null"),
    ] {
        let error = sqlx::query(SET_OUTPUTS)
            .bind(state)
            .bind(outputs)
            .execute(pool)
            .await
            .expect_err("reject outputs unless the task succeeded and the value is an object");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some("sign_tasks_signed_outputs_check"),
            "task state {state}, outputs {outputs}: {error}",
        );
    }
    let digest = "ab".repeat(32);
    for (state, invalid_digest) in [
        ("publishing", digest.as_str()),
        ("published", &"A".repeat(64)),
        ("published", &"g".repeat(64)),
        ("published", &digest[..63]),
        ("published", &format!("{digest}0")),
    ] {
        let error = sqlx::query(SET_DIGEST)
            .bind(state)
            .bind(invalid_digest)
            .execute(pool)
            .await
            .expect_err("reject a malformed digest or a digest without a snapshot");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some("published_repos_policy_digest_check"),
            "publication state {state}, digest {invalid_digest}: {error}",
        );
    }

    MIGRATOR
        .run_to(VALIDATE_ARTIFACTS, pool)
        .await
        .expect("validate both artifact constraints");
    let validated: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read artifact constraints after validation");
    assert_eq!(validated, [true, true]);
    let migrated: (String, String) = sqlx::query_as(LEGACY_ROWS)
        .fetch_one(pool)
        .await
        .expect("read legacy rows after validation");
    assert_eq!(migrated, legacy, "the upgrade must preserve legacy data");
    let populated: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(signed_outputs) FROM sign_tasks),
                (SELECT count(policy_digest) FROM published_repos)",
    )
    .fetch_one(pool)
    .await
    .expect("read upgraded artifact columns");
    assert_eq!(populated, (0, 0), "legacy rows must not acquire artifacts");

    let outputs: String = sqlx::query_scalar(SET_OUTPUTS)
        .bind("succeeded")
        .bind("{}")
        .fetch_one(pool)
        .await
        .expect("store an object on a succeeded task");
    assert_eq!(outputs, "{}");
    let stored_digest: String = sqlx::query_scalar(SET_DIGEST)
        .bind("published")
        .bind(&digest)
        .fetch_one(pool)
        .await
        .expect("store a policy digest on a served-empty snapshot");
    assert_eq!(stored_digest, digest);

    sqlx::query(
        "UPDATE sign_tasks SET state = 'running', attempt = 1, lease_owner = 'legacy',
             lease_expires_at = now() + interval '1 minute' WHERE state = 'pending'",
    )
    .execute(pool)
    .await
    .expect("claim the legacy signing task");
    let legacy_write: (Option<String>, Option<String>) = sqlx::query_as(
        "WITH completed AS (
             UPDATE sign_tasks SET state = 'succeeded', lease_owner = NULL, lease_expires_at = NULL,
                 key_fingerprint = repeat('b', 40), finished_at = now()
             WHERE state = 'running'
             RETURNING job_id, signed_outputs
         ), finished AS (
             UPDATE build_jobs j SET state = 'finished' FROM completed c WHERE j.id = c.job_id
             RETURNING c.signed_outputs
         ), switched AS (
             UPDATE published_repos SET state = 'published', current_snapshot = 'snapshot-2',
                 generation = generation + 1, published_at = now()
             WHERE state = 'publishing'
             RETURNING policy_digest
         )
         SELECT signed_outputs::text, policy_digest FROM finished CROSS JOIN switched",
    )
    .fetch_one(pool)
    .await
    .expect("complete signing and switch a snapshot without writing either new column");
    assert_eq!(legacy_write, (None, None));
    fixture.close().await;
}

#[tokio::test]
async fn service_upgrade_preserves_legacy_revisions_and_rejects_foreign_packages() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(20261214120100, pool)
        .await
        .expect("previous source schema");
    let (original, other, revision): (i64, i64, i64) = sqlx::query_as(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src','source','https://src.test','https://src.test'),
                    ('repo','results','https://repo.test','https://repo.test') RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name,src_shard_id,repo_shard_id)
             SELECT 'Test',s.id,r.id FROM shards s,shards r WHERE s.kind='src' AND r.kind='repo'
             RETURNING id
         ), pkgs AS (
             INSERT INTO packages (project_id,name)
             SELECT id,unnest(ARRAY['original','other']) FROM project RETURNING id,name
         ), trees AS (
             INSERT INTO source_trees (package_id,srcmd5)
             SELECT id,repeat('a',32) FROM pkgs WHERE name='original' RETURNING *
         ), rev AS (
             INSERT INTO source_revisions (package_id,rev,srcmd5,user_login)
             SELECT package_id,1,srcmd5,'alice' FROM trees RETURNING id,package_id
         ) SELECT rev.package_id,pkgs.id,rev.id FROM rev,pkgs WHERE pkgs.name='other'",
    )
    .fetch_one(pool)
    .await
    .expect("legacy commit");
    migrate::run(fixture.db())
        .await
        .expect("upgrade preserved sources");
    let row: (i64, String, Option<i64>) = sqlx::query_as(
        "SELECT r.package_id,r.srcmd5,s.id FROM source_revisions r
         LEFT JOIN source_service_runs s ON s.revision_id=r.id WHERE r.id=$1",
    )
    .bind(revision)
    .fetch_one(pool)
    .await
    .expect("read old revision");
    assert_eq!(row, (original, "a".repeat(32), None));
    let err = sqlx::query(
        "INSERT INTO source_service_runs
            (package_id,revision_id,mark,plan,project_versions,plan_digest,actor,error,finished_at)
         VALUES ($1,$2,repeat('b',32),'[]','[]',repeat('c',64),'alice','policy',now())",
    )
    .bind(other)
    .bind(revision)
    .execute(pool)
    .await
    .expect_err("cross-package revision");
    assert!(
        err.as_database_error()
            .is_some_and(|e| e.is_foreign_key_violation())
    );
    fixture.close().await;
}

#[tokio::test]
async fn scm_failure_codes_upgrade_preserves_failed_sources_and_enforces_constraints() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_FAILURE_CODES: i64 = 20261223000300;
    const EXPAND_FAILURE_CODES: i64 = 20261223000600;
    const VALIDATE_FAILURE_CODES: i64 = 20261223000601;
    const CHECKS: &str = "SELECT convalidated FROM pg_constraint
                         WHERE conrelid = 'scm_sources'::regclass
                           AND conname IN ('scm_sources_shape_check', 'scm_sources_error_code_check')";
    const SHAPE: &str = "scm_sources_shape_check";
    const ERROR_CODE: &str = "scm_sources_error_code_check";

    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(BEFORE_FAILURE_CODES, pool)
        .await
        .expect("apply migrations before SCM failure code expansion");
    let source_id: i64 = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         )
         INSERT INTO scm_sources (
             project_id, url, repository_url, fixed_ref, state, failures, attempt,
             run_at, checked_at, last_error_code, last_error_detail
         )
         SELECT id, 'https://git.test/layer', 'https://git.test/layer', false, 'failed',
                2, 3, NULL, now(), 'fetch_failed', 'legacy fetch failure'
         FROM project RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed an SCM source with a legacy failure");

    MIGRATOR
        .run_to(EXPAND_FAILURE_CODES, pool)
        .await
        .expect("expand SCM failure codes without validation");
    let expanded: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read SCM constraint validation after expansion");
    assert_eq!(expanded, [false, false]);

    for (statement, constraint) in [
        (
            "UPDATE scm_sources SET state = 'unknown' WHERE id = $1",
            "scm_sources_state_check",
        ),
        (
            "UPDATE scm_sources SET state = 'pending' WHERE id = $1",
            SHAPE,
        ),
        ("UPDATE scm_sources SET run_at = now() WHERE id = $1", SHAPE),
        (
            "UPDATE scm_sources SET lease_owner = 'worker' WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET lease_expires_at = now() WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET state = 'running', lease_expires_at = now() WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET state = 'running', lease_owner = 'worker' WHERE id = $1",
            SHAPE,
        ),
        ("UPDATE scm_sources SET rerun = true WHERE id = $1", SHAPE),
        (
            "UPDATE scm_sources SET fixed_ref = true WHERE id = $1",
            SHAPE,
        ),
        ("UPDATE scm_sources SET failures = -1 WHERE id = $1", SHAPE),
        ("UPDATE scm_sources SET attempt = -1 WHERE id = $1", SHAPE),
        (
            "UPDATE scm_sources SET state = 'running', lease_owner = 'worker',
             lease_expires_at = now(), attempt = 0 WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET checked_at = NULL WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET current_commit = repeat('a', 40) WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET synced_at = now() WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET last_error_code = NULL, last_error_detail = NULL WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET state = 'idle', last_error_code = NULL WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET last_error_detail = NULL WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET last_error_detail = repeat('a', 257) WHERE id = $1",
            SHAPE,
        ),
        (
            "UPDATE scm_sources SET last_error_code = 'unknown' WHERE id = $1",
            ERROR_CODE,
        ),
    ] {
        let error = sqlx::query(statement)
            .bind(source_id)
            .execute(pool)
            .await
            .expect_err("unvalidated constraints must still reject invalid updates");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(constraint),
            "{statement}: {error}"
        );
    }

    MIGRATOR
        .run_to(VALIDATE_FAILURE_CODES, pool)
        .await
        .expect("validate the SCM shape and error code constraints");
    let validated: Vec<bool> = sqlx::query_scalar(CHECKS)
        .fetch_all(pool)
        .await
        .expect("read SCM constraint validation after validation migration");
    assert_eq!(validated, [true, true]);

    let (state, failures, attempt, code, detail): (String, i64, i32, String, String) =
        sqlx::query_as(
            "SELECT state, failures, attempt, last_error_code, last_error_detail
             FROM scm_sources WHERE id = $1",
        )
        .bind(source_id)
        .fetch_one(pool)
        .await
        .expect("read the legacy failed source after upgrading");
    assert_eq!(
        (
            state.as_str(),
            failures,
            attempt,
            code.as_str(),
            detail.as_str()
        ),
        ("failed", 2, 3, "fetch_failed", "legacy fetch failure")
    );

    for code in [
        "submodule_unsupported",
        "lfs_unsupported",
        "unsafe_path",
        "limit_exceeded",
        "missing_layout",
        "project_locked",
    ] {
        sqlx::query("UPDATE scm_sources SET last_error_code = $1 WHERE id = $2")
            .bind(code)
            .bind(source_id)
            .execute(pool)
            .await
            .unwrap_or_else(|error| panic!("new SCM failure code {code} was rejected: {error}"));
    }
    fixture.close().await;
}

#[tokio::test]
async fn scm_fetch_failure_codes_upgrade_expands_only_the_error_code_constraint() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE: i64 = 20261223000601;
    const EXPAND: i64 = 20261223000900;
    const VALIDATE: i64 = 20261223000901;
    const NEW_CODES: [&str; 3] = ["ssh_unsupported", "access_denied", "ref_not_found"];
    const SET_CODE: &str = "UPDATE scm_sources SET last_error_code = $1 WHERE id = $2";
    const READ_FAILURE: &str =
        "SELECT state, failures, attempt, checked_at, last_error_code, last_error_detail
         FROM scm_sources WHERE id = $1";
    const ERROR_CODE_CHECK: &str = "scm_sources_error_code_check";
    type StoredFailure = (String, i64, i32, ::time::OffsetDateTime, String, String);

    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(BEFORE, pool)
        .await
        .expect("migrate to the existing SCM failure code constraint");
    let source_id: i64 = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         )
         INSERT INTO scm_sources (
             project_id, url, repository_url, fixed_ref, state, failures, attempt,
             run_at, checked_at, last_error_code, last_error_detail
         )
         SELECT id, 'https://git.test/layer', 'https://git.test/layer', false, 'failed',
                2, 3, NULL, now(), 'fetch_failed', 'legacy fetch failure'
         FROM project RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed an SCM source with a legacy failure");

    let legacy: StoredFailure = sqlx::query_as(READ_FAILURE)
        .bind(source_id)
        .fetch_one(pool)
        .await
        .expect("read the legacy failure before upgrading");
    for code in NEW_CODES {
        let error = sqlx::query(SET_CODE)
            .bind(code)
            .bind(source_id)
            .execute(pool)
            .await
            .expect_err("the old allowlist must reject new failure codes");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(ERROR_CODE_CHECK),
            "{code}: {error}"
        );
    }

    for (version, validated) in [(EXPAND, false), (VALIDATE, true)] {
        MIGRATOR
            .run_to(version, pool)
            .await
            .unwrap_or_else(|error| panic!("apply SCM migration {version}: {error}"));
        let (code_validated, shape_validated): (bool, bool) = sqlx::query_as(
            "SELECT code.convalidated, shape.convalidated
             FROM pg_constraint code JOIN pg_constraint shape USING (conrelid)
             WHERE code.conrelid = 'scm_sources'::regclass
               AND code.conname = $1 AND shape.conname = 'scm_sources_shape_check'",
        )
        .bind(ERROR_CODE_CHECK)
        .fetch_one(pool)
        .await
        .expect("read SCM constraint validation status");
        assert_eq!((code_validated, shape_validated), (validated, true));

        let error = sqlx::query(SET_CODE)
            .bind("unknown")
            .bind(source_id)
            .execute(pool)
            .await
            .expect_err("the expanded allowlist must still reject unknown codes");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(ERROR_CODE_CHECK),
            "migration {version}: {error}"
        );

        if version == EXPAND {
            // Exercise writes before validation without replacing the legacy fixture.
            let mut tx = pool.begin().await.expect("begin failure code writes");
            for code in [
                "fetch_rejected",
                "fetch_failed",
                "storage",
                "invalid_result",
                "lock",
                "lease_expired",
                "submodule_unsupported",
                "lfs_unsupported",
                "unsafe_path",
                "limit_exceeded",
                "missing_layout",
                "project_locked",
            ]
            .into_iter()
            .chain(NEW_CODES)
            {
                sqlx::query(SET_CODE)
                    .bind(code)
                    .bind(source_id)
                    .execute(&mut *tx)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("SCM failure code {code} was rejected: {error}")
                    });
            }
            tx.rollback().await.expect("restore the legacy failure");
        }
    }

    let upgraded: StoredFailure = sqlx::query_as(READ_FAILURE)
        .bind(source_id)
        .fetch_one(pool)
        .await
        .expect("read the legacy failure after upgrading");
    assert_eq!(legacy, upgraded);
    fixture.close().await;
}

#[tokio::test]
async fn scm_source_updates_backfill_stale_without_changing_existing_rows() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE: i64 = 20261223001000;
    const EXPAND: i64 = 20261223001100;
    const VALIDATE: i64 = 20261223001101;
    const READ_ROWS: &str = "SELECT to_jsonb(s) - 'stale' FROM scm_sources s ORDER BY id";

    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR.run_to(BEFORE, pool).await.expect("old SCM schema");
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), owners AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT n.name, s.id, r.id FROM shards s, shards r,
                 (VALUES ('HasCommit'), ('NoCommit')) AS n(name)
             WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id, name
         )
         INSERT INTO scm_sources (project_id, url, repository_url, fixed_ref, current_commit, synced_at)
         SELECT id, 'https://git.test/sources', 'https://git.test/sources', false,
                CASE WHEN name = 'HasCommit' THEN repeat('a', 40) END,
                CASE WHEN name = 'HasCommit' THEN now() END
         FROM owners",
    )
    .execute(pool)
    .await
    .expect("seed registrations with and without a current commit");
    let before: Vec<serde_json::Value> = sqlx::query_scalar(READ_ROWS)
        .fetch_all(pool)
        .await
        .expect("snapshot old registrations");

    for (version, validated) in [(EXPAND, false), (VALIDATE, true)] {
        MIGRATOR
            .run_to(version, pool)
            .await
            .expect("upgrade the SCM schema");
        let actual: Vec<(String, bool)> = sqlx::query_as(
            "SELECT p.name, s.stale FROM scm_sources s JOIN projects p ON p.id = s.project_id
             ORDER BY p.name",
        )
        .fetch_all(pool)
        .await
        .expect("read backfilled stale flags");
        assert_eq!(
            actual,
            vec![("HasCommit".into(), false), ("NoCommit".into(), true)]
        );
        let unchanged: Vec<serde_json::Value> = sqlx::query_scalar(READ_ROWS)
            .fetch_all(pool)
            .await
            .expect("read all other registration fields");
        assert_eq!(unchanged, before);

        let constraints: Vec<bool> = sqlx::query_scalar(
            "SELECT convalidated FROM pg_constraint WHERE
              (conrelid = 'scm_sources'::regclass AND conname = 'scm_sources_error_code_check')
              OR (conrelid = 'scm_sync_issues'::regclass AND contype = 'c')",
        )
        .fetch_all(pool)
        .await
        .expect("read SCM check validation status");
        assert_eq!(constraints, vec![validated; 4]);
    }
    fixture.close().await;
}

#[tokio::test]
async fn trigger_token_migration_preserves_scope_revocation_and_audit() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_TRIGGER_TOKENS: i64 = 20261214120100;
    const TRIGGER_TOKENS: i64 = 20261215120000;
    const SCMSYNC_TOKENS: i64 = 20261223000800;
    const SCMSYNC_TOKENS_VALIDATE: i64 = 20261223000801;

    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(BEFORE_TRIGGER_TOKENS, pool)
        .await
        .expect("apply migrations before trigger tokens");
    let (owner_id, package_id): (i64, i64) = sqlx::query_as(
        "WITH owner_row AS (
             INSERT INTO users (login) VALUES ('owner') RETURNING id
         ), shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         ), package_row AS (
             INSERT INTO packages (project_id, name)
             SELECT id, 'legacy' FROM project RETURNING id
         )
         SELECT owner_row.id, package_row.id FROM owner_row CROSS JOIN package_row",
    )
    .fetch_one(pool)
    .await
    .expect("seed an owner and package before adding trigger tokens");
    MIGRATOR
        .run_to(TRIGGER_TOKENS, pool)
        .await
        .expect("apply trigger token migration to the populated schema");

    let (token_id, global_id): (i64, i64) = sqlx::query_as(
        "WITH tokens AS (
             INSERT INTO trigger_tokens (owner_id, package_id, operation, description,
                                         digest, ciphertext, nonce, key_id)
             VALUES ($1, $2, 'rebuild', 'bound', sha256('bound'::bytea), 'sealed'::bytea,
                     decode(repeat('00', 12), 'hex'), 'key-1'),
                    ($1, NULL, 'runservice', 'global', sha256('global'::bytea), 'sealed'::bytea,
                     decode(repeat('00', 12), 'hex'), 'key-1')
             RETURNING id, description
         )
         SELECT b.id, g.id FROM tokens b, tokens g WHERE b.description = 'bound' AND g.description = 'global'",
    )
    .bind(owner_id)
    .bind(package_id)
    .fetch_one(pool)
    .await
    .expect("create bound and global tokens after the upgrade");

    for (statement, id, constraint) in [
        (
            "UPDATE trigger_tokens SET package_id = NULL WHERE id = $1",
            token_id,
            "trigger_tokens_identity_immutable",
        ),
        (
            "UPDATE trigger_tokens SET package_id = $1 WHERE description = 'global'",
            package_id,
            "trigger_tokens_identity_immutable",
        ),
        (
            "UPDATE trigger_tokens SET operation = 'release' WHERE id = $1",
            global_id,
            "trigger_tokens_identity_immutable",
        ),
        (
            "UPDATE trigger_tokens SET nonce = '\\x0000'::bytea WHERE id = $1",
            token_id,
            "trigger_tokens_state_material_check",
        ),
        (
            "UPDATE trigger_tokens SET state = 'revoked', revoked_at = statement_timestamp() WHERE id = $1",
            token_id,
            "trigger_tokens_state_material_check",
        ),
        (
            "DELETE FROM users WHERE id = $1",
            owner_id,
            "trigger_tokens_owner_id_fkey",
        ),
        (
            "DELETE FROM packages WHERE id = $1",
            package_id,
            "trigger_tokens_package_id_fkey",
        ),
    ] {
        assert_trigger_constraint(pool, statement, id, constraint).await;
    }

    let invocation_id: i64 = sqlx::query_scalar(
        "INSERT INTO trigger_invocations (token_id, package_id, started_at, message_digest)
         VALUES ($1, $2, statement_timestamp(), sha256('message'::bytea)) RETURNING id",
    )
    .bind(token_id)
    .bind(package_id)
    .fetch_one(pool)
    .await
    .expect("record acceptance");
    assert_trigger_constraint(
        pool,
        "UPDATE trigger_invocations SET result = 'succeeded' WHERE id = $1",
        invocation_id,
        "trigger_invocations_result_time_check",
    )
    .await;
    sqlx::query(
        "UPDATE trigger_tokens SET state = 'revoked', revoked_at = statement_timestamp(),
                ciphertext = NULL, nonce = NULL, key_id = NULL WHERE id = $1",
    )
    .bind(token_id)
    .execute(pool)
    .await
    .expect("revoke the token and erase its sealed material");
    assert_trigger_constraint(
        pool,
        "UPDATE trigger_tokens SET state = 'enabled', revoked_at = NULL, ciphertext = 'sealed'::bytea,
                nonce = decode(repeat('00', 12), 'hex'), key_id = 'key-1' WHERE id = $1",
        token_id,
        "trigger_tokens_revocation_immutable",
    )
    .await;
    sqlx::query(
        "UPDATE trigger_invocations SET result = 'succeeded',
                finished_at = greatest(started_at, statement_timestamp()) WHERE id = $1",
    )
    .bind(invocation_id)
    .execute(pool)
    .await
    .expect("settle an already accepted invocation after token revocation");
    assert_trigger_constraint(
        pool,
        "UPDATE trigger_invocations SET result = 'failed' WHERE id = $1",
        invocation_id,
        "trigger_invocations_result_immutable",
    )
    .await;
    let audit: (i64, i64, String) = sqlx::query_as(
        "SELECT token_id, package_id, result FROM trigger_invocations WHERE id = $1",
    )
    .bind(invocation_id)
    .fetch_one(pool)
    .await
    .expect("read preserved audit attribution and terminal result");
    assert_eq!(audit, (token_id, package_id, String::from("succeeded")));

    let legacy_tokens: Vec<String> =
        sqlx::query_scalar("SELECT to_jsonb(t)::text FROM trigger_tokens t ORDER BY id")
            .fetch_all(pool)
            .await
            .expect("snapshot legacy bound revoked and unbound enabled tokens");
    let legacy_invocation: String =
        sqlx::query_scalar("SELECT to_jsonb(i)::text FROM trigger_invocations i WHERE id = $1")
            .bind(invocation_id)
            .fetch_one(pool)
            .await
            .expect("snapshot the legacy signed package invocation");

    for (version, validated) in [(SCMSYNC_TOKENS, false), (SCMSYNC_TOKENS_VALIDATE, true)] {
        MIGRATOR
            .run_to(version, pool)
            .await
            .expect("apply scmsync token migration phase");
        let validations: Vec<bool> = sqlx::query_scalar(
            "SELECT convalidated FROM pg_constraint
             WHERE (conrelid = 'trigger_tokens'::regclass AND
                    conname IN ('trigger_tokens_operation_check', 'trigger_tokens_binding_check'))
                OR (conrelid = 'trigger_invocations'::regclass AND
                    conname = 'trigger_invocations_target_check')",
        )
        .fetch_all(pool)
        .await
        .expect("inspect scmsync check validation status");
        assert_eq!(validations, [validated; 3]);

        for (operation, has_project, has_package, constraint) in [
            ("rebuild", true, false, "trigger_tokens_binding_check"),
            ("scmsync", true, true, "trigger_tokens_binding_check"),
            ("unknown", false, false, "trigger_tokens_operation_check"),
        ] {
            let error = sqlx::query(
                "INSERT INTO trigger_tokens (owner_id, project_id, package_id, operation,
                                             description, digest, ciphertext, nonce, key_id)
                 SELECT $1, CASE WHEN $2 THEN project_id END, CASE WHEN $3 THEN id END, $4, 'invalid',
                        sha256('invalid'::bytea), 'sealed'::bytea, decode(repeat('00',12),'hex'), 'key-1'
                 FROM packages WHERE id = $5",
            )
            .bind(owner_id)
            .bind(has_project)
            .bind(has_package)
            .bind(operation)
            .bind(package_id)
            .execute(pool)
            .await
            .expect_err("reject incompatible token operation or binding");
            assert_eq!(
                error.as_database_error().and_then(|db| db.constraint()),
                Some(constraint)
            );
        }
        for (project, package) in [(false, false), (true, true)] {
            let error = sqlx::query(
                "INSERT INTO trigger_invocations (token_id, project_id, package_id, started_at)
                 SELECT $1, CASE WHEN $2 THEN project_id END, CASE WHEN $3 THEN id END,
                        statement_timestamp() FROM packages WHERE id = $4",
            )
            .bind(global_id)
            .bind(project)
            .bind(package)
            .bind(package_id)
            .execute(pool)
            .await
            .expect_err("reject an invocation without exactly one target");
            assert_eq!(
                error.as_database_error().and_then(|db| db.constraint()),
                Some("trigger_invocations_target_check")
            );
        }
    }

    let preserved_tokens: Vec<String> = sqlx::query_scalar(
        "SELECT (to_jsonb(t) - 'project_id')::text FROM trigger_tokens t
         WHERE project_id IS NULL ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .expect("read legacy tokens after scmsync upgrade");
    assert_eq!(preserved_tokens, legacy_tokens);
    let preserved_invocation: String =
        sqlx::query_scalar("SELECT to_jsonb(i)::text FROM trigger_invocations i WHERE id = $1")
            .bind(invocation_id)
            .fetch_one(pool)
            .await
            .expect("read the legacy invocation after scmsync upgrade");
    assert_eq!(preserved_invocation, legacy_invocation);

    let (project_id, scmsync_id): (i64, i64) = sqlx::query_as(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'ScmsyncTest', src_shard_id, repo_shard_id FROM projects WHERE name = 'Test'
             RETURNING id
         )
         INSERT INTO trigger_tokens (owner_id, project_id, operation, description,
                                     digest, ciphertext, nonce, key_id)
         SELECT $1, id, 'scmsync', 'project scope', sha256('project scope'::bytea),
                'sealed'::bytea, decode(repeat('00',12),'hex'), 'key-1' FROM project
         RETURNING project_id, id",
    )
    .bind(owner_id)
    .fetch_one(pool)
    .await
    .expect("create a project-bound scmsync token");
    for (statement, id, constraint) in [
        (
            "UPDATE trigger_tokens SET project_id = NULL WHERE id = $1",
            scmsync_id,
            "trigger_tokens_identity_immutable",
        ),
        (
            "DELETE FROM projects WHERE id = $1",
            project_id,
            "trigger_tokens_project_id_fkey",
        ),
    ] {
        assert_trigger_constraint(pool, statement, id, constraint).await;
    }
    sqlx::query(
        "INSERT INTO trigger_invocations (token_id, project_id, started_at, message_digest)
         VALUES ($1, $2, statement_timestamp(), sha256('signed project message'::bytea))",
    )
    .bind(scmsync_id)
    .bind(project_id)
    .execute(pool)
    .await
    .expect("record a signed project invocation after validation");

    fixture.close().await;
}

async fn assert_trigger_constraint(
    pool: &PgPool,
    statement: &'static str,
    id: i64,
    constraint: &str,
) {
    let error = sqlx::query(statement)
        .bind(id)
        .execute(pool)
        .await
        .expect_err("reject an invalid trigger write");
    assert_eq!(
        error.as_database_error().and_then(|db| db.constraint()),
        Some(constraint),
        "{statement}: {error}",
    );
}

#[tokio::test]
async fn attribute_migration_preserves_existing_metadata_files() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_ATTRIBUTES: i64 = 20261215120000;
    const LEGACY_META: &str = "SELECT rev.srcmd5, file.md5, file.content
        FROM meta_revisions AS rev JOIN meta_revision_files AS file ON file.meta_revision_id = rev.id
        WHERE file.name = '_meta'";
    const INSERT_FILE: &str =
        "INSERT INTO meta_revision_files (meta_revision_id, name, content, mtime)
        SELECT id, $1, '<attributes/>'::bytea, time FROM meta_revisions";

    let fixture = TestDb::empty().await;
    let db = fixture.db();
    let pool = db.pool();
    MIGRATOR
        .run_to(BEFORE_ATTRIBUTES, pool)
        .await
        .expect("apply migrations before attributes");
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         ), revision AS (
             INSERT INTO meta_revisions (project_id, rev, srcmd5, user_login)
             SELECT id, 1, repeat('a', 32), 'legacy' FROM project
             RETURNING id, time
         )
         INSERT INTO meta_revision_files (meta_revision_id, name, content, mtime)
         SELECT id, '_meta', '<project name=\"Test\"/>'::bytea, time FROM revision",
    )
    .execute(pool)
    .await
    .expect("seed legacy metadata");
    let legacy: (String, String, Vec<u8>) = sqlx::query_as(LEGACY_META)
        .fetch_one(pool)
        .await
        .expect("read legacy metadata and digests");

    migrate::run(db).await.expect("apply attribute migrations");
    let migrated: (String, String, Vec<u8>) = sqlx::query_as(LEGACY_META)
        .fetch_one(pool)
        .await
        .expect("read metadata after the upgrade");
    assert_eq!(migrated, legacy, "preserve metadata bytes and digests");

    sqlx::query(INSERT_FILE)
        .bind("_attribute")
        .execute(pool)
        .await
        .expect("accept an attribute file alongside legacy metadata");
    let error = sqlx::query(INSERT_FILE)
        .bind("_unknown")
        .execute(pool)
        .await
        .expect_err("reject file names outside the metadata allowlist");
    assert_eq!(
        error.as_database_error().and_then(|db| db.constraint()),
        Some("meta_revision_files_name_ck"),
    );
    fixture.close().await;
}

#[tokio::test]
async fn attribute_schema_enforces_scope_and_cascades_catalog_deletions() {
    const COUNTS: &str = "SELECT
        (SELECT count(*) FROM attribute_types),
        (SELECT count(*) FROM attribute_rules),
        (SELECT count(*) FROM attribute_instances),
        (SELECT count(*) FROM attribute_values),
        (SELECT count(*) FROM attribute_issues)";

    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         )
         INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT names.name, s.id, r.id
         FROM shards s CROSS JOIN shards r CROSS JOIN (VALUES ('Test'), ('Other')) AS names(name)
         WHERE s.kind = 'src' AND r.kind = 'repo'",
    )
    .execute(pool)
    .await
    .expect("create two projects to check package ownership");

    sqlx::query(
        "WITH namespace AS (
             INSERT INTO attribute_namespaces (name) VALUES ('OBS') RETURNING id
         ), types AS (
             INSERT INTO attribute_types (namespace_id, name)
             SELECT id, names.name FROM namespace CROSS JOIN (VALUES ('First'), ('Second')) AS names(name)
             RETURNING id
         ), author AS (
             INSERT INTO users (login) VALUES ('tester') RETURNING id
         ), team AS (
             INSERT INTO groups (title) VALUES ('testers') RETURNING id
         )
         INSERT INTO attribute_rules (namespace_id, type_id, position, user_id, group_id, role)
         SELECT namespace.id, NULL, 0, author.id, team.id, NULL FROM namespace, author, team
         UNION ALL
         SELECT NULL, types.id, 0, author.id, team.id, 'maintainer' FROM types, author, team",
    )
    .execute(pool)
    .await
    .expect("create two types and rules with combined subjects");

    sqlx::query(
        r#"WITH package AS (
               INSERT INTO packages (project_id, name)
               SELECT id, 'widget' FROM projects WHERE name = 'Test'
               RETURNING id, project_id
           ), instances AS (
               INSERT INTO attribute_instances (project_id, package_id, "binary", type_id)
               SELECT package.project_id, scopes.package_id, scopes.binary_name, attribute_types.id
               FROM package
               CROSS JOIN LATERAL (VALUES (NULL::bigint, NULL::text), (package.id, NULL),
                                          (package.id, 'widget.rpm')) AS scopes(package_id, binary_name)
               CROSS JOIN attribute_types
               RETURNING id
           ), values_inserted AS (
               INSERT INTO attribute_values (instance_id, position, value)
               SELECT id, positions.position, '' FROM instances CROSS JOIN (VALUES (0), (1)) AS positions(position)
           )
           INSERT INTO attribute_issues (instance_id, position, name, tracker)
           SELECT id, 0, '123', 'tracker' FROM instances"#,
    )
    .execute(pool)
    .await
    .expect("store the same types at project, package, and binary scope with repeated values");

    for (statement, constraint) in [
        (
            "UPDATE attribute_instances SET project_id = (SELECT id FROM projects WHERE name = 'Other')
             WHERE package_id IS NOT NULL",
            "attribute_instances_package_fk",
        ),
        (
            r#"UPDATE attribute_instances SET "binary" = 'widget.rpm' WHERE package_id IS NULL"#,
            "attribute_instances_binary_ck",
        ),
        (
            r#"UPDATE attribute_instances SET "binary" = '' WHERE "binary" IS NOT NULL"#,
            "attribute_instances_binary_ck",
        ),
        (
            "INSERT INTO attribute_instances (project_id, type_id)
             SELECT project_id, type_id FROM attribute_instances WHERE package_id IS NULL",
            "attribute_instances_scope_key",
        ),
        (
            r#"UPDATE attribute_instances SET "binary" = NULL WHERE "binary" IS NOT NULL"#,
            "attribute_instances_scope_key",
        ),
        (
            "UPDATE attribute_rules SET user_id = NULL, group_id = NULL WHERE namespace_id IS NOT NULL",
            "attribute_rules_subject_ck",
        ),
        (
            "UPDATE attribute_rules SET role = 'maintainer' WHERE namespace_id IS NOT NULL",
            "attribute_rules_role_scope_ck",
        ),
        (
            "UPDATE attribute_rules SET user_id = -1",
            "attribute_rules_user_fk",
        ),
        (
            "UPDATE attribute_rules SET group_id = -1",
            "attribute_rules_group_fk",
        ),
    ] {
        let error = sqlx::query(statement)
            .execute(pool)
            .await
            .expect_err("reject an invalid attribute row");
        assert_eq!(
            error.as_database_error().and_then(|db| db.constraint()),
            Some(constraint),
            "{statement}: {error}",
        );
    }

    for (statement, expected) in [
        (
            "DELETE FROM attribute_types WHERE name = 'First'",
            (1, 2, 3, 6, 3),
        ),
        (
            "DELETE FROM attribute_namespaces WHERE name = 'OBS'",
            (0, 0, 0, 0, 0),
        ),
    ] {
        sqlx::query(statement)
            .execute(pool)
            .await
            .expect("delete catalog row with dependent attributes");
        let remaining: (i64, i64, i64, i64, i64) = sqlx::query_as(COUNTS)
            .fetch_one(pool)
            .await
            .expect("count rows surviving the cascade");
        assert_eq!(remaining, expected, "after {statement}");
    }
    fixture.close().await;
}

#[tokio::test]
async fn large_metadata_survives_search_upgrade_and_remains_searchable_after_updates() {
    use obsr_db::search::query::PgSearch;
    use obsr_db::source::projects::ProjectViewer;
    use obsr_model::search::{Comparison, Field, Page, Predicate, Resource};

    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(20261215124401, pool)
        .await
        .expect("pre-search schema");
    // Distinct lexemes alone exceed 1 MiB, even before positions are stored.
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards(kind,name,internal_url,external_url)
             VALUES ('src','s','https://s.test','https://s.test'),
                    ('repo','r','https://r.test','https://r.test') RETURNING id,kind
         ), docs AS (
             SELECT 'firstterm ' || string_agg('word' || lpad(i::text,8,'0'),' ') ||
                    ' legacytail' AS body FROM generate_series(1,100000) i
         ), parent AS (
             INSERT INTO projects(name,src_shard_id,repo_shard_id,description)
             SELECT 'Large',s.id,r.id,body FROM shards s,shards r,docs
             WHERE s.kind='src' AND r.kind='repo' RETURNING id,description
         )
         INSERT INTO packages(project_id,name,description) SELECT id,'large',description FROM parent"
    ).execute(pool).await.expect("store large descriptions before upgrade");
    migrate::run(fixture.db())
        .await
        .expect("build both GIN indexes over existing metadata");

    let mut conn = pool.acquire().await.expect("reader");
    for tail in ["legacytail", "updatedtail"] {
        if tail == "updatedtail" {
            sqlx::raw_sql(
                "UPDATE projects SET description=description || ' ' || repeat('界',12000) || ' updatedtail';
                 UPDATE packages SET description=description || ' updatedtail';"
            ).execute(&mut *conn).await.expect("update indexed text across UTF-8 boundaries");
        }
        for resource in [Resource::Project, Resource::Package] {
            let literal = Predicate::Compare {
                field: Field::Description,
                comparison: Comparison::EndsWith,
                value: tail.to_uppercase(),
            };
            let hits = PgSearch::search(
                &mut conn,
                ProjectViewer::Anonymous,
                resource,
                &literal,
                Page::default(),
            )
            .await
            .expect("XPath uses the complete original text");
            assert_eq!(hits.matches, 1);
            let ranked = PgSearch::full_text(
                &mut conn,
                ProjectViewer::Anonymous,
                resource,
                &format!("firstterm {tail}"),
                Page::default(),
            )
            .await
            .expect("terms across segments");
            assert_eq!(ranked, hits);
        }
    }
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn transfer_preflight_upgrade_preserves_unfrozen_history() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(20261215144500, pool)
        .await
        .expect("migrate through direct build proof");
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO artifact_transfers
             (operation_key, kind, source_package_id, source_revision_id, plan)
         VALUES (sha256('legacy'::bytea), 'release', 1, 1, '{\"legacy\":true}')
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed an in-flight transfer without preflight");
    sqlx::query(
        "INSERT INTO artifact_transfer_targets
             (transfer_id, position, repository_id, arch, producer, expected_generation)
         VALUES ($1, 0, 1, 'x86_64', 'app', 0)",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("seed its destination");

    migrate::run(fixture.db())
        .await
        .expect("apply transfer preflight and evidence migrations");
    let compatible: bool = sqlx::query_scalar(
        "SELECT t.state='preparing' AND t.plan='{\"legacy\":true}'
                AND t.frozen_conditions IS NULL AND d.prepared_tree IS NULL
         FROM artifact_transfers t JOIN artifact_transfer_targets d ON d.transfer_id=t.id
         WHERE t.id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("inspect the legacy operation after upgrade");
    assert!(
        compatible,
        "upgrade must not invent a preflight or prepared source proof"
    );
    fixture.close().await;
}

#[tokio::test]
async fn search_migrations_upgrade_existing_catalog_and_build_usable_indexes() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const BEFORE_SEARCH: i64 = 20261215124401;
    const CATALOG: &str = "SELECT jsonb_build_array(to_jsonb(p), to_jsonb(k))
        FROM projects AS p JOIN packages AS k ON k.project_id = p.id
        ORDER BY p.id, k.id";

    let fixture = TestDb::empty().await;
    let db = fixture.db();
    let pool = db.pool();
    MIGRATOR
        .run_to(BEFORE_SEARCH, pool)
        .await
        .expect("apply migrations before search");
    sqlx::query(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), projects_inserted AS (
             INSERT INTO projects (name, title, description, src_shard_id, repo_shard_id)
             SELECT n.name, 'Legacy tools', 'Release artifacts', s.id, r.id
             FROM shards AS s, shards AS r, (VALUES ('First'), ('Second')) AS n(name)
             WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         )
         INSERT INTO packages (project_id, name, title, description, deleted_at)
         SELECT p.id, k.name, 'Widget manual', 'Software archive',
                CASE WHEN k.retired THEN now() END
         FROM projects_inserted AS p
         CROSS JOIN (VALUES ('new_widget', false), ('new-widget', false),
                            ('old_new_widget', true)) AS k(name, retired)",
    )
    .execute(pool)
    .await
    .expect("seed duplicate package names across projects and soft-deleted history");
    let legacy: Vec<serde_json::Value> = sqlx::query_scalar(CATALOG)
        .fetch_all(pool)
        .await
        .expect("read the legacy catalog");

    let report = migrate::run(db).await.expect("upgrade the search schema");
    assert!(
        report
            .newly_applied
            .starts_with(&[20261215130000, 20261215130001, 20261215130002])
            && (20261215130100..=20261215130112)
                .all(|version| report.newly_applied.contains(&version)),
        "expected projection, backfill, extension, and index migrations: {:?}",
        report.newly_applied
    );
    let catalog: Vec<serde_json::Value> = sqlx::query_scalar(CATALOG)
        .fetch_all(pool)
        .await
        .expect("read the migrated catalog");
    assert_eq!(catalog, legacy, "the upgrade must not rewrite catalog rows");

    let trgm_installed: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_extension WHERE extname = 'pg_trgm')")
            .fetch_one(pool)
            .await
            .expect("read extension status");
    assert!(trgm_installed, "pg_trgm must be installed");

    let unusable: Vec<String> = sqlx::query_scalar(
        "SELECT e.index_name
         FROM (VALUES
             ('projects', 'projects_live_name_key', 'btree'),
             ('packages', 'packages_live_name_key', 'btree'),
             ('packages', 'packages_live_search_name_idx', 'btree'),
             ('projects', 'projects_search_fts_idx', 'gin'),
             ('packages', 'packages_search_fts_idx', 'gin'),
             ('projects', 'projects_search_name_trgm_idx', 'gin'),
             ('projects', 'projects_search_title_trgm_idx', 'gin'),
             ('projects', 'projects_search_description_trgm_idx', 'gin'),
             ('packages', 'packages_search_name_trgm_idx', 'gin'),
             ('packages', 'packages_search_title_trgm_idx', 'gin'),
             ('packages', 'packages_search_description_trgm_idx', 'gin'),
             ('role_assignments', 'role_assignments_search_package_idx', 'btree'),
             ('tasks', 'tasks_search_backfill_active_idx', 'btree'),
             ('tasks', 'tasks_search_backfill_id_idx', 'btree'),
             ('source_search_issues', 'source_search_issues_lookup', 'btree'),
             ('source_search_channels', 'source_search_channels_lookup', 'btree'),
             ('source_search_channel_binaries', 'source_search_channel_binaries_lookup', 'btree'),
             ('published_search_entries', 'published_search_entries_lookup', 'btree'),
             ('published_search_entries', 'published_search_entries_package', 'btree'),
             ('published_search_entries', 'published_search_binary_file_key', 'btree')
         ) AS e(table_name, index_name, access_method)
         WHERE NOT EXISTS (
             SELECT FROM pg_index AS i
             JOIN pg_class AS c ON c.oid = i.indexrelid
             JOIN pg_am AS am ON am.oid = c.relam
             WHERE i.indrelid = to_regclass(e.table_name)
               AND i.indexrelid = to_regclass(e.index_name)
               AND am.amname = e.access_method
               AND i.indisvalid AND i.indisready AND i.indislive
         )
         ORDER BY e.index_name",
    )
    .fetch_all(pool)
    .await
    .expect("read search index status");
    assert!(unusable.is_empty(), "unusable search indexes: {unusable:?}");

    let hits: Vec<String> = sqlx::query_scalar(
        r"SELECT p.name || '/' || k.name
          FROM projects AS p JOIN packages AS k ON k.project_id = p.id
          WHERE p.deleted_at IS NULL AND k.deleted_at IS NULL
            AND k.name ILIKE $1 ESCAPE E'\\'
            AND search_lexemes(p.name || ' ' || p.title || ' ' || p.description)
                @> ARRAY['legacy','artifacts']
            AND search_lexemes(k.name || ' ' || k.title || ' ' || k.description)
                @> ARRAY['widget','archive']
          ORDER BY p.name, k.name",
    )
    .bind(r"%EW\_WID%")
    .fetch_all(pool)
    .await
    .expect("search upgraded live projects and packages");
    assert_eq!(hits, ["First/new_widget", "Second/new_widget"]);
    fixture.close().await;
}

#[tokio::test]
async fn search_token_upgrade_preserves_catalog_writes_across_online_index_builds() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const FIRST_TOKEN_MIGRATION: i64 = 20261216100000;
    const LAST_TOKEN_MIGRATION: i64 = 20261216100006;
    const STABLE_INDEX_OIDS: &str = "SELECT 'projects_search_fts_idx'::regclass::oid::bigint,
                'packages_search_fts_idx'::regclass::oid::bigint";
    const INSERT_PROJECT: &str =
        "INSERT INTO projects (name, description, src_shard_id, repo_shard_id)
         SELECT $1, $2, s.id, r.id FROM storage_shards s, storage_shards r
         WHERE s.kind = 'src' AND r.kind = 'repo'";
    const INSERT_PACKAGE: &str = "INSERT INTO packages (project_id, name, description)
                                  SELECT id, $1, $2 FROM projects WHERE name = 'boundary'";

    let fixture = TestDb::empty().await;
    let db = fixture.db();
    let pool = db.pool();
    let before_token_upgrade = MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .filter(|version| *version < FIRST_TOKEN_MIGRATION)
        .max()
        .expect("migrations precede the FTS token upgrade");
    MIGRATOR
        .run_to(before_token_upgrade, pool)
        .await
        .expect("apply the schema with the original FTS indexes");
    let pending = migrate::status(db)
        .await
        .expect("read pending migrations before the FTS token upgrade")
        .pending;
    let later_migrations = MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .filter(|version| *version > LAST_TOKEN_MIGRATION);
    assert!(
        pending
            .iter()
            .copied()
            .eq((FIRST_TOKEN_MIGRATION..=LAST_TOKEN_MIGRATION).chain(later_migrations)),
        "expected the contiguous FTS token upgrade before any later migrations, got {pending:?}"
    );
    let old_indexes: (i64, i64) = sqlx::query_as(STABLE_INDEX_OIDS)
        .fetch_one(pool)
        .await
        .expect("identify the two original FTS indexes");
    let old_functions: (i64, i64) = sqlx::query_as(
        "SELECT 'search_vectors(text)'::regprocedure::oid::bigint,
                'search_lexemes(text)'::regprocedure::oid::bigint",
    )
    .fetch_one(pool)
    .await
    .expect("identify the original FTS functions");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                ('repo', 'results', 'https://repo.test', 'https://repo.test')",
    )
    .execute(pool)
    .await
    .expect("seed catalog shards");

    // The old 32768-byte window takes the first two bytes of the term.
    let prefix = "a,".repeat(16_383);
    let document = format!("{prefix}needle,rest");
    for (table, insert) in [("projects", INSERT_PROJECT), ("packages", INSERT_PACKAGE)] {
        write_fts_metadata(pool, insert, "boundary", &document).await;
        write_fts_metadata(pool, insert, "edited", "obsolete").await;
        let lexemes = format!(
            "SELECT ARRAY(SELECT DISTINCT term FROM unnest(search_lexemes(doc)) AS term
                          ORDER BY term),
                    tsvector_to_array(to_tsvector('pg_catalog.simple', doc))
             FROM (SELECT name || ' ' || title || ' ' || description AS doc
                   FROM {table} WHERE name = 'boundary') AS metadata"
        );
        // Only the fixed fixture table name is interpolated.
        let (legacy, native): (Vec<String>, Vec<String>) = sqlx::query_as(AssertSqlSafe(lexemes))
            .fetch_one(pool)
            .await
            .expect("compare the original expression with unsegmented PostgreSQL FTS");
        assert_eq!(legacy, ["a", "boundary", "edle", "ne", "rest"], "{table}");
        assert_eq!(native, ["a", "boundary", "needle", "rest"], "{table}");
    }

    // Make term matching selective enough for GIN to win over scanning the
    // live-name index. All comparison rows remain eligible for the predicate.
    sqlx::query(
        "WITH filler AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'filler-' || n, src_shard_id, repo_shard_id
             FROM projects CROSS JOIN generate_series(1, 512) n WHERE name = 'boundary'
             RETURNING id
         )
         INSERT INTO packages (project_id, name) SELECT id, 'filler' FROM filler",
    )
    .execute(pool)
    .await
    .expect("seed nonmatching live catalog entries");

    // Keep the second build from scanning until its own snapshot is pinned.
    // An idle READ COMMITTED transaction holding only a write lock has no
    // old snapshot to stall the first build.
    let mut package_writer = pool.begin().await.expect("begin package write barrier");
    sqlx::query("LOCK TABLE packages IN ROW EXCLUSIVE MODE")
        .execute(&mut *package_writer)
        .await
        .expect("hold package write lock");
    let (project_snapshot, project_pid) = pin_fts_snapshot(pool).await;

    let (shadow_indexes, report) = {
        let mut migration = std::pin::pin!(migrate::run(db));
        let shadow_indexes = tokio::select! {
            result = &mut migration => panic!("migration finished before the concurrent writes: {result:?}"),
            shadows = async {
                let projects = wait_for_fts_snapshot(pool, "projects_search_fts_v2_idx", project_pid).await;
                write_fts_metadata(pool, INSERT_PROJECT, "during", &document).await;
                project_snapshot.commit().await.expect("release project snapshot");

                let (package_snapshot, package_pid) = pin_fts_snapshot(pool).await;
                package_writer.commit().await.expect("release package write lock");
                let packages = wait_for_fts_snapshot(pool, "packages_search_fts_v2_idx", package_pid).await;
                write_fts_metadata(pool, INSERT_PACKAGE, "during", &document).await;
                // An idle reader has no current snapshot to stall the build, but
                // it retains its table lock between count and page queries.
                let mut reader = pool.begin().await.expect("begin reader before cutover");
                sqlx::query("LOCK TABLE projects IN ACCESS SHARE MODE")
                    .execute(&mut *reader)
                    .await
                    .expect("hold the reader's table lock");
                package_snapshot.commit().await.expect("release package snapshot");
                assert_fts_cutover_waits_for_reader(pool, reader).await;
                (projects, packages)
            } => shadows,
        };
        let report = time::timeout(Duration::from_secs(5), migration)
            .await
            .expect("finish migration after the writes")
            .expect("upgrade the FTS expressions and indexes");
        (shadow_indexes, report)
    };
    assert!(
        report.newly_applied.first() == Some(&FIRST_TOKEN_MIGRATION)
            && report
                .newly_applied
                .iter()
                .copied()
                .filter(|version| *version <= LAST_TOKEN_MIGRATION)
                .eq(FIRST_TOKEN_MIGRATION..=LAST_TOKEN_MIGRATION),
        "expected the full FTS upgrade, got {:?}",
        report.newly_applied
    );
    let stable_indexes: (i64, i64) = sqlx::query_as(STABLE_INDEX_OIDS)
        .fetch_one(pool)
        .await
        .expect("identify the cutover indexes");
    assert_eq!(
        stable_indexes, shadow_indexes,
        "promote the built GIN indexes"
    );
    let leftovers: (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT FROM pg_class WHERE oid::bigint IN ($1, $2)),
                EXISTS (SELECT FROM pg_proc WHERE oid::bigint IN ($3, $4))",
    )
    .bind(old_indexes.0)
    .bind(old_indexes.1)
    .bind(old_functions.0)
    .bind(old_functions.1)
    .fetch_one(pool)
    .await
    .expect("check cleanup of the original FTS objects");
    assert_eq!(
        leftovers,
        (false, false),
        "remove both old indexes and functions"
    );
    let preflight = backfill::preflight(db)
        .await
        .expect("post-upgrade preflight");
    for name in ["projects_search_fts_idx", "packages_search_fts_idx"] {
        assert!(
            preflight
                .indexes
                .iter()
                .any(|index| index.name == name && index.state == IndexState::Valid),
            "preflight must report {name} valid: {preflight:?}"
        );
    }

    let updated = format!("{prefix}mended,rest");
    for (insert, update) in [
        (
            INSERT_PROJECT,
            "UPDATE projects SET description = $2 WHERE name = $1",
        ),
        (
            INSERT_PACKAGE,
            "UPDATE packages SET description = $2 WHERE name = $1",
        ),
    ] {
        write_fts_metadata(pool, insert, "new", &document).await;
        write_fts_metadata(pool, update, "edited", &updated).await;
    }
    sqlx::raw_sql("ANALYZE projects; ANALYZE packages;")
        .execute(pool)
        .await
        .expect("collect planner statistics for the upgraded indexes");
    for table in ["projects", "packages"] {
        assert_upgraded_fts_results(pool, table).await;
    }

    let repeat = migrate::run(db).await.expect("repeat the FTS upgrade");
    assert!(
        repeat.newly_applied.is_empty()
            && repeat.previously_applied.ends_with(&report.newly_applied),
        "repeating the upgrade must not apply migrations: {repeat:?}"
    );
    fixture.close().await;
}

async fn write_fts_metadata(pool: &PgPool, statement: &'static str, name: &str, description: &str) {
    let result = sqlx::query(statement)
        .bind(name)
        .bind(description)
        .execute(pool)
        .await
        .expect("write FTS fixture metadata");
    assert_eq!(result.rows_affected(), 1, "store {name} with {statement}");
}

async fn pin_fts_snapshot(pool: &PgPool) -> (PgTransaction<'_>, i32) {
    let mut tx = pool.begin().await.expect("begin snapshot gate");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("configure snapshot gate");
    let pid = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("pin snapshot and identify its session");
    (tx, pid)
}

async fn wait_for_fts_snapshot(pool: &PgPool, index: &str, snapshot_pid: i32) -> i64 {
    // Both scans are done at this point, but the builder cannot mark the
    // index valid until the snapshot ends. Our committed insert must be
    // maintained by the shadow index rather than found by a build scan.
    time::timeout(Duration::from_secs(5), async {
        loop {
            let oid = sqlx::query_scalar(
                "SELECT progress.index_relid::bigint
                 FROM pg_stat_progress_create_index progress
                 JOIN pg_class c ON c.oid = progress.index_relid
                 JOIN pg_am am ON am.oid = c.relam
                 WHERE progress.datname = current_database()
                   AND progress.index_relid = to_regclass($1)
                   AND progress.command = 'CREATE INDEX CONCURRENTLY'
                   AND progress.phase = 'waiting for old snapshots'
                   AND progress.current_locker_pid = $2::int AND am.amname = 'gin'",
            )
            .bind(index)
            .bind(snapshot_pid)
            .fetch_optional(pool)
            .await
            .expect("inspect concurrent GIN build");
            if let Some(oid) = oid {
                break oid;
            }
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{index} did not wait for pinned snapshot {snapshot_pid}"))
}

async fn assert_fts_cutover_waits_for_reader(pool: &PgPool, mut reader: PgTransaction<'_>) {
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *reader)
        .await
        .expect("identify the reader");
    time::timeout(Duration::from_secs(4), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT FROM pg_locks
                     WHERE relation = 'projects'::regclass
                       AND mode = 'AccessExclusiveLock' AND NOT granted
                       AND $1 = ANY(pg_blocking_pids(pid))
                 )",
            )
            .bind(pid)
            .fetch_one(pool)
            .await
            .expect("inspect cutover lock");
            if waiting {
                break;
            }
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cutover must wait for the in-flight reader");
    let old_hits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM projects WHERE deleted_at IS NULL
         AND search_lexemes(name || ' ' || title || ' ' || description) @> ARRAY['edle']",
    )
    .fetch_one(&mut *reader)
    .await
    .expect("complete the read with the old FTS semantics");
    assert_eq!(old_hits, 2, "cutover must not change an in-flight read");
    reader.commit().await.expect("release the reader");
}

async fn assert_upgraded_fts_results(pool: &PgPool, table: &str) {
    let search = format!(
        "SELECT name FROM {table}
         WHERE deleted_at IS NULL
           AND search_lexemes(name || ' ' || title || ' ' || description) @> ARRAY[$1::text]"
    );
    let explain = format!("EXPLAIN (COSTS OFF) {search}");
    for (settings, plan_node) in [
        (
            "SET LOCAL enable_seqscan = on; SET LOCAL enable_bitmapscan = off;",
            format!("Seq Scan on {table}"),
        ),
        (
            "SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = on;",
            format!("Bitmap Index Scan on {table}_search_fts_idx"),
        ),
    ] {
        let mut tx = pool.begin().await.expect("begin FTS path check");
        sqlx::raw_sql(
            "SET LOCAL enable_indexscan = off; SET LOCAL enable_indexonlyscan = off;
             SET LOCAL plan_cache_mode = force_custom_plan;",
        )
        .execute(&mut *tx)
        .await
        .expect("isolate the expected FTS access path");
        sqlx::raw_sql(settings)
            .execute(&mut *tx)
            .await
            .expect("select sequential or bitmap access");
        let cases: [(&str, &[&str]); 7] = [
            ("needle", &["boundary", "during", "new"]),
            ("mended", &["edited"]),
            ("obsolete", &[]),
            ("ne", &[]),
            ("edle", &[]),
            ("me", &[]),
            ("nded", &[]),
        ];
        for (term, expected) in cases {
            // The helper is only called with the two fixture table names.
            let plan: Vec<String> = sqlx::query_scalar(AssertSqlSafe(explain.as_str()))
                .bind(term)
                .fetch_all(&mut *tx)
                .await
                .expect("explain FTS access");
            assert!(
                plan.iter().any(|line| line.contains(&plan_node)),
                "{table} lookup for {term:?} must use {plan_node}: {plan:?}"
            );
            let mut hits: Vec<String> = sqlx::query_scalar(AssertSqlSafe(search.as_str()))
                .bind(term)
                .fetch_all(&mut *tx)
                .await
                .expect("search the upgraded catalog");
            hits.sort_unstable();
            assert_eq!(hits, expected, "{table} {plan_node} lookup for {term:?}");
        }
        tx.commit().await.expect("finish FTS path check");
    }
}

#[tokio::test]
async fn schema_checks_do_not_migrate_and_allow_newer_versions() {
    let fixture = TestDb::empty().await;
    let db = fixture.db();
    assert!(
        matches!(db.check_schema().await, Err(SchemaError::SchemaBehind(versions)) if !versions.is_empty())
    );
    let still_empty: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NULL")
        .fetch_one(db.pool())
        .await
        .expect("read migration table state");
    assert!(still_empty, "status must not create a migration table");

    let (one, two) = tokio::join!(migrate::run(db), migrate::run(db));
    let mut reports = [
        one.expect("first concurrent migration report"),
        two.expect("second concurrent migration report"),
    ];
    reports.sort_by_key(|report| report.newly_applied.len());
    let [repeat, first] = reports;
    assert!(first.previously_applied.is_empty() && !first.newly_applied.is_empty());
    assert_eq!(repeat.previously_applied, first.newly_applied);
    assert!(repeat.newly_applied.is_empty());

    let (case_insensitive, bytewise): (bool, bool) =
        sqlx::query_as(r#"SELECT 'Foo' COLLATE obsr_ci = 'foo', 'B' COLLATE "C" < 'a'"#)
            .fetch_one(db.pool())
            .await
            .expect("read case and ordering behavior");
    assert!(case_insensitive && bytewise);

    let tables = [
        "projects",
        "packages",
        "project_links",
        "repositories",
        "aggregate_inputs",
        "repository_release_targets",
        "artifact_transfers",
        "artifact_transfer_targets",
        "repository_paths",
        "repository_architectures",
        "flags",
        "role_assignments",
        "source_blobs",
        "source_trees",
        "source_tree_entries",
        "source_revisions",
        "source_uploads",
        "meta_revisions",
        "meta_revision_files",
        "attribute_namespaces",
        "attribute_types",
        "attribute_rules",
        "attribute_instances",
        "attribute_values",
        "attribute_issues",
        "source_search_batches",
        "source_search_issues",
        "source_search_channels",
        "source_search_channel_binaries",
        "published_search_batches",
        "published_search_entries",
        "search_backfill_cursor",
        "project_config_revisions",
        "project_service_revisions",
        "source_service_runs",
        "users",
        "user_identities",
        "user_global_roles",
        "groups",
        "group_members",
        "ui_sessions",
        "ui_login_requests",
        "trigger_tokens",
        "trigger_invocations",
        "storage_shards",
        "storage_shard_rules",
        "architectures",
        "configuration",
    ];
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM unnest($1::text[]) AS t(name) WHERE to_regclass(name) IS NULL",
    )
    .bind(&tables[..])
    .fetch_all(db.pool())
    .await
    .expect("read core schema");
    assert!(missing.is_empty(), "missing core tables: {missing:?}");

    let (count, available): (i64, Vec<String>) = sqlx::query_as(
        "SELECT count(*), array_agg(name ORDER BY name) FILTER (WHERE available) FROM architectures",
    )
    .fetch_one(db.pool())
    .await
    .expect("read architecture seeds");
    assert_eq!(count, 36);
    assert_eq!(available, ["armv7l", "i586", "x86_64"]);
    let config: (String, String) = sqlx::query_as("SELECT name, title FROM configuration")
        .fetch_one(db.pool())
        .await
        .expect("read singleton configuration seed");
    assert_eq!(
        (config.0.as_str(), config.1.as_str()),
        ("private", "Open Build Service")
    );

    sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (9223372036854775807, 'future release', true, '', 0)")
        .execute(db.pool())
        .await
        .expect("simulate a migration from a newer release");
    db.check_schema()
        .await
        .expect("expand/contract readiness permits newer versions");
    assert!(matches!(
        migrate::run(db).await,
        Err(SchemaError::Migration(
            sqlx::migrate::MigrateError::VersionMissing(i64::MAX)
        ))
    ));
    fixture.close().await;
}
