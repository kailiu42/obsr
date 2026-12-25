use std::time::Duration;

use obsr_db::testing::TestDb;
use obsr_db::yocto::planning;
use serde_json::Value;
use sqlx::migrate::Migrator;
use sqlx::{PgPool, PgTransaction};
use tokio::time;

use super::{context, setup, setup_on};

const READY_INDEX: &str = "yocto_tasks_ready_plan_idx";
const WAIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn planning_index_upgrade_preserves_legacy_tasks_and_allows_writes() {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    const LEGACY: i64 = 20261225000300;
    const CURSOR: i64 = 20261225000400;
    const INDEXES: [(i64, &str); 3] = [
        (20261225000401, "yocto_tasks_target_kind_idx"),
        (20261225000402, "yocto_tasks_active_resolve_idx"),
        (20261225000403, READY_INDEX),
    ];

    let fixture = TestDb::empty().await;
    MIGRATOR
        .run_to(LEGACY, fixture.db().pool())
        .await
        .expect("install legacy Yocto task schema");
    let (fixture, target, _) = setup_on(fixture).await;
    let pool = fixture.db().pool();
    let context_id = context(pool, &target).await;
    let mut expected = write_legacy_tasks(pool, context_id, 1).await;
    MIGRATOR
        .run_to(CURSOR, pool)
        .await
        .expect("install planning cursor on the populated legacy schema");

    // Stop each builder after both scans so the legacy writes must be
    // maintained by the index while it is not yet valid.
    for (offset, (version, index)) in (2_i64..).zip(INDEXES) {
        let (snapshot, pid) = pin_snapshot(pool).await;
        let mut connection = fixture
            .db()
            .connect_direct()
            .await
            .expect("migration session");
        let mut migration = std::pin::pin!(MIGRATOR.run_to(version, &mut connection));
        tokio::select! {
            result = &mut migration => panic!("{index} finished before the legacy write: {result:?}"),
            written = time::timeout(WAIT, async {
                wait_for_builder(pool, index, pid).await;
                write_legacy_tasks(pool, context_id, offset).await
            }) => expected.extend(written.unwrap_or_else(|_| panic!("{index} did not allow the concurrent legacy write"))),
        }
        snapshot
            .commit()
            .await
            .expect("release the builder's snapshot barrier");
        time::timeout(WAIT, migration)
            .await
            .expect("index build finishes after releasing the snapshot")
            .expect("apply online index migration");

        let valid: bool = sqlx::query_scalar(
            "SELECT indisready AND indisvalid FROM pg_index
             WHERE indrelid = 'yocto_tasks'::regclass AND indexrelid = to_regclass($1)",
        )
        .bind(index)
        .fetch_one(pool)
        .await
        .expect("find the new task index");
        assert!(valid, "{index} must be ready and valid after the upgrade");
    }

    expected.sort_unstable_by_key(|row| row["id"].as_i64().expect("task ID"));
    let actual: Vec<Value> =
        sqlx::query_scalar("SELECT to_jsonb(q) FROM yocto_tasks q ORDER BY q.id")
            .fetch_all(pool)
            .await
            .expect("read legacy and concurrent task rows");
    assert_eq!(actual, expected);
    fixture.close().await;
}

async fn write_legacy_tasks(pool: &PgPool, context_id: i64, generation: i64) -> Vec<Value> {
    let mut writer = pool.begin().await.expect("begin legacy task write");
    sqlx::query("SET LOCAL lock_timeout = '500ms'")
        .execute(&mut *writer)
        .await
        .expect("bound legacy write lock waits");
    let rows = sqlx::query_scalar(
        "INSERT INTO yocto_tasks
             (context_id, repository_id, arch, kind, state, max_attempts, attempt,
              generation, settled_at, output)
         SELECT c.id, c.repository_id, c.arch, q.kind, q.state, 2, q.attempt,
                q.generation, q.generation, q.output
         FROM yocto_contexts c
         CROSS JOIN (VALUES
             ('resolve', 'pending', 0, NULL, NULL),
             ('plan', 'succeeded', 1, $2::bigint, jsonb_build_object('generation', $2))
         ) q(kind, state, attempt, generation, output)
         WHERE c.id = $1
         RETURNING to_jsonb(yocto_tasks)",
    )
    .bind(context_id)
    .bind(generation)
    .fetch_all(&mut *writer)
    .await
    .expect("write pending resolve and terminal plan without waiting for index completion");
    writer.commit().await.expect("commit legacy task write");
    assert_eq!(rows.len(), 2);
    rows
}

async fn pin_snapshot(pool: &PgPool) -> (PgTransaction<'_>, i32) {
    let mut tx = pool.begin().await.expect("begin old snapshot");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("configure old snapshot transaction");
    let pid = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("pin old snapshot and identify its backend");
    (tx, pid)
}

async fn wait_for_builder(pool: &PgPool, index: &str, pid: i32) {
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT FROM pg_stat_progress_create_index
                WHERE datname = current_database() AND index_relid = to_regclass($1)
                  AND command = 'CREATE INDEX CONCURRENTLY'
                  AND phase = 'waiting for old snapshots' AND current_locker_pid = $2
             )",
        )
        .bind(index)
        .bind(pid)
        .fetch_one(pool)
        .await
        .expect("observe the concurrent build at its snapshot barrier");
        if waiting {
            return;
        }
        time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn snapshot_ready_plan_lookup_does_not_scan_superseded_receipts() {
    const HISTORY: i64 = 4096;
    const EXPLAIN: &str = concat!(
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON, TIMING OFF) ",
        include_str!("../../src/yocto/planning/snapshot.sql")
    );

    let (fixture, target, _) = setup().await;
    let pool = fixture.db().pool();
    let context_id = context(pool, &target).await;
    sqlx::query(
        "WITH receipts AS (
             INSERT INTO yocto_tasks
                 (context_id, repository_id, arch, kind, state, max_attempts, attempt,
                  generation, settled_at)
             SELECT c.id, c.repository_id, c.arch, 'plan',
                    CASE WHEN g % 2 = 0 THEN 'succeeded' ELSE 'failed' END,
                    1, 1, g, g
             FROM yocto_contexts c CROSS JOIN generate_series(1::bigint, $2) g
             WHERE c.id = $1
             RETURNING id, repository_id, arch, context_id, generation, settled_at
         ), installed AS (
             INSERT INTO yocto_plans
                 (task_id, repository_id, arch, context_id, epoch, generation,
                  settled_at, blob_sha256)
             SELECT id, repository_id, arch, context_id, 1, generation, settled_at,
                    repeat('a', 64)
             FROM receipts WHERE generation = $2
             RETURNING id, repository_id, arch, generation, settled_at
         )
         UPDATE yocto_targets t
         SET current_plan_id = p.id, requested_generation = p.generation,
             settle_seq = p.settled_at
         FROM installed p WHERE (t.repository_id, t.arch) = (p.repository_id, p.arch)",
    )
    .bind(context_id)
    .bind(HISTORY)
    .execute(pool)
    .await
    .expect("seed plan receipts through the installed generation");
    sqlx::query("ANALYZE yocto_tasks, yocto_plans, yocto_targets, yocto_contexts")
        .execute(pool)
        .await
        .expect("collect planner statistics without forcing index selection");

    let mut connection = pool.acquire().await.expect("snapshot connection");
    let snapshot = planning::snapshot(&mut connection, &target)
        .await
        .expect("read planning snapshot")
        .expect("find target");
    assert_eq!(
        snapshot.current_plan.expect("installed plan").generation,
        HISTORY
    );
    assert!(snapshot.ready_plan.is_none());

    let explain: Value = sqlx::query_scalar(EXPLAIN)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(true)
        .fetch_one(&mut *connection)
        .await
        .expect("execute the production snapshot with EXPLAIN ANALYZE");
    let scan = ready_index_node(&explain[0]["Plan"])
        .unwrap_or_else(|| panic!("snapshot did not use {READY_INDEX}: {explain}"));
    assert!(
        scan["Index Cond"]
            .as_str()
            .is_some_and(|cond| cond.contains("generation >")),
        "generation must bound the index scan, not filter its results: {scan}",
    );
    assert_eq!(scan["Actual Loops"].as_u64(), Some(1), "{scan}");
    assert_eq!(scan["Actual Rows"].as_u64(), Some(0), "{scan}");
    assert_eq!(
        scan["Rows Removed by Filter"].as_u64().unwrap_or(0),
        0,
        "{scan}"
    );
    let buffers = scan["Shared Hit Blocks"].as_u64().expect("shared hits")
        + scan["Shared Read Blocks"].as_u64().expect("shared reads");
    assert!(
        buffers <= 8,
        "empty generation range should not walk historical pages: {scan}"
    );
    drop(connection);
    fixture.close().await;
}

fn ready_index_node(plan: &Value) -> Option<&Value> {
    if plan["Index Name"].as_str() == Some(READY_INDEX) {
        return Some(plan);
    }
    plan["Plans"].as_array()?.iter().find_map(ready_index_node)
}
