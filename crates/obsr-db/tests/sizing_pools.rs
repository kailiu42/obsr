#![cfg(feature = "testing")]

use obsr_db::build::sizing_pools::{self, PoolState, SuspensionLimits};
use obsr_db::build::{BuildError, ReaperEpoch};
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::testing::TestDb;
use sqlx::PgPool;

const LIMITS: SuspensionLimits = SuspensionLimits {
    window_seconds: 600,
    min_oom_attempts: 3,
    oom_percent: 50,
};

async fn elect_reaper(db: &TestDb) -> (Leadership, ReaperEpoch) {
    let leader = LeaderElector::new(db.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "sizing-pools-test")
        .await
        .expect("elect reaper")
        .expect("acquire reaper leadership");
    let fence = ReaperEpoch {
        epoch: leader.epoch(),
    };
    (leader, fence)
}

async fn reconcile(pool: &PgPool, fence: &ReaperEpoch, names: &[&str]) {
    let names = names
        .iter()
        .map(|&name| name.to_owned())
        .collect::<Vec<_>>();
    let mut tx = pool.begin().await.expect("begin reconciliation");
    sizing_pools::reconcile(&mut tx, fence, &names)
        .await
        .expect("reconcile pool states");
    tx.commit().await.expect("commit reconciliation");
}

async fn suspend(
    pool: &PgPool,
    fence: &ReaperEpoch,
    names: &[&str],
    limits: SuspensionLimits,
) -> Vec<PoolState> {
    let names = names
        .iter()
        .map(|&name| name.to_owned())
        .collect::<Vec<_>>();
    let mut tx = pool.begin().await.expect("begin suspension evaluation");
    let states = sizing_pools::suspend_unhealthy(&mut tx, fence, &names, limits)
        .await
        .expect("evaluate suspensions");
    tx.commit().await.expect("commit suspension evaluation");
    states
}

async fn load(pool: &PgPool) -> Vec<PoolState> {
    let mut conn = pool.acquire().await.expect("acquire pool state reader");
    sizing_pools::load(&mut conn)
        .await
        .expect("load pool states")
}

async fn seed_oom_at_interval_start(pool: &PgPool, name: &str, job: i64) {
    sqlx::query(
        "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, worker_pool, sizing_mode, outcome, failure_class
         )
         SELECT enforced_since, $2, 1, 1, 'x86_64', 'pkg', 'checksum',
                '1-1', 'worker', pool, 'enforce', 'failed', 'memory_strong'
         FROM sizing_pool_states WHERE pool = $1",
    )
    .bind(name)
    .bind(job)
    .execute(pool)
    .await
    .expect("seed OOM at enforcement start");
}

#[tokio::test]
async fn stale_epoch_cannot_reconcile_or_suspend_pools() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (_leader, fence) = elect_reaper(&db).await;
    reconcile(pool, &fence, &["canary"]).await;
    seed_oom_at_interval_start(pool, "canary", 1).await;
    let before = load(pool).await;

    let stale = ReaperEpoch {
        epoch: fence.epoch - 1,
    };
    let mut tx = pool.begin().await.expect("begin stale transaction");
    assert!(matches!(
        sizing_pools::reconcile(&mut tx, &stale, &["replacement".to_owned()]).await,
        Err(BuildError::Fenced)
    ));
    assert!(matches!(
        sizing_pools::suspend_unhealthy(
            &mut tx,
            &stale,
            &["canary".to_owned()],
            SuspensionLimits {
                min_oom_attempts: 1,
                ..LIMITS
            },
        )
        .await,
        Err(BuildError::Fenced)
    ));
    tx.commit().await.expect("end stale transaction");
    assert_eq!(load(pool).await, before, "stale calls changed pool state");
}

#[tokio::test]
async fn suspension_counts_only_recent_enforced_first_attempts_in_listed_pools() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (_leader, fence) = elect_reaper(&db).await;
    reconcile(
        pool,
        &fence,
        &["above", "equal", "few", "over-window", "unlisted"],
    )
    .await;
    sqlx::query(
        "UPDATE sizing_pool_states
         SET enforced_since = statement_timestamp() - interval '1 hour'
         WHERE pool = 'over-window'",
    )
    .execute(pool)
    .await
    .expect("start this pool's enforcement before the lookback window");
    sqlx::query(
        "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5,
             versrel, worker_id, worker_pool, sizing_mode, outcome, failure_class
         )
         SELECT p.enforced_since + v.offset_seconds * interval '1 second',
                v.job_id, v.attempt, 1, 'x86_64', 'pkg', 'checksum', '1-1', 'worker',
                v.pool, v.mode, v.outcome, v.failure_class
         FROM (VALUES
             (1, 'above', 0, 1, 'enforce', 'failed', 'memory_strong'),
             (2, 'above', 0, 1, 'enforce', 'failed', 'memory_weak'),
             (3, 'above', 0, 1, 'enforce', 'succeeded', NULL),
             (4, 'above', 0, 1, 'enforce', 'failed', 'memory_strong'),
             (5, 'above', 0, 1, 'enforce', 'succeeded', NULL),
             (6, 'above', -1, 1, 'enforce', 'succeeded', NULL),
             (7, 'above', 0, 1, 'shadow', 'succeeded', NULL),
             (8, 'above', 0, 2, 'enforce', 'succeeded', NULL),
             (9, 'above', 0, 1, 'enforce', 'badhost', NULL),
             (10, 'equal', 0, 1, 'enforce', 'failed', 'memory_strong'),
             (11, 'equal', 0, 1, 'enforce', 'failed', 'memory_weak'),
             (12, 'equal', 0, 1, 'enforce', 'failed', 'memory_strong'),
             (13, 'equal', 0, 1, 'enforce', 'succeeded', NULL),
             (14, 'equal', 0, 1, 'enforce', 'succeeded', NULL),
             (15, 'equal', 0, 1, 'enforce', 'failed', 'build'),
             (16, 'few', 0, 1, 'enforce', 'failed', 'memory_strong'),
             (17, 'few', 0, 1, 'enforce', 'failed', 'memory_weak'),
             (18, 'few', 0, 1, 'enforce', 'succeeded', NULL),
             (19, 'over-window', 0, 1, 'enforce', 'failed', 'memory_strong'),
             (20, 'over-window', 0, 1, 'enforce', 'failed', 'memory_strong'),
             (21, 'over-window', 0, 1, 'enforce', 'failed', 'memory_weak'),
             (22, 'unlisted', 0, 1, 'enforce', 'failed', 'memory_strong'),
             (23, 'unlisted', 0, 1, 'enforce', 'failed', 'memory_weak'),
             (24, 'unlisted', 0, 1, 'enforce', 'failed', 'memory_strong')
         ) AS v(job_id, pool, offset_seconds, attempt, mode, outcome, failure_class)
         JOIN sizing_pool_states p ON p.pool = v.pool",
    )
    .execute(pool)
    .await
    .expect("seed attempts on both sides of each suspension criterion");

    let names = ["above", "equal", "few", "over-window"];
    let newly_suspended = suspend(pool, &fence, &names, LIMITS).await;
    let [above] = newly_suspended.as_slice() else {
        panic!("expected only 'above' to suspend, got {newly_suspended:?}");
    };
    assert_eq!(above.pool, "above");
    assert_eq!(
        (above.first_attempts, above.oom_attempts),
        (Some(5), Some(3))
    );
    assert!(above.suspended_at.is_some());
    let before = load(pool).await;
    assert_eq!(
        before
            .iter()
            .filter(|state| state.suspended_at.is_some())
            .collect::<Vec<_>>(),
        vec![above],
    );
    assert!(suspend(pool, &fence, &names, LIMITS).await.is_empty());
    assert_eq!(
        load(pool).await,
        before,
        "repeat evaluation changed evidence"
    );
    let newly_listed = suspend(pool, &fence, &["unlisted"], LIMITS).await;
    let [unlisted] = newly_listed.as_slice() else {
        panic!("expected only 'unlisted' to suspend, got {newly_listed:?}");
    };
    assert_eq!(unlisted.pool, "unlisted");
}

#[tokio::test]
async fn readding_a_removed_pool_starts_an_interval_with_fresh_evidence() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (_leader, fence) = elect_reaper(&db).await;
    let limits = SuspensionLimits {
        min_oom_attempts: 1,
        ..LIMITS
    };
    reconcile(pool, &fence, &["canary"]).await;
    sqlx::query(
        "UPDATE sizing_pool_states
         SET enforced_since = statement_timestamp() - interval '1 minute'
         WHERE pool = 'canary'",
    )
    .execute(pool)
    .await
    .expect("establish a deterministic earlier enforcement interval");
    seed_oom_at_interval_start(pool, "canary", 1).await;
    let first = suspend(pool, &fence, &["canary"], limits).await;
    let [original] = first.as_slice() else {
        panic!("expected the original canary suspension, got {first:?}");
    };

    reconcile(pool, &fence, &["canary", "other"]).await;
    let both = load(pool).await;
    assert_eq!(both.first(), Some(original), "retained pool was reset");
    reconcile(pool, &fence, &["other"]).await;
    let remaining = load(pool).await;
    assert_eq!(remaining.as_slice(), &both[1..], "wrong pool removed");

    reconcile(pool, &fence, &["canary", "other"]).await;
    let readded = load(pool).await;
    let [canary, other] = readded.as_slice() else {
        panic!("expected re-added canary and other pool, got {readded:?}");
    };
    assert_eq!(canary.pool, "canary");
    assert!(canary.enforced_since > original.enforced_since);
    assert_eq!(
        (
            canary.suspended_at,
            canary.first_attempts,
            canary.oom_attempts
        ),
        (None, None, None)
    );
    assert_eq!(Some(other), remaining.first());
    assert!(
        suspend(pool, &fence, &["canary"], limits).await.is_empty(),
        "removed interval's attempt was counted",
    );

    seed_oom_at_interval_start(pool, "canary", 2).await;
    let second = suspend(pool, &fence, &["canary"], limits).await;
    let [suspended] = second.as_slice() else {
        panic!("expected the new canary suspension, got {second:?}");
    };
    assert_eq!(suspended.enforced_since, canary.enforced_since);
    assert_eq!(
        (suspended.first_attempts, suspended.oom_attempts),
        (Some(1), Some(1))
    );
}
