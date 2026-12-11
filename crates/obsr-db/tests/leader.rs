#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::advisory;
use obsr_db::leader::{self, FenceError, LeaderElector};
use obsr_db::testing::TestDb;
use sqlx::PgPool;
use tokio::time::{sleep, timeout};

const DEADLINE: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(10);
const ELECTION: &str = "scheduler:x86_64";

#[tokio::test]
async fn terminating_the_lock_session_fences_the_old_epoch() {
    let test = TestDb::start().await;
    let db = test.db();
    let elector = LeaderElector::new(db);
    let old = elector.acquire(ELECTION, "a").await.unwrap().unwrap();
    assert_eq!(old.epoch(), 1);
    assert!(elector.acquire(ELECTION, "b").await.unwrap().is_none());

    let lock_pid = lock_backend(db.pool()).await;
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_terminate_backend($1, 2000)")
            .bind(lock_pid)
            .fetch_one(db.pool())
            .await
            .unwrap(),
        "the election session should be terminated",
    );
    timeout(DEADLINE, old.lost()).await.unwrap();

    let new = elector.acquire(ELECTION, "b").await.unwrap().unwrap();
    assert_eq!(new.epoch(), old.epoch() + 1);
    let mut rejected = db.pool().begin().await.unwrap();
    assert!(matches!(
        leader::fence(&mut rejected, ELECTION, old.epoch()).await,
        Err(FenceError::Fenced),
    ));
    rejected.rollback().await.unwrap();

    let mut accepted = db.pool().begin().await.unwrap();
    leader::fence(&mut accepted, ELECTION, new.epoch())
        .await
        .unwrap();
    sqlx::query("CREATE TABLE leader_output (id integer PRIMARY KEY)")
        .execute(&mut *accepted)
        .await
        .unwrap();
    accepted.commit().await.unwrap();
    drop(new);
    drop(old);
    test.close().await;
}

#[tokio::test]
async fn epoch_bump_waits_for_fenced_writes_and_releases_on_cancel() {
    let test = TestDb::start().await;
    let db = test.db();
    let elector = LeaderElector::new(db);
    let old = elector.acquire(ELECTION, "a").await.unwrap().unwrap();

    let mut fenced = db.pool().begin().await.unwrap();
    leader::fence(&mut fenced, ELECTION, old.epoch())
        .await
        .unwrap();
    let writer_pid = sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
        .fetch_one(&mut *fenced)
        .await
        .unwrap();
    let lock_pid = lock_backend(db.pool()).await;
    drop(old);
    wait_for_session_exit(db.pool(), lock_pid).await;

    let contender = elector.clone();
    let abandoned = tokio::spawn(async move { contender.acquire(ELECTION, "abandoned").await });
    let abandoned_pid = wait_for_blocked_election(db.pool(), writer_pid).await;
    abandoned.abort();
    assert!(abandoned.await.unwrap_err().is_cancelled());
    wait_for_session_exit(db.pool(), abandoned_pid).await;

    let new = tokio::spawn(async move { elector.acquire(ELECTION, "b").await });
    wait_for_blocked_election(db.pool(), writer_pid).await;
    fenced.commit().await.unwrap();
    let new = timeout(DEADLINE, new)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        new.epoch(),
        2,
        "only the successful successor bumps the epoch"
    );
    drop(new);
    test.close().await;
}

#[tokio::test]
async fn transaction_and_session_locks_exclude_each_other() {
    let test = TestDb::start().await;
    let db = test.db();
    let mut tx = db.pool().begin().await.unwrap();
    advisory::xact_lock(&mut tx, "publisher", "project:repo:arch")
        .await
        .unwrap();
    assert!(
        advisory::try_session_lock(db, "publisher", "project:repo:arch")
            .await
            .unwrap()
            .is_none(),
    );
    tx.rollback().await.unwrap();

    let guard = advisory::try_session_lock(db, "publisher", "project:repo:arch")
        .await
        .unwrap()
        .expect("the transaction must release the advisory lock");
    let pid = lock_backend(db.pool()).await;
    drop(guard);
    wait_for_session_exit(db.pool(), pid).await;
    test.close().await;
}

async fn lock_backend(pool: &PgPool) -> i32 {
    sqlx::query_scalar(
        "SELECT pid FROM pg_locks
         JOIN pg_stat_activity USING (pid)
         WHERE locktype = 'advisory' AND granted AND datname = current_database()",
    )
    .fetch_one(pool)
    .await
    .expect("locate the backend holding the leadership lock")
}

async fn wait_for_session_exit(pool: &PgPool, pid: i32) {
    timeout(DEADLINE, async {
        while sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pid = $1)",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .expect("inspect the dedicated session")
        {
            sleep(POLL).await;
        }
    })
    .await
    .expect("dropping the owner must close its dedicated PostgreSQL session");
}

async fn wait_for_blocked_election(pool: &PgPool, writer_pid: i32) -> i32 {
    timeout(DEADLINE, async {
        loop {
            let blocked = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(writer_pid)
            .fetch_optional(pool)
            .await
            .expect("inspect the blocked election");
            if let Some(pid) = blocked {
                return pid;
            }
            sleep(POLL).await;
        }
    })
    .await
    .expect("epoch update must wait for the old leader's fenced transaction")
}
