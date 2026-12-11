#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::advisory;
use obsr_db::leader::{self, FenceError, LeaderElector};
use obsr_db::publish::{PgPublishedRepos, PublishedRepoRepository};
use obsr_db::testing::{TestDb, TransitionRecorder, terminate_advisory_lock_holder};
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(8);

#[tokio::test]
async fn termination_releases_only_the_named_advisory_lock() {
    const NAME: &str = "project:repository";

    let test = TestDb::empty().await;
    let db = test.db();
    // An external server can host a second isolated fixture in the same
    // cluster, unlike the per-test Docker containers.
    let sibling = if std::env::var_os("OBSR_TEST_DATABASE_URL").is_some() {
        Some(TestDb::empty().await)
    } else {
        None
    };
    timeout(DEADLINE, async {
        let unrelated = advisory::session_lock(db, "other", NAME)
            .await
            .expect("hold an unrelated lock with the same name");
        let sibling_lock = if let Some(sibling) = &sibling {
            Some(
                advisory::session_lock(sibling.db(), "publisher", NAME)
                    .await
                    .expect("hold the exact key in a different database"),
            )
        } else {
            None
        };
        assert_eq!(
            terminate_advisory_lock_holder(&test, "publisher", NAME)
                .await
                .expect("look up an unheld lock"),
            None,
            "an unrelated key or another database must not match"
        );

        let target = advisory::session_lock(db, "publisher", NAME)
            .await
            .expect("hold the target lock");
        assert!(
            terminate_advisory_lock_holder(&test, "publisher", NAME)
                .await
                .expect("terminate the target session")
                .is_some(),
            "the target lock had a holder"
        );
        let successor = advisory::session_lock(db, "publisher", NAME)
            .await
            .expect("the target lock should be available while its old guard is alive");
        assert!(
            advisory::try_session_lock(db, "other", NAME)
                .await
                .expect("check the unrelated lock")
                .is_none(),
            "the unrelated session must still hold its lock"
        );
        if let Some(sibling) = &sibling {
            assert!(
                advisory::try_session_lock(sibling.db(), "publisher", NAME)
                    .await
                    .expect("check the sibling fixture's lock")
                    .is_none(),
                "the session in the sibling fixture must still hold its lock"
            );
        }
        drop((successor, target, unrelated, sibling_lock));
    })
    .await
    .expect("session termination and reacquisition must finish within the deadline");
    if let Some(sibling) = sibling {
        sibling.close().await;
    }
    test.close().await;
}

#[tokio::test]
async fn termination_notifies_the_leader_and_its_successor_fences_the_old_epoch() {
    const ELECTION: &str = "scheduler:x86_64";

    let test = TestDb::start().await;
    let db = test.db();
    timeout(DEADLINE, async {
        let elector = LeaderElector::new(db);
        let old = elector
            .acquire(ELECTION, "old")
            .await
            .expect("acquire the original election")
            .expect("the election is uncontended");

        assert!(
            terminate_advisory_lock_holder(&test, "leader", ELECTION)
                .await
                .expect("terminate the leader's dedicated session")
                .is_some(),
            "the leader must hold the advisory lock"
        );
        old.lost().await;

        let successor = elector
            .acquire(ELECTION, "successor")
            .await
            .expect("acquire the successor election")
            .expect("the old leader's session must release its lock");
        assert_eq!(successor.epoch(), old.epoch() + 1);

        let mut stale = db.pool().begin().await.expect("begin stale leader write");
        assert!(matches!(
            leader::fence(&mut stale, ELECTION, old.epoch()).await,
            Err(FenceError::Fenced)
        ));
        stale.rollback().await.expect("abort the stale write");

        let mut current = db.pool().begin().await.expect("begin current leader write");
        leader::fence(&mut current, ELECTION, successor.epoch())
            .await
            .expect("the successor's epoch should authorize a write");
        current
            .commit()
            .await
            .expect("commit the fenced transaction");
    })
    .await
    .expect("the leader must detect session loss and be replaced within the deadline");
    test.close().await;
}

#[tokio::test]
async fn recorder_retains_only_committed_state_changes_across_installations() {
    let test = TestDb::start().await;
    let db = test.db();
    let repo = sqlx::query_scalar!(
        r#"WITH shards AS (
               INSERT INTO storage_shards (kind, name, internal_url, external_url)
               VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                      ('repo', 'results', 'http://repo.test', 'https://repo.test')
               RETURNING id, kind
           ), project AS (
               INSERT INTO projects (name, src_shard_id, repo_shard_id)
               SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
               RETURNING id
           )
           INSERT INTO repositories (project_id, name)
           SELECT id, 'standard' FROM project RETURNING id AS "id!""#,
    )
    .fetch_one(db.pool())
    .await
    .expect("create a repository");
    let original = TransitionRecorder::install(db)
        .await
        .expect("install the recorder");

    let mut tx = db
        .pool()
        .begin()
        .await
        .expect("begin a publish transaction");
    let generation = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("insert a publishing row");
    tx.commit().await.expect("commit the publishing row");

    let reinstalled = TransitionRecorder::install(db)
        .await
        .expect("reinstall without clearing the log");
    let mut tx = db.pool().begin().await.expect("begin an abandoned publish");
    PgPublishedRepos
        .mark_failed(&mut tx, repo, generation, "rolled back")
        .await
        .expect("record an in-transaction failure");
    tx.rollback().await.expect("discard the failure");

    let mut tx = db
        .pool()
        .begin()
        .await
        .expect("begin a replacement publish");
    let replacement = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("advance the generation without changing state");
    PgPublishedRepos
        .mark_failed(&mut tx, repo, replacement, "committed")
        .await
        .expect("record the replacement's failure");
    tx.commit().await.expect("commit the replacement's failure");

    let records = reinstalled.take().await.expect("drain committed records");
    let actual = records
        .iter()
        .map(|row| (row.machine.as_str(), row.from.as_deref(), row.to.as_str()));
    assert!(
        actual.eq([
            ("published_repos", None, "publishing"),
            ("published_repos", Some("publishing"), "failed"),
        ]),
        "expected one committed insertion and one committed update in order, got {records:?}"
    );
    assert!(
        original
            .take()
            .await
            .expect("drain the shared log")
            .is_empty(),
        "previously returned records must not be returned again"
    );
    test.close().await;
}
