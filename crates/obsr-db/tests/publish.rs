#![cfg(feature = "testing")]

use obsr_db::publish::{
    PgPublishedRepos, PublishError, PublishInputs, PublishState, PublishedRepoRepository,
};
use obsr_db::testing::TestDb;
use obsr_db::transitions::StateMachine;

#[path = "common/transitions.rs"]
mod transitions;

use transitions::Trace;

async fn fixture() -> (TestDb, i64) {
    let db = TestDb::start().await;
    let repository_id = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'http://src.test', 'https://src.test'),
                    ('repo', 'results', 'http://repo.test', 'https://repo.test')
             RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
             RETURNING id
         )
         INSERT INTO repositories (project_id, name) SELECT id, 'standard' FROM project RETURNING id",
    )
    .fetch_one(db.db().pool())
    .await
    .expect("create repository");
    (db, repository_id)
}

#[tokio::test]
async fn publish_state_machine_matches_committed_cas_updates() {
    #[derive(Debug)]
    enum Operation {
        Begin,
        SwitchSnapshot,
        MarkFailed,
        Unpublish,
    }
    use Operation::{Begin, MarkFailed, SwitchSnapshot, Unpublish};
    use PublishState::{Failed, Published, Publishing, Unpublished};

    let (db, repo) = fixture().await;
    let pool = db.db().pool();
    let mut trace = Trace::install(db.db()).await;

    let inputs = PublishInputs::new();
    let mut generation = 0;
    let mut previous = None;

    // A rejected operation uses the current generation, so it exercises the state guard.
    for (operation, expected) in [
        (Begin, Some(Publishing)),
        (Begin, Some(Publishing)),
        (SwitchSnapshot, Some(Published)),
        (SwitchSnapshot, None),
        (MarkFailed, None),
        (Unpublish, Some(Unpublished)),
        (Unpublish, Some(Unpublished)),
        (SwitchSnapshot, None),
        (MarkFailed, None),
        (Begin, Some(Publishing)),
        (MarkFailed, Some(Failed)),
        (SwitchSnapshot, None),
        (MarkFailed, None),
        (Begin, Some(Publishing)),
        (Unpublish, Some(Unpublished)),
        (Begin, Some(Publishing)),
        (SwitchSnapshot, Some(Published)),
        (Begin, Some(Publishing)),
        (MarkFailed, Some(Failed)),
        (Unpublish, Some(Unpublished)),
    ] {
        let mut tx = pool.begin().await.expect("begin publisher transaction");
        let result = match operation {
            Begin => PgPublishedRepos.begin(&mut tx, repo).await,
            SwitchSnapshot => {
                PgPublishedRepos
                    .switch_snapshot(&mut tx, repo, generation, "snapshot-1", &inputs)
                    .await
            }
            MarkFailed => {
                PgPublishedRepos
                    .mark_failed(&mut tx, repo, generation, "metadata write failed")
                    .await
            }
            Unpublish => PgPublishedRepos.unpublish(&mut tx, repo, generation).await,
        };
        if let Some(next_state) = expected {
            let next_generation =
                result.unwrap_or_else(|err| panic!("{operation:?} from {previous:?}: {err}"));
            assert!(
                next_generation > generation,
                "{operation:?} from {previous:?} did not advance generation {generation}"
            );
            if previous == expected {
                let row = PgPublishedRepos
                    .get(&mut tx, repo)
                    .await
                    .expect("load publication after a same-state operation")
                    .expect("publication still exists");
                assert_eq!(row.state, next_state, "{operation:?} changed state");
                assert_eq!(
                    row.generation, next_generation,
                    "{operation:?} did not persist the new generation"
                );
            }
            generation = next_generation;
        } else {
            assert!(
                matches!(result, Err(PublishError::StaleGeneration)),
                "{operation:?} from {previous:?} at generation {generation}: {result:?}"
            );
        }
        tx.commit().await.expect("commit publisher operation");

        match expected {
            Some(next_state) if previous != expected => {
                trace
                    .expect(&[(
                        PublishState::MACHINE,
                        previous.map(StateMachine::as_str),
                        next_state.as_str(),
                    )])
                    .await;
                previous = expected;
            }
            _ => trace.expect(&[]).await,
        }
    }
    trace.assert_complete::<PublishState>();
}

#[tokio::test]
async fn stale_publishers_cannot_switch_fail_or_unpublish_a_newer_snapshot() {
    let (db, repo) = fixture().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin publisher transaction");
    let inputs = PublishInputs::from([
        ("x86_64".parse().expect("valid arch"), 5),
        ("aarch64".parse().expect("valid arch"), 8),
    ]);

    let old = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start old publish");
    let current = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start replacement publish");
    assert!(current > old);
    assert!(matches!(
        PgPublishedRepos
            .switch_snapshot(&mut tx, repo, old, "snapshot-old", &inputs)
            .await,
        Err(PublishError::StaleGeneration)
    ));
    assert!(matches!(
        PgPublishedRepos
            .mark_failed(&mut tx, repo, old, "old failure")
            .await,
        Err(PublishError::StaleGeneration)
    ));
    assert!(matches!(
        PgPublishedRepos.unpublish(&mut tx, repo, old).await,
        Err(PublishError::StaleGeneration)
    ));
    let published = PgPublishedRepos
        .switch_snapshot(&mut tx, repo, current, "snapshot-2", &inputs)
        .await
        .expect("switch current snapshot");
    assert!(matches!(
        PgPublishedRepos.unpublish(&mut tx, repo, current).await,
        Err(PublishError::StaleGeneration)
    ));
    assert!(matches!(
        PgPublishedRepos
            .mark_failed(&mut tx, repo, published, "late failure")
            .await,
        Err(PublishError::StaleGeneration)
    ));
    let before = PgPublishedRepos
        .get(&mut tx, repo)
        .await
        .expect("load published snapshot")
        .expect("publication exists");
    assert_eq!(before.current_snapshot.as_deref(), Some("snapshot-2"));
    assert_eq!(before.inputs, inputs);
    assert_eq!(before.state, PublishState::Published);

    let retry = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start next publish");
    assert!(matches!(
        PgPublishedRepos
            .mark_failed(&mut tx, repo, retry, "metadata\0write failed")
            .await,
        Err(PublishError::InvalidDiagnostic)
    ));
    let failed_generation = PgPublishedRepos
        .mark_failed(&mut tx, repo, retry, "metadata write failed")
        .await
        .expect("record failure");
    let failed = PgPublishedRepos
        .get(&mut tx, repo)
        .await
        .expect("load failed operation")
        .expect("publication exists");
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(failed.last_error.as_deref(), Some("metadata write failed"));
    assert_eq!(failed.current_snapshot, before.current_snapshot);
    assert_eq!(failed.inputs, before.inputs);
    assert_eq!(failed.published_at, before.published_at);

    let pending = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("start in-flight publish");
    assert!(matches!(
        PgPublishedRepos
            .unpublish(&mut tx, repo, failed_generation)
            .await,
        Err(PublishError::StaleGeneration)
    ));
    let cleared = PgPublishedRepos
        .unpublish(&mut tx, repo, pending)
        .await
        .expect("clear current snapshot");
    assert!(matches!(
        PgPublishedRepos
            .switch_snapshot(&mut tx, repo, pending, "snapshot-late", &inputs)
            .await,
        Err(PublishError::StaleGeneration)
    ));
    tx.commit().await.expect("commit publication updates");
    let mut reader = db.db().pool().acquire().await.expect("open reader");
    let row = PgPublishedRepos
        .get(&mut reader, repo)
        .await
        .expect("read committed unpublish")
        .expect("publication exists");
    assert_eq!(row.generation, cleared);
    assert_eq!(row.state, PublishState::Unpublished);
    assert_eq!(row.current_snapshot, None);
    assert_eq!(row.published_at, None);
    assert_eq!(row.last_error, None);
    assert!(row.inputs.is_empty());
}

#[tokio::test]
async fn snapshot_pointers_must_be_safe_directory_names() {
    let (db, repo) = fixture().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin publisher transaction");
    let generation = PgPublishedRepos
        .begin(&mut tx, repo)
        .await
        .expect("begin publish");
    let inputs = PublishInputs::new();
    for name in [
        "",
        ".",
        "..",
        "../escape",
        "/absolute",
        "nested/name",
        "name\\nested",
        "x\n",
    ] {
        assert!(matches!(
            PgPublishedRepos
                .switch_snapshot(&mut tx, repo, generation, name, &inputs)
                .await,
            Err(PublishError::InvalidSnapshot)
        ));
    }
    PgPublishedRepos
        .switch_snapshot(&mut tx, repo, generation, "snapshot-a9.1", &inputs)
        .await
        .expect("switch to valid snapshot after rejecting invalid names");
    tx.commit().await.expect("commit snapshot");

    let error = sqlx::query(
        "UPDATE published_repos SET current_snapshot = '../escape' WHERE repository_id = $1",
    )
    .bind(repo)
    .execute(pool)
    .await
    .expect_err("schema also rejects path traversal");
    assert_eq!(
        error.as_database_error().and_then(|e| e.constraint()),
        Some("published_repos_snapshot_check")
    );
}
