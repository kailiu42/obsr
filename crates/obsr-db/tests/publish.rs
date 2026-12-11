#![cfg(feature = "testing")]

use obsr_db::publish::{
    PgPublishedRepos, PublishError, PublishInputs, PublishState, PublishedRepoRepository,
};
use obsr_db::testing::TestDb;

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
