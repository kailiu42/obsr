#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::pool::Db;
use obsr_db::search::backfill::{self, BackfillRequest, IndexState, QUEUE, Report, scan_batch};
use obsr_db::tasks::{PgTaskQueue, TaskFailure};
use obsr_db::testing::TestDb;
use serde::Deserialize as _;
use sqlx::PgPool;

#[tokio::test]
async fn preflight_distinguishes_an_interrupted_index_from_a_missing_one() {
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    sqlx::query("CREATE TABLE projects (name text)")
        .execute(pool)
        .await
        .expect("create fixture relation");
    sqlx::query("INSERT INTO projects VALUES ('duplicate'), ('duplicate')")
        .execute(pool)
        .await
        .expect("seed rows that interrupt an index build");
    sqlx::query(
        "CREATE UNIQUE INDEX CONCURRENTLY projects_search_name_trgm_idx ON projects (name)",
    )
    .execute(pool)
    .await
    .expect_err("duplicate key must leave an invalid concurrent index");
    let installed_before: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_extension WHERE extname = 'pg_trgm')")
            .fetch_one(pool)
            .await
            .expect("read extension installation state");
    let report = backfill::preflight(fixture.db())
        .await
        .expect("preflight partial schema");
    assert_eq!(report.trigram.installed, installed_before);
    let state = |name: &str| {
        report
            .indexes
            .iter()
            .find(|index| index.name == name)
            .expect("search index has an inventory entry")
            .state
    };
    assert_eq!(state("projects_search_name_trgm_idx"), IndexState::Invalid);
    assert_eq!(state("projects_search_title_trgm_idx"), IndexState::Missing);
    assert_eq!(state("tasks_search_backfill_id_idx"), IndexState::Missing);
    assert_eq!(
        backfill::preflight(fixture.db())
            .await
            .expect("repeat preflight"),
        report,
        "preflight must not install the extension or repair the invalid index"
    );
    fixture.close().await;
}

#[tokio::test]
async fn resumes_at_the_checkpoint_and_repairs_missing_current_versions() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let pool = db.pool();
    let (first, second, repository) = targets(pool).await;
    let old_head = revision(pool, first, 1).await;
    let other_head = revision(pool, second, 1).await;

    // Leave the checkpoint between packages, as if the admin process stopped
    // after the commit, and let a worker acquire the first request.
    assert_eq!(scan_batch(db, 1).await.expect("first page"), None);
    let queue = PgTaskQueue::new(db);
    let mut claims = queue
        .claim(QUEUE, 10, Duration::from_secs(30), "test-worker")
        .await
        .expect("claim the committed page");
    assert_eq!(claims.len(), 1, "later objects must not be queued yet");
    let old_claim = claims.pop().expect("the first page is visible to a worker");
    assert_eq!(old_claim.item.kind, QUEUE);
    assert_eq!(
        BackfillRequest::deserialize(&old_claim.item.payload).expect("decode the worker payload"),
        BackfillRequest::Source {
            package_id: first,
            revision_id: old_head,
        }
    );

    let head = revision(pool, first, 2).await;
    let report = finish(db).await;
    assert_eq!(counts(report), (3, 0, 3, 1));

    // The next sweep repairs the earlier ID, but does not duplicate queued work.
    let repaired = finish(db).await;
    assert_eq!(counts(repaired), (3, 0, 1, 1));
    let claims = queue
        .claim(QUEUE, 10, Duration::from_secs(30), "test-worker")
        .await
        .expect("claim the remaining current versions");
    assert_eq!(claims.len(), 3);
    let steady = finish(db).await;
    assert_eq!(steady.enqueued, 0, "running work must not be duplicated");

    for claim in claims {
        match BackfillRequest::deserialize(&claim.item.payload).expect("decode repair payload") {
            BackfillRequest::Source {
                package_id,
                revision_id,
            } if package_id == first => {
                assert_eq!(revision_id, head);
                // A failed request is not complete and can be retried by another sweep.
                queue
                    .fail(
                        &claim,
                        &TaskFailure::Permanent("fixture read failed".into()),
                    )
                    .await
                    .expect("fail the current request");
            }
            BackfillRequest::Source {
                package_id,
                revision_id,
            } => {
                assert_eq!((package_id, revision_id), (second, other_head));
                sqlx::query("INSERT INTO source_search_batches VALUES ($1, $2)")
                    .bind(second)
                    .bind(other_head)
                    .execute(pool)
                    .await
                    .expect("mark an empty source projection complete");
                queue.complete(&claim).await.expect("ack source projection");
            }
            BackfillRequest::Published {
                repository_id,
                generation,
                snapshot,
            } => {
                assert_eq!(
                    (repository_id, generation, snapshot.as_str()),
                    (repository, 2, "old")
                );
                // A new publish attempt changes generation even while the old
                // snapshot is still served. The old task must not block a repair.
                sqlx::query("UPDATE published_repos SET generation = 3 WHERE repository_id = $1")
                    .bind(repository)
                    .execute(pool)
                    .await
                    .expect("fence the published request");
            }
            other => panic!("unexpected request {other:?}"),
        }
    }
    let retried = finish(db).await;
    assert_eq!(counts(retried), (2, 1, 2, 2));
    let repaired_claims = queue
        .claim(QUEUE, 10, Duration::from_secs(30), "test-worker")
        .await
        .expect("claim repaired work");
    assert_eq!(repaired_claims.len(), 2);
    let published = repaired_claims
        .iter()
        .find(|claim| {
            matches!(
                BackfillRequest::deserialize(&claim.item.payload).expect("decode repair"),
                BackfillRequest::Published {
                    repository_id,
                    generation: 3,
                    ref snapshot,
                } if repository_id == repository && snapshot == "old"
            )
        })
        .expect("repair must use the new generation and the still-served snapshot");
    sqlx::query("INSERT INTO published_search_batches VALUES ($1, 'old')")
        .bind(repository)
        .execute(pool)
        .await
        .expect("mark an empty published projection complete");
    queue.complete(published).await.expect("ack publication");
    sqlx::query("UPDATE published_repos SET generation = 4 WHERE repository_id = $1")
        .bind(repository)
        .execute(pool)
        .await
        .expect("bump generation without changing the complete snapshot");
    assert_eq!(counts(finish(db).await), (1, 2, 0, 2));
    fixture.close().await;
}

#[tokio::test]
async fn resumes_stale_task_pages_with_the_prior_count() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let pool = db.pool();
    let (first, second, _) = targets(pool).await;
    revision(pool, first, 1).await;
    revision(pool, second, 1).await;

    assert_eq!(scan_batch(db, 1).await.expect("first source page"), None);
    let queue = PgTaskQueue::new(db);
    let first_task = queue
        .claim(QUEUE, 1, Duration::from_secs(30), "test-worker")
        .await
        .expect("claim the first source request")
        .pop()
        .expect("the first source request was queued");
    for page in [
        "second source page",
        "headless source page",
        "publication page",
    ] {
        assert_eq!(scan_batch(db, 1).await.expect(page), None, "{page}");
    }
    revision(pool, first, 2).await;
    revision(pool, second, 2).await;
    assert_eq!(
        scan_batch(db, 1).await.expect("first stale-task page"),
        None
    );

    // The worker settles the first stale request while the admin scan is stopped.
    // Its committed count must survive even though the task is no longer active.
    queue
        .complete(&first_task)
        .await
        .expect("discard the obsolete request");
    assert_eq!(
        scan_batch(db, 1).await.expect("second stale-task page"),
        None
    );
    let report = scan_batch(db, 1)
        .await
        .expect("scan the current publication task")
        .expect("the third task closes the sweep");
    assert_eq!(counts(report), (3, 0, 3, 2));
    fixture.close().await;
}

#[tokio::test]
async fn fresh_sweep_finds_a_new_head_behind_a_completed_page() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let pool = db.pool();
    let (first, _, repository) = targets(pool).await;
    let old_head = revision(pool, first, 1).await;
    sqlx::query("INSERT INTO source_search_batches VALUES ($1, $2)")
        .bind(first)
        .bind(old_head)
        .execute(pool)
        .await
        .expect("mark the initial HEAD complete");
    sqlx::query("INSERT INTO published_search_batches VALUES ($1, 'old')")
        .bind(repository)
        .execute(pool)
        .await
        .expect("mark the current publication complete");

    assert_eq!(
        scan_batch(db, 1).await.expect("scan the completed HEAD"),
        None
    );
    let head = revision(pool, first, 2).await;
    assert_eq!(counts(finish(db).await), (0, 2, 0, 0));
    assert_eq!(counts(finish(db).await), (1, 1, 1, 0));
    let claims = PgTaskQueue::new(db)
        .claim(QUEUE, 10, Duration::from_secs(30), "test-worker")
        .await
        .expect("claim the work from the fresh sweep");
    let [claim] = claims.as_slice() else {
        panic!("expected only the new HEAD to be queued, got {claims:?}");
    };
    assert_eq!(
        BackfillRequest::deserialize(&claim.item.payload).expect("decode the new HEAD request"),
        BackfillRequest::Source {
            package_id: first,
            revision_id: head,
        }
    );
    fixture.close().await;
}

fn counts(report: Report) -> (i64, i64, i64, i64) {
    (
        report.pending,
        report.completed,
        report.enqueued,
        report.stale,
    )
}

async fn finish(db: &Db) -> Report {
    for _ in 0..8 {
        if let Some(report) = scan_batch(db, 1).await.expect("resume discovery") {
            return report;
        }
    }
    panic!("one-ID pages must finish the fixture sweep");
}

async fn revision(pool: &PgPool, package: i64, revision: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO source_revisions (package_id, rev, srcmd5, user_login)
         VALUES ($1, $2, repeat('0', 32), 'fixture') RETURNING id",
    )
    .bind(package)
    .bind(revision)
    .fetch_one(pool)
    .await
    .expect("insert source revision")
}

async fn targets(pool: &PgPool) -> (i64, i64, i64) {
    let mut tx = pool.begin().await.expect("begin fixture");
    let project: i64 = sqlx::query_scalar(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test')
             RETURNING id, kind
         )
         INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'Test', s.id, r.id FROM shards s, shards r WHERE s.kind = 'src' AND r.kind = 'repo'
         RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("create project");
    let mut package_ids = [0; 3];
    for (id, name) in package_ids.iter_mut().zip(["first", "second", "no-head"]) {
        *id = sqlx::query_scalar(
            "INSERT INTO packages (project_id, name) VALUES ($1, $2) RETURNING id",
        )
        .bind(project)
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .expect("create package");
    }
    sqlx::query(
        "INSERT INTO source_trees (package_id, srcmd5)
         SELECT id, repeat('0', 32) FROM packages WHERE project_id = $1 AND name <> 'no-head'",
    )
    .bind(project)
    .execute(&mut *tx)
    .await
    .expect("insert source trees");
    let repository = sqlx::query_scalar(
        "WITH repo AS (
             INSERT INTO repositories (project_id, name) VALUES ($1, 'standard') RETURNING id
         )
         INSERT INTO published_repos (repository_id, current_snapshot, published_at, generation, state)
         SELECT id, 'old', now(), 2, 'publishing' FROM repo RETURNING repository_id",
    )
    .bind(project)
    .fetch_one(&mut *tx)
    .await
    .expect("create current snapshot");
    tx.commit().await.expect("commit fixture");
    (package_ids[0], package_ids[1], repository)
}
