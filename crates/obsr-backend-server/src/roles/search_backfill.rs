use anyhow::Result;
use obsr_db::events::{self, NewEvent};
use obsr_db::search::backfill;
use obsr_db::testing::TestDb;
use obsr_model::types::{Rev, SrcMd5};
use sqlx::PgPool;

use super::*;

const FIRST_DIGEST: &str = "00000000000000000000000000000001";
const SECOND_DIGEST: &str = "00000000000000000000000000000002";

#[tokio::test]
async fn admin_routes_both_volume_kinds_and_discards_superseded_work() -> Result<()> {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let pool = db.pool();
    seed(pool).await?;
    let old = revision(pool, 101, 1, FIRST_DIGEST).await?;
    let other = revision(pool, 102, 1, FIRST_DIGEST).await?;
    let mut report = None;
    for _ in 0..8 {
        report = backfill::scan_batch(db, 16).await?;
        if report.is_some() {
            break;
        }
    }
    assert_eq!(
        report.context("discovery sweep did not finish")?.enqueued,
        3
    );
    let latest = revision(pool, 101, 2, SECOND_DIGEST).await?;

    let queue = PgTaskQueue::new(db);
    let dispatcher = Dispatcher(db.clone(), queue.clone());
    let tasks = claim(&queue, QUEUE).await?;
    assert_eq!(tasks.len(), 3);
    for task in tasks {
        dispatcher.handle(&task).await?;
        // A redelivery between destination enqueue and acknowledgement must not
        // fan out another pending item on the same destination volume.
        dispatcher.handle(&task).await?;
        queue.complete(&task).await?;
    }
    assert!(claim(&queue, &source_queue(11)).await?.is_empty());
    let source = claim(&queue, &source_queue(12)).await?;
    assert_eq!(source.len(), 1);
    assert_eq!(
        decode(&source[0].item)?,
        BackfillRequest::Source {
            package_id: 102,
            revision_id: other
        },
    );
    assert!(claim(&queue, &published_queue(21)).await?.is_empty());
    let published = claim(&queue, &published_queue(22)).await?;
    assert_eq!(published.len(), 1);
    assert_eq!(
        decode(&published[0].item)?,
        BackfillRequest::Published {
            repository_id: 200,
            generation: 2,
            snapshot: "served".into(),
        },
    );

    assert_ne!(old, latest);
    assert_eq!(source_shard(db, 101, latest).await?, Some(11));
    let complete: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM source_search_batches)
              + (SELECT count(*) FROM published_search_batches)",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(
        complete, 0,
        "forwarding does not mark a projection complete"
    );
    let mut tx = pool.begin().await?;
    PgSearchProjection
        .record_source(
            &mut tx,
            SourceVersion {
                package_id: 102,
                revision_id: other,
            },
            Default::default(),
        )
        .await?;
    PgSearchProjection
        .backfill_published(
            &mut tx,
            PublishedVersion {
                repository_id: 200,
                generation: 2,
                snapshot: "served",
            },
            &[],
        )
        .await?;
    tx.commit().await?;
    for task in [&source[0], &published[0]] {
        dispatcher.handle(task).await?;
    }
    assert!(
        claim(&queue, &source_queue(12)).await?.is_empty(),
        "an already-complete source replay must not enqueue onto the volume"
    );
    assert!(
        claim(&queue, &published_queue(22)).await?.is_empty(),
        "an already-complete publication replay must not enqueue onto the volume"
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn replaying_late_or_duplicate_events_only_routes_the_matching_head() -> Result<()> {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let pool = db.pool();
    seed(pool).await?;
    revision(pool, 101, 1, FIRST_DIGEST).await?;
    let head = revision(pool, 101, 2, SECOND_DIGEST).await?;
    let other = revision(pool, 102, 1, FIRST_DIGEST).await?;
    append(pool, "One", 2, SECOND_DIGEST).await?;
    append(pool, "One", 1, FIRST_DIGEST).await?;
    append(pool, "One", 2, FIRST_DIGEST).await?;
    append(pool, "Two", 1, FIRST_DIGEST).await?;
    append(pool, "One", 2, SECOND_DIGEST).await?;
    let kinds = [SourceChangedV1::TYPE.to_owned()];
    let consumer = EventConsumer::register(pool, CONSUMER, Some(&kinds)).await?;
    // xmin can lag behind these commits while another fixture has a transaction
    // open on the same PostgreSQL server. Drain whatever prefix is deliverable.
    let count = time::timeout(Duration::from_secs(10), async {
        let mut count = 0;
        let mut poll = time::interval(Duration::from_millis(25));
        while count < 5 {
            poll.tick().await;
            count += source_batch(&consumer).await?;
        }
        Ok::<_, anyhow::Error>(count)
    })
    .await??;
    assert_eq!(count, 5);
    assert_eq!(source_batch(&consumer).await?, 0);

    let queue = PgTaskQueue::new(db);
    for (shard, package_id, revision_id) in [(11, 101, head), (12, 102, other)] {
        let tasks = claim(&queue, &source_queue(shard)).await?;
        assert_eq!(tasks.len(), 1);
        assert_eq!(
            decode(&tasks[0].item)?,
            BackfillRequest::Source {
                package_id,
                revision_id
            }
        );
    }
    fixture.close().await;
    Ok(())
}

async fn claim(queue: &PgTaskQueue, name: &str) -> Result<Vec<Claim<Task>>> {
    Ok(queue
        .claim(name, 16, Duration::from_secs(30), "search-test")
        .await?)
}

async fn seed(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(
        "INSERT INTO storage_shards (id, kind, name, internal_url, external_url)
         OVERRIDING SYSTEM VALUE
         VALUES (11, 'src', 's1', 'https://s1.test', 'https://s1.test'),
                (12, 'src', 's2', 'https://s2.test', 'https://s2.test'),
                (21, 'repo', 'r1', 'https://r1.test', 'https://r1.test'),
                (22, 'repo', 'r2', 'https://r2.test', 'https://r2.test');
         INSERT INTO projects (id, name, src_shard_id, repo_shard_id) OVERRIDING SYSTEM VALUE
         VALUES (1, 'One', 11, 21), (2, 'Two', 12, 22);
         INSERT INTO packages (id, project_id, name) OVERRIDING SYSTEM VALUE
         VALUES (101, 1, 'pkg'), (102, 2, 'pkg');
         INSERT INTO repositories (id, project_id, name) OVERRIDING SYSTEM VALUE
         VALUES (200, 2, 'standard');
         INSERT INTO published_repos (repository_id, current_snapshot, generation, state, published_at, inputs)
         VALUES (200, 'served', 2, 'published', now(), '{\"x86_64\":1}')",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn revision(pool: &PgPool, package: i64, revision: i64, digest: &str) -> Result<i64> {
    sqlx::query("INSERT INTO source_trees (package_id, srcmd5) VALUES ($1, $2)")
        .bind(package)
        .bind(digest)
        .execute(pool)
        .await?;
    Ok(sqlx::query_scalar(
        "INSERT INTO source_revisions (package_id, rev, srcmd5, user_login)
         VALUES ($1, $2, $3, 'fixture') RETURNING id",
    )
    .bind(package)
    .bind(revision)
    .bind(digest)
    .fetch_one(pool)
    .await?)
}

async fn append(pool: &PgPool, project: &str, rev: u64, digest: &str) -> Result<()> {
    let mut event = SourceChangedV1::new(project.parse()?, "pkg".parse()?, SourceChange::Commit);
    event.rev = Some(Rev::new(rev));
    event.srcmd5 = Some(digest.parse::<SrcMd5>()?);
    let payload = serde_json::to_value(event)?;
    events::append(
        &mut *pool.acquire().await?,
        &NewEvent {
            kind: SourceChangedV1::TYPE,
            version: i16::try_from(SourceChangedV1::VERSION)?,
            payload: &payload,
        },
    )
    .await?;
    Ok(())
}
