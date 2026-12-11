#![cfg(feature = "testing")]

use std::error::Error;
use std::num::NonZeroU32;
use std::pin::pin;
use std::time::Duration;

use obsr_db::events::{self, EventBatch, EventConsumer, NewEvent};
use obsr_db::tasks::{self, NewTask, PgTaskQueue};
use obsr_db::testing::TestDb;
use serde_json::json;
use sqlx::postgres::PgListener;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tokio::time::{sleep, timeout};

const BATCH: NonZeroU32 = NonZeroU32::new(16).expect("positive batch size");
const SINGLE: NonZeroU32 = NonZeroU32::MIN;
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[tokio::test]
async fn append_notifies_only_on_commit() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut listener = PgListener::connect(db.url()).await?;
    listener.listen("obsr_events").await?;
    let payload = json!({"project": "openSUSE:Factory"});

    let mut tx = pool.begin().await?;
    let rolled_back = events::append(
        &mut tx,
        &NewEvent {
            kind: "source.rolled_back",
            version: 1,
            payload: &payload,
        },
    )
    .await?;
    tx.rollback().await?;
    assert_eq!(stored_partition(pool, rolled_back).await?, None);
    assert!(
        timeout(Duration::from_millis(200), listener.recv())
            .await
            .is_err(),
        "a rolled-back append must not notify",
    );

    let mut tx = pool.begin().await?;
    let committed = events::append(
        &mut tx,
        &NewEvent {
            kind: "source.changed",
            version: 1,
            payload: &payload,
        },
    )
    .await?;
    tx.commit().await?;
    assert!(stored_partition(pool, committed).await?.is_some());
    let hint = timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("a committed append must notify")?;
    assert_eq!(hint.payload(), "source.changed");

    drop(listener);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn lower_id_committing_late_cannot_be_skipped() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    events::maintain_partitions(pool).await?;
    let consumer = EventConsumer::register(pool, "builds", None).await?;
    let mut slow = pool.begin().await?;
    let slow_id = append(&mut slow, "build.scheduled").await?;
    let mut fast = pool.begin().await?;
    let fast_id = append(&mut fast, "build.scheduled").await?;
    assert!(slow_id < fast_id);
    fast.commit().await?;

    let pending = consumer.begin(BATCH).await?;
    assert!(
        pending.events().is_empty(),
        "the committed higher ID is still beyond the low watermark"
    );
    pending.commit().await?;
    slow.commit().await?;

    let first = ready_batch(&consumer, SINGLE).await?;
    assert_eq!(first.events().first().map(|event| event.id), Some(slow_id));
    first.commit().await?;
    let second = ready_batch(&consumer, SINGLE).await?;
    assert_eq!(second.events().first().map(|event| event.id), Some(fast_id));
    second.commit().await?;

    db.close().await;
    Ok(())
}

#[tokio::test]
async fn filtered_group_retries_transactional_side_effects_and_resumes_after_commit() -> TestResult
{
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let kinds = ["source.changed".to_owned()];
    let consumer = EventConsumer::register(pool, "source-index", Some(&kinds)).await?;
    let replica = EventConsumer::register(pool, "source-index", Some(&kinds)).await?;

    let mut tx = pool.begin().await?;
    append(&mut tx, "build.scheduled").await?;
    let matching_id = append(&mut tx, "source.changed").await?;
    append(&mut tx, "build.scheduled").await?;
    tx.commit().await?;

    let mut first = ready_batch(&consumer, BATCH).await?;
    let (batch, connection) = first.parts();
    let [event] = batch else {
        panic!("expected only the matching event, got {batch:?}");
    };
    assert_eq!(event.id, matching_id);
    let task = NewTask::new("indexer", "source.index", &event.payload);
    tasks::enqueue(connection, &task).await?;

    let queue = PgTaskQueue::new(db.db());
    let lease = Duration::from_secs(30);
    let mut retry = {
        let mut contender = pin!(replica.begin(BATCH));
        assert!(
            timeout(Duration::from_millis(100), contender.as_mut())
                .await
                .is_err(),
            "the second replica must wait for the batch holding its cursor lock"
        );
        first.rollback().await?;
        contender.await?
    };
    assert!(
        queue.claim("indexer", 2, lease, "worker").await?.is_empty(),
        "rolling back a batch must also roll back its enqueued task"
    );

    let (batch, connection) = retry.parts();
    let [event] = batch else {
        panic!("expected redelivery of the matching event, got {batch:?}");
    };
    assert_eq!(event.id, matching_id);
    let task = NewTask::new("indexer", "source.index", &event.payload);
    let task_id = tasks::enqueue(connection, &task).await?;
    retry.commit().await?;

    let batch = consumer.begin(BATCH).await?;
    assert!(
        batch.events().is_empty(),
        "both replicas must see the committed cursor"
    );
    batch.commit().await?;
    let claimed = queue.claim("indexer", 2, lease, "worker").await?;
    let [task] = claimed.as_slice() else {
        panic!("expected one committed task, got {claimed:?}");
    };
    assert_eq!(task.id, task_id);
    assert_eq!(task.item.payload, json!({"example": true}));

    db.close().await;
    Ok(())
}

#[tokio::test]
async fn maintenance_precreates_months_and_repairs_default_without_redelivery() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let consumer = EventConsumer::register(pool, "history", None).await?;
    events::maintain_partitions(pool).await?;

    // Four months ahead still falls in DEFAULT even if the admin entry already ran.
    let deferred = insert_deferred(&mut *pool.acquire().await?, 4).await?;
    assert_eq!(
        stored_partition(pool, deferred).await?.as_deref(),
        Some("events_default")
    );

    let batch = ready_batch(&consumer, BATCH).await?;
    let [event] = batch.events() else {
        panic!("expected the deferred event, got {:?}", batch.events());
    };
    assert_eq!(event.id, deferred);
    assert_eq!(event.payload, json!({"deferred": true}));
    batch.commit().await?;
    assert_eq!(
        stored_partition(pool, deferred).await?.as_deref(),
        Some("events_default"),
        "regular polls must not force maintenance again on the same day"
    );

    sqlx::query("UPDATE event_partition_maintenance SET last_run = current_date - 1")
        .execute(pool)
        .await?;
    let restarted = EventConsumer::register(pool, "history", None).await?;
    let after_repair = restarted.begin(BATCH).await?;
    assert!(
        after_repair.events().is_empty(),
        "the daily repair must preserve the already-acknowledged cursor"
    );
    after_repair.commit().await?;
    let partition = stored_partition(pool, deferred)
        .await?
        .expect("daily maintenance must preserve the event");
    assert_ne!(
        partition, "events_default",
        "daily maintenance must reroute events"
    );
    for _ in 0..2 {
        events::maintain_partitions(pool).await?;
    }

    let mut prepared = sqlx::query_scalar::<_, String>(
        "INSERT INTO events (kind, version, payload, created_at)
         SELECT 'source.changed', 1, '{}', now() + n * interval '1 month'
         FROM generate_series(0, 2) AS months(n)
         RETURNING tableoid::regclass::text",
    )
    .fetch_all(pool)
    .await?;
    assert!(prepared.iter().all(|name| name != "events_default"));
    prepared.sort_unstable();
    prepared.dedup();
    assert_eq!(
        prepared.len(),
        3,
        "each month should have its own partition"
    );
    let batch = ready_batch(&consumer, BATCH).await?;
    assert_eq!(
        batch.events().len(),
        3,
        "repair must not replay an acked event"
    );
    assert!(batch.events().iter().all(|event| event.id != deferred));
    batch.commit().await?;

    db.close().await;
    Ok(())
}

#[tokio::test]
async fn idle_maintenance_finishes_with_open_append_and_consumer_transactions() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    events::maintain_partitions(pool).await?;
    let consumer = EventConsumer::register(pool, "history", None).await?;
    let batch = consumer.begin(BATCH).await?;
    let mut writer = pool.begin().await?;
    append(&mut writer, "source.changed").await?;

    for run_now in [true, false] {
        sqlx::query("UPDATE event_partition_maintenance SET last_run = NULL")
            .execute(pool)
            .await?;
        let default_rows = timeout(
            Duration::from_secs(2),
            sqlx::query_scalar::<_, Option<i64>>("SELECT events_maintain_partitions($1)")
                .bind(run_now)
                .fetch_one(pool),
        )
        .await
        .expect("idle maintenance must finish while both transactions are open")?;
        assert_eq!(
            default_rows,
            Some(0),
            "an idle pass must run to completion with run_now={run_now}"
        );
        let recorded = sqlx::query_scalar::<_, bool>(
            "SELECT last_run IS NOT NULL FROM event_partition_maintenance",
        )
        .fetch_one(pool)
        .await?;
        assert!(recorded, "an idle pass must record its completion");
    }

    writer.rollback().await?;
    batch.rollback().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn default_repair_rechecks_months_after_an_in_flight_writer_commits() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    events::maintain_partitions(pool).await?;
    let deferred = insert_deferred(&mut *pool.acquire().await?, 4).await?;
    assert_eq!(
        stored_partition(pool, deferred).await?.as_deref(),
        Some("events_default"),
        "a committed DEFAULT row must trigger the locked pass"
    );

    let mut writer = pool.begin().await?;
    let late = insert_deferred(&mut writer, 5).await?;
    maintain_after_blocker_commits(pool, writer, "AccessExclusiveLock").await?;

    for id in [deferred, late] {
        let partition = stored_partition(pool, id)
            .await?
            .expect("DEFAULT repair must preserve the event");
        assert_ne!(
            partition, "events_default",
            "DEFAULT repair must reroute event {id}"
        );
    }

    db.close().await;
    Ok(())
}

#[tokio::test]
async fn retention_accounts_for_lagging_and_concurrently_registered_consumers() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let fast = EventConsumer::register(pool, "fast", None).await?;
    let skipped = ["build.finished".to_owned()];
    let slow = EventConsumer::register(pool, "slow", Some(&skipped)).await?;
    let mut tx = pool.begin().await?;
    let old = insert_old(&mut tx).await?;
    tx.commit().await?;
    events::maintain_partitions(pool).await?;
    let old_partition = stored_partition(pool, old)
        .await?
        .expect("repair must preserve the expired event");
    assert_ne!(old_partition, "events_default");

    let batch = ready_batch(&fast, BATCH).await?;
    assert_eq!(batch.events().first().map(|event| event.id), Some(old));
    batch.commit().await?;
    events::maintain_partitions(pool).await?;
    assert_eq!(
        stored_partition(pool, old).await?.as_deref(),
        Some(old_partition.as_str()),
        "retention must honor the slowest cursor"
    );
    let batch = slow.begin(BATCH).await?;
    assert!(batch.events().is_empty());
    batch.commit().await?;

    let mut registration = pool.begin().await?;
    sqlx::query("INSERT INTO event_consumers (name) VALUES ('newcomer')")
        .execute(&mut *registration)
        .await?;
    maintain_after_blocker_commits(pool, registration, "ExclusiveLock").await?;

    let newcomer = EventConsumer::register(pool, "newcomer", None).await?;
    let batch = newcomer.begin(BATCH).await?;
    assert_eq!(batch.events().first().map(|event| event.id), Some(old));
    batch.commit().await?;
    events::maintain_partitions(pool).await?;
    assert_eq!(
        stored_partition(pool, old).await?,
        None,
        "all groups have passed the expired partition, including the filtered group"
    );

    db.close().await;
    Ok(())
}

#[tokio::test]
async fn retention_rechecks_rows_after_an_in_flight_writer_commits() -> TestResult {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let consumer = EventConsumer::register(pool, "history", None).await?;
    let mut tx = pool.begin().await?;
    let first = insert_old(&mut tx).await?;
    tx.commit().await?;
    events::maintain_partitions(pool).await?;
    let batch = ready_batch(&consumer, BATCH).await?;
    assert_eq!(batch.events().first().map(|event| event.id), Some(first));
    batch.commit().await?;

    let mut writer = pool.begin().await?;
    let late = sqlx::query_scalar::<_, i64>(
        "INSERT INTO events (kind, version, payload, created_at)
         SELECT kind, version, payload, created_at FROM events WHERE id = $1
         RETURNING id",
    )
    .bind(first)
    .fetch_one(&mut *writer)
    .await?;
    maintain_after_blocker_commits(pool, writer, "AccessExclusiveLock").await?;

    let batch = ready_batch(&consumer, BATCH).await?;
    assert_eq!(batch.events().first().map(|event| event.id), Some(late));
    batch.commit().await?;
    events::maintain_partitions(pool).await?;
    assert_eq!(stored_partition(pool, late).await?, None);

    db.close().await;
    Ok(())
}

async fn maintain_after_blocker_commits(
    pool: &PgPool,
    mut blocker: Transaction<'_, Postgres>,
    lock_mode: &str,
) -> TestResult {
    let blocker_pid = sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await?;
    let mut maintenance = pin!(events::maintain_partitions(pool));
    tokio::select! {
        result = &mut maintenance => {
            panic!("maintenance returned before waiting for {lock_mode}: {result:?}");
        }
        waited = timeout(Duration::from_secs(2), async {
            loop {
                let blocked = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (
                         SELECT FROM pg_locks WHERE NOT granted AND mode = $2
                           AND $1 = ANY(pg_blocking_pids(pid))
                     )",
                )
                .bind(blocker_pid)
                .bind(lock_mode)
                .fetch_one(pool)
                .await?;
                if blocked {
                    return Ok::<_, sqlx::Error>(());
                }
                sleep(Duration::from_millis(10)).await;
            }
        }) => waited.expect("must observe maintenance waiting for the blocker")?,
    }

    blocker.commit().await?;
    maintenance.await?;
    Ok(())
}

async fn ready_batch(consumer: &EventConsumer, limit: NonZeroU32) -> TestResult<EventBatch<'_>> {
    // Other databases on the same test server can also hold back the snapshot xmin.
    timeout(Duration::from_secs(5), async {
        loop {
            let batch = consumer.begin(limit).await?;
            if !batch.events().is_empty() {
                return Ok(batch);
            }
            batch.commit().await?;
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await?
}

async fn append(connection: &mut PgConnection, kind: &str) -> Result<i64, sqlx::Error> {
    events::append(
        connection,
        &NewEvent {
            kind,
            version: 1,
            payload: &json!({"example": true}),
        },
    )
    .await
}

async fn insert_deferred(
    connection: &mut PgConnection,
    months_ahead: i32,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO events (kind, version, payload, created_at)
         VALUES ('source.changed', 1, '{\"deferred\":true}',
                 date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                    + make_interval(months => $1))
         RETURNING id",
    )
    .bind(months_ahead)
    .fetch_one(connection)
    .await
}

async fn insert_old(connection: &mut PgConnection) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO events (kind, version, payload, created_at)
         VALUES ('source.changed', 1, '{}', date_trunc('month', now()) - interval '8 months')
         RETURNING id",
    )
    .fetch_one(connection)
    .await
}

async fn stored_partition(pool: &PgPool, id: i64) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT tableoid::regclass::text FROM events WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}
