use std::num::NonZeroU32;
use std::time::Duration;

use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::{Event, READ_COMMITTED, partitions};

const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MAINTENANCE_RECHECK: Duration = Duration::from_secs(60);

/// A named outbox consumer group sharing a durable cursor across replicas.
#[derive(Debug)]
pub struct EventConsumer {
    pool: PgPool,
    name: String,
    kinds: Option<Vec<String>>,
    next_maintenance: Mutex<Option<Instant>>,
}

impl EventConsumer {
    /// Register a group at the beginning of the retained history, or reopen its cursor.
    ///
    /// `None` receives every kind. A filter is a list of exact event kind names;
    /// events outside the filter are skipped permanently for this group. All
    /// replicas must use the same filter; use a different name to add kinds.
    ///
    /// # Errors
    ///
    /// Returns a database error if registration fails.
    pub async fn register(
        pool: &PgPool,
        name: &str,
        kinds: Option<&[String]>,
    ) -> Result<Self, sqlx::Error> {
        sqlx::query!(
            "INSERT INTO event_consumers (name) VALUES ($1) ON CONFLICT (name) DO NOTHING",
            name,
        )
        .execute(pool)
        .await?;
        Ok(Self {
            pool: pool.clone(),
            name: name.to_owned(),
            kinds: kinds.map(<[String]>::to_vec),
            next_maintenance: Mutex::new(None),
        })
    }

    /// Lock the group cursor and read up to `limit` events in stable delivery order.
    ///
    /// Call this again after notifications and periodically even when no hints arrive.
    /// Only events below PostgreSQL's snapshot low watermark can be delivered: a
    /// long transaction may delay delivery, but cannot cause a late commit to be skipped.
    ///
    /// # Errors
    ///
    /// Returns a database error if the transaction cannot start or the reads fail.
    pub async fn begin(&self, limit: NonZeroU32) -> Result<EventBatch<'_>, sqlx::Error> {
        self.maintain_if_due().await;
        let mut tx = self.pool.begin_with(READ_COMMITTED).await?;
        // Pin the partition layout before taking the cursor and event snapshots.
        // Otherwise a concurrent DEFAULT repair can move rows between those snapshots.
        sqlx::query!("LOCK TABLE ONLY events IN ACCESS SHARE MODE")
            .execute(&mut *tx)
            .await?;
        let cursor = sqlx::query!(
            r#"SELECT last_tx_id::text AS "tx_id!", last_id,
                      pg_snapshot_xmin(pg_current_snapshot())::text AS "xmin!"
               FROM event_consumers WHERE name = $1 FOR UPDATE"#,
            self.name,
        )
        .fetch_one(&mut *tx)
        .await?;
        let events = sqlx::query_as!(
            Event,
            r#"SELECT id, created_at, kind, version, payload, tx_id::text AS "tx_id!"
               FROM events
               WHERE (tx_id, id) > ($1::text::xid8, $2)
                 AND tx_id < $3::text::xid8
                 AND ($4::text[] IS NULL OR kind = ANY($4))
               ORDER BY tx_id, id LIMIT $5"#,
            cursor.tx_id,
            cursor.last_id,
            cursor.xmin,
            self.kinds.as_deref(),
            i64::from(limit.get()),
        )
        .fetch_all(&mut *tx)
        .await?;

        // A short batch exhausted the matching prefix. Acknowledge nonmatching
        // events too, but keep IDs from transactions exactly at xmin eligible.
        let watermark = cursor.xmin;
        let reached_watermark = events.len() < limit.get() as usize;
        Ok(EventBatch {
            consumer: &self.name,
            tx,
            events,
            watermark,
            reached_watermark,
        })
    }

    async fn maintain_if_due(&self) {
        let Ok(mut next) = self.next_maintenance.try_lock() else {
            return;
        };
        if next.is_some_and(|at| at > Instant::now()) {
            return;
        }
        let interval = match partitions::maintain(&self.pool, false).await {
            Ok(true) => MAINTENANCE_INTERVAL,
            Ok(false) => MAINTENANCE_RECHECK,
            Err(error) => {
                tracing::warn!(%error, "outbox partition maintenance failed");
                MAINTENANCE_RECHECK
            }
        };
        *next = Some(Instant::now() + interval);
    }
}

/// A delivery batch that holds the consumer cursor lock and its transaction.
///
/// Dropping the batch without committing rolls back both progress and any
/// database writes made through its connection.
#[derive(Debug)]
#[must_use = "commit the batch to advance the consumer cursor"]
pub struct EventBatch<'consumer> {
    consumer: &'consumer str,
    tx: Transaction<'static, Postgres>,
    events: Vec<Event>,
    watermark: String,
    reached_watermark: bool,
}

impl EventBatch<'_> {
    /// The events that must all be handled before committing this batch.
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Borrow the events and connection together for transactional side effects.
    pub fn parts(&mut self) -> (&[Event], &mut PgConnection) {
        (&self.events, &mut self.tx)
    }

    /// Acknowledge the whole batch and commit its transactional side effects.
    ///
    /// Commit even an empty batch so that a filtered consumer can advance past
    /// settled events it did not subscribe to.
    ///
    /// # Errors
    ///
    /// Returns a database error if writing progress or committing fails.
    pub async fn commit(mut self) -> Result<(), sqlx::Error> {
        let last = self.events.last().filter(|_| !self.reached_watermark);
        let (tx_id, id) = last.map_or((&self.watermark, 0), |event| (&event.tx_id, event.id));
        sqlx::query!(
            r#"UPDATE event_consumers
               SET last_tx_id = $2::text::xid8, last_id = $3, updated_at = now()
               WHERE name = $1 AND (last_tx_id, last_id) < ($2::text::xid8, $3)"#,
            self.consumer,
            tx_id,
            id,
        )
        .execute(&mut *self.tx)
        .await?;
        self.tx.commit().await
    }

    /// Roll back transactional side effects and leave the cursor unchanged.
    ///
    /// # Errors
    ///
    /// Returns a database error if rolling back fails.
    pub async fn rollback(self) -> Result<(), sqlx::Error> {
        self.tx.rollback().await
    }
}
