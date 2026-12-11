//! Transactional event append, watermarked consumer groups, and outbox partition maintenance.

mod consumer;
mod partitions;

pub use consumer::{EventBatch, EventConsumer};
pub use partitions::maintain_partitions;

use serde_json::Value;
use sqlx::PgConnection;

use crate::wakeup::Topic;

/// Borrowed event data to append to the outbox.
#[derive(Debug, Clone, Copy)]
pub struct NewEvent<'a> {
    /// A code-defined, dotted event name, such as `source.changed`.
    pub kind: &'a str,
    /// Positive payload schema version for this kind.
    pub version: i16,
    /// Versioned data to persist with the event.
    pub payload: &'a Value,
}

/// A committed event delivered to an outbox consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Event {
    /// Sequence number identifying the event, not its delivery order.
    pub id: i64,
    /// The timestamp at the start of the writing transaction.
    pub created_at: time::OffsetDateTime,
    /// The code-defined event name.
    pub kind: String,
    /// The payload schema version.
    pub version: i16,
    /// The event's versioned data.
    pub payload: Value,
    tx_id: String,
}

/// Append an event and send its wakeup hint atomically with any enclosing transaction.
///
/// Pass the connection behind a transaction to commit this alongside business writes.
/// Neither the event nor the hint survives a rollback. Notifications are hints, not
/// a replacement for polling the persisted outbox.
///
/// # Errors
///
/// Returns a database error if the event or hint cannot be stored.
pub async fn append(
    connection: &mut PgConnection,
    event: &NewEvent<'_>,
) -> Result<i64, sqlx::Error> {
    let row = sqlx::query!(
        r#"INSERT INTO events (kind, version, payload) VALUES ($1, $2, $3)
           RETURNING id AS "id!", pg_notify($4, kind) IS NULL AS "_notification!""#,
        event.kind,
        event.version,
        event.payload,
        Topic::Events.channel(),
    )
    .fetch_one(connection)
    .await?;

    metrics::counter!("obsr_db_events_appended_total", "kind" => event.kind.to_owned())
        .increment(1);
    Ok(row.id)
}

// Fresh statement snapshots are required after waiting for partition DDL.
const READ_COMMITTED: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";
