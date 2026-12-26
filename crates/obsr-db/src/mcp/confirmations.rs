use std::time::Duration;

use sqlx::PgConnection;
use uuid::Uuid;

use super::{McpStoreError, Sha256Digest, duration_micros};

/// Outcome of attempting to consume a one-time confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumeOutcome {
    /// This call consumed the confirmation and may proceed.
    Consumed,
    /// The tool, action, or canonical parameter digest does not match.
    Mismatch,
    /// The unconsumed confirmation passed its expiry.
    Expired,
    /// The confirmation was already consumed.
    Used,
    /// The confirmation does not exist or belongs to another subject.
    NotFound,
}

/// Issues a one-time confirmation for a subject and a canonical operation.
///
/// The caller must include the exact target(s) and relevant versions in `digest`.
///
/// # Errors
///
/// Returns an error if the TTL is invalid or PostgreSQL cannot insert the row.
pub async fn issue_confirmation(
    conn: &mut PgConnection,
    subject_id: i64,
    tool: &str,
    action: &str,
    digest: Sha256Digest,
    ttl: Duration,
) -> Result<Uuid, McpStoreError> {
    let ttl = duration_micros(ttl)?;
    Ok(sqlx::query_scalar!(
        r#"INSERT INTO mcp_confirmations (subject_id, tool, action, digest, created_at, expires_at)
           SELECT $1::bigint, $2::text, $3::text, $4::bytea,
                  issued_at, issued_at + $5::bigint * interval '1 microsecond'
           FROM (SELECT clock_timestamp() AS issued_at) AS clock
           RETURNING id"#,
        subject_id,
        tool,
        action,
        digest.as_ref(),
        ttl,
    )
    .fetch_one(conn)
    .await?)
}

/// Atomically consumes a matching, unexpired confirmation at most once.
///
/// A mismatch leaves the confirmation available for the original operation.
///
/// # Errors
///
/// Returns a database error if the update or follow-up lookup fails.
pub async fn consume_confirmation(
    conn: &mut PgConnection,
    id: Uuid,
    subject_id: i64,
    tool: &str,
    action: &str,
    digest: Sha256Digest,
) -> Result<ConsumeOutcome, McpStoreError> {
    // Take the row lock before checking the deadline, so waiting on another
    // transaction does not extend a confirmation's lifetime.
    let consumed = sqlx::query_scalar!(
        "WITH candidate AS MATERIALIZED (
             SELECT id, expires_at FROM mcp_confirmations
             WHERE id = $1 AND subject_id = $2 AND tool = $3 AND action = $4
               AND digest = $5 AND consumed_at IS NULL
             FOR UPDATE
         )
         UPDATE mcp_confirmations AS confirmation
         SET consumed_at = clock_timestamp()
         FROM candidate
         WHERE confirmation.id = candidate.id
           AND confirmation.consumed_at IS NULL AND candidate.expires_at > clock_timestamp()
         RETURNING confirmation.id",
        id,
        subject_id,
        tool,
        action,
        digest.as_ref(),
    )
    .fetch_optional(&mut *conn)
    .await?;
    if consumed.is_some() {
        return Ok(ConsumeOutcome::Consumed);
    }
    Ok(match confirmation_state(conn, id, subject_id).await? {
        ConfirmationState::Available => ConsumeOutcome::Mismatch,
        ConfirmationState::Expired => ConsumeOutcome::Expired,
        ConfirmationState::Used => ConsumeOutcome::Used,
        ConfirmationState::NotFound => ConsumeOutcome::NotFound,
    })
}

/// Availability of a confirmation belonging to the queried subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmationState {
    /// The confirmation has not been consumed or expired.
    Available,
    /// The unconsumed confirmation passed its expiry.
    Expired,
    /// The confirmation was already consumed.
    Used,
    /// The confirmation does not exist or belongs to another subject.
    NotFound,
}

/// Reads confirmation availability without locking or consuming the row.
///
/// This does not validate the operation bound to the confirmation.
///
/// # Errors
///
/// Returns a database error if the lookup fails.
pub async fn confirmation_state(
    conn: &mut PgConnection,
    id: Uuid,
    subject_id: i64,
) -> Result<ConfirmationState, McpStoreError> {
    let row = sqlx::query!(
        r#"SELECT consumed_at, expires_at <= clock_timestamp() AS "expired!"
           FROM mcp_confirmations WHERE id = $1 AND subject_id = $2"#,
        id,
        subject_id,
    )
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        None => ConfirmationState::NotFound,
        Some(row) if row.consumed_at.is_some() => ConfirmationState::Used,
        Some(row) if row.expired => ConfirmationState::Expired,
        Some(_) => ConfirmationState::Available,
    })
}
