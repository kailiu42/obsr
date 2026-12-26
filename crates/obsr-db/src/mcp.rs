//! Short-lived MCP upload, confirmation, and handoff state (RFC-0007 §§4–4.1).
//! See OBSR-535 and OBSR-544.

use std::time::Duration;

use sqlx::{Connection, PgConnection};

mod confirmations;
pub mod handoffs;
mod uploads;

pub use confirmations::{
    ConfirmationState, ConsumeOutcome, confirmation_state, consume_confirmation, issue_confirmation,
};
pub use uploads::{
    AppendOutcome, Chunk, ClaimOutcome, CompletionClaim, CreateError, UploadSession, UploadSpec,
    append_chunk, chunks, claim_complete, create_upload, finish_complete, release_complete,
};

/// A SHA-256 digest of bytes or of canonical parameters supplied by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha256Digest(pub [u8; 32]);

impl AsRef<[u8]> for Sha256Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Failure to persist or access MCP state.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum McpStoreError {
    /// PostgreSQL rejected an operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// A TTL or lease is zero at microsecond resolution or cannot fit in `bigint`.
    #[error("TTL or lease duration must fit in a positive signed microsecond count")]
    InvalidDuration,
    /// The upload size exceeds the range supported by PostgreSQL.
    #[error("upload size must fit in a signed 64-bit byte count")]
    InvalidSize,
    /// A chunk must have between 1 and 49152 bytes, inclusive.
    #[error("upload chunk must contain 1 to 49152 bytes")]
    InvalidChunkLength,
    /// The completion claim was superseded or the session no longer exists.
    #[error("upload completion claim is no longer current")]
    Fenced,
}

fn duration_micros(duration: Duration) -> Result<i64, McpStoreError> {
    i64::try_from(duration.as_micros())
        .ok()
        .filter(|&micros| micros > 0)
        .ok_or(McpStoreError::InvalidDuration)
}

/// Removes up to `limit` expired rows per table and returns the combined count.
///
/// Deleting an upload also deletes its chunks, which are not counted. This
/// skips locked rows and uploads with an active completion lease.
///
/// # Errors
///
/// Returns a database error if the cleanup cannot be committed.
pub async fn purge_expired(conn: &mut PgConnection, limit: u32) -> Result<u64, McpStoreError> {
    let limit = i64::from(limit);
    let mut tx = conn.begin().await?;
    let uploads = sqlx::query!(
        "DELETE FROM mcp_upload_sessions WHERE id IN (
             SELECT id FROM mcp_upload_sessions
             WHERE expires_at <= statement_timestamp()
               AND NOT (state = 'completing' AND completing_until > statement_timestamp())
             ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED
         )",
        limit,
    )
    .execute(&mut *tx)
    .await?;
    let confirmations = sqlx::query!(
        "DELETE FROM mcp_confirmations WHERE id IN (
             SELECT id FROM mcp_confirmations
             WHERE expires_at <= statement_timestamp()
             ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED
         )",
        limit,
    )
    .execute(&mut *tx)
    .await?;
    let handoffs = sqlx::query!(
        "DELETE FROM mcp_handoffs WHERE id IN (
             SELECT id FROM mcp_handoffs
             WHERE expires_at <= statement_timestamp()
             ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED
         )",
        limit,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(uploads.rows_affected() + confirmations.rows_affected() + handoffs.rows_affected())
}
