//! Durable, sequential upload sessions shared by MCP replicas.
//!
//! Callers must verify the size and whole-file digest before applying the
//! bound inline upload action. The completion claim fences this database
//! only: write to external storage conditionally (for example, against a
//! target revision) or idempotently, since a lease can be taken over after
//! the previous holder has already written there.

use std::{cmp::Ordering, num::NonZeroU64, time::Duration};

use futures_util::{Stream, TryStreamExt as _};
use serde_json::Value;
use sqlx::{Connection as _, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{McpStoreError, Sha256Digest, duration_micros};
use crate::advisory;

const MAX_CHUNK_BYTES: usize = 48 * 1024;

/// The action, target, and content bound to a new upload.
#[derive(Debug)]
pub struct UploadSpec<'a> {
    pub subject_id: i64,
    pub tool: &'a str,
    pub action: &'a str,
    /// Canonical binding for the tool, action, and target, recomputed on each call.
    pub target_digest: Sha256Digest,
    pub size: NonZeroU64,
    pub sha256: Sha256Digest,
}

/// A newly created upload session.
#[derive(Debug, PartialEq, Eq)]
pub struct UploadSession {
    pub id: Uuid,
    pub received: u64,
    pub expires_at: OffsetDateTime,
}

/// Errors creating an upload session.
#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    #[error("active upload limit reached")]
    TooMany,
    #[error(transparent)]
    Store(#[from] McpStoreError),
}

impl From<sqlx::Error> for CreateError {
    fn from(error: sqlx::Error) -> Self {
        Self::Store(error.into())
    }
}

/// Outcome of submitting a chunk.
#[derive(Debug, PartialEq, Eq)]
pub enum AppendOutcome {
    Appended { received: u64 },
    Duplicate { received: u64 },
    OutOfOrder { received: u64 },
    Mismatch,
    Expired,
    NotFound,
}

/// Outcome of trying to acquire a completion claim.
#[derive(Debug)]
pub enum ClaimOutcome {
    Claimed(CompletionClaim),
    Completed(Value),
    InProgress,
    Incomplete { received: u64 },
    Expired,
    NotFound,
}

/// A fenced claim to stream and complete one upload.
#[derive(Debug)]
pub struct CompletionClaim {
    id: Uuid,
    subject_id: i64,
    attempt: i32,
    lease_until: OffsetDateTime,
    size: u64,
    sha256: Sha256Digest,
}

impl CompletionClaim {
    /// Database time at which another caller may take over the claim.
    pub fn lease_until(&self) -> OffsetDateTime {
        self.lease_until
    }

    /// Whole-file byte count declared when this upload was created.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Whole-file SHA-256 digest declared when this upload was created.
    pub fn sha256(&self) -> Sha256Digest {
        self.sha256
    }
}

/// One stored chunk.
#[derive(Debug, PartialEq, Eq)]
pub struct Chunk {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Creates an upload within the subject's active-session quota.
///
/// Reclaims up to 16 expired sessions for the subject without waiting on
/// locked rows or interfering with a live completion lease.
///
/// # Errors
///
/// Returns [`CreateError::TooMany`] when the quota is full, or
/// [`CreateError::Store`] for invalid size or duration or a database error.
pub async fn create_upload(
    conn: &mut PgConnection,
    spec: UploadSpec<'_>,
    ttl: Duration,
    max_active: u32,
) -> Result<UploadSession, CreateError> {
    let size = i64::try_from(spec.size.get()).map_err(|_| McpStoreError::InvalidSize)?;
    let ttl = duration_micros(ttl)?;
    let mut tx = conn.begin().await?;
    advisory::xact_lock(&mut tx, "mcp-upload", &spec.subject_id.to_string()).await?;

    sqlx::query!(
        r#"DELETE FROM mcp_upload_sessions WHERE id IN (
               SELECT id FROM mcp_upload_sessions
               WHERE subject_id = $1 AND expires_at <= statement_timestamp()
                 AND NOT (state = 'completing' AND completing_until > statement_timestamp())
               ORDER BY expires_at, id LIMIT 16 FOR UPDATE SKIP LOCKED
           )"#,
        spec.subject_id,
    )
    .execute(&mut *tx)
    .await?;

    let active = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM mcp_upload_sessions
           WHERE subject_id = $1 AND state <> 'completed' AND expires_at > statement_timestamp()"#,
        spec.subject_id,
    )
    .fetch_one(&mut *tx)
    .await?;
    if active >= i64::from(max_active) {
        tx.commit().await?;
        return Err(CreateError::TooMany);
    }

    let row = sqlx::query!(
        r#"WITH stamp AS MATERIALIZED (SELECT clock_timestamp() AS at)
           INSERT INTO mcp_upload_sessions
               (subject_id, tool, action, target_digest, size, sha256, created_at, expires_at)
           SELECT $1::bigint, $2::text, $3::text, $4::bytea, $5::bigint, $6::bytea,
                  at, at + $7::bigint * interval '1 microsecond'
           FROM stamp
           RETURNING id, received, expires_at"#,
        spec.subject_id,
        spec.tool,
        spec.action,
        spec.target_digest.as_ref(),
        size,
        spec.sha256.as_ref(),
        ttl,
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(UploadSession {
        id: row.id,
        received: row.received.cast_unsigned(),
        expires_at: row.expires_at,
    })
}

/// Appends a chunk at the current offset or recognizes an identical retry.
///
/// Only the bound subject and target can access the upload. A mismatch or
/// out-of-order write does not change the session.
///
/// # Errors
///
/// Returns an error if the chunk is empty, is larger than 48 KiB, or a
/// database operation fails.
pub async fn append_chunk(
    conn: &mut PgConnection,
    id: Uuid,
    subject_id: i64,
    target_digest: Sha256Digest,
    offset: u64,
    data: &[u8],
    chunk_sha256: Sha256Digest,
) -> Result<AppendOutcome, McpStoreError> {
    if !(1..=MAX_CHUNK_BYTES).contains(&data.len()) {
        return Err(McpStoreError::InvalidChunkLength);
    }
    let len = data.len() as i32;
    let mut tx = conn.begin().await?;
    let locked = sqlx::query!(
        r#"WITH locked AS MATERIALIZED (
               SELECT received, size, state, expires_at FROM mcp_upload_sessions
               WHERE id = $1 AND subject_id = $2 AND target_digest = $3
               FOR UPDATE
           )
           SELECT received AS "received!", size AS "size!",
                  (state = 'open' AND expires_at > clock_timestamp()) AS "writable!"
           FROM locked"#,
        id,
        subject_id,
        target_digest.as_ref(),
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = locked else {
        return Ok(AppendOutcome::NotFound);
    };
    if !row.writable {
        return Ok(AppendOutcome::Expired);
    }

    let received = row.received.cast_unsigned();
    let outcome = match offset.cmp(&received) {
        Ordering::Greater => AppendOutcome::OutOfOrder { received },
        Ordering::Less => {
            let identical = sqlx::query_scalar!(
                r#"SELECT EXISTS (
                       SELECT 1 FROM mcp_upload_chunks
                       WHERE upload_id = $1 AND "offset" = $2
                         AND len = $3 AND sha256 = $4 AND data = $5
                   ) AS "identical!""#,
                id,
                offset.cast_signed(),
                len,
                chunk_sha256.as_ref(),
                data,
            )
            .fetch_one(&mut *tx)
            .await?;
            if identical {
                AppendOutcome::Duplicate { received }
            } else {
                AppendOutcome::Mismatch
            }
        }
        Ordering::Equal if i64::from(len) > row.size - row.received => AppendOutcome::Mismatch,
        Ordering::Equal => {
            let end = row.received + i64::from(len);
            let updated = sqlx::query!(
                r#"WITH appended AS (
                       INSERT INTO mcp_upload_chunks (upload_id, "offset", len, sha256, data)
                       SELECT $1::uuid, $2::bigint, $3::integer, $4::bytea, $5::bytea
                       WHERE sha256($5) = $4
                       RETURNING upload_id
                   )
                   UPDATE mcp_upload_sessions SET received = $6
                   FROM appended WHERE id = appended.upload_id"#,
                id,
                row.received,
                len,
                chunk_sha256.as_ref(),
                data,
                end,
            )
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() == 0 {
                AppendOutcome::Mismatch
            } else {
                AppendOutcome::Appended {
                    received: end.cast_unsigned(),
                }
            }
        }
    };
    tx.commit().await?;
    Ok(outcome)
}

/// Claims a fully received upload or returns its already recorded result.
///
/// A new attempt may take over once the previous lease lapses. Callers
/// applying the inline upload action must validate the assembled bytes and
/// make any external write conditional or idempotent.
///
/// # Errors
///
/// Returns an error if the lease duration is invalid or a database operation fails.
pub async fn claim_complete(
    conn: &mut PgConnection,
    id: Uuid,
    subject_id: i64,
    target_digest: Sha256Digest,
    lease: Duration,
) -> Result<ClaimOutcome, McpStoreError> {
    let lease = duration_micros(lease)?;
    let mut tx = conn.begin().await?;
    let locked = sqlx::query!(
        r#"WITH locked AS MATERIALIZED (
               SELECT received, size, sha256, state, expires_at, completing_until, result
               FROM mcp_upload_sessions
               WHERE id = $1 AND subject_id = $2 AND target_digest = $3
               FOR UPDATE
           )
           SELECT received AS "received!", size AS "size!", sha256 AS "sha256!",
                  state AS "state!", result,
                  (expires_at <= clock_timestamp()) AS "expired!",
                  COALESCE(completing_until > clock_timestamp(), false) AS "leased!"
           FROM locked"#,
        id,
        subject_id,
        target_digest.as_ref(),
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = locked else {
        return Ok(ClaimOutcome::NotFound);
    };
    let outcome = if row.expired {
        ClaimOutcome::Expired
    } else if row.state == "completed" {
        let result = row.result.ok_or_else(|| sqlx::Error::ColumnDecode {
            index: "result".into(),
            source: "completed upload is missing its result".into(),
        })?;
        ClaimOutcome::Completed(result)
    } else if row.leased {
        ClaimOutcome::InProgress
    } else if row.received < row.size {
        ClaimOutcome::Incomplete {
            received: row.received.cast_unsigned(),
        }
    } else {
        let sha256 =
            row.sha256
                .try_into()
                .map(Sha256Digest)
                .map_err(|_| sqlx::Error::ColumnDecode {
                    index: "sha256".into(),
                    source: "upload SHA-256 digest is not 32 bytes".into(),
                })?;
        let claim = sqlx::query!(
            r#"UPDATE mcp_upload_sessions
               SET state = 'completing', claim_attempt = claim_attempt + 1,
                   completing_until = clock_timestamp() + $2::bigint * interval '1 microsecond'
               WHERE id = $1
               RETURNING claim_attempt, completing_until AS "lease_until!""#,
            id,
            lease,
        )
        .fetch_one(&mut *tx)
        .await?;
        ClaimOutcome::Claimed(CompletionClaim {
            id,
            subject_id,
            attempt: claim.claim_attempt,
            lease_until: claim.lease_until,
            size: row.size.cast_unsigned(),
            sha256,
        })
    };
    tx.commit().await?;
    Ok(outcome)
}

/// Streams chunks in increasing offset order without buffering the upload.
///
/// The query uses a snapshot. A claim already superseded when the query
/// starts sees no chunks, but an existing stream may continue after takeover.
/// Use [`finish_complete`] to fence recording the result after streaming.
pub fn chunks<'c>(
    conn: &'c mut PgConnection,
    claim: &CompletionClaim,
) -> impl Stream<Item = Result<Chunk, McpStoreError>> + Send + use<'c> {
    sqlx::query!(
        r#"SELECT c."offset", c.data
           FROM mcp_upload_chunks c JOIN mcp_upload_sessions s ON s.id = c.upload_id
           WHERE s.id = $1 AND s.subject_id = $2
             AND s.state = 'completing' AND s.claim_attempt = $3
           ORDER BY c."offset""#,
        claim.id,
        claim.subject_id,
        claim.attempt,
    )
    .fetch(conn)
    .map_ok(|row| Chunk {
        offset: row.offset.cast_unsigned(),
        data: row.data,
    })
    .map_err(McpStoreError::from)
}

/// Records a successful result and removes the uploaded bytes atomically.
///
/// Lease expiry alone does not invalidate this operation: the exact claim
/// attempt must still own completion. The caller must keep the serialized
/// result at or below 16 KiB.
///
/// # Errors
///
/// Returns [`McpStoreError::Fenced`] if the claim no longer owns completion,
/// or an error if a database operation fails.
pub async fn finish_complete(
    conn: &mut PgConnection,
    claim: &CompletionClaim,
    result: &Value,
) -> Result<(), McpStoreError> {
    let mut tx = conn.begin().await?;
    let updated = sqlx::query!(
        r#"UPDATE mcp_upload_sessions
           SET state = 'completed', result = $4, completing_until = NULL
           WHERE id = $1 AND subject_id = $2 AND state = 'completing' AND claim_attempt = $3"#,
        claim.id,
        claim.subject_id,
        claim.attempt,
        result,
    )
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(McpStoreError::Fenced);
    }
    sqlx::query!(
        "DELETE FROM mcp_upload_chunks WHERE upload_id = $1",
        claim.id,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Releases the exact completion attempt so that another caller can claim it.
///
/// # Errors
///
/// Returns [`McpStoreError::Fenced`] if the claim no longer owns completion,
/// or an error if a database operation fails.
pub async fn release_complete(
    conn: &mut PgConnection,
    claim: &CompletionClaim,
) -> Result<(), McpStoreError> {
    let updated = sqlx::query!(
        r#"UPDATE mcp_upload_sessions SET state = 'open', completing_until = NULL
           WHERE id = $1 AND subject_id = $2 AND state = 'completing' AND claim_attempt = $3"#,
        claim.id,
        claim.subject_id,
        claim.attempt,
    )
    .execute(conn)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(McpStoreError::Fenced);
    }
    Ok(())
}
