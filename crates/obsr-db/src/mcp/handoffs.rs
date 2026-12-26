//! One-time handoff state shared by API replicas. Callers must keep credentials
//! out of both the display summary and the arguments used to compute the digest.

use std::time::Duration;

use serde_json::Value;
use sqlx::{Connection as _, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{McpStoreError, Sha256Digest, duration_micros};
use crate::advisory;

const MAX_SUMMARY_BYTES: usize = 4096;

/// Operation that the trusted client can authorize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum HandoffPurpose {
    Trigger,
    TokenCreate,
}

/// The binding and display metadata for a new pending handoff.
#[derive(Debug)]
pub struct NewHandoff<'a> {
    /// Caller-generated random UUID v4.
    pub id: Uuid,
    pub subject_id: i64,
    pub purpose: HandoffPurpose,
    pub tool: &'a str,
    pub action: &'a str,
    pub digest: Sha256Digest,
    /// Non-secret display fields only.
    pub summary: &'a Value,
    /// The token to bind for `Trigger`; `None` for `TokenCreate`.
    pub token_id: Option<i64>,
    pub ttl: Duration,
}

/// What the owning subject can see while the handoff is pending.
#[derive(Debug, PartialEq, Eq)]
pub struct HandoffView {
    pub purpose: HandoffPurpose,
    pub summary: Value,
    pub token_id: Option<i64>,
    pub expires_at: OffsetDateTime,
}

/// Purpose-specific input for completing the trusted-client step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorization {
    Trigger { expected_token_id: i64 },
    TokenCreate { result_token_id: i64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizeOutcome {
    Authorized,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumeOutcome {
    Consumed { token_id: i64 },
    Pending { expires_at: OffsetDateTime },
    Mismatch,
    Invalid,
}

#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    #[error("open handoff limit reached")]
    TooMany,
    #[error("invalid handoff summary or token binding")]
    InvalidInput,
    #[error(transparent)]
    Store(#[from] McpStoreError),
}

impl From<sqlx::Error> for CreateError {
    fn from(error: sqlx::Error) -> Self {
        Self::Store(error.into())
    }
}

/// Creates a pending handoff within the subject's open-handoff quota, reclaiming
/// up to 16 expired rows for the subject in the same transaction.
///
/// # Errors
///
/// Returns [`CreateError::TooMany`] when the quota is full, or
/// [`CreateError::InvalidInput`] for a malformed summary or token binding.
/// An invalid duration or database failure is returned as [`CreateError::Store`].
pub async fn create_handoff(
    conn: &mut PgConnection,
    spec: NewHandoff<'_>,
    max_open: u32,
) -> Result<(), CreateError> {
    if !spec.summary.is_object()
        || (spec.purpose == HandoffPurpose::Trigger) != spec.token_id.is_some()
        || serde_json::to_vec(spec.summary).map_or(true, |bytes| bytes.len() > MAX_SUMMARY_BYTES)
    {
        return Err(CreateError::InvalidInput);
    }

    let ttl = duration_micros(spec.ttl)?;
    let mut tx = conn.begin().await?;
    advisory::xact_lock(&mut tx, "mcp-handoff", &spec.subject_id.to_string()).await?;

    sqlx::query!(
        "DELETE FROM mcp_handoffs WHERE id IN (
             SELECT id FROM mcp_handoffs
             WHERE subject_id = $1 AND expires_at <= statement_timestamp()
             ORDER BY expires_at, id LIMIT 16 FOR UPDATE SKIP LOCKED
         )",
        spec.subject_id,
    )
    .execute(&mut *tx)
    .await?;

    let open = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM mcp_handoffs
           WHERE subject_id = $1 AND state <> 'consumed' AND expires_at > statement_timestamp()"#,
        spec.subject_id,
    )
    .fetch_one(&mut *tx)
    .await?;
    if open >= i64::from(max_open) {
        tx.commit().await?;
        return Err(CreateError::TooMany);
    }

    let insert = sqlx::query!(
        "INSERT INTO mcp_handoffs
             (id, subject_id, purpose, tool, action, digest, summary, token_id, created_at, expires_at)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, ts, ts + $9::bigint * interval '1 microsecond'
         FROM (SELECT clock_timestamp() AS ts) AS creation",
        spec.id,
        spec.subject_id,
        spec.purpose as _,
        spec.tool,
        spec.action,
        spec.digest.as_ref(),
        spec.summary,
        spec.token_id,
        ttl,
    )
    .execute(&mut *tx)
    .await;
    // PostgreSQL's JSONB text can be larger than the compact JSON we precheck.
    if let Err(sqlx::Error::Database(error)) = &insert
        && error.constraint() == Some("mcp_handoffs_summary_check")
    {
        return Err(CreateError::InvalidInput);
    }
    insert?;
    tx.commit().await?;
    Ok(())
}

/// Reads a pending, unexpired handoff for its owning subject.
///
/// # Errors
///
/// Returns a database error if the lookup fails.
pub async fn client_view(
    conn: &mut PgConnection,
    id: Uuid,
    subject_id: i64,
) -> Result<Option<HandoffView>, McpStoreError> {
    let view = sqlx::query_as!(
        HandoffView,
        r#"SELECT purpose AS "purpose: HandoffPurpose", summary, token_id, expires_at
           FROM mcp_handoffs
           WHERE id = $1 AND subject_id = $2 AND state = 'pending'
             AND expires_at > clock_timestamp()"#,
        id,
        subject_id,
    )
    .fetch_optional(conn)
    .await?;
    Ok(view)
}

/// Authorizes a matching pending handoff once. Pass a connection borrowed from
/// the token-creation transaction to commit the new token and authorization
/// atomically. The caller must authenticate and authorize the client first.
///
/// # Errors
///
/// Returns a database error if the update fails.
pub async fn authorize(
    conn: &mut PgConnection,
    id: Uuid,
    subject_id: i64,
    authorization: Authorization,
) -> Result<AuthorizeOutcome, McpStoreError> {
    let (purpose, token_id) = match authorization {
        Authorization::Trigger { expected_token_id } => {
            (HandoffPurpose::Trigger, expected_token_id)
        }
        Authorization::TokenCreate { result_token_id } => {
            (HandoffPurpose::TokenCreate, result_token_id)
        }
    };
    // Lock first so time spent waiting on another transaction cannot extend the TTL.
    let updated = sqlx::query!(
        "WITH pending AS MATERIALIZED (
             SELECT id, expires_at FROM mcp_handoffs
             WHERE id = $1 AND subject_id = $2 AND state = 'pending' AND purpose = $3
               AND CASE purpose WHEN 'trigger' THEN token_id = $4 ELSE EXISTS (
                   SELECT 1 FROM trigger_tokens WHERE id = $4 AND owner_id = $2
               ) END
             FOR UPDATE
         )
         UPDATE mcp_handoffs AS handoff
         SET state = 'authorized', authorized_at = clock_timestamp(), token_id = $4
         FROM pending
         WHERE handoff.id = pending.id AND pending.expires_at > clock_timestamp()",
        id,
        subject_id,
        purpose as _,
        token_id,
    )
    .execute(conn)
    .await?;
    Ok(if updated.rows_affected() == 1 {
        AuthorizeOutcome::Authorized
    } else {
        AuthorizeOutcome::Invalid
    })
}

/// Consumes a matching, authorized handoff once. Pending or mismatched
/// operations leave the handoff unchanged.
///
/// # Errors
///
/// Returns a database error if the lookup or transition fails.
pub async fn consume(
    conn: &mut PgConnection,
    id: Uuid,
    subject_id: i64,
    tool: &str,
    action: &str,
    digest: Sha256Digest,
) -> Result<ConsumeOutcome, McpStoreError> {
    let mut tx = conn.begin().await?;
    let row = sqlx::query!(
        r#"WITH locked AS MATERIALIZED (
               SELECT tool, action, digest, state, token_id, expires_at FROM mcp_handoffs
               WHERE id = $1 AND subject_id = $2 AND state <> 'consumed'
               FOR UPDATE
           )
           SELECT (tool = $3 AND action = $4 AND digest = $5) AS "matches!",
                  CASE WHEN state = 'authorized' THEN token_id END AS authorized_token_id,
                  expires_at
           FROM locked WHERE expires_at > clock_timestamp()"#,
        id,
        subject_id,
        tool,
        action,
        digest.as_ref(),
    )
    .fetch_optional(&mut *tx)
    .await?;
    let outcome = match row {
        None => ConsumeOutcome::Invalid,
        Some(row) if !row.matches => ConsumeOutcome::Mismatch,
        Some(row) => match row.authorized_token_id {
            Some(token_id) => {
                sqlx::query!(
                    "UPDATE mcp_handoffs SET state = 'consumed', consumed_at = clock_timestamp()
                     WHERE id = $1",
                    id,
                )
                .execute(&mut *tx)
                .await?;
                ConsumeOutcome::Consumed { token_id }
            }
            None => ConsumeOutcome::Pending {
                expires_at: row.expires_at,
            },
        },
    };
    tx.commit().await?;
    Ok(outcome)
}
