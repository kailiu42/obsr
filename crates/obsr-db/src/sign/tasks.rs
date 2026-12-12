use std::time::Duration;

use futures_util::TryStreamExt;
use obsr_model::types::{Attempt as JobAttempt, JobId};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::dispatch::DispatchQueue;
use crate::error::constraint;
use crate::lease::{Attempt, Claim, LeaseLost};
use crate::pool::Db;
use crate::transitions::StateMachine;
use crate::wakeup::{self, Topic};

/// Durable state of a signing task in PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignTaskState {
    /// Waiting to be claimed.
    Pending,
    /// Claimed by a signer.
    Running,
    /// Signed successfully.
    Succeeded,
    /// Signing permanently failed.
    Failed,
    /// The build no longer needs the signature.
    Cancelled,
}

impl StateMachine for SignTaskState {
    const MACHINE: &'static str = "sign_tasks";
    const STATES: &'static [Self] = &[
        Self::Pending,
        Self::Running,
        Self::Succeeded,
        Self::Failed,
        Self::Cancelled,
    ];
    const INITIAL: &'static [Self] = &[Self::Pending];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Pending, Self::Running),
        (Self::Pending, Self::Cancelled),
        (Self::Running, Self::Pending),
        (Self::Running, Self::Succeeded),
        (Self::Running, Self::Failed),
        (Self::Running, Self::Cancelled),
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// The build job attempt to sign, distinct from the signing claim's own attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignTask {
    /// Build job whose files are to be signed.
    pub job_id: JobId,
    /// Build attempt that produced the files.
    pub job_attempt: JobAttempt,
    /// Repository shard that holds the files.
    pub repo_shard_id: i64,
}

/// Terminal result reported by the signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignOutcome<'data> {
    /// Files were signed using the given OpenPGP fingerprint.
    Succeeded {
        /// Hexadecimal fingerprint of the key used.
        key_fingerprint: &'data str,
    },
    /// The attempt encountered a permanent signing failure.
    Failed {
        /// Diagnostic safe to persist with the build result.
        error: &'data str,
    },
}

/// State reached by settling a signing task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignCompletion {
    /// Signing succeeded and the job is ready to import.
    Succeeded,
    /// Signing failed and the failed job is ready to import.
    Failed,
    /// The job no longer needs this signing task.
    Cancelled,
}

/// Errors from the PostgreSQL signing queue.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignTaskError {
    /// This signing attempt no longer holds a live lease.
    #[error(transparent)]
    LeaseLost(#[from] LeaseLost),
    /// Lease duration cannot be represented in positive PostgreSQL microseconds.
    #[error("lease duration must be between one and {max} microseconds", max = i64::MAX)]
    InvalidLease,
    /// The provided lease owner contains a NUL byte.
    #[error("signing lease owner must not contain a NUL byte")]
    InvalidLeaseOwner,
    /// The fingerprint is not a supported OpenPGP fingerprint.
    #[error("signing key fingerprint must contain 40 or 64 hexadecimal digits")]
    InvalidFingerprint,
    /// The failure diagnostic contains a NUL byte.
    #[error("signing failure diagnostic must not contain a NUL byte")]
    InvalidDiagnostic,
    /// A database operation failed.
    #[error(transparent)]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for SignTaskError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("sign_tasks_fingerprint_check") => Self::InvalidFingerprint,
            _ => Self::Database(error),
        }
    }
}

/// PostgreSQL queue for signing work, selected by repository shard.
#[derive(Debug, Clone)]
pub struct PgSignTaskQueue {
    pool: PgPool,
}

impl PgSignTaskQueue {
    /// Uses the supplied database for short, independent queue operations.
    #[must_use]
    pub fn new(db: &Db) -> Self {
        Self {
            pool: db.pool().clone(),
        }
    }

    /// Settles a live attempt and makes its job available for import in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns [`SignTaskError::LeaseLost`] if the claim is stale or expired, or an error if
    /// the fingerprint is invalid, the diagnostic contains a NUL byte, or storage fails.
    pub async fn complete(
        &self,
        claim: &Claim<SignTask>,
        outcome: SignOutcome<'_>,
    ) -> Result<SignCompletion, SignTaskError> {
        let (fingerprint, error) = match outcome {
            SignOutcome::Succeeded { key_fingerprint } => {
                if key_fingerprint.contains('\0') {
                    return Err(SignTaskError::InvalidFingerprint);
                }
                (Some(key_fingerprint), None)
            }
            SignOutcome::Failed { error } => {
                if error.contains('\0') {
                    return Err(SignTaskError::InvalidDiagnostic);
                }
                (None, Some(error))
            }
        };
        let mut tx = self.pool.begin().await?;

        // Job cancellation and repository deletion take job locks before task locks.
        let shard = sqlx::query_scalar!(
            r#"
            WITH locked_job AS MATERIALIZED (
                SELECT j.id, j.state, j.attempt
                FROM sign_tasks AS t JOIN build_jobs AS j ON j.id = t.job_id
                WHERE t.id = $1 AND t.attempt = $2 AND t.state = 'running'
                  AND t.lease_expires_at > now()
                FOR UPDATE OF j
            ), locked_task AS MATERIALIZED (
                SELECT t.id, t.lease_expires_at,
                       (j.state = 'signing' AND j.attempt = t.job_attempt) AS needs_signing
                FROM sign_tasks AS t JOIN locked_job AS j ON j.id = t.job_id
                WHERE t.id = $1 AND t.attempt = $2 AND t.state = 'running'
                FOR UPDATE OF t
            ), settled AS (
                UPDATE sign_tasks AS t
                SET state = CASE
                        WHEN NOT locked_task.needs_signing THEN 'cancelled'
                        WHEN $3::text IS NOT NULL THEN 'succeeded'
                        ELSE 'failed'
                    END,
                    key_fingerprint = CASE WHEN locked_task.needs_signing THEN $3 END,
                    last_error = CASE WHEN locked_task.needs_signing THEN $4::text ELSE t.last_error END,
                    lease_owner = NULL, lease_expires_at = NULL,
                    updated_at = clock_timestamp(), finished_at = clock_timestamp()
                FROM locked_task
                WHERE t.id = locked_task.id AND locked_task.lease_expires_at > clock_timestamp()
                RETURNING t.job_id, t.job_attempt, t.state
            ), finished AS (
                UPDATE build_jobs AS j
                SET state = 'finished',
                    result = CASE WHEN settled.state = 'failed' THEN 'failed' ELSE j.result END,
                    failure_reason = CASE WHEN settled.state = 'failed' THEN $4 ELSE j.failure_reason END,
                    updated_at = clock_timestamp()
                FROM settled
                WHERE j.id = settled.job_id AND j.attempt = settled.job_attempt
                  AND j.state = 'signing' AND settled.state IN ('succeeded', 'failed')
                RETURNING j.repo_shard_id
            )
            SELECT finished.repo_shard_id AS "repo_shard_id?"
            FROM settled LEFT JOIN finished ON true
            "#,
            claim.id,
            claim.attempt.number(),
            fingerprint,
            error,
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| lost(claim))?;

        let completion = if let Some(shard) = shard {
            wakeup::notify(&mut tx, Topic::Dispatch, &format!("import:{shard}")).await?;
            match outcome {
                SignOutcome::Succeeded { .. } => SignCompletion::Succeeded,
                SignOutcome::Failed { .. } => SignCompletion::Failed,
            }
        } else {
            SignCompletion::Cancelled
        };
        tx.commit().await?;
        Ok(completion)
    }
}

impl DispatchQueue for PgSignTaskQueue {
    type Item = SignTask;
    type Selector = i64;
    type Renewal = OffsetDateTime;
    type ReapFence = ();
    type Error = SignTaskError;

    async fn claim(
        &self,
        repo_shard_id: &i64,
        limit: u32,
        lease: Duration,
        owner: &str,
    ) -> Result<Vec<Claim<SignTask>>, SignTaskError> {
        let lease = lease_micros(lease)?;
        if owner.contains('\0') {
            return Err(SignTaskError::InvalidLeaseOwner);
        }
        Ok(sqlx::query!(
            r#"
            WITH ready AS (
                SELECT t.id
                FROM sign_tasks AS t JOIN build_jobs AS j ON j.id = t.job_id
                WHERE t.repo_shard_id = $1 AND t.state = 'pending' AND t.run_at <= now()
                  AND j.state = 'signing' AND j.attempt = t.job_attempt
                ORDER BY t.run_at, t.id LIMIT $2
                FOR UPDATE OF t SKIP LOCKED
            ), claimed AS (
                UPDATE sign_tasks AS t
                SET state = 'running', attempt = t.attempt + 1, lease_owner = $3,
                    lease_expires_at = clock_timestamp() + $4::bigint * interval '1 microsecond',
                    updated_at = clock_timestamp()
                FROM ready WHERE t.id = ready.id
                RETURNING t.id, t.attempt, t.lease_expires_at, t.job_id, t.job_attempt,
                          t.repo_shard_id, t.run_at
            )
            SELECT id AS "id!", attempt AS "attempt!", lease_expires_at AS "lease_expires_at!",
                   job_id AS "job_id!", job_attempt AS "job_attempt!", repo_shard_id AS "repo_shard_id!"
            FROM claimed ORDER BY run_at, id
            "#,
            *repo_shard_id,
            i64::from(limit),
            owner,
            lease,
        )
        .fetch(&self.pool)
        .map_ok(|row| Claim {
            id: row.id,
            attempt: Attempt::new(row.attempt),
            lease_expires_at: row.lease_expires_at,
            item: SignTask {
                job_id: JobId::new(row.job_id),
                job_attempt: JobAttempt::new(row.job_attempt.cast_unsigned()),
                repo_shard_id: row.repo_shard_id,
            },
        })
        .try_collect()
        .await?)
    }

    async fn renew(
        &self,
        claim: &Claim<SignTask>,
        lease: Duration,
    ) -> Result<OffsetDateTime, SignTaskError> {
        let lease = lease_micros(lease)?;
        sqlx::query_scalar!(
            r#"
            WITH locked AS MATERIALIZED (
                SELECT id, lease_expires_at FROM sign_tasks
                WHERE id = $1 AND attempt = $2 AND state = 'running' AND lease_expires_at > now()
                FOR UPDATE
            )
            UPDATE sign_tasks AS t
            SET lease_expires_at = clock_timestamp() + $3::bigint * interval '1 microsecond',
                updated_at = clock_timestamp()
            FROM locked WHERE t.id = locked.id AND locked.lease_expires_at > clock_timestamp()
            RETURNING t.lease_expires_at AS "lease_expires_at!"
            "#,
            claim.id,
            claim.attempt.number(),
            lease,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| lost(claim))
    }

    async fn requeue_expired(&self, _: &(), limit: u32) -> Result<u64, SignTaskError> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query!(
            r#"
            WITH expired_jobs AS MATERIALIZED (
                SELECT t.id AS task_id, j.state, j.attempt
                FROM sign_tasks AS t JOIN build_jobs AS j ON j.id = t.job_id
                WHERE t.state = 'running' AND t.lease_expires_at <= now()
                ORDER BY t.lease_expires_at, t.id LIMIT $1
                FOR UPDATE OF j SKIP LOCKED
            ), expired_tasks AS MATERIALIZED (
                SELECT t.id, CASE
                    WHEN j.state <> 'signing' OR j.attempt <> t.job_attempt THEN 'cancelled'
                    WHEN t.attempt = t.max_attempts THEN 'failed'
                    ELSE 'pending'
                END AS next_state
                FROM sign_tasks AS t JOIN expired_jobs AS j ON t.id = j.task_id
                WHERE t.state = 'running' AND t.lease_expires_at <= now()
                FOR UPDATE OF t SKIP LOCKED
            ), recovered AS (
                UPDATE sign_tasks AS t
                SET state = e.next_state,
                    run_at = CASE WHEN e.next_state = 'pending' THEN
                        now() + make_interval(secs => least(3600.0, 5.0 * power(2.0, least(t.attempt - 1, 10))))
                        ELSE t.run_at END,
                    lease_owner = NULL, lease_expires_at = NULL, last_error = 'lease expired',
                    updated_at = now(), finished_at = CASE WHEN e.next_state <> 'pending' THEN now() END
                FROM expired_tasks AS e WHERE t.id = e.id
                RETURNING t.job_id, t.job_attempt, t.repo_shard_id, t.state, t.last_error
            ), finished AS (
                UPDATE build_jobs AS j
                SET state = 'finished', result = 'failed', failure_reason = recovered.last_error,
                    updated_at = now()
                FROM recovered
                WHERE j.id = recovered.job_id AND j.attempt = recovered.job_attempt
                  AND j.state = 'signing' AND recovered.state = 'failed'
                RETURNING j.id, j.attempt, j.repo_shard_id
            )
            SELECT recovered.state AS "state!",
                   coalesce(finished.repo_shard_id, recovered.repo_shard_id) AS "repo_shard_id!",
                   (finished.id IS NOT NULL) AS "needs_import!", count(*) AS "count!"
            FROM recovered LEFT JOIN finished
              ON finished.id = recovered.job_id AND finished.attempt = recovered.job_attempt
            GROUP BY 1, 2, 3
            "#,
            i64::from(limit),
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut count = 0;
        for row in rows {
            if row.needs_import {
                wakeup::notify(
                    &mut tx,
                    Topic::Dispatch,
                    &format!("import:{}", row.repo_shard_id),
                )
                .await?;
            } else if row.state == "pending" {
                wakeup::notify(
                    &mut tx,
                    Topic::Dispatch,
                    &format!("sign:{}", row.repo_shard_id),
                )
                .await?;
            }
            count += row.count.cast_unsigned();
        }
        tx.commit().await?;
        Ok(count)
    }
}

fn lease_micros(lease: Duration) -> Result<i64, SignTaskError> {
    i64::try_from(lease.as_micros())
        .ok()
        .filter(|micros| *micros > 0)
        .ok_or(SignTaskError::InvalidLease)
}

fn lost(claim: &Claim<SignTask>) -> SignTaskError {
    LeaseLost {
        id: claim.id,
        attempt: claim.attempt,
    }
    .into()
}
