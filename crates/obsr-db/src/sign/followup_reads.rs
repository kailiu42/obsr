//! Fenced reads and staging retention for durable build follow-ups.

use std::time::Duration;

use obsr_model::types::{Attempt, JobId};
use sqlx::PgPool;
use time::OffsetDateTime;

use super::followups::{BuildFollowup, FollowupError, load_followup};
use crate::build::jobs::JobLease;
use crate::pool::Db;

const MAX_READ_TTL_MICROS: i64 = 5 * 60 * 1_000_000;

/// A follow-up and its independent staging read reservation.
#[derive(Debug)]
pub struct BuildFollowupRead {
    /// Follow-up whose source files and sidecars are reserved.
    pub followup: BuildFollowup,
    /// Reservation identifier to release after all reads stop.
    pub reader_id: i64,
    /// Database deadline by which the consumer must stop reading.
    pub read_deadline: OffsetDateTime,
}

/// PostgreSQL access to follow-ups and their bounded staging read reservations.
#[derive(Debug, Clone)]
pub struct PgBuildFollowups {
    pool: PgPool,
}

impl PgBuildFollowups {
    /// Uses the supplied database for short, independent reservation operations.
    #[must_use]
    pub fn new(db: &Db) -> Self {
        Self {
            pool: db.pool().clone(),
        }
    }

    /// Acquires a staging reservation for the current, uncancelled worker lease.
    ///
    /// A live lease without an active follow-up returns `Ok(None)`. The reservation
    /// expires at the earlier of the current job lease expiry and the requested TTL.
    /// No transaction is held while the caller reads the staging files.
    ///
    /// # Errors
    ///
    /// Returns [`FollowupError::Fenced`] if the lease is no longer current, and
    /// [`FollowupError::InvalidInput`] if the TTL, rounded down to whole
    /// microseconds, is outside 1 µs through 5 minutes. Database errors are propagated.
    pub async fn acquire_read(
        &self,
        lease: &JobLease,
        ttl: Duration,
    ) -> Result<Option<BuildFollowupRead>, FollowupError> {
        let ttl_micros = i64::try_from(ttl.as_micros())
            .ok()
            .filter(|micros| (1..=MAX_READ_TTL_MICROS).contains(micros))
            .ok_or(FollowupError::InvalidInput(
                "follow-up read TTL must be between 1 microsecond and 5 minutes",
            ))?;
        let job_id = lease.job.id.get();
        let attempt = i32::try_from(lease.job.attempt.get()).map_err(|_| FollowupError::Fenced)?;
        let lease_id = i64::try_from(lease.lease_id.get()).map_err(|_| FollowupError::Fenced)?;
        if job_id <= 0 || attempt == 0 || lease_id == 0 {
            return Err(FollowupError::Fenced);
        }

        let mut tx = self.pool.begin().await?;
        // Cancellation, settlement, and hard deletion all serialize on the job first.
        let lease_expires_at = sqlx::query_scalar!(
            r#"SELECT lease_expires_at AS "lease_expires_at!" FROM build_jobs
               WHERE id = $1 AND attempt = $2 AND lease_id = $3
                 AND state IN ('dispatched', 'building') AND cancel_mode IS NULL
               FOR UPDATE"#,
            job_id,
            attempt,
            lease_id,
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(FollowupError::Fenced)?;
        let source_attempt = sqlx::query_scalar!(
            "SELECT source_attempt FROM build_followups
             WHERE job_id = $1 AND state = 'active' FOR UPDATE",
            job_id,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(source_attempt) = source_attempt else {
            let live = sqlx::query_scalar!(
                r#"SELECT $1::timestamptz > clock_timestamp() AS "live!""#,
                lease_expires_at,
            )
            .fetch_one(&mut *tx)
            .await?;
            if !live {
                return Err(FollowupError::Fenced);
            }
            tx.commit().await?;
            return Ok(None);
        };

        let followup = load_followup(&mut tx, job_id)
            .await?
            .ok_or(FollowupError::Fenced)?;
        // Take the deadline from the database after both locks have been acquired.
        let reader = sqlx::query!(
            "WITH stamp AS MATERIALIZED (SELECT clock_timestamp() AS at)
             INSERT INTO build_followup_readers (job_id, source_attempt, expires_at)
             SELECT $1, $2, LEAST($3::timestamptz, at + $4::bigint * interval '1 microsecond')
             FROM stamp WHERE $3::timestamptz > at
             RETURNING id, expires_at",
            job_id,
            source_attempt,
            lease_expires_at,
            ttl_micros,
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(FollowupError::Fenced)?;
        tx.commit().await?;
        Ok(Some(BuildFollowupRead {
            followup,
            reader_id: reader.id,
            read_deadline: reader.expires_at,
        }))
    }

    /// Releases a reservation after reads stop; releasing twice is harmless.
    ///
    /// # Errors
    ///
    /// Returns a database error if the reservation cannot be deleted.
    pub async fn release_read(&self, reader_id: i64) -> Result<(), FollowupError> {
        sqlx::query!(
            "DELETE FROM build_followup_readers WHERE id = $1",
            reader_id
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns whether a follow-up or a live reader still protects a staging attempt.
    ///
    /// Pass the original source attempt, not the worker's later attempt. This protects
    /// both original files and signing sidecars, including after a job is hard-deleted.
    /// A negative result clears only the follow-up guard; ordinary GC rules still apply.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid source identity or a failed database read.
    pub async fn source_is_referenced(
        &self,
        job_id: JobId,
        source_attempt: Attempt,
    ) -> Result<bool, FollowupError> {
        let job_id = job_id.get();
        let source_attempt = i32::try_from(source_attempt.get())
            .map_err(|_| FollowupError::InvalidInput("follow-up source attempt is out of range"))?;
        if job_id <= 0 || source_attempt == 0 {
            return Err(FollowupError::InvalidInput(
                "invalid follow-up source identity",
            ));
        }
        Ok(sqlx::query_scalar!(
            r#"SELECT (EXISTS (
                   SELECT 1 FROM build_followups
                   WHERE job_id = $1 AND source_attempt = $2 AND state = 'active'
               ) OR EXISTS (
                   SELECT 1 FROM build_followup_readers
                   WHERE job_id = $1 AND source_attempt = $2
                     AND expires_at > statement_timestamp()
               )) AS "referenced!""#,
            job_id,
            source_attempt,
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Looks up the durable record without granting permission to read staging files.
    ///
    /// # Errors
    ///
    /// Returns an error if the record cannot be read or decoded.
    pub async fn get(&self, job_id: JobId) -> Result<Option<BuildFollowup>, FollowupError> {
        let mut conn = self.pool.acquire().await?;
        load_followup(&mut conn, job_id.get()).await
    }

    /// Purges up to `limit` expired reservations, skipping rows locked by another operation.
    ///
    /// # Errors
    ///
    /// Returns a database error if purging fails.
    pub async fn purge_expired_reads(&self, limit: u32) -> Result<u64, FollowupError> {
        let result = sqlx::query!(
            "WITH expired AS (
                 SELECT id FROM build_followup_readers
                 WHERE expires_at <= statement_timestamp()
                 ORDER BY expires_at, id LIMIT $1 FOR UPDATE SKIP LOCKED
             )
             DELETE FROM build_followup_readers AS readers USING expired
             WHERE readers.id = expired.id",
            i64::from(limit),
        )
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}
