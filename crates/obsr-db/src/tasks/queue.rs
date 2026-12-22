use std::collections::HashSet;
use std::time::Duration;

use futures_util::TryStreamExt;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::dispatch::DispatchQueue;
use crate::lease::{Attempt, Claim, LeaseLost};
use crate::pool::{self, Db};
use crate::wakeup::{self, Topic};

pub(crate) const SOURCE_SERVICE_QUEUE: &str = "source.service.v1";

/// Task submitted to a named queue.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct NewTask<'data> {
    /// Queue selected by workers. Use a bounded set of names for metrics.
    pub queue: &'data str,
    /// Handler name. Use a bounded set of names for metrics.
    pub kind: &'data str,
    /// Handler input.
    pub payload: &'data Value,
    /// Higher values are claimed first among ready tasks.
    pub priority: i16,
    /// Earliest execution time, or immediate according to the database clock.
    pub run_at: Option<OffsetDateTime>,
    /// Maximum number of claims before a retryable failure becomes terminal.
    pub max_attempts: i32,
    /// Deduplicates against pending work in this queue, but not against running work.
    pub unique_key: Option<&'data str>,
}

impl<'data> NewTask<'data> {
    /// Creates an immediately ready task with no uniqueness key and up to ten attempts.
    #[must_use]
    pub const fn new(queue: &'data str, kind: &'data str, payload: &'data Value) -> Self {
        Self {
            queue,
            kind,
            payload,
            priority: 0,
            run_at: None,
            max_attempts: 10,
            unique_key: None,
        }
    }
}

/// Work returned to the handler when the task is claimed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Task {
    /// Queue in which the task was claimed.
    pub queue: String,
    /// Handler name.
    pub kind: String,
    /// Handler input.
    pub payload: Value,
}

/// Why a handler did not complete a task.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TaskFailure {
    /// Retry with backoff if another attempt is available.
    #[error("{0}")]
    Retry(String),
    /// Do not retry.
    #[error("{0}")]
    Permanent(String),
}

/// An error operating the PostgreSQL task queue.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TaskError {
    /// The attempt is stale, has expired, or has already ended.
    #[error(transparent)]
    LeaseLost(#[from] LeaseLost),
    /// The queue requires a domain-specific operation to update the task and its source run together.
    #[error("{SOURCE_SERVICE_QUEUE} requires the dedicated source service operation")]
    ReservedQueue,
    /// The lease duration does not fit in a positive number of PostgreSQL microseconds.
    #[error("lease duration must be between one and {max} microseconds", max = i64::MAX)]
    InvalidLease,
    /// The runner's fallback polling interval is zero.
    #[error("task runner polling interval must be positive")]
    InvalidPollInterval,
    /// Concurrency exceeds the runtime's semaphore capacity.
    #[error("task runner concurrency exceeds the semaphore capacity")]
    InvalidConcurrency,
    /// PostgreSQL failed to execute the operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Enqueues a task using the caller's connection and returns its pending ID.
///
/// Pass `&mut *tx` from a read-committed transaction so the new task and its
/// wakeup commit or roll back together with the caller's writes. If enqueuing
/// multiple unique keys in one transaction concurrently with other producers,
/// acquire them in a consistent order.
///
/// # Errors
///
/// Returns [`TaskError::ReservedQueue`] for source service tasks, or an error
/// if PostgreSQL cannot enqueue the task or notify listeners.
pub async fn enqueue(connection: &mut PgConnection, task: &NewTask<'_>) -> Result<i64, TaskError> {
    require_generic_queue(task.queue)?;
    enqueue_pending(connection, task).await
}

/// Adds a source service task and wakeup to the transaction creating its run.
pub(crate) async fn enqueue_service(
    connection: &mut PgConnection,
    payload: &Value,
) -> Result<i64, TaskError> {
    let mut task = NewTask::new(SOURCE_SERVICE_QUEUE, SOURCE_SERVICE_QUEUE, payload);
    task.max_attempts = 3;
    enqueue_pending(connection, &task).await
}

async fn enqueue_pending(
    connection: &mut PgConnection,
    task: &NewTask<'_>,
) -> Result<i64, TaskError> {
    let row = sqlx::query!(
        r#"SELECT id AS "id!", inserted AS "inserted!"
           FROM obsr_task_enqueue($1, $2, $3, $4, $5, $6, $7)"#,
        task.queue,
        task.kind,
        task.payload,
        task.priority,
        task.run_at,
        task.max_attempts,
        task.unique_key,
    )
    .fetch_one(&mut *connection)
    .await?;
    if row.inserted {
        wakeup::notify(connection, Topic::Tasks, task.queue).await?;
    }
    Ok(row.id)
}

/// PostgreSQL implementation of the durable task queue.
#[derive(Debug, Clone)]
pub struct PgTaskQueue {
    pool: PgPool,
}

impl PgTaskQueue {
    /// Uses the supplied database's pool for short, independent queue operations.
    #[must_use]
    pub fn new(db: &Db) -> Self {
        Self {
            pool: db.pool().clone(),
        }
    }

    /// Enqueues a task and its wakeup in a standalone transaction.
    ///
    /// # Errors
    ///
    /// Returns [`TaskError::ReservedQueue`] for source service tasks, or an error
    /// if PostgreSQL cannot enqueue or commit the task.
    pub async fn enqueue(&self, task: &NewTask<'_>) -> Result<i64, TaskError> {
        require_generic_queue(task.queue)?;
        let mut tx = self.pool.begin().await?;
        let id = enqueue_pending(&mut tx, task).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Claims due work in priority, schedule, and insertion order, skipping locked rows.
    ///
    /// # Errors
    ///
    /// Returns an error if the lease duration is invalid or PostgreSQL cannot claim work.
    pub async fn claim(
        &self,
        queue: &str,
        limit: u32,
        lease: Duration,
        owner: &str,
    ) -> Result<Vec<Claim<Task>>, TaskError> {
        let lease = lease_micros(lease)?;
        let claims: Vec<_> = sqlx::query!(
            r#"
            WITH ready AS (
                SELECT id FROM tasks
                WHERE state = 'pending' AND queue = $1 AND run_at <= now()
                ORDER BY priority DESC, run_at, id LIMIT $2
                FOR UPDATE SKIP LOCKED
            ), claimed AS (
                UPDATE tasks AS t
                SET state = 'running', attempt = t.attempt + 1, lease_owner = $3,
                    lease_expires_at = now() + $4::bigint * interval '1 microsecond',
                    updated_at = now()
                FROM ready WHERE t.id = ready.id
                RETURNING t.id, t.attempt, t.lease_expires_at, t.queue, t.kind, t.payload,
                          t.priority, t.run_at
            )
            SELECT id AS "id!", attempt AS "attempt!", lease_expires_at AS "lease_expires_at!",
                   queue AS "queue!", kind AS "kind!", payload AS "payload!"
            FROM claimed ORDER BY priority DESC, run_at, id
            "#,
            queue,
            i64::from(limit),
            owner,
            lease,
        )
        .fetch(&self.pool)
        .map_ok(|row| Claim {
            id: row.id,
            attempt: Attempt::new(row.attempt),
            lease_expires_at: row.lease_expires_at,
            item: Task {
                queue: row.queue,
                kind: row.kind,
                payload: row.payload,
            },
        })
        .try_collect()
        .await?;

        if !claims.is_empty() {
            metrics::counter!("obsr_db_tasks_claimed_total", "queue" => queue.to_owned())
                .increment(claims.len() as u64);
        }
        Ok(claims)
    }

    /// Renews a live attempt and returns its new expiration.
    ///
    /// # Errors
    ///
    /// Returns [`TaskError::LeaseLost`] if the attempt no longer holds the lease.
    /// Also returns errors for an invalid lease duration or a database failure.
    pub async fn renew(
        &self,
        claim: &Claim<Task>,
        lease: Duration,
    ) -> Result<OffsetDateTime, TaskError> {
        let lease = lease_micros(lease)?;
        let expires = sqlx::query_scalar!(
            r#"
            WITH locked AS MATERIALIZED (
                SELECT id, lease_expires_at FROM tasks
                WHERE id = $1 AND attempt = $2 AND state = 'running' AND lease_expires_at > now()
                FOR UPDATE
            )
            UPDATE tasks AS t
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
        .await?;
        expires.ok_or_else(|| lost(claim))
    }

    /// Marks a live attempt successful.
    ///
    /// # Errors
    ///
    /// Returns [`TaskError::ReservedQueue`] for source service tasks,
    /// [`TaskError::LeaseLost`] if the attempt no longer holds the lease, or an
    /// error if PostgreSQL cannot update the task.
    pub async fn complete(&self, claim: &Claim<Task>) -> Result<(), TaskError> {
        require_generic_queue(&claim.item.queue)?;
        let result = sqlx::query!(
            r"
            WITH locked AS MATERIALIZED (
                SELECT id, lease_expires_at FROM tasks
                WHERE id = $1 AND attempt = $2 AND state = 'running' AND lease_expires_at > now()
                    AND queue <> $3
                FOR UPDATE
            )
            UPDATE tasks AS t
            SET state = 'succeeded', lease_owner = NULL, lease_expires_at = NULL, last_error = NULL,
                finished_at = clock_timestamp(), updated_at = clock_timestamp()
            FROM locked WHERE t.id = locked.id AND locked.lease_expires_at > clock_timestamp()
            ",
            claim.id,
            claim.attempt.number(),
            SOURCE_SERVICE_QUEUE,
        )
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(lost(claim));
        }
        Ok(())
    }

    /// Settles a failed attempt, retrying or cancelling superseded work as appropriate.
    ///
    /// # Errors
    ///
    /// Returns [`TaskError::ReservedQueue`] for source service tasks,
    /// [`TaskError::LeaseLost`] if the attempt no longer holds the lease, or an
    /// error if PostgreSQL cannot settle the task.
    pub async fn fail(&self, claim: &Claim<Task>, failure: &TaskFailure) -> Result<(), TaskError> {
        require_generic_queue(&claim.item.queue)?;
        let (message, retry) = match failure {
            TaskFailure::Retry(message) => (message, true),
            TaskFailure::Permanent(message) => (message, false),
        };
        let mut tx = self.pool.begin().await?;
        let result = Self::fail_in_tx(&mut tx, claim, message, retry).await;
        if let Some((queue, kind)) = pool::finish(tx, result).await? {
            count_failed(queue, kind, 1);
        }
        Ok(())
    }

    async fn fail_in_tx(
        tx: &mut PgConnection,
        claim: &Claim<Task>,
        message: &str,
        retry: bool,
    ) -> Result<Option<(String, String)>, TaskError> {
        let row = sqlx::query!(
            r#"SELECT queue AS "queue!", kind AS "kind!", state AS "state!"
               FROM obsr_task_fail($1, $2, $3, $4)"#,
            claim.id,
            claim.attempt.number(),
            message,
            retry,
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| lost(claim))?;

        if row.state == "pending" {
            wakeup::notify(tx, Topic::Tasks, &row.queue).await?;
        }
        Ok((row.state == "failed").then_some((row.queue, row.kind)))
    }

    /// Handles expired work, respecting the attempt limit and pending-key supersession.
    ///
    /// Source service tasks and locked rows or keys are skipped. The return
    /// value counts tasks actually handled.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL cannot recover expired work.
    pub async fn requeue_expired(&self, limit: u32) -> Result<u64, TaskError> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query!(
            r#"SELECT queue AS "queue!", kind AS "kind!", state AS "state!", count(*) AS "count!"
               FROM obsr_task_reap_expired($1) GROUP BY queue, kind, state"#,
            i64::from(limit),
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut notified = HashSet::new();
        for row in &rows {
            if row.state == "pending" && notified.insert(row.queue.as_str()) {
                wakeup::notify(&mut tx, Topic::Tasks, &row.queue).await?;
            }
        }
        tx.commit().await?;

        let mut count = 0;
        for row in rows {
            let affected = row.count as u64;
            if row.state == "failed" {
                count_failed(row.queue, row.kind, affected);
            }
            count += affected;
        }
        Ok(count)
    }

    /// Removes successful and cancelled tasks after seven days and failures after thirty.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL cannot purge terminal tasks.
    pub async fn purge(&self) -> Result<u64, TaskError> {
        let result = sqlx::query!(
            r"
            DELETE FROM tasks
            WHERE state IN ('succeeded', 'failed', 'cancelled')
                AND finished_at < now() - interval '7 days'
                AND (state <> 'failed' OR finished_at < now() - interval '30 days')
            "
        )
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

impl DispatchQueue for PgTaskQueue {
    type Item = Task;
    type Selector = str;
    type Renewal = OffsetDateTime;
    type ReapFence = ();
    type Error = TaskError;

    async fn claim(
        &self,
        queue: &str,
        limit: u32,
        lease: Duration,
        owner: &str,
    ) -> Result<Vec<Claim<Task>>, TaskError> {
        PgTaskQueue::claim(self, queue, limit, lease, owner).await
    }

    async fn renew(
        &self,
        claim: &Claim<Task>,
        lease: Duration,
    ) -> Result<OffsetDateTime, TaskError> {
        PgTaskQueue::renew(self, claim, lease).await
    }

    async fn requeue_expired(&self, _: &(), limit: u32) -> Result<u64, TaskError> {
        PgTaskQueue::requeue_expired(self, limit).await
    }
}

pub(super) fn require_generic_queue(queue: &str) -> Result<(), TaskError> {
    if queue == SOURCE_SERVICE_QUEUE {
        return Err(TaskError::ReservedQueue);
    }
    Ok(())
}

pub(super) fn lease_micros(lease: Duration) -> Result<i64, TaskError> {
    i64::try_from(lease.as_micros())
        .ok()
        .filter(|micros| *micros > 0)
        .ok_or(TaskError::InvalidLease)
}

fn lost(claim: &Claim<Task>) -> TaskError {
    LeaseLost {
        id: claim.id,
        attempt: claim.attempt,
    }
    .into()
}

fn count_failed(queue: String, kind: String, count: u64) {
    metrics::counter!("obsr_db_tasks_failed_total", "queue" => queue, "kind" => kind)
        .increment(count);
}
