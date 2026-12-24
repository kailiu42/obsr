//! Developer-only, bounded PostgreSQL aggregates read through a separately authorized pool.
//!
//! # Role contract
//!
//! Migrations create views in `obsr_dev_diagnostics` without granting access to
//! other roles. Never use the migration owner or a service's production pool
//! for these reports. On an opted-in developer database, provision a dedicated
//! non-owner login through the environment's normal authentication policy. For
//! a developer database named `obsr_dev`:
//!
//! ```sql
//! CREATE ROLE obsr_dev_diagnostics LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
//!     NOINHERIT NOREPLICATION NOBYPASSRLS;
//! GRANT CONNECT ON DATABASE obsr_dev TO obsr_dev_diagnostics;
//! GRANT USAGE ON SCHEMA obsr_dev_diagnostics TO obsr_dev_diagnostics;
//! GRANT SELECT ON obsr_dev_diagnostics.activity, obsr_dev_diagnostics.locks,
//!     obsr_dev_diagnostics.backlog TO obsr_dev_diagnostics;
//! ALTER ROLE obsr_dev_diagnostics IN DATABASE obsr_dev
//!     SET search_path = pg_catalog, pg_temp;
//! ```
//!
//! Verify effective privileges before enabling the login: `NOINHERIT` does not prevent
//! `SET ROLE` to roles with membership. Audit membership and `PUBLIC` grants,
//! including database `CONNECT`, `CREATE`, and `TEMPORARY`, schema `CREATE`,
//! table/column privileges, and `EXECUTE` on application routines. Use
//! `has_database_privilege`, `has_schema_privilege`, `has_table_privilege`,
//! `has_any_column_privilege`, and `has_function_privilege` to check effective
//! access. Do not opt in if the role can connect to production databases,
//! access application base tables, invoke application entrypoints, or perform
//! application DDL/DML. Never grant `pg_monitor`, `pg_read_all_stats`, or other
//! elevated statistics privileges to improve coverage. Native PostgreSQL
//! catalog privileges are not changed by the migration.
//!
//! PostgreSQL normally grants routine `EXECUTE` to `PUBLIC`. Prefer an isolated
//! developer database with a private application schema and grant `USAGE` on it
//! only to application roles. For an existing dev-only install in `public`,
//! explicitly grant schema `USAGE` to the intended application roles before
//! `REVOKE USAGE ON SCHEMA public FROM PUBLIC`. Do not grant the diagnostics
//! role access to the application schema.
//!
//! To withdraw the opt-in:
//!
//! ```sql
//! ALTER ROLE obsr_dev_diagnostics NOLOGIN;
//! REVOKE SELECT ON obsr_dev_diagnostics.activity, obsr_dev_diagnostics.locks,
//!     obsr_dev_diagnostics.backlog FROM obsr_dev_diagnostics;
//! REVOKE USAGE ON SCHEMA obsr_dev_diagnostics FROM obsr_dev_diagnostics;
//! REVOKE CONNECT ON DATABASE obsr_dev FROM obsr_dev_diagnostics;
//! ```
//!
//! Close existing diagnostic sessions as part of disabling the login. Do not
//! revoke existing production grants to configure this developer feature.

use std::num::NonZeroU32;

use sqlx::{PgPool, PgTransaction};

use crate::pool::finish;

const MAX_ROWS: u32 = 100;

/// Indicates whether the report's in-scope statistics could be fully observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// No in-scope activity bucket was limited by visibility or disabled tracking.
    Complete,
    /// Some activity detail or lock types could not be attributed or observed.
    Partial,
}

/// Current-database activity aggregates.
#[derive(Debug, PartialEq, Eq)]
pub struct Activity {
    /// Visibility across all activity buckets, including those beyond the row limit.
    pub visibility: Visibility,
    /// Buckets ordered by session count descending, then by their dimensions.
    pub buckets: Vec<ActivityBucket>,
}

/// Sessions sharing a state, wait class, and coarse time in state.
#[derive(Debug, PartialEq, Eq)]
pub struct ActivityBucket {
    /// PostgreSQL session state, or `unknown` when not observable.
    pub state: String,
    /// PostgreSQL wait class, `none`, `other`, or `unknown`.
    pub wait_type: String,
    /// Time in state: `<1s`, `1-10s`, `10-60s`, `>=60s`, or `unknown`.
    pub duration_bucket: String,
    /// Number of sessions in the bucket.
    pub session_count: i64,
}

/// Aggregates for locks directly attributable to the current database.
#[derive(Debug, PartialEq, Eq)]
pub struct Locks {
    /// Always partial: database-less and shared-object locks are excluded.
    pub visibility: Visibility,
    /// Buckets ordered by lock count descending, then by their dimensions.
    pub buckets: Vec<LockBucket>,
}

/// Locks sharing a mode and grant status.
#[derive(Debug, PartialEq, Eq)]
pub struct LockBucket {
    /// PostgreSQL lock mode.
    pub mode: String,
    /// Whether the lock was granted (`false` means waiting).
    pub granted: bool,
    /// Number of locks in the bucket.
    pub lock_count: i64,
}

/// Build job counts and anonymous distributions of pending events from one snapshot.
#[derive(Debug, PartialEq, Eq)]
pub struct Backlog {
    /// Job counts by state in state order.
    pub jobs: Vec<JobBucket>,
    /// Consumer counts by number of pending events, largest backlog first.
    pub events: Vec<EventBacklogBucket>,
}

/// Build jobs sharing a persisted lifecycle state.
#[derive(Debug, PartialEq, Eq)]
pub struct JobBucket {
    /// The state stored in the job table.
    pub state: String,
    /// Number of jobs in that state.
    pub job_count: i64,
}

/// Consumers with the same number of retained events after their outbox cursors.
#[derive(Debug, PartialEq, Eq)]
pub struct EventBacklogBucket {
    /// Retained events after the cursor, irrespective of delivery filters or snapshot fencing.
    pub pending_events: i64,
    /// Number of consumer groups with that backlog size.
    pub consumer_count: i64,
}

/// Samples current-database activity, returning at most `limit` (capped at 100) buckets.
///
/// # Errors
///
/// Returns a database error if authorization, the transaction, or the bounded read fails.
pub async fn activity(pool: &PgPool, limit: NonZeroU32) -> Result<Activity, sqlx::Error> {
    let mut tx = begin_sample(pool).await?;
    let result = sqlx::query!(
        r#"SELECT state AS "state!", wait_type AS "wait_type!", duration_bucket AS "duration_bucket!",
                  session_count AS "session_count!",
                  bool_or(state IN ('unknown', 'disabled') OR duration_bucket = 'unknown')
                      OVER () AS "partial!"
           FROM obsr_dev_diagnostics.activity
           ORDER BY session_count DESC, state, wait_type, duration_bucket LIMIT $1"#,
        row_limit(limit),
    )
    .fetch_all(&mut *tx)
    .await;
    let rows = finish(tx, result).await?;
    let visibility = if rows.first().is_some_and(|row| row.partial) {
        Visibility::Partial
    } else {
        Visibility::Complete
    };
    let buckets = rows
        .into_iter()
        .map(|row| ActivityBucket {
            state: row.state,
            wait_type: row.wait_type,
            duration_bucket: row.duration_bucket,
            session_count: row.session_count,
        })
        .collect();
    Ok(Activity {
        visibility,
        buckets,
    })
}

/// Samples database-attributed locks, returning at most `limit` (capped at 100) buckets.
///
/// # Errors
///
/// Returns a database error if authorization, the transaction, or the bounded read fails.
pub async fn locks(pool: &PgPool, limit: NonZeroU32) -> Result<Locks, sqlx::Error> {
    let mut tx = begin_sample(pool).await?;
    let result = sqlx::query_as!(
        LockBucket,
        r#"SELECT mode AS "mode!", granted AS "granted!", lock_count AS "lock_count!"
           FROM obsr_dev_diagnostics.locks ORDER BY lock_count DESC, mode, granted LIMIT $1"#,
        row_limit(limit),
    )
    .fetch_all(&mut *tx)
    .await;
    Ok(Locks {
        visibility: Visibility::Partial,
        buckets: finish(tx, result).await?,
    })
}

/// Samples job counts and event backlog sizes, with at most `limit` (capped at 100) rows total.
///
/// # Errors
///
/// Returns a database error if authorization, the transaction, or a bounded read fails.
pub async fn backlog(pool: &PgPool, limit: NonZeroU32) -> Result<Backlog, sqlx::Error> {
    let mut tx = begin_sample(pool).await?;
    let result = sqlx::query!(
        r#"SELECT job_state AS "job_state?", coalesce(pending_events, 0) AS "pending_events!",
                  bucket_count AS "bucket_count!"
           FROM obsr_dev_diagnostics.backlog
           ORDER BY job_state NULLS LAST, backlog.pending_events DESC LIMIT $1"#,
        row_limit(limit),
    )
    .fetch_all(&mut *tx)
    .await;
    let mut backlog = Backlog {
        jobs: Vec::new(),
        events: Vec::new(),
    };
    for row in finish(tx, result).await? {
        if let Some(state) = row.job_state {
            backlog.jobs.push(JobBucket {
                state,
                job_count: row.bucket_count,
            });
        } else {
            backlog.events.push(EventBacklogBucket {
                pending_events: row.pending_events,
                consumer_count: row.bucket_count,
            });
        }
    }
    Ok(backlog)
}

fn row_limit(limit: NonZeroU32) -> i64 {
    i64::from(limit.get().min(MAX_ROWS))
}

async fn begin_sample(pool: &PgPool) -> Result<PgTransaction<'static>, sqlx::Error> {
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    if let Err(error) = sqlx::query("SET LOCAL statement_timeout = '1s'")
        .execute(&mut *tx)
        .await
    {
        return finish(tx, Err(error)).await;
    }
    Ok(tx)
}
