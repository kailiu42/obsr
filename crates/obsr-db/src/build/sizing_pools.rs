//! Durable enforcement intervals and OOM suspensions for worker pools.

use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{BuildError, ReaperEpoch};

/// A configured enforcement pool and the evidence of any current suspension.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolState {
    /// The worker pool name.
    pub pool: String,
    /// Database time at which the current enforcement interval started.
    pub enforced_since: OffsetDateTime,
    /// Database time at which enforcement was suspended, if applicable.
    pub suspended_at: Option<OffsetDateTime>,
    /// Eligible first attempts counted at suspension.
    pub first_attempts: Option<i64>,
    /// Strong or weak OOM failures counted at suspension.
    pub oom_attempts: Option<i64>,
}

/// Configured bounds for evaluating first-attempt OOM rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuspensionLimits {
    /// Maximum age of an eligible attempt in seconds.
    pub window_seconds: i64,
    /// Minimum number of eligible OOM failures required to suspend a pool.
    pub min_oom_attempts: i64,
    /// The percentage that the OOM rate must strictly exceed.
    pub oom_percent: i32,
}

/// Matches stored pools to the current enforcement configuration without resetting existing pools.
///
/// Removing a pool discards its enforcement interval and any recorded suspension.
///
/// # Errors
///
/// Returns [`BuildError::Fenced`] for stale leadership or a database error.
pub async fn reconcile(
    tx: &mut PgTransaction<'_>,
    fence: &ReaperEpoch,
    pools: &[String],
) -> Result<(), BuildError> {
    fence.fence(tx).await?;
    sqlx::query!(
        "WITH newly_enforced AS (
             INSERT INTO sizing_pool_states (pool)
             SELECT pool FROM unnest($1::text[]) AS desired(pool)
             ON CONFLICT (pool) DO NOTHING
         )
         DELETE FROM sizing_pool_states WHERE NOT (pool = ANY($1::text[]))",
        pools,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Suspends listed, currently enforced pools whose first-attempt OOM rate exceeds the limit.
///
/// Counts only attempts in both the current enforcement interval and the window
/// relative to database time. Returns only pools suspended by this call.
///
/// # Errors
///
/// Returns [`BuildError::Fenced`] for stale leadership or a database error.
pub async fn suspend_unhealthy(
    tx: &mut PgTransaction<'_>,
    fence: &ReaperEpoch,
    pools: &[String],
    limits: SuspensionLimits,
) -> Result<Vec<PoolState>, BuildError> {
    fence.fence(tx).await?;
    // Cast before multiplying so strict comparison remains exact for any bigint counts.
    sqlx::query_as!(
        PoolState,
        r#"WITH unhealthy AS (
               SELECT p.pool, counts.first_attempts, counts.oom_attempts
               FROM sizing_pool_states p
               CROSS JOIN LATERAL (
                   SELECT count(*) AS first_attempts,
                          count(*) FILTER (
                              WHERE t.failure_class IN ('memory_strong', 'memory_weak')
                          ) AS oom_attempts
                   FROM build_resource_telemetry t
                   WHERE t.worker_pool = p.pool AND t.sizing_mode = 'enforce'
                     AND t.attempt = 1 AND t.outcome <> 'badhost'
                     AND t.finished_at >= p.enforced_since
                     AND t.finished_at >= statement_timestamp()
                         - make_interval(secs => $2::bigint::double precision)
               ) counts
               WHERE p.pool = ANY($1::text[]) AND p.suspended_at IS NULL
                 AND counts.oom_attempts >= $3
                 AND counts.oom_attempts::numeric * 100
                     > counts.first_attempts::numeric * $4::integer
           )
           UPDATE sizing_pool_states p
           SET suspended_at = statement_timestamp(),
               first_attempts = h.first_attempts,
               oom_attempts = h.oom_attempts
           FROM unhealthy h
           WHERE p.pool = h.pool AND p.suspended_at IS NULL
           RETURNING p.pool AS "pool!", p.enforced_since AS "enforced_since!",
                     p.suspended_at AS "suspended_at?", p.first_attempts AS "first_attempts?",
                     p.oom_attempts AS "oom_attempts?""#,
        pools,
        limits.window_seconds,
        limits.min_oom_attempts,
        limits.oom_percent,
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(BuildError::from)
}

/// Reads the enforcement state in pool-name order.
///
/// # Errors
///
/// Returns a database error if the state cannot be read.
pub async fn load(conn: &mut PgConnection) -> Result<Vec<PoolState>, BuildError> {
    sqlx::query_as!(
        PoolState,
        "SELECT pool, enforced_since, suspended_at, first_attempts, oom_attempts
         FROM sizing_pool_states ORDER BY pool",
    )
    .fetch_all(conn)
    .await
    .map_err(BuildError::from)
}
