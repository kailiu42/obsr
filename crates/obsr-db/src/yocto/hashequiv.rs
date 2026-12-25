//! Domain-scoped BitBake hash equivalence and retention.

use std::time::Duration;

use serde_json::Value;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use crate::advisory;

/// Minimum idle time before a writable BitBake lookup refreshes a binding.
pub const TOUCH_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// An output report with the proposed task equivalence and optional provenance.
#[derive(Debug, Clone, Copy)]
pub struct OutputReport<'a> {
    /// The BitBake signature method.
    pub method: &'a str,
    /// The task signature before equivalence.
    pub taskhash: &'a str,
    /// The signature of the produced output.
    pub outhash: &'a str,
    /// The reporter's proposed equivalent signature when no mapping exists.
    pub unihash: &'a str,
    /// Optional provenance of this particular output report.
    pub source: Option<&'a Value>,
}

/// The oldest matching output report in the nearest domain with evidence.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
#[non_exhaustive]
pub struct OutputMapping {
    /// The stored output report's identity.
    pub id: i64,
    /// The domain where the report was stored.
    pub domain_id: i64,
    /// The task that reported the output.
    pub taskhash: String,
    /// The signature of the reported output.
    pub outhash: String,
    /// The equivalent signature assigned to that task.
    pub unihash: String,
    /// The original report's provenance.
    pub source: Option<Value>,
    /// When the original report was written.
    pub created_at: OffsetDateTime,
}

/// Failure to report an output mapping.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReportError {
    /// The lookup after acquiring the output lock needs a fresh statement snapshot.
    #[error("hash equivalence output reports require a read committed transaction")]
    RequiresReadCommitted,
    /// PostgreSQL could not persist the report.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Finds the task's equivalent signature in the domain or its nearest matching ancestor.
///
/// This lookup is read-only. Writable callers can use [`touch`] to refresh
/// retention in the requested domain without updating inherited bindings.
///
/// # Errors
///
/// Returns a database error when the lookup fails.
pub async fn get(
    conn: &mut PgConnection,
    domain_id: i64,
    method: &str,
    taskhash: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH RECURSIVE lineage(id, parent_id, depth) AS (
             SELECT id, parent_id, 0 FROM yocto_domains WHERE id = $1
             UNION ALL
             SELECT d.id, d.parent_id, l.depth + 1
             FROM yocto_domains d JOIN lineage l ON d.id = l.parent_id
         )
         SELECT u.unihash
         FROM lineage l JOIN hashequiv_unihashes u ON u.domain_id = l.id
         WHERE u.method = $2 AND u.taskhash = $3
         ORDER BY l.depth
         LIMIT 1",
    )
    .bind(domain_id)
    .bind(method)
    .bind(taskhash)
    .fetch_optional(conn)
    .await
}

/// Finds the oldest report for an output hash in the nearest matching domain.
///
/// The report's identity breaks timestamp ties. This lookup does not mutate any domain.
///
/// # Errors
///
/// Returns a database error when the lookup fails.
pub async fn get_outhash(
    conn: &mut PgConnection,
    domain_id: i64,
    method: &str,
    outhash: &str,
) -> Result<Option<OutputMapping>, sqlx::Error> {
    sqlx::query_as(
        "WITH RECURSIVE lineage(id, parent_id, depth) AS (
             SELECT id, parent_id, 0 FROM yocto_domains WHERE id = $1
             UNION ALL
             SELECT d.id, d.parent_id, l.depth + 1
             FROM yocto_domains d JOIN lineage l ON d.id = l.parent_id
         )
         SELECT o.id, l.id AS domain_id, o.taskhash, o.outhash, u.unihash, o.source, o.created_at
         FROM lineage l
         CROSS JOIN LATERAL (
             SELECT id, taskhash, outhash, source, created_at
             FROM hashequiv_outhashes
             WHERE domain_id = l.id AND method = $2 AND outhash = $3
             ORDER BY created_at, id
             LIMIT 1
         ) o
         JOIN hashequiv_unihashes u
           ON (u.domain_id, u.method, u.taskhash) = (l.id, $2, o.taskhash)
         ORDER BY l.depth
         LIMIT 1",
    )
    .bind(domain_id)
    .bind(method)
    .bind(outhash)
    .fetch_optional(conn)
    .await
}

/// Finds the oldest output report for a task in the nearest domain that has one.
///
/// Equivalence-only bindings do not shadow an ancestor's output report.
/// The report's identity breaks timestamp ties. This lookup does not refresh retention.
///
/// # Errors
///
/// Returns a database error when the lookup fails.
pub async fn get_task_output(
    conn: &mut PgConnection,
    domain_id: i64,
    method: &str,
    taskhash: &str,
) -> Result<Option<OutputMapping>, sqlx::Error> {
    sqlx::query_as(
        "WITH RECURSIVE lineage(id, parent_id, depth) AS (
             SELECT id, parent_id, 0 FROM yocto_domains WHERE id = $1
             UNION ALL
             SELECT d.id, d.parent_id, l.depth + 1
             FROM yocto_domains d JOIN lineage l ON d.id = l.parent_id
         )
         SELECT o.id, l.id AS domain_id, o.taskhash, o.outhash, u.unihash, o.source, o.created_at
         FROM lineage l
         CROSS JOIN LATERAL (
             SELECT id, taskhash, outhash, source, created_at
             FROM hashequiv_outhashes
             WHERE domain_id = l.id AND method = $2 AND taskhash = $3
             ORDER BY created_at, id
             LIMIT 1
         ) o
         JOIN hashequiv_unihashes u
           ON (u.domain_id, u.method, u.taskhash) = (l.id, $2, o.taskhash)
         ORDER BY l.depth
         LIMIT 1",
    )
    .bind(domain_id)
    .bind(method)
    .bind(taskhash)
    .fetch_optional(conn)
    .await
}

/// Tests whether an equivalent signature is visible from the requested domain.
///
/// # Errors
///
/// Returns a database error when the lookup fails.
pub async fn exists(
    conn: &mut PgConnection,
    domain_id: i64,
    unihash: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "WITH RECURSIVE lineage(id, parent_id) AS (
             SELECT id, parent_id FROM yocto_domains WHERE id = $1
             UNION ALL
             SELECT d.id, d.parent_id FROM yocto_domains d JOIN lineage l ON d.id = l.parent_id
         )
         SELECT EXISTS (
             SELECT FROM lineage l JOIN hashequiv_unihashes u ON u.domain_id = l.id
             WHERE u.unihash = $2
         )",
    )
    .bind(domain_id)
    .bind(unihash)
    .fetch_one(conn)
    .await
}

/// Reports a local output and returns the task's effective equivalent signature.
///
/// A task's first accepted binding wins. An unbound task adopts the local oldest
/// report for the output, or uses the proposed signature if the output is new.
/// Ancestors are not written or consulted.
///
/// # Errors
///
/// Returns [`ReportError::RequiresReadCommitted`] if the transaction does not
/// take a fresh snapshot after waiting on the output lock, or a database error
/// if the lock, lookup, or write fails.
pub async fn report(
    tx: &mut PgTransaction<'_>,
    domain_id: i64,
    output: OutputReport<'_>,
) -> Result<String, ReportError> {
    let read_committed: bool =
        sqlx::query_scalar("SELECT current_setting('transaction_isolation') = 'read committed'")
            .fetch_one(&mut **tx)
            .await?;
    if !read_committed {
        return Err(ReportError::RequiresReadCommitted);
    }

    let OutputReport {
        method,
        taskhash,
        outhash,
        unihash,
        source,
    } = output;
    let lock = format!("{domain_id}:{}:{method}{outhash}", method.len());
    advisory::xact_lock(tx, "yocto-hashequiv-output", &lock).await?;

    // Take the snapshot after waiting for the advisory lock. The key-share
    // lock keeps GC from dropping this canonical evidence before our commit.
    let canonical: Option<String> = sqlx::query_scalar(
        "SELECT u.unihash
         FROM hashequiv_outhashes o
         JOIN hashequiv_unihashes u USING (domain_id, method, taskhash)
         WHERE o.domain_id = $1 AND o.method = $2 AND o.outhash = $3
         ORDER BY o.created_at, o.id
         LIMIT 1
         FOR KEY SHARE OF u",
    )
    .bind(domain_id)
    .bind(method)
    .bind(outhash)
    .fetch_optional(&mut **tx)
    .await?;
    let effective = report_equiv(
        tx,
        domain_id,
        method,
        taskhash,
        canonical.as_deref().unwrap_or(unihash),
    )
    .await?;
    sqlx::query(
        "INSERT INTO hashequiv_outhashes (domain_id, method, taskhash, outhash, source)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (domain_id, method, taskhash, outhash) DO NOTHING",
    )
    .bind(domain_id)
    .bind(method)
    .bind(taskhash)
    .bind(outhash)
    .bind(source)
    .execute(&mut **tx)
    .await?;
    Ok(effective)
}

/// Reports a local task equivalence without recording an output.
///
/// An existing assignment is retained and its retention timestamp is refreshed.
///
/// # Errors
///
/// Returns a database error when the task binding cannot be written.
pub async fn report_equiv(
    conn: &mut PgConnection,
    domain_id: i64,
    method: &str,
    taskhash: &str,
    unihash: &str,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO hashequiv_unihashes (domain_id, method, taskhash, unihash)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (domain_id, method, taskhash) DO UPDATE
         SET last_used_at = GREATEST(hashequiv_unihashes.last_used_at, clock_timestamp())
         RETURNING unihash",
    )
    .bind(domain_id)
    .bind(method)
    .bind(taskhash)
    .bind(unihash)
    .fetch_one(conn)
    .await
}

/// Refreshes local task bindings that have been idle for longer than `min_idle`.
///
/// Returns the number of rows refreshed. Locked rows and ancestor bindings
/// are skipped, and repeated keys count only once.
///
/// # Errors
///
/// Returns a database error when the timestamp update fails.
pub async fn touch(
    conn: &mut PgConnection,
    domain_id: i64,
    method_taskhashes: &[(&str, &str)],
    min_idle: Duration,
) -> Result<u64, sqlx::Error> {
    if method_taskhashes.is_empty() {
        return Ok(0);
    }
    let (methods, taskhashes): (Vec<_>, Vec<_>) = method_taskhashes.iter().copied().unzip();
    let updated = sqlx::query(
        "WITH stale AS (
             SELECT domain_id, method, taskhash
             FROM hashequiv_unihashes
             WHERE domain_id = $1
               AND (method, taskhash) IN (SELECT * FROM unnest($2::text[], $3::text[]))
               AND last_used_at < statement_timestamp() - make_interval(secs => $4)
             ORDER BY method, taskhash
             FOR NO KEY UPDATE SKIP LOCKED
         )
         UPDATE hashequiv_unihashes u
         SET last_used_at = GREATEST(u.last_used_at, clock_timestamp())
         FROM stale s
         WHERE (u.domain_id, u.method, u.taskhash) = (s.domain_id, s.method, s.taskhash)",
    )
    .bind(domain_id)
    .bind(methods)
    .bind(taskhashes)
    .bind(min_idle.as_secs_f64())
    .execute(conn)
    .await?;
    Ok(updated.rows_affected())
}

/// Removes up to `limit` idle bindings in a domain and their dependent output reports.
///
/// Boundaries use a strict cutoff. Locked rows are left for a later cleanup pass.
///
/// # Errors
///
/// Returns a database error when cleanup fails.
pub async fn gc_idle(
    conn: &mut PgConnection,
    domain_id: i64,
    cutoff: OffsetDateTime,
    limit: u32,
) -> Result<u64, sqlx::Error> {
    let deleted = sqlx::query(
        "WITH stale AS (
             SELECT domain_id, method, taskhash
             FROM hashequiv_unihashes
             WHERE domain_id = $1 AND last_used_at < $2
             ORDER BY last_used_at, method, taskhash
             LIMIT $3
             FOR UPDATE SKIP LOCKED
         )
         DELETE FROM hashequiv_unihashes u USING stale s
         WHERE (u.domain_id, u.method, u.taskhash) = (s.domain_id, s.method, s.taskhash)",
    )
    .bind(domain_id)
    .bind(cutoff)
    .bind(i64::from(limit))
    .execute(conn)
    .await?;
    Ok(deleted.rows_affected())
}
