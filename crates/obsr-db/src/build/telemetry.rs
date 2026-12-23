//! Attempt telemetry archived alongside fenced result commits.

use std::num::NonZeroU32;
use std::ops::Range;

use obsr_model::types::{
    BuildOutcome, MultibuildName, ResourceGrant, ResourceTelemetry, ResourceVector, SizingDecision,
    SizingMode,
};
use sqlx::postgres::PgTransaction;
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use super::jobs::{JobAttempt, from_db_attempt};
use super::{BuildError, Target};

/// One accepted build's observed usage and the dispatcher decision, if available.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TelemetryRow {
    /// Build attempt that produced the observation.
    pub job: JobAttempt,
    /// Database time of the accepted submission.
    pub finished_at: OffsetDateTime,
    /// Source revision checksum observed by the scheduler.
    pub srcmd5: String,
    /// Package version and release.
    pub versrel: String,
    /// Worker that owned the accepted lease.
    pub worker_id: String,
    /// Result accepted by the build state machine.
    pub outcome: BuildOutcome,
    /// Actual resources granted at dispatch.
    pub grant: Option<ResourceGrant>,
    /// Recommended resources in shadow mode.
    pub shadow_grant: Option<ResourceGrant>,
    /// Explanation of the sizing decision.
    pub decision: Option<SizingDecision>,
    /// Observations, with absent metrics kept distinct from zero.
    pub observations: ResourceTelemetry,
}

/// Observed build attempts in one pool and rollout mode.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PoolStats {
    /// Worker pool captured at dispatch.
    pub pool: String,
    /// Rollout mode captured at dispatch.
    pub mode: SizingMode,
    /// Attributed attempts, excluding host failures.
    pub samples: u64,
    /// Earliest accepted result in the group.
    pub first_finished_at: OffsetDateTime,
    /// Latest accepted result in the group.
    pub last_finished_at: OffsetDateTime,
    /// Coverage counts, or `None` when no sample can establish coverage.
    pub memory_coverage: Option<MemoryCoverage>,
    /// Median recommended memory divided by the observed nonzero working set.
    pub memory_ratio_median: Option<f64>,
    /// First-attempt counts, or `None` when the group contains only retries.
    pub first_attempts: Option<FirstAttempts>,
    /// Recommended versus actual charges on attempts with both grants.
    pub shadow: Option<ShadowComparison>,
}

/// Counts for the memory recommendation coverage rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemoryCoverage {
    /// Samples whose recommendation covered the observed working set.
    pub covered: u64,
    /// Samples with a known recommendation and a conclusive comparison.
    pub known: u64,
}

/// Observed first attempts, with OOMs separated by evidence strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FirstAttempts {
    /// All first attempts in the group.
    pub total: u64,
    /// First attempts with strong evidence of memory exhaustion.
    pub oom_strong: u64,
    /// First attempts with weak evidence of memory exhaustion.
    pub oom_weak: u64,
}

/// Charged resources summed over attempts with both a shadow and an actual grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ShadowComparison {
    /// Number of paired grants.
    pub samples: u64,
    /// Recommended charges, capped at `i64::MAX` per resource.
    pub recommended: ResourceVector,
    /// Actual charges, capped at `i64::MAX` per resource.
    pub actual: ResourceVector,
}

/// Lists a package flavor's retained attempts newest first.
///
/// # Errors
///
/// Returns an error if the read fails or the stored telemetry is invalid.
pub async fn package_history(
    connection: &mut PgConnection,
    target: &Target,
    package: &MultibuildName,
    limit: u32,
) -> Result<Vec<TelemetryRow>, BuildError> {
    let rows = sqlx::query!(
        r#"SELECT job_id, attempt, finished_at, srcmd5, versrel, worker_id,
               to_jsonb(outcome) AS "outcome!: Json<BuildOutcome>",
               resource_grant AS "grant: Json<ResourceGrant>",
               shadow_grant AS "shadow_grant: Json<ResourceGrant>",
               decision AS "decision: Json<SizingDecision>",
               to_jsonb(t) AS "observations!: Json<ResourceTelemetry>"
           FROM build_resource_telemetry t
           WHERE repository_id = $1 AND arch = $2 AND package_name = $3
           ORDER BY finished_at DESC, job_id DESC, attempt DESC LIMIT $4"#,
        target.repository_id,
        target.arch.as_str(),
        package.as_str(),
        i64::from(limit),
    )
    .fetch_all(connection)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(TelemetryRow {
                job: from_db_attempt(row.job_id, row.attempt)?,
                finished_at: row.finished_at,
                srcmd5: row.srcmd5,
                versrel: row.versrel,
                worker_id: row.worker_id,
                outcome: row.outcome.0,
                grant: row.grant.map(|value| value.0),
                shadow_grant: row.shadow_grant.map(|value| value.0),
                decision: row.decision.map(|value| value.0),
                observations: row.observations.0,
            })
        })
        .collect()
}

/// Summarizes attributed telemetry in a half-open completion time window.
///
/// Unattributed and bad-host attempts are excluded; an empty window has no
/// groups. A shadow grant takes precedence over an enforced actual grant as
/// the recommendation. For OOMs the measured peak is only a lower bound, so
/// it can establish insufficient memory but cannot establish coverage.
///
/// # Errors
///
/// Returns an error if the query fails or a stored mode cannot be decoded.
pub async fn pool_stats(
    connection: &mut PgConnection,
    window: Range<OffsetDateTime>,
) -> Result<Vec<PoolStats>, BuildError> {
    let rows = sqlx::query!(
        r#"WITH attributed AS (
               SELECT worker_pool, sizing_mode, finished_at, attempt, failure_class,
                      working_set_peak, shadow_grant -> 'charged' AS shadow,
                      resource_grant -> 'charged' AS actual,
                      coalesce(
                          shadow_grant #>> '{charged,memory_bytes}',
                          CASE WHEN sizing_mode = 'enforce'
                               THEN resource_grant #>> '{charged,memory_bytes}' END
                      )::numeric AS recommended_memory
               FROM build_resource_telemetry
               WHERE finished_at >= $1 AND finished_at < $2
                 AND worker_pool IS NOT NULL AND sizing_mode IS NOT NULL
                 AND outcome <> 'badhost'
           ), comparable AS (
               SELECT *,
                      (shadow IS NOT NULL AND actual IS NOT NULL) AS paired,
                      (recommended_memory IS NOT NULL AND working_set_peak IS NOT NULL
                       AND (failure_class IS NULL
                            OR failure_class NOT IN ('memory_strong', 'memory_weak')
                            OR recommended_memory < working_set_peak)) AS known
               FROM attributed
           )
           SELECT worker_pool AS "pool!",
                  to_jsonb(sizing_mode) AS "mode!: Json<SizingMode>",
                  count(*) AS "samples!",
                  min(finished_at) AS "first_finished_at!",
                  max(finished_at) AS "last_finished_at!",
                  count(*) FILTER (WHERE known) AS "memory_known!",
                  count(*) FILTER (WHERE known AND recommended_memory >= working_set_peak)
                      AS "memory_covered!",
                  percentile_cont(0.5) WITHIN GROUP (
                      ORDER BY recommended_memory::double precision / nullif(working_set_peak, 0)
                  ) FILTER (WHERE known) AS memory_ratio_median,
                  count(*) FILTER (WHERE attempt = 1) AS "first_attempts!",
                  count(*) FILTER (WHERE attempt = 1 AND failure_class = 'memory_strong')
                      AS "oom_strong!",
                  count(*) FILTER (WHERE attempt = 1 AND failure_class = 'memory_weak')
                      AS "oom_weak!",
                  count(*) FILTER (WHERE paired) AS "paired!",
                  least(coalesce(sum((shadow ->> 'cpu_millis')::numeric)
                      FILTER (WHERE paired), 0), $3::bigint)::bigint AS "shadow_cpu!",
                  least(coalesce(sum((shadow ->> 'memory_bytes')::numeric)
                      FILTER (WHERE paired), 0), $3::bigint)::bigint AS "shadow_memory!",
                  least(coalesce(sum((shadow ->> 'disk_bytes')::numeric)
                      FILTER (WHERE paired), 0), $3::bigint)::bigint AS "shadow_disk!",
                  least(coalesce(sum((actual ->> 'cpu_millis')::numeric)
                      FILTER (WHERE paired), 0), $3::bigint)::bigint AS "actual_cpu!",
                  least(coalesce(sum((actual ->> 'memory_bytes')::numeric)
                      FILTER (WHERE paired), 0), $3::bigint)::bigint AS "actual_memory!",
                  least(coalesce(sum((actual ->> 'disk_bytes')::numeric)
                      FILTER (WHERE paired), 0), $3::bigint)::bigint AS "actual_disk!"
           FROM comparable
           GROUP BY worker_pool, sizing_mode
           ORDER BY worker_pool, sizing_mode"#,
        window.start,
        window.end,
        i64::MAX,
    )
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| PoolStats {
            pool: row.pool,
            mode: row.mode.0,
            samples: row.samples as u64,
            first_finished_at: row.first_finished_at,
            last_finished_at: row.last_finished_at,
            memory_coverage: (row.memory_known != 0).then_some(MemoryCoverage {
                covered: row.memory_covered as u64,
                known: row.memory_known as u64,
            }),
            memory_ratio_median: row.memory_ratio_median,
            first_attempts: (row.first_attempts != 0).then_some(FirstAttempts {
                total: row.first_attempts as u64,
                oom_strong: row.oom_strong as u64,
                oom_weak: row.oom_weak as u64,
            }),
            shadow: (row.paired != 0).then_some(ShadowComparison {
                samples: row.paired as u64,
                recommended: ResourceVector {
                    cpu_millis: row.shadow_cpu as u64,
                    memory_bytes: row.shadow_memory as u64,
                    disk_bytes: row.shadow_disk as u64,
                },
                actual: ResourceVector {
                    cpu_millis: row.actual_cpu as u64,
                    memory_bytes: row.actual_memory as u64,
                    disk_bytes: row.actual_disk as u64,
                },
            }),
        })
        .collect())
}

/// Precreates and repairs UTC monthly partitions and drops expired whole months.
///
/// `None` uses the database default of 90 days. Migration-time precreation is
/// separate and does not apply retention.
///
/// # Errors
///
/// Returns an error if the retention does not fit a PostgreSQL `integer` or
/// partition maintenance fails.
pub async fn maintain_partitions(
    pool: &PgPool,
    retention_days: Option<NonZeroU32>,
) -> Result<i32, BuildError> {
    match retention_days {
        Some(days) => {
            let days = i32::try_from(days.get()).map_err(|_| BuildError::InvalidInput)?;
            Ok(sqlx::query_scalar!(
                r#"SELECT build_resource_telemetry_maintain_partitions($1) AS "dropped!""#,
                days,
            )
            .fetch_one(pool)
            .await?)
        }
        None => Ok(sqlx::query_scalar!(
            r#"SELECT build_resource_telemetry_maintain_partitions() AS "dropped!""#,
        )
        .fetch_one(pool)
        .await?),
    }
}

/// Copies the accepted job's identity and dispatch data without locking its repository.
pub(super) async fn record_commit(
    tx: &mut PgTransaction<'_>,
    id: i64,
    attempt: i32,
    outcome: &str,
    observations: &ResourceTelemetry,
    reason: Option<&str>,
) -> Result<(), BuildError> {
    sqlx::query!(
        "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5, versrel,
             recipe_type, execution_class, worker_id, resource_grant, shadow_grant, decision,
             outcome, failure_class, evidence, main_wall_ms, main_cpu_ms, setup_ms, post_ms,
             working_set_peak, memory_peak, disk_peak, oom_kills, quality, metadata,
             worker_pool, sizing_mode
         )
         SELECT j.committed_at, j.id, j.attempt, j.repository_id, j.arch, j.package_name,
             j.srcmd5, j.versrel,
             coalesce(g.record ->> 'recipe_type', o.recipe_type),
             coalesce(g.record ->> 'execution_class', o.execution_class), j.worker_id,
             nullif(g.record -> 'actual', 'null'), nullif(g.record -> 'shadow', 'null'),
             CASE WHEN $5::text IS NULL THEN d.decision
                  ELSE jsonb_set(
                      coalesce(d.decision, '{\"inputs\":null}'::jsonb),
                      '{reasons}',
                      coalesce(d.decision -> 'reasons', '[]'::jsonb) || jsonb_build_array($5::text)
                  )
             END,
             $3, o.failure_class, o.evidence, o.main_wall_ms, o.main_cpu_ms, o.setup_ms, o.post_ms,
             o.working_set_peak, o.memory_peak, o.disk_peak, o.oom_kills, o.quality, o.metadata,
             g.record ->> 'pool', g.record ->> 'mode'
         FROM build_jobs j
         CROSS JOIN LATERAL (
             SELECT CASE WHEN j.resource_grant -> 'attempt' = to_jsonb(j.attempt)
                         THEN j.resource_grant END AS record
         ) g
         CROSS JOIN LATERAL (SELECT nullif(g.record -> 'decision', 'null') AS decision) d
         CROSS JOIN jsonb_to_record($4::jsonb) o(
             recipe_type text, execution_class text, failure_class text, evidence text,
             main_wall_ms bigint, main_cpu_ms bigint, setup_ms bigint, post_ms bigint,
             working_set_peak bigint, memory_peak bigint, disk_peak bigint, oom_kills bigint,
             quality smallint, metadata jsonb
         )
         WHERE j.id = $1 AND j.attempt = $2",
        id,
        attempt,
        outcome,
        Json(observations) as _,
        reason,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}
