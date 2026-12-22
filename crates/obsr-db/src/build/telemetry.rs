//! Attempt telemetry archived alongside fenced result commits.

use std::num::NonZeroU32;

use obsr_model::types::{
    BuildOutcome, MultibuildName, ResourceGrant, ResourceTelemetry, SizingDecision,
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
) -> Result<(), BuildError> {
    sqlx::query!(
        "INSERT INTO build_resource_telemetry (
             finished_at, job_id, attempt, repository_id, arch, package_name, srcmd5, versrel,
             recipe_type, execution_class, worker_id, resource_grant, shadow_grant, decision,
             outcome, failure_class, evidence, main_wall_ms, main_cpu_ms, setup_ms, post_ms,
             working_set_peak, memory_peak, disk_peak, oom_kills, quality, metadata
         )
         SELECT j.committed_at, j.id, j.attempt, j.repository_id, j.arch, j.package_name,
             j.srcmd5, j.versrel,
             coalesce(g.record ->> 'recipe_type', o.recipe_type),
             coalesce(g.record ->> 'execution_class', o.execution_class), j.worker_id,
             nullif(g.record -> 'actual', 'null'), nullif(g.record -> 'shadow', 'null'),
             nullif(g.record -> 'decision', 'null'),
             $3, o.failure_class, o.evidence, o.main_wall_ms, o.main_cpu_ms, o.setup_ms, o.post_ms,
             o.working_set_peak, o.memory_peak, o.disk_peak, o.oom_kills, o.quality, o.metadata
         FROM build_jobs j
         CROSS JOIN LATERAL (
             SELECT CASE WHEN j.resource_grant -> 'attempt' = to_jsonb(j.attempt)
                         THEN j.resource_grant END AS record
         ) g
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
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}
