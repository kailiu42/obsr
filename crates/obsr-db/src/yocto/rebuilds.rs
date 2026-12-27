//! Durable, generation-scoped rebuild requests for composition units.

use obsr_model::types::MultibuildName;
use sqlx::{Acquire as _, PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::plans::{self, PlanError};
use crate::build::{BuildError, SchedulerEpoch, Target};
use crate::pool;

/// Requests a fresh plan and records the units to rebuild.
///
/// Duplicate units coalesce, and a subsequent request refreshes a unit's timestamp
/// and generation. A wave from an earlier plan cannot consume that newer request.
/// Returns the requested planning generation.
///
/// # Errors
///
/// Rejects a stale scheduler epoch, a non-live target, a batch outside `1..=256`,
/// or a database failure. Errors roll back the entire request to a savepoint.
pub async fn request_rebuild(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    units: &[MultibuildName],
) -> Result<i64, PlanError> {
    if !(1..=256).contains(&units.len()) {
        return Err(BuildError::InvalidInput.into());
    }
    let mut request = tx.begin().await?;
    let result = request_locked(&mut request, epoch, target, units).await;
    pool::finish(request, result).await
}

async fn request_locked(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    units: &[MultibuildName],
) -> Result<i64, PlanError> {
    plans::fence_target(tx, epoch, target).await?;
    // This takes the target lock and records the newest generation in the parent row.
    let generation = plans::request_generation(tx, target, true).await?;
    let mut units: Vec<_> = units.iter().map(MultibuildName::as_str).collect();
    units.sort_unstable();
    units.dedup();
    sqlx::query(
        "INSERT INTO yocto_rebuild_requests (repository_id, arch, unit, generation)
         SELECT $1, $2, unit, $4 FROM unnest($3::text[]) AS unit
         ON CONFLICT (repository_id, arch, unit) DO UPDATE
         SET generation = EXCLUDED.generation, requested_at = clock_timestamp()",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(units)
    .bind(generation)
    .execute(&mut **tx)
    .await?;
    Ok(generation)
}

/// Reads pending rebuild requests for the target, ordered by unit.
///
/// # Errors
///
/// Returns a database or decoding error if the requests could not be read.
pub async fn pending_rebuilds(
    conn: &mut PgConnection,
    target: &Target,
) -> Result<Vec<(MultibuildName, OffsetDateTime)>, BuildError> {
    let rows: Vec<(String, OffsetDateTime)> = sqlx::query_as(
        "SELECT unit, requested_at FROM yocto_rebuild_requests
         WHERE repository_id = $1 AND arch = $2 ORDER BY unit",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|(unit, requested_at)| Ok((unit.try_into()?, requested_at)))
        .collect()
}
