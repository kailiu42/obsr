//! Plan retention references for immutable publication snapshots.

use sqlx::PgTransaction;

use super::plans::lock_target;
use crate::build::Target;

/// Pins a plan before making a snapshot that references it visible.
///
/// Pass the publication transaction so a rollback does not leave an orphan pin.
/// Repeating the same pin for the same snapshot is harmless.
///
/// # Errors
///
/// Returns an error for a missing plan, a plan outside the target, an invalid
/// snapshot name, or another database failure.
pub async fn pin(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    plan_id: i64,
    snapshot: &str,
) -> Result<(), sqlx::Error> {
    lock_target(tx, target).await?;
    sqlx::query(
        "INSERT INTO yocto_plan_publication_refs (plan_id, repository_id, arch, snapshot)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(plan_id)
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(snapshot)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Releases all plan pins for a snapshot that is no longer retained.
///
/// # Errors
///
/// Returns a database error if the deletion fails.
pub async fn release(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    snapshot: &str,
) -> Result<u64, sqlx::Error> {
    lock_target(tx, target).await?;
    Ok(sqlx::query(
        "DELETE FROM yocto_plan_publication_refs
         WHERE repository_id = $1 AND arch = $2 AND snapshot = $3",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(snapshot)
    .execute(&mut **tx)
    .await?
    .rows_affected())
}
