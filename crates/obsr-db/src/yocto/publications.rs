//! Plan retention references for immutable publication snapshots.

use obsr_model::types::Arch;
use sqlx::{Acquire, PgTransaction};

use super::plans::{PlanError, lock_repository_targets};
use crate::pool;

/// Replaces a repository's plan pins with exactly those of the served snapshot.
///
/// Pass `None` to withdraw all references. A snapshot can reference several
/// plans for one architecture when it carries forward older build results.
/// Repeated `(arch, plan_id)` pairs are harmless.
///
/// Locks every configured Yocto target in architecture order until the
/// publication transaction ends. Call before taking the `publish-request`
/// transaction-level advisory lock and never while holding an individual
/// target lock. A target added after enumeration cannot be pinned by this call.
///
/// # Errors
///
/// Requires READ COMMITTED. Returns [`PlanError::InvalidPublication`] for an
/// invalid snapshot or a plan not belonging to a locked target. On error the
/// savepoint is rolled back without changing the outer transaction's pins.
pub async fn retain(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    served: Option<(&str, &[(Arch, i64)])>,
) -> Result<(), PlanError> {
    let mut savepoint = tx.begin().await?;
    let result = replace(&mut savepoint, repository_id, served).await;
    pool::finish(savepoint, result).await
}

async fn replace(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    served: Option<(&str, &[(Arch, i64)])>,
) -> Result<(), PlanError> {
    let locked = lock_repository_targets(tx, repository_id).await?;
    let Some((snapshot, refs)) = served else {
        sqlx::query("DELETE FROM yocto_plan_publication_refs WHERE repository_id = $1")
            .bind(repository_id)
            .execute(&mut **tx)
            .await?;
        return Ok(());
    };
    if !valid_snapshot(snapshot)
        || refs.iter().any(|(arch, _)| {
            locked
                .binary_search_by(|a| a.as_str().cmp(arch.as_str()))
                .is_err()
        })
    {
        return Err(PlanError::InvalidPublication);
    }
    let (arches, plan_ids): (Vec<_>, Vec<_>) =
        refs.iter().map(|(arch, id)| (arch.as_str(), *id)).unzip();
    let valid: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (
             SELECT 1 FROM unnest($2::text[], $3::bigint[]) AS wanted(arch, plan_id)
             WHERE NOT EXISTS (
                 SELECT 1 FROM yocto_plans p
                 WHERE p.id = wanted.plan_id AND p.repository_id = $1 AND p.arch = wanted.arch
             )
         )",
    )
    .bind(repository_id)
    .bind(&arches)
    .bind(&plan_ids)
    .fetch_one(&mut **tx)
    .await?;
    if !valid {
        return Err(PlanError::InvalidPublication);
    }
    sqlx::query(
        "WITH wanted AS (
             SELECT * FROM unnest($3::text[], $4::bigint[]) AS pairs(arch, plan_id)
         ), removed AS (
             DELETE FROM yocto_plan_publication_refs r WHERE r.repository_id = $1
             AND (r.snapshot <> $2 OR NOT EXISTS (
                 SELECT 1 FROM wanted w WHERE w.arch = r.arch AND w.plan_id = r.plan_id
             ))
         )
         INSERT INTO yocto_plan_publication_refs (repository_id, snapshot, arch, plan_id)
         SELECT $1, $2, arch, plan_id FROM wanted ON CONFLICT DO NOTHING",
    )
    .bind(repository_id)
    .bind(snapshot)
    .bind(&arches)
    .bind(&plan_ids)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn valid_snapshot(snapshot: &str) -> bool {
    // Match the table constraint without sending invalid PostgreSQL text (NUL).
    let mut bytes = snapshot.bytes();
    snapshot.len() <= 255
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
