//! Durable project policy, convergence budget, and immutable repository view references.

pub mod ledger;
pub mod policy;
pub mod promotion;
pub mod roots;
pub mod views;

use sqlx::PgTransaction;

use super::{BuildError, SchedulerEpoch, Target, lock_repository_writer};

/// Failure to read or update convergence state.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SccError {
    /// PostgreSQL could not complete the operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// Existing build fencing or job persistence failed.
    #[error(transparent)]
    Build(#[from] BuildError),
    /// A persisted payload could not be serialized or read.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Re-read state and recompute the write before retrying.
    #[error("convergence revision or repository view changed")]
    Conflict,
    /// The target, run, or attempt is no longer valid.
    #[error("convergence write is stale")]
    Stale,
    /// The request violates a convergence invariant.
    #[error("invalid convergence input")]
    InvalidInput,
}

pub(in crate::build) async fn require_read_committed(
    tx: &mut PgTransaction<'_>,
) -> Result<(), SccError> {
    let read_committed: bool =
        sqlx::query_scalar("SELECT current_setting('transaction_isolation') = 'read committed'")
            .fetch_one(&mut **tx)
            .await?;
    if !read_committed {
        return Err(SccError::InvalidInput);
    }
    Ok(())
}

/// Fences the scheduler and acquires target writer locks in database key order.
///
/// Call before composing writes spanning multiple targets. Hold until commit; never
/// acquire additional targets out of order.
///
/// # Errors
///
/// Rejects inactive targets, stale leadership, and database failures.
pub async fn lock_targets(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    targets: &[Target],
) -> Result<(), SccError> {
    epoch.fence(tx).await?;
    let mut ordered: Vec<_> = targets.iter().collect();
    ordered.sort_unstable_by_key(|target| (target.repository_id, target.arch.as_str()));
    ordered.dedup();
    for target in ordered {
        if target.arch != epoch.arch {
            return Err(BuildError::Fenced.into());
        }
        lock_active_writer(tx, target).await?;
    }
    Ok(())
}

async fn lock_target(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
) -> Result<(), SccError> {
    epoch.fence_arch(tx, &target.arch).await?;
    lock_active_writer(tx, target).await
}

async fn lock_active_writer(tx: &mut PgTransaction<'_>, target: &Target) -> Result<(), SccError> {
    lock_repository_writer(tx, target).await?;
    active_project(tx, target).await?;
    Ok(())
}

async fn active_project(tx: &mut PgTransaction<'_>, target: &Target) -> Result<i64, SccError> {
    sqlx::query_scalar(
        "SELECT p.id FROM repository_architectures a
         JOIN repositories r ON r.id = a.repository_id
         JOIN projects p ON p.id = r.project_id
         WHERE a.repository_id = $1 AND a.arch = $2 AND p.deleted_at IS NULL
         FOR SHARE OF a, r, p",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SccError::Stale)
}
