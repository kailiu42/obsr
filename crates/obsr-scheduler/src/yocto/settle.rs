//! Fenced recovery for batches that cannot produce an importable result.

use anyhow::Result;
use obsr_db::build::{
    BuildError, SchedulerEpoch, Target,
    jobs::{BuildJobState, PgBuildJobs, yocto_control_jobs},
};
use obsr_db::yocto::results::{self, YoctoImport};
use sqlx::{Acquire as _, PgPool};

const SWEEP_LIMIT: u32 = 64;
const UNASSIGNABLE: &str = "Yocto build inputs or storage routes are unavailable";

/// Check only queued work: a lease granted after the preflight must not be
/// cancelled by this path.
pub(crate) async fn preflight(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    target: &Target,
) -> Result<()> {
    let mut conn = pool.acquire().await?;
    let jobs = yocto_control_jobs(&mut conn, target, None, i64::MAX).await?;
    for job in jobs {
        if job.state != BuildJobState::Scheduled {
            continue;
        }
        let reason =
            match PgBuildJobs
                .yocto_assignment_preflight(&mut conn, job.job)
                .await
            {
                Ok(Some(view)) => {
                    if view.task_spec.execution.as_ref().is_some_and(|execution| {
                        obsr_proto::yocto::grant_budget(execution).is_err()
                    }) {
                        "exceeds capability limits"
                    } else {
                        continue;
                    }
                }
                Ok(None) => continue,
                Err(BuildError::InvalidInput) => UNASSIGNABLE,
                Err(error) => return Err(error.into()),
            };
        let mut tx = conn.begin().await?;
        match PgBuildJobs
            .fail_unassignable(&mut tx, epoch, job.job, reason)
            .await
        {
            Ok(()) => tx.commit().await?,
            Err(BuildError::Fenced) => {
                // The attempt may have been claimed while preflight was
                // reading. Distinguish that race from loss of leadership.
                epoch.fence(&mut tx).await?;
                tx.rollback().await?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub(crate) async fn sweep(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    mut settled: impl FnMut(i64),
) -> Result<bool> {
    let mut conn = pool.acquire().await?;
    let lost = results::unsettled_lost(&mut conn, epoch, &epoch.arch, SWEEP_LIMIT).await?;
    let more = lost.len() == SWEEP_LIMIT as usize;
    for job in lost {
        let reason = job
            .failure_reason
            .as_deref()
            .filter(|reason| !reason.is_empty())
            .unwrap_or(match job.state {
                BuildJobState::Cancelled => "Yocto build was cancelled",
                BuildJobState::Scheduled => "Yocto build attempts exhausted",
                _ => "Yocto build failed without an importable result",
            });
        let mut tx = conn.begin().await?;
        let settlement = results::settle_lost(&mut tx, epoch, &job.target, job.job, reason).await?;
        tx.commit().await?;
        if matches!(settlement, YoctoImport::Applied(_)) {
            settled(job.target.repository_id);
        }
    }
    Ok(more)
}
