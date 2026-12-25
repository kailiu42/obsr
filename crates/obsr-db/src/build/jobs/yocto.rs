//! The versioned job payload and trusted routing for Yocto builds.

use obsr_model::types::{JobId, LeaseId, Sha256};
use obsr_model::yocto::{YoctoJobMode, YoctoJobSpec};
use sqlx::types::Json;
use sqlx::{PgConnection, PgTransaction};

use super::{
    BuildError, BuildJobState, CancelMode, JobAttempt, PgBuildJobs, SchedulerEpoch, Target,
    from_db_attempt, from_db_lease, job_write, notify_job,
};

/// Scheduler input for a Yocto job with no source-package owner or buildinfo XML.
#[derive(Debug, Clone, Copy)]
pub struct NewYoctoBuildJob<'a> {
    /// Build destination selected by the scheduler.
    pub target: &'a Target,
    /// Batch jobs use zero; precise jobs use distinct positive slots within a wave.
    pub slot: u32,
    /// Name of the job's staging area.
    pub job_name: &'a str,
    /// Digest of the immutable plan used as the job's input identity.
    pub plan_digest: &'a Sha256,
    /// Versioned payload consumed by the Yocto worker.
    pub task_spec: &'a YoctoJobSpec,
    /// Initial scheduling priority.
    pub dispatch_score: f64,
}

/// A Yocto job and its current trusted routing, without taking a row lock.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoctoBuildJob {
    /// Current job attempt.
    pub job: JobAttempt,
    /// Current lifecycle state.
    pub state: BuildJobState,
    /// Current live lease, if assigned.
    pub lease_id: Option<LeaseId>,
    /// Lease that committed the current attempt, if any.
    pub committed_lease_id: Option<LeaseId>,
    /// Requested cancellation, if any.
    pub cancel_mode: Option<CancelMode>,
    /// Repository and architecture used to route the job.
    pub target: Target,
    /// Shard assigned when the job was scheduled.
    pub repo_shard_id: i64,
    /// Reserved synthetic resource-profile name, not a source package.
    pub package_name: String,
    /// Name of the job's staging area.
    pub job_name: String,
    /// Immutable worker payload.
    pub task_spec: YoctoJobSpec,
}

impl PgBuildJobs {
    /// Schedules a typed Yocto job within the caller's transaction.
    ///
    /// The caller must hold the target's wave lock and persist plan membership in
    /// the same transaction. The ordinary package dispatcher cannot claim this job.
    ///
    /// # Errors
    ///
    /// Rejects stale leadership, an invalid target or profile slot, a conflicting
    /// runnable job, or a database failure. Roll back the transaction on error.
    pub async fn create_yocto(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        job: NewYoctoBuildJob<'_>,
    ) -> Result<JobId, BuildError> {
        epoch.fence_arch(tx, &job.target.arch).await?;
        if !matches!(
            (job.task_spec.mode, job.slot),
            (YoctoJobMode::Batch, 0) | (YoctoJobMode::Precise, 1..)
        ) || !job.dispatch_score.is_finite()
            || job.task_spec.plan_id <= 0
        {
            return Err(BuildError::InvalidInput);
        }
        let package_name = format!("_yocto_build:{}", job.slot);
        // The shared row's legacy non-null source identity carries the plan digest;
        // no package reader interprets it as a source checksum.
        let id = sqlx::query_scalar!(
            "INSERT INTO build_jobs
                 (repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
                  versrel, bcnt, epoch, dispatch_score, kind, task_spec)
             SELECT r.id, $2, $3, p.repo_shard_id, $4, $5, '', 0, $6, $7, 'yocto_build', $8
             FROM repositories r JOIN projects p ON p.id = r.project_id
             JOIN repository_architectures ra ON ra.repository_id = r.id AND ra.arch = $2
             WHERE r.id = $1 AND p.deleted_at IS NULL
             RETURNING id",
            job.target.repository_id,
            job.target.arch.as_str(),
            package_name,
            job.job_name,
            job.plan_digest.as_str(),
            epoch.epoch,
            job.dispatch_score,
            Json(job.task_spec) as _,
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(job_write)?
        .ok_or(BuildError::InvalidInput)?;
        notify_job(tx, job.target.arch.as_str(), false).await?;
        Ok(JobId::new(id))
    }

    /// Reads a Yocto job by ID; package jobs never return a typed task spec.
    ///
    /// Use the job's fenced lease or attempt for writes.
    ///
    /// # Errors
    ///
    /// Returns an error if the database read fails or the stored job cannot be decoded.
    pub async fn yocto_job(
        &self,
        conn: &mut PgConnection,
        id: JobId,
    ) -> Result<Option<YoctoBuildJob>, BuildError> {
        let row = sqlx::query!(
            r#"SELECT attempt, state, lease_id, committed_lease_id, cancel_mode, repository_id,
                      arch, repo_shard_id, package_name, job_name,
                      task_spec AS "task_spec!: Json<YoctoJobSpec>"
               FROM build_jobs WHERE id = $1 AND kind = 'yocto_build'"#,
            id.get(),
        )
        .fetch_optional(conn)
        .await?;
        row.map(|row| {
            Ok(YoctoBuildJob {
                job: from_db_attempt(id.get(), row.attempt)?,
                state: BuildJobState::parse(&row.state)?,
                lease_id: row.lease_id.map(from_db_lease).transpose()?,
                committed_lease_id: row.committed_lease_id.map(from_db_lease).transpose()?,
                cancel_mode: row
                    .cancel_mode
                    .as_deref()
                    .map(CancelMode::parse)
                    .transpose()?,
                target: Target {
                    repository_id: row.repository_id,
                    arch: row.arch.try_into()?,
                },
                repo_shard_id: row.repo_shard_id,
                package_name: row.package_name,
                job_name: row.job_name,
                task_spec: row.task_spec.0,
            })
        })
        .transpose()
    }
}
