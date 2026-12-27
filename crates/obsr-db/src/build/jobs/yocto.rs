//! The versioned job payload and trusted routing for Yocto builds.

mod assignment;
mod claim;
mod commit;
mod waiting;

pub use assignment::YoctoAssignmentView;
pub use claim::{YoctoClaim, YoctoDomainCaps, YoctoDomainRef, YoctoPricedCandidate};
pub use commit::YoctoCommit;
pub use waiting::WaitingYoctoJob;

use futures_util::TryStreamExt as _;
use obsr_model::types::{JobId, LeaseId, MultibuildName, Sha256};
use obsr_model::yocto::{YoctoJobMode, YoctoJobSpec};
use sqlx::types::Json;
use sqlx::{PgConnection, PgTransaction};

use super::{
    BuildError, BuildJobState, CancelMode, CancelOutcome, JobAttempt, PgBuildJobs, SchedulerEpoch,
    Target, cancel_locked, from_db_attempt, from_db_lease, job_write, notify_job,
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

/// A committed Yocto build attempt discovered for import without locking the job.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FinishedYoctoImport {
    /// Job identity and committed attempt.
    pub job: JobAttempt,
    /// Repository and architecture used to route the result.
    pub target: Target,
    /// Lease that committed the attempt.
    pub committed_lease_id: LeaseId,
    /// Name of the job's staging area.
    pub job_name: String,
}

pub(super) struct LockedYoctoCancellation {
    pub(super) attempt: i32,
    pub(super) state: String,
    pub(super) cancel_mode: Option<String>,
}

pub(super) async fn lock_for_cancel(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    id: i64,
) -> Result<Option<LockedYoctoCancellation>, BuildError> {
    Ok(sqlx::query_as!(
        LockedYoctoCancellation,
        "SELECT attempt, state, cancel_mode FROM build_jobs
             WHERE id = $1 AND repository_id = $2 AND arch = $3 AND kind = 'yocto_build'
             FOR UPDATE",
        id,
        target.repository_id,
        target.arch.as_str(),
    )
    .fetch_optional(&mut **tx)
    .await?)
}

impl PgBuildJobs {
    /// Cancels the expected scheduled, dispatched, or building Yocto attempt.
    ///
    /// Use a `READ COMMITTED` transaction. The row lock serializes with
    /// [`Self::commit_yocto_result`] so that a committed result is not discarded.
    /// Returns `None` without writing if the attempt is no longer live or the
    /// job does not match the target or optional pinned unit.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Fenced`] for a stale epoch, mismatched epoch
    /// architecture, or invalid job token, or an error if cancellation fails.
    pub async fn cancel_yocto(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        target: &Target,
        job: JobAttempt,
        unit: Option<&MultibuildName>,
        mode: CancelMode,
    ) -> Result<Option<CancelOutcome>, BuildError> {
        epoch.fence_arch(tx, &target.arch).await?;
        let (id, attempt) = job.db()?;
        let Some(row) = lock_for_cancel(tx, target, id).await? else {
            return Ok(None);
        };
        if row.attempt != attempt
            || !matches!(
                BuildJobState::parse(&row.state)?,
                BuildJobState::Scheduled | BuildJobState::Dispatched | BuildJobState::Building
            )
        {
            return Ok(None);
        }
        if let Some(unit) = unit {
            let pinned = sqlx::query_scalar!(
                r#"SELECT EXISTS (
                    SELECT 1 FROM yocto_job_units WHERE job_id = $1 AND unit = $2
                ) AS "pinned!""#,
                id,
                unit.as_str(),
            )
            .fetch_one(&mut **tx)
            .await?;
            if !pinned {
                return Ok(None);
            }
        }
        let outcome = cancel_locked(
            tx,
            (id, attempt),
            &row.state,
            row.cancel_mode.as_deref(),
            mode,
        )
        .await?;
        if outcome == CancelOutcome::Cancelled {
            notify_job(tx, target.arch.as_str(), false).await?;
        }
        Ok(Some(outcome))
    }

    /// Schedules a typed Yocto job within the caller's transaction.
    ///
    /// The caller must hold the target's wave lock and persist plan membership in
    /// the same transaction. The ordinary package dispatcher cannot claim this job.
    ///
    /// # Errors
    ///
    /// Rejects stale leadership, invalid pinned execution data, an invalid
    /// target or profile slot, a conflicting runnable job, or a database
    /// failure. Roll back the transaction on error.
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
            || job.task_spec.validate().is_err()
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

    /// Discovers up to `limit` committed, finished Yocto jobs for a repository shard.
    ///
    /// Start each sweep with `None`, then page in ascending job ID order using the last
    /// returned ID as the exclusive `after` cursor. Restart from `None` for the next
    /// sweep: older jobs can finish after the cursor has passed them.
    ///
    /// Discovery takes no row locks. Use the returned attempt and committed lease to
    /// fence the import, since the job can change after discovery.
    ///
    /// # Errors
    ///
    /// Rejects limits outside `1..=256` and returns database or decoding errors.
    pub async fn finished_yocto_imports(
        &self,
        conn: &mut PgConnection,
        repo_shard_id: i64,
        after: Option<JobId>,
        limit: u32,
    ) -> Result<Vec<FinishedYoctoImport>, BuildError> {
        const MAX_PAGE: u32 = 256;
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(BuildError::InvalidInput);
        }

        let mut rows = sqlx::query_as::<_, (i64, i32, i64, String, i64, String)>(
            "SELECT id, attempt, repository_id, arch, committed_lease_id, job_name
             FROM build_jobs
             WHERE repo_shard_id = $1 AND id > $2
               AND kind = 'yocto_build' AND state = 'finished' AND committed_lease_id IS NOT NULL
             ORDER BY id
             LIMIT $3",
        )
        .bind(repo_shard_id)
        .bind(after.map_or(0, JobId::get))
        .bind(i64::from(limit))
        .fetch(conn);
        let mut imports = Vec::new();
        while let Some((id, attempt, repository_id, arch, lease_id, job_name)) =
            rows.try_next().await?
        {
            imports.push(FinishedYoctoImport {
                job: from_db_attempt(id, attempt)?,
                target: Target {
                    repository_id,
                    arch: arch.try_into()?,
                },
                committed_lease_id: from_db_lease(lease_id)?,
                job_name,
            });
        }
        Ok(imports)
    }
}
