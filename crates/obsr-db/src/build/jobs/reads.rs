//! Unlocked dispatcher snapshots. Jobs remain visible during project deletion.

use obsr_model::types::{Arch, JobId, LeaseId, MultibuildName, Prpa, ResourceVector};
use sqlx::PgConnection;
use time::OffsetDateTime;

use super::{
    BuildError, BuildJobState, JobAttempt, JobLease, PgBuildJobQueue, Target, from_db_attempt,
    from_db_lease,
};

/// A started attempt eligible for a best-effort sysrq notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildingJob {
    /// Package including any multibuild flavor.
    pub package_name: MultibuildName,
    /// Attempt observed in the snapshot.
    pub job: JobAttempt,
}

/// Candidate for a worker heartbeat check before lease recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExpiredLease {
    /// Assignment observed at the time of the scan.
    pub lease: JobLease,
    /// Worker whose heartbeat should be checked.
    pub worker_id: String,
    /// Build architecture, not necessarily the worker's native architecture.
    pub arch: Arch,
}

/// Job routing and worker payload as observed by any dispatcher replica.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DispatchInputs {
    /// Current attempt, zero before the first dispatch.
    pub job: JobAttempt,
    /// Current pipeline state.
    pub state: BuildJobState,
    /// Assignment generation, present only while active.
    pub lease_id: Option<LeaseId>,
    /// Database identity of the build target.
    pub target: Target,
    /// Wire names of the same target.
    pub prpa: Prpa,
    /// Package including any multibuild flavor.
    pub package_name: MultibuildName,
    /// Repository storage shard for this job.
    pub repo_shard_id: i64,
    /// Original buildinfo XML supplied by the scheduler.
    pub buildinfo: String,
}

/// Active assignment for the worker status view.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActiveJob {
    /// Current attempt.
    pub job: JobAttempt,
    /// Assigned worker.
    pub worker_id: String,
    /// Native architecture of the worker.
    pub host_arch: Arch,
    /// Project, repository and build architecture.
    pub prpa: Prpa,
    /// Package including any multibuild flavor.
    pub package_name: MultibuildName,
    /// Scheduler-supplied job name.
    pub job_name: String,
    /// Dispatched or building.
    pub state: BuildJobState,
    /// Time the worker claimed the job.
    pub dispatched_at: OffsetDateTime,
    /// Time the worker started building, if reported.
    pub started_at: Option<OffsetDateTime>,
}

/// Snapshot of the capacity charged to active assignments on one worker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkerGrants {
    /// Assigned worker.
    pub worker_id: String,
    /// Sum of current grants, capped at the signed bigint maximum per dimension.
    /// `None` means no active job has a current grant.
    pub charged: Option<ResourceVector>,
    /// Number of active jobs with a current grant.
    pub priced_jobs: u64,
    /// Number of active jobs with a missing or stale grant.
    pub unpriced_jobs: u64,
}

impl PgBuildJobQueue {
    /// Scans expired assignments in deadline and job ID order without locks.
    /// Pass suspected losses to [`Self::reap`] to recheck expiry and fence
    /// the assignment under lock.
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    pub async fn expired_leases(&self, limit: u32) -> Result<Vec<ExpiredLease>, BuildError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        sqlx::query!(
            r#"SELECT id, attempt, lease_id AS "lease_id!", worker_id AS "worker_id!", arch
               FROM build_jobs
               WHERE state IN ('dispatched', 'building') AND lease_expires_at <= clock_timestamp()
               ORDER BY lease_expires_at, id LIMIT $1"#,
            i64::from(limit),
        )
        .fetch_all(self.db.pool())
        .await?
        .into_iter()
        .map(|row| {
            Ok(ExpiredLease {
                lease: JobLease {
                    job: from_db_attempt(row.id, row.attempt)?,
                    lease_id: from_db_lease(row.lease_id)?,
                },
                worker_id: row.worker_id,
                arch: row.arch.try_into()?,
            })
        })
        .collect()
    }

    /// Checks whether the architecture has scheduled work eligible for this queue.
    ///
    /// Unlike [`Self::claim_matching`], this unlocked snapshot counts rows
    /// locked by another transaction (`FOR UPDATE`) and ignores worker-specific
    /// badhost penalties and matching criteria, even if no worker matches.
    /// A `false` result applies only to this snapshot; later commits that
    /// schedule jobs send dispatch notifications.
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    pub async fn has_claimable(&self, arch: &Arch) -> Result<bool, BuildError> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM build_jobs j
                   WHERE arch = $1 AND state = 'scheduled' AND attempt < max_attempts
                       AND ($2 OR NOT EXISTS (
                           SELECT 1 FROM build_followups f WHERE f.job_id = j.id
                       ))
               ) AS "claimable!""#,
            arch.as_str(),
            self.pesign_followups,
        )
        .fetch_one(self.db.pool())
        .await?)
    }
}

pub(super) async fn dispatch_inputs(
    connection: &mut PgConnection,
    id: JobId,
) -> Result<Option<DispatchInputs>, BuildError> {
    let row = sqlx::query!(
        "SELECT j.attempt, j.state, j.lease_id, j.repository_id, j.arch, j.package_name,
                j.repo_shard_id, j.buildinfo, p.name AS project_name, r.name AS repository_name
         FROM build_jobs j
         JOIN repositories r ON r.id = j.repository_id
         JOIN projects p ON p.id = r.project_id
         WHERE j.id = $1",
        id.get(),
    )
    .fetch_optional(connection)
    .await?;
    row.map(|row| {
        let arch: Arch = row.arch.try_into()?;
        Ok(DispatchInputs {
            job: from_db_attempt(id.get(), row.attempt)?,
            state: BuildJobState::parse(&row.state)?,
            lease_id: row.lease_id.map(from_db_lease).transpose()?,
            target: Target {
                repository_id: row.repository_id,
                arch: arch.clone(),
            },
            prpa: Prpa::new(
                row.project_name.try_into()?,
                row.repository_name.try_into()?,
                arch,
            ),
            package_name: row.package_name.try_into()?,
            repo_shard_id: row.repo_shard_id,
            buildinfo: row.buildinfo,
        })
    })
    .transpose()
}

pub(super) async fn active_jobs(
    connection: &mut PgConnection,
) -> Result<Vec<ActiveJob>, BuildError> {
    sqlx::query!(
        r#"SELECT j.id, j.attempt, j.worker_id AS "worker_id!", j.host_arch AS "host_arch!",
                  p.name AS project_name, r.name AS repository_name, j.arch, j.package_name,
                  j.job_name, j.state, j.dispatched_at AS "dispatched_at!", j.started_at
           FROM build_jobs j
           JOIN repositories r ON r.id = j.repository_id
           JOIN projects p ON p.id = r.project_id
           WHERE j.state IN ('dispatched', 'building')
           ORDER BY j.worker_id, j.id"#,
    )
    .fetch_all(connection)
    .await?
    .into_iter()
    .map(|row| {
        Ok(ActiveJob {
            job: from_db_attempt(row.id, row.attempt)?,
            worker_id: row.worker_id,
            host_arch: row.host_arch.try_into()?,
            prpa: Prpa::new(
                row.project_name.try_into()?,
                row.repository_name.try_into()?,
                row.arch.try_into()?,
            ),
            package_name: row.package_name.try_into()?,
            job_name: row.job_name,
            state: BuildJobState::parse(&row.state)?,
            dispatched_at: row.dispatched_at,
            started_at: row.started_at,
        })
    })
    .collect()
}

pub(super) async fn active_leases_for_worker(
    connection: &mut PgConnection,
    worker_id: &str,
) -> Result<Vec<JobLease>, BuildError> {
    sqlx::query!(
        r#"SELECT id, attempt, lease_id AS "lease_id!"
           FROM build_jobs
           WHERE worker_id = $1 AND state IN ('dispatched', 'building')
           ORDER BY id"#,
        worker_id,
    )
    .fetch_all(connection)
    .await?
    .into_iter()
    .map(|row| {
        Ok(JobLease {
            job: from_db_attempt(row.id, row.attempt)?,
            lease_id: from_db_lease(row.lease_id)?,
        })
    })
    .collect()
}

pub(super) async fn active_grants(
    connection: &mut PgConnection,
) -> Result<Vec<WorkerGrants>, BuildError> {
    sqlx::query!(
        r#"WITH active AS (
               SELECT worker_id COLLATE "C" AS worker_id,
                      CASE WHEN resource_grant -> 'attempt' = to_jsonb(attempt)
                           THEN resource_grant END AS grant_record
               FROM build_jobs
               WHERE state IN ('dispatched', 'building')
           )
           SELECT worker_id AS "worker_id!", count(grant_record) AS "priced_jobs!",
                  count(*) - count(grant_record) AS "unpriced_jobs!",
                  LEAST(COALESCE(sum((grant_record #>> '{actual,charged,cpu_millis}')::numeric), 0),
                        $1::bigint)::bigint AS "cpu_millis!",
                  LEAST(COALESCE(sum((grant_record #>> '{actual,charged,memory_bytes}')::numeric), 0),
                        $1::bigint)::bigint AS "memory_bytes!",
                  LEAST(COALESCE(sum((grant_record #>> '{actual,charged,disk_bytes}')::numeric), 0),
                        $1::bigint)::bigint AS "disk_bytes!"
           FROM active GROUP BY worker_id ORDER BY worker_id"#,
        i64::MAX,
    )
    .fetch_all(connection)
    .await?
    .into_iter()
    .map(|row| {
        let unsigned = |value| u64::try_from(value).map_err(|_| BuildError::InvalidInput);
        let charged = if row.priced_jobs == 0 {
            None
        } else {
            Some(ResourceVector {
                cpu_millis: unsigned(row.cpu_millis)?,
                memory_bytes: unsigned(row.memory_bytes)?,
                disk_bytes: unsigned(row.disk_bytes)?,
            })
        };
        Ok(WorkerGrants {
            worker_id: row.worker_id,
            charged,
            priced_jobs: unsigned(row.priced_jobs)?,
            unpriced_jobs: unsigned(row.unpriced_jobs)?,
        })
    })
    .collect()
}

pub(super) async fn building_jobs(
    connection: &mut PgConnection,
    target: &Target,
) -> Result<Vec<BuildingJob>, BuildError> {
    sqlx::query!(
        "SELECT package_name, id, attempt FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND state = 'building'
         ORDER BY package_name",
        target.repository_id,
        target.arch.as_str(),
    )
    .fetch_all(connection)
    .await?
    .into_iter()
    .map(|row| {
        Ok(BuildingJob {
            package_name: row.package_name.try_into()?,
            job: from_db_attempt(row.id, row.attempt)?,
        })
    })
    .collect()
}

pub(super) async fn active_for_package(
    connection: &mut PgConnection,
    target: &Target,
    package: &MultibuildName,
) -> Result<Option<JobAttempt>, BuildError> {
    let row = sqlx::query!(
        "SELECT id, attempt FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3
           AND state IN ('dispatched', 'building')",
        target.repository_id,
        target.arch.as_str(),
        package.as_str(),
    )
    .fetch_optional(connection)
    .await?;
    row.map(|row| from_db_attempt(row.id, row.attempt))
        .transpose()
}

pub(super) async fn scheduled_counts(
    connection: &mut PgConnection,
) -> Result<Vec<(Arch, u64)>, BuildError> {
    sqlx::query!(
        r#"SELECT arch, count(*) AS "jobs!" FROM build_jobs
           WHERE state = 'scheduled' AND attempt < max_attempts
           GROUP BY arch ORDER BY arch"#,
    )
    .fetch_all(connection)
    .await?
    .into_iter()
    .map(|row| {
        let count = u64::try_from(row.jobs).map_err(|_| BuildError::InvalidInput)?;
        Ok((row.arch.try_into()?, count))
    })
    .collect()
}

/// Site-wide dispatch-eligible queue depth and longest known critical path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct QueueStats {
    /// Number of scheduled jobs with attempts remaining.
    pub scheduled_jobs: u64,
    /// Maximum estimated critical-path duration, in seconds, if any job has an estimate.
    pub max_tail_seconds: Option<u64>,
}

pub(super) async fn queue_stats(connection: &mut PgConnection) -> Result<QueueStats, BuildError> {
    let row = sqlx::query!(
        r#"SELECT count(*) AS "scheduled_jobs!", max(tail_seconds) AS "max_tail_seconds?"
           FROM build_jobs
           WHERE state = 'scheduled' AND attempt < max_attempts"#,
    )
    .fetch_one(connection)
    .await?;
    Ok(QueueStats {
        scheduled_jobs: u64::try_from(row.scheduled_jobs).map_err(|_| BuildError::InvalidInput)?,
        max_tail_seconds: row
            .max_tail_seconds
            .map(u64::try_from)
            .transpose()
            .map_err(|_| BuildError::InvalidInput)?,
    })
}
