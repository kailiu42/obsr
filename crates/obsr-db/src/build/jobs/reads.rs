//! Dispatcher snapshots and build control reads. Jobs remain visible during project deletion.

use obsr_model::types::{Arch, JobId, LeaseId, MultibuildName, Prpa, ResourceVector};
use sqlx::PgConnection;
use sqlx::postgres::PgTransaction;
use time::OffsetDateTime;

use crate::build::diagnostic_queue::{
    AttemptEvidence, AttemptSource, LeaseEvidence, MAX_QUEUE_PAGE, QueueCursor, QueueFilter,
    QueueJob, QueuePage,
};

use super::{
    BuildError, BuildJobState, JobAttempt, JobLease, PgBuildJobQueue, Target, from_db_attempt,
    from_db_lease,
};

// Keep the unlocked dispatch eligibility tests in step without changing the
// SQL seen by existing callers. This predicate is independent of any worker.
macro_rules! dispatch_eligible_query {
    ($query:ident, $prefix:tt, $suffix:tt $(, $arg:expr)* $(,)?) => {
        sqlx::$query!(
            $prefix + "state = 'scheduled' AND attempt < max_attempts" + $suffix
            $(, $arg)*
        )
    };
}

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
               WHERE state IN ('dispatched', 'building')
                   AND lease_expires_at <= clock_timestamp()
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
        Ok(dispatch_eligible_query!(
            query_scalar,
            r#"SELECT EXISTS (
                   SELECT 1 FROM build_jobs j
                   WHERE arch = $1 AND kind = 'package' AND "#,
            r#"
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

    /// Reads an unlocked page of eligible scheduled jobs and current worker assignments.
    ///
    /// Use the same filters with the returned cursor. The key is the immutable
    /// job ID, so changes in dispatch priority or attempt do not reorder rows
    /// across pages. Each page is a new snapshot, not a long-lived transaction.
    ///
    /// # Errors
    ///
    /// Returns an error for a limit outside `1..=MAX_QUEUE_PAGE` or when the query or decoding fails.
    pub async fn diagnostic_queue(
        &self,
        filter: QueueFilter<'_>,
        cursor: Option<QueueCursor>,
        limit: u32,
    ) -> Result<QueuePage, BuildError> {
        if !(1..=MAX_QUEUE_PAGE).contains(&limit) {
            return Err(BuildError::InvalidInput);
        }
        let mut rows = dispatch_eligible_query!(
            query,
            r#"WITH candidates AS (
                   SELECT id, attempt, repository_id, arch, package_name, state, ready_at,
                          wait_reason, lease_id, lease_expires_at, worker_id
                   FROM build_jobs b
                   WHERE b.kind = 'package' AND ($1::text IS NULL OR arch = $1)
                     AND ($2::bigint IS NULL OR id = $2)
                     AND (("#,
            r#" AND ($6 OR NOT EXISTS (
                         SELECT 1 FROM build_followups f WHERE f.job_id = b.id
                     ))) OR state IN ('dispatched', 'building'))
               ), routed AS (
                   SELECT j.*, p.name AS project_name, r.name AS repository_name,
                          CASE WHEN j.state = 'scheduled'
                               THEN coalesce(package_policy.worker_pool, project_policy.worker_pool)
                               ELSE worker.pool END AS pool
                   FROM candidates j
                   JOIN repositories r ON r.id = j.repository_id
                   JOIN projects p ON p.id = r.project_id
                   LEFT JOIN workers worker ON j.lease_id IS NOT NULL AND worker.worker_id = j.worker_id
                   LEFT JOIN packages pkg ON j.state = 'scheduled' AND p.deleted_at IS NULL
                       AND pkg.project_id = p.id AND pkg.deleted_at IS NULL
                       AND pkg.name = CASE
                           WHEN split_part(j.package_name, ':', 1) IN ('_product', '_patchinfo')
                           THEN j.package_name ELSE split_part(j.package_name, ':', 1) END
                   LEFT JOIN resource_policies package_policy ON package_policy.project_id = p.id
                       AND package_policy.package_id = pkg.id
                   LEFT JOIN resource_policies project_policy ON j.state = 'scheduled'
                       AND p.deleted_at IS NULL AND project_policy.project_id = p.id
                       AND project_policy.package_id IS NULL
               ), matched AS (
                   SELECT * FROM routed WHERE $3::text IS NULL OR pool = $3
               ), summary AS (
                   SELECT count(*) FILTER (WHERE state = 'scheduled') AS waiting,
                          min(ready_at) FILTER (WHERE state = 'scheduled') AS oldest
                   FROM matched
               )
               SELECT statement_timestamp() AS "observed_at!", s.waiting AS "waiting!",
                      s.oldest AS "oldest?", j.id AS "id?", j.attempt AS "attempt?",
                      j.arch AS "arch?", j.package_name AS "package_name?", j.state AS "state?",
                      j.ready_at AS "ready_at?", j.project_name AS "project_name?",
                      j.repository_name AS "repository_name?", j.wait_reason, j.lease_id,
                      j.lease_expires_at, CASE WHEN j.lease_id IS NOT NULL THEN j.worker_id END
                          AS "worker_id?", j.pool AS "pool?"
               FROM summary s
               LEFT JOIN LATERAL (
                   SELECT * FROM matched WHERE id > $4 ORDER BY id LIMIT $5
               ) j ON true
               ORDER BY j.id"#,
            filter.arch.map(Arch::as_str),
            filter.job_id.map(JobId::get),
            filter.pool,
            cursor.map_or(0, |cursor| cursor.after.get()),
            i64::from(limit) + 1,
            self.pesign_followups,
        )
        .fetch_all(self.db.pool())
        .await?;

        let summary = rows.first().ok_or(sqlx::Error::RowNotFound)?;
        let observed_at = summary.observed_at;
        let waiting = u64::try_from(summary.waiting).map_err(|_| BuildError::InvalidInput)?;
        let oldest_wait = summary
            .oldest
            .map(|ready_at| (observed_at - ready_at).max(time::Duration::ZERO));
        let has_more = rows.len() > limit as usize;
        if has_more {
            rows.pop();
        }
        let jobs = rows
            .into_iter()
            .filter(|row| row.id.is_some())
            .map(|row| {
                let (
                    Some(id),
                    Some(attempt),
                    Some(project),
                    Some(repository),
                    Some(arch),
                    Some(package),
                    Some(state),
                    Some(ready_at),
                ) = (
                    row.id,
                    row.attempt,
                    row.project_name,
                    row.repository_name,
                    row.arch,
                    row.package_name,
                    row.state,
                    row.ready_at,
                )
                else {
                    return Err(BuildError::InvalidInput);
                };
                Ok(QueueJob {
                    job: from_db_attempt(id, attempt)?,
                    prpa: Prpa::new(
                        project.try_into()?,
                        repository.try_into()?,
                        arch.try_into()?,
                    ),
                    package_name: package.try_into()?,
                    state: BuildJobState::parse(&state)?,
                    pool: row.pool,
                    ready_at,
                    wait_reason: row
                        .wait_reason
                        .as_deref()
                        .map(str::parse)
                        .transpose()
                        .map_err(|_| BuildError::InvalidInput)?,
                    lease: lease_evidence(row.lease_id, row.lease_expires_at)?,
                    worker_id: row.worker_id,
                })
            })
            .collect::<Result<Vec<_>, BuildError>>()?;
        let next_cursor = jobs
            .last()
            .filter(|_| has_more)
            .map(|last| QueueCursor { after: last.job.id });
        Ok(QueuePage {
            observed_at,
            waiting,
            oldest_wait,
            jobs,
            next_cursor,
        })
    }

    /// Locates a job's exact nonzero execution attempt without falling back to a retry.
    ///
    /// Retained history takes precedence when it describes the same attempt as a
    /// terminal job. A requeued job is waiting for its next attempt, not evidence
    /// of the former assignment. Attempt zero returns `None` without a query.
    ///
    /// # Errors
    ///
    /// Returns an error if the query or decoding fails.
    pub async fn diagnostic_attempt(
        &self,
        job: JobAttempt,
    ) -> Result<Option<AttemptEvidence>, BuildError> {
        let Ok(attempt) = i32::try_from(job.attempt.get()) else {
            return Ok(None);
        };
        if attempt == 0 {
            return Ok(None);
        }
        let row = sqlx::query!(
            r#"SELECT statement_timestamp() AS "observed_at!",
                      project_name AS "project_name!", repository_name AS "repository_name!",
                      arch AS "arch!", package_name AS "package_name!", worker_id,
                      ready_at AS "ready_at!", started_at, finished_at, outcome AS "outcome?",
                      state AS "state?", repo_shard_id AS "repo_shard_id?", lease_id, lease_expires_at
               FROM (
                   SELECT p.name AS project_name, r.name AS repository_name, j.arch, j.package_name,
                          j.worker_id, j.ready_at, j.started_at, j.finished_at, j.result AS outcome,
                          j.state, j.repo_shard_id, j.lease_id, j.lease_expires_at
                   FROM build_jobs j
                   JOIN repositories r ON r.id = j.repository_id
                   JOIN projects p ON p.id = r.project_id
                   WHERE j.id = $1 AND j.attempt = $2 AND j.kind = 'package'
                       AND j.state <> 'scheduled'

                   UNION ALL

                   SELECT project_name, repository_name, arch, package_name, worker_id,
                          ready_at, started_at, finished_at, code, NULL, NULL, NULL, NULL
                   FROM build_job_history
                   WHERE job_id = $1 AND attempt = $2
               ) matches
               ORDER BY matches.state NULLS FIRST, matches.finished_at DESC NULLS LAST LIMIT 1"#,
            job.id.get(),
            attempt,
        )
        .fetch_optional(self.db.pool())
        .await?;
        row.map(|row| {
            let source = if let Some(state) = row.state {
                AttemptSource::Current {
                    state: BuildJobState::parse(&state)?,
                    lease: lease_evidence(row.lease_id, row.lease_expires_at)?,
                    repo_shard_id: row.repo_shard_id.ok_or(BuildError::InvalidInput)?,
                }
            } else {
                AttemptSource::History
            };
            Ok(AttemptEvidence {
                job,
                observed_at: row.observed_at,
                prpa: Prpa::new(
                    row.project_name.try_into()?,
                    row.repository_name.try_into()?,
                    row.arch.try_into()?,
                ),
                package_name: row.package_name.try_into()?,
                worker_id: row.worker_id,
                ready_at: row.ready_at,
                started_at: row.started_at,
                finished_at: row.finished_at,
                outcome: row.outcome.map(obsr_model::types::BuildOutcome::from),
                source,
            })
        })
        .transpose()
    }
}

fn lease_evidence(
    id: Option<i64>,
    expires_at: Option<OffsetDateTime>,
) -> Result<Option<LeaseEvidence>, BuildError> {
    id.zip(expires_at)
        .map(|(id, expires_at)| {
            Ok(LeaseEvidence {
                id: from_db_lease(id)?,
                expires_at,
            })
        })
        .transpose()
}

pub(super) async fn dispatch_inputs(
    connection: &mut PgConnection,
    id: JobId,
) -> Result<Option<DispatchInputs>, BuildError> {
    let row = sqlx::query!(
        r#"SELECT j.attempt, j.state, j.lease_id, j.repository_id, j.arch, j.package_name,
                j.repo_shard_id, j.buildinfo AS "buildinfo!", p.name AS project_name,
                r.name AS repository_name
         FROM build_jobs j
         JOIN repositories r ON r.id = j.repository_id
         JOIN projects p ON p.id = r.project_id
         WHERE j.id = $1 AND j.kind = 'package'"#,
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

/// A job's identity and state as used by build control.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ControlJob<P = MultibuildName> {
    /// Package or build flavor, or the synthetic profile name for a Yocto job.
    pub package_name: P,
    /// Current durable job identity and attempt.
    pub job: JobAttempt,
    /// Current job state.
    pub state: BuildJobState,
}

struct ControlJobRow {
    id: i64,
    attempt: i32,
    package_name: String,
    state: String,
}

impl TryFrom<ControlJobRow> for ControlJob {
    type Error = BuildError;

    fn try_from(row: ControlJobRow) -> Result<Self, Self::Error> {
        row.decode(|name| name.try_into().map_err(BuildError::from))
    }
}

impl ControlJobRow {
    fn decode<P>(
        self,
        name: impl FnOnce(String) -> Result<P, BuildError>,
    ) -> Result<ControlJob<P>, BuildError> {
        Ok(ControlJob {
            package_name: name(self.package_name)?,
            job: from_db_attempt(self.id, self.attempt)?,
            state: BuildJobState::parse(&self.state)?,
        })
    }
}

/// Lists scheduled, dispatched, or building jobs matching the supplied packages and state names.
///
/// `None` selects all packages; an empty package slice selects none. Both filters are
/// applied before the limit, and results are ordered by package and then job ID.
///
/// # Errors
///
/// Returns an error if the query fails or a stored job value is invalid.
pub async fn control_jobs(
    conn: &mut PgConnection,
    target: &Target,
    packages: Option<&[MultibuildName]>,
    states: &[&str],
    limit: i64,
) -> Result<Vec<ControlJob>, BuildError> {
    let packages =
        packages.map(|names| names.iter().map(MultibuildName::as_str).collect::<Vec<_>>());
    sqlx::query_as!(
        ControlJobRow,
        "SELECT id, attempt, package_name, state FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND kind = 'package'
             AND state IN ('scheduled', 'dispatched', 'building')
             AND ($3::text[] IS NULL OR package_name = ANY($3))
             AND state = ANY($4)
         ORDER BY package_name, id LIMIT $5",
        target.repository_id,
        target.arch.as_str(),
        packages.as_deref() as _,
        states as _,
        limit,
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(ControlJob::try_from)
    .collect()
}

/// Lists scheduled, dispatched, or building Yocto jobs, optionally for a plan unit.
///
/// The unit filter is applied before the limit, and jobs are ordered by ID.
///
/// # Errors
///
/// Returns an error if the query fails or a stored job value is invalid.
pub async fn yocto_control_jobs(
    conn: &mut PgConnection,
    target: &Target,
    unit: Option<&MultibuildName>,
    limit: i64,
) -> Result<Vec<ControlJob<String>>, BuildError> {
    sqlx::query_as!(
        ControlJobRow,
        "SELECT id, attempt, package_name, state FROM build_jobs j
         WHERE repository_id = $1 AND arch = $2 AND kind = 'yocto_build'
             AND state IN ('scheduled', 'dispatched', 'building')
             AND ($3::text IS NULL OR EXISTS (
                 SELECT 1 FROM yocto_job_units u WHERE u.job_id = j.id AND u.unit = $3
             ))
         ORDER BY id LIMIT $4",
        target.repository_id,
        target.arch.as_str(),
        unit.map(MultibuildName::as_str),
        limit,
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|row| row.decode(Ok))
    .collect()
}

/// Locks an exact scheduled, dispatched, or building job of the specified target and package.
///
/// Callers should use `READ COMMITTED` and recheck their action's state or attempt
/// requirements against the returned row before accepting the action in this transaction.
///
/// # Errors
///
/// Returns an error if locking the job fails or a stored job value is invalid.
pub async fn lock_control_job(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    package: &MultibuildName,
    id: JobId,
) -> Result<Option<ControlJob>, BuildError> {
    sqlx::query_as!(
        ControlJobRow,
        "SELECT id, attempt, package_name, state FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND id = $4
             AND kind = 'package' AND state IN ('scheduled', 'dispatched', 'building')
         FOR UPDATE",
        target.repository_id,
        target.arch.as_str(),
        package.as_str(),
        id.get(),
    )
    .fetch_optional(&mut **tx)
    .await?
    .map(ControlJob::try_from)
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
           WHERE j.kind = 'package' AND j.state IN ('dispatched', 'building')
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
           WHERE worker_id = $1 AND kind IN ('package', 'yocto_build')
               AND state IN ('dispatched', 'building')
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
         WHERE repository_id = $1 AND arch = $2 AND kind = 'package' AND state = 'building'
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
           AND kind = 'package'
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
    dispatch_eligible_query!(
        query,
        r#"SELECT arch, count(*) AS "jobs!" FROM build_jobs
           WHERE kind = 'package' AND "#,
        " GROUP BY arch ORDER BY arch",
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
    let row = dispatch_eligible_query!(
        query,
        r#"SELECT count(*) AS "scheduled_jobs!", max(tail_seconds) AS "max_tail_seconds?"
           FROM build_jobs
           WHERE kind = 'package' AND "#,
        "",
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
