//! Atomic Yocto wave creation and result settlement for a composition target.

mod artifacts;
mod import;
pub(crate) mod submission;

use futures_util::TryStreamExt as _;
use obsr_model::types::{Arch, Attempt, JobId, LeaseId, MultibuildName, Sha256};
use obsr_model::yocto::{YoctoExecution, YoctoJobMode, YoctoJobSpec};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{Acquire as _, PgConnection, PgTransaction};

use super::plans::{history, lock_target};
use crate::build::jobs::{BuildJobState, JobAttempt, NewYoctoBuildJob, PgBuildJobs};
use crate::build::{BuildError, SchedulerEpoch, Target};
use crate::pool;
use crate::transitions::StateMachine as _;

pub use artifacts::{YoctoArtifact, unit_artifacts};
pub use import::{
    YoctoImportHandle, YoctoImportPlan, YoctoImportStart, YoctoImportView, begin_import,
    import_committed,
};

/// One batch job or one singleton in an independent precise wave.
#[derive(Debug, Clone, Copy)]
pub struct YoctoWaveJob<'a> {
    /// OBS backend job name.
    pub job_name: &'a str,
    /// Plan units for this job; their expected signatures are loaded from the database.
    pub units: &'a [MultibuildName],
    /// Dispatch priority for the existing build queue.
    pub dispatch_score: f64,
}

/// Enqueues one batch job for the current plan.
///
/// Use [`enqueue_precise_wave`] for precise jobs. The batch consumes rebuild
/// requests for its units through the plan's generation.
///
/// # Errors
///
/// Rejects stale leadership, a stale or previously dispatched plan, an unsettled
/// job, an invalid wave or unknown unit, or a database failure.
pub async fn enqueue_wave(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    spec: &YoctoJobSpec,
    jobs: &[YoctoWaveJob<'_>],
) -> Result<Vec<JobId>, BuildError> {
    let [job] = jobs else {
        return Err(BuildError::InvalidInput);
    };
    if spec.mode != YoctoJobMode::Batch || job.units.is_empty() {
        return Err(BuildError::InvalidInput);
    }
    enqueue(tx, epoch, target, spec, &[(*job, spec)]).await
}

/// Enqueues one atomic precise wave, freezing each job's own execution spec.
///
/// Each job must cover a distinct singleton unit. The caller validates graph
/// independence and selects the native targets, inputs and forced rebuild PNs.
/// Returns IDs in input order and consumes only the covered rebuild requests
/// through the plan's generation.
///
/// # Errors
///
/// Rejects an empty or inconsistent wave, an invalid job spec, a context digest
/// that does not match the plan, or any error documented by [`enqueue_wave`].
/// Failed validation or insertion rolls back the entire wave to a savepoint.
pub async fn enqueue_precise_wave(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    jobs: &[(YoctoWaveJob<'_>, &YoctoJobSpec)],
) -> Result<Vec<JobId>, BuildError> {
    let Some((_, first)) = jobs.first() else {
        return Err(BuildError::InvalidInput);
    };
    let execution = first.execution.as_ref().ok_or(BuildError::InvalidInput)?;
    if jobs.iter().any(|(job, spec)| {
        job.units.len() != 1
            || spec.mode != YoctoJobMode::Precise
            || spec.plan_id != first.plan_id
            || spec.version != first.version
            || spec.mode_reason != first.mode_reason
            || !spec
                .execution
                .as_ref()
                .is_some_and(|other| same_context(execution, other))
    }) {
        return Err(BuildError::InvalidInput);
    }
    enqueue(tx, epoch, target, first, jobs).await
}

fn same_context(execution: &YoctoExecution, other: &YoctoExecution) -> bool {
    let YoctoExecution {
        release,
        executor_image,
        context_digest,
        bitbake,
        core_project,
        layers,
        machine,
        distro,
        local_conf,
        targets: _,
        revisions,
        domain_chain,
    } = execution;
    *release == other.release
        && *executor_image == other.executor_image
        && *context_digest == other.context_digest
        && *bitbake == other.bitbake
        && *core_project == other.core_project
        && *layers == other.layers
        && *machine == other.machine
        && *distro == other.distro
        && *local_conf == other.local_conf
        && *revisions == other.revisions
        && *domain_chain == other.domain_chain
}

async fn enqueue(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    spec: &YoctoJobSpec,
    jobs: &[(YoctoWaveJob<'_>, &YoctoJobSpec)],
) -> Result<Vec<JobId>, BuildError> {
    let mut units: Vec<_> = jobs
        .iter()
        .flat_map(|(job, _)| job.units)
        .map(MultibuildName::as_str)
        .collect();
    units.sort_unstable();
    if units.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(BuildError::InvalidInput);
    }

    let mut wave = tx.begin().await?;
    let result = enqueue_locked(&mut wave, epoch, target, spec, jobs, &units).await;
    pool::finish(wave, result).await
}

async fn enqueue_locked(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    spec: &YoctoJobSpec,
    jobs: &[(YoctoWaveJob<'_>, &YoctoJobSpec)],
    units: &[&str],
) -> Result<Vec<JobId>, BuildError> {
    fence_target(tx, epoch, target).await?;
    lock_target(tx, target).await?;
    if unsettled_job(tx, target).await? {
        return Err(BuildError::Conflict);
    }
    let mode = match spec.mode {
        YoctoJobMode::Batch => "batch",
        YoctoJobMode::Precise => "precise",
    };
    let (digest, generation, context_id, context_digest): (String, i64, i64, String) =
        sqlx::query_as(
            "UPDATE yocto_plans AS plan SET dispatched = true, dispatched_job_count = $4,
             wave_mode = $5, wave_mode_reason = $6, wave_enqueued_at = clock_timestamp(),
             wave_settled_job_count = 0
         FROM yocto_targets AS target, yocto_contexts AS context
         WHERE target.repository_id = $1 AND target.arch = $2
           AND plan.id = target.current_plan_id AND plan.id = $3
           AND NOT plan.dispatched AND plan.settled_at = target.settle_seq
           AND plan.failure IS NULL AND plan.blob_sha256 IS NOT NULL
           AND context.id = plan.context_id
         RETURNING plan.blob_sha256, plan.generation, context.id, context.digest",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(spec.plan_id)
        .bind(i64::try_from(jobs.len()).map_err(|_| BuildError::InvalidInput)?)
        .bind(mode)
        .bind(spec.mode_reason.map(Json))
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(BuildError::Conflict)?;
    if spec.mode == YoctoJobMode::Precise
        && !spec
            .execution
            .as_ref()
            .is_some_and(|execution| execution.context_digest.as_str() == context_digest)
    {
        return Err(BuildError::InvalidInput);
    }
    let digest: Sha256 = digest.parse()?;
    let mut ids = Vec::with_capacity(jobs.len());
    for (index, (job, spec)) in jobs.iter().enumerate() {
        let slot = if spec.mode == YoctoJobMode::Batch {
            0
        } else {
            u32::try_from(index + 1).map_err(|_| BuildError::InvalidInput)?
        };
        let id = PgBuildJobs
            .create_yocto(
                tx,
                epoch,
                NewYoctoBuildJob {
                    target,
                    slot,
                    job_name: job.job_name,
                    plan_digest: &digest,
                    task_spec: spec,
                    dispatch_score: job.dispatch_score,
                },
            )
            .await?;
        let units: Vec<_> = job.units.iter().map(|unit| unit.as_str()).collect();
        let inserted = sqlx::query(
            "INSERT INTO yocto_job_units (job_id, plan_id, unit, expected_signature)
             SELECT $1, plan_id, unit, signature FROM yocto_plan_units
             WHERE plan_id = $2 AND unit = ANY($3)",
        )
        .bind(id.get())
        .bind(spec.plan_id)
        .bind(units)
        .execute(&mut **tx)
        .await?;
        if inserted.rows_affected() != job.units.len() as u64 {
            return Err(BuildError::InvalidInput);
        }
        ids.push(id);
    }
    sqlx::query(
        "DELETE FROM yocto_rebuild_requests
         WHERE repository_id = $1 AND arch = $2 AND unit = ANY($3) AND generation <= $4",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(units)
    .bind(generation)
    .execute(&mut **tx)
    .await?;
    history::record_dispatch(tx, target, context_id, spec.mode).await?;
    Ok(ids)
}

/// Reports whether a Yocto job at the target still lacks a settlement receipt.
///
/// This is a scheduling hint unless the caller holds the shared target lock.
///
/// # Errors
///
/// Returns a database error if PostgreSQL cannot read the jobs or receipts.
pub async fn unsettled_job(conn: &mut PgConnection, target: &Target) -> Result<bool, BuildError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT FROM build_jobs AS job
             WHERE job.repository_id = $1 AND job.arch = $2 AND job.kind = 'yocto_build'
               AND NOT EXISTS (SELECT FROM yocto_job_settlements WHERE job_id = job.id)
         )",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(conn)
    .await?)
}

/// How a reported unit was applied to the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YoctoResultState {
    /// Successful and confirmed by the current plan's signature.
    Succeeded,
    /// Successful but awaiting confirmation of the actual signature.
    Finished,
    /// Failed, including blocked reports whose dependency is no longer failed.
    Failed,
    /// A current direct dependency has a failure at its current signature.
    Blocked,
}

impl YoctoResultState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Finished => "finished",
            Self::Failed => "failed",
            Self::Blocked => "blocked",
        }
    }

    pub(super) fn parse(status: &str) -> Result<Self, BuildError> {
        match status {
            "succeeded" => Ok(Self::Succeeded),
            "finished" => Ok(Self::Finished),
            "failed" => Ok(Self::Failed),
            "blocked" => Ok(Self::Blocked),
            _ => Err(BuildError::InvalidInput),
        }
    }
}

/// A result that may be published with the matching unit's history and outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YoctoAppliedUnit {
    /// Unit in the composition, not a Layer Project package.
    pub unit: MultibuildName,
    /// State after reconciliation with the current plan.
    pub state: YoctoResultState,
    /// Actual signature if the runner could determine it.
    pub actual_signature: Option<Sha256>,
    /// Failure reason or blocking dependency, when supplied.
    pub details: Option<String>,
}

/// Latest reconciled result and retained success for one unit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoctoStoredUnit {
    /// Plan pinned when the job was scheduled.
    pub plan_id: i64,
    /// Attempt supplying this result.
    pub job: JobAttempt,
    /// Signature pinned by the scheduled plan.
    pub expected_signature: Sha256,
    /// Last successful signature confirmed by a plan, even across later failures.
    pub last_success_signature: Option<Sha256>,
    /// Most recently applied outcome, which may precede the current plan.
    pub result: YoctoAppliedUnit,
}

#[derive(sqlx::FromRow)]
struct StoredUnitRow {
    unit: String,
    plan_id: i64,
    job_id: i64,
    job_attempt: i32,
    expected_signature: String,
    actual_signature: Option<String>,
    last_success_signature: Option<String>,
    status: String,
    details: Option<String>,
}

/// Reads the latest reconciled result for every recorded unit in target order.
///
/// A failure holds only when the actual signature, or expected signature if
/// no actual one was reported, matches the current plan. A blocked result
/// explains a past attempt and does not hold independently of its dependency.
///
/// # Errors
///
/// Returns a database or decoding error if the results could not be read.
pub async fn unit_results(
    conn: &mut PgConnection,
    target: &Target,
) -> Result<Vec<YoctoStoredUnit>, BuildError> {
    sqlx::query_as::<_, StoredUnitRow>(
        "SELECT unit, plan_id, job_id, job_attempt, expected_signature, actual_signature,
                last_success_signature, status, details
         FROM yocto_unit_results WHERE repository_id = $1 AND arch = $2 ORDER BY unit",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch(conn)
    .map_err(BuildError::from)
    .and_then(|row| async move {
        Ok(YoctoStoredUnit {
            plan_id: row.plan_id,
            job: JobAttempt {
                id: JobId::new(row.job_id),
                attempt: Attempt::new(
                    u32::try_from(row.job_attempt).map_err(|_| BuildError::InvalidInput)?,
                ),
            },
            expected_signature: row.expected_signature.parse()?,
            last_success_signature: row
                .last_success_signature
                .as_deref()
                .map(str::parse)
                .transpose()?,
            result: YoctoAppliedUnit {
                unit: row.unit.parse()?,
                state: YoctoResultState::parse(&row.status)?,
                actual_signature: row
                    .actual_signature
                    .as_deref()
                    .map(str::parse)
                    .transpose()?,
                details: row.details,
            },
        })
    })
    .try_collect()
    .await
}

/// A unit and its expected signature pinned to one build job.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoctoJobUnit {
    /// Unit authorized for this job.
    pub unit: MultibuildName,
    /// Signature expected by the job's plan.
    pub expected_signature: Sha256,
}

/// Reads the immutable work assigned to a Yocto job, ordered by unit.
///
/// This is a read, not authorization. Use the job's fenced lease for writes.
///
/// # Errors
///
/// Returns a database or decoding error if the membership could not be read.
pub async fn job_units(
    conn: &mut PgConnection,
    job: JobId,
) -> Result<Vec<YoctoJobUnit>, BuildError> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT unit, expected_signature FROM yocto_job_units WHERE job_id = $1 ORDER BY unit",
    )
    .bind(job.get())
    .fetch(conn)
    .map_err(BuildError::from)
    .and_then(|(unit, signature)| async move {
        Ok(YoctoJobUnit {
            unit: unit.parse()?,
            expected_signature: signature.parse()?,
        })
    })
    .try_collect()
    .await
}

/// Whether a lost attempt produced new settlement work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YoctoImport {
    /// First settlement, with the units whose results were updated.
    Applied(Vec<YoctoAppliedUnit>),
    /// The lost attempt was already accounted for.
    Replay,
}

/// Marks a finished Yocto attempt whose committed output failed import validation.
///
/// The scheduler subsequently accounts for its units with [`settle_lost`].
/// Call without holding a job row lock; this operation locks the target first.
///
/// # Errors
///
/// Rejects a different target, attempt, or committed lease, a job not ready for
/// import, an empty reason, or a database failure.
pub async fn reject_import(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobAttempt,
    lease: LeaseId,
    reason: &str,
) -> Result<(), BuildError> {
    if reason.is_empty() {
        return Err(BuildError::InvalidInput);
    }
    let mut rejected = tx.begin().await?;
    lock_target(&mut rejected, target).await?;
    let row = lock_job(&mut rejected, target, job).await?;
    let lease = i64::try_from(lease.get()).map_err(|_| BuildError::Fenced)?;
    if row.committed_lease_id != Some(lease) {
        return Err(BuildError::Fenced);
    }
    if row.state != "finished" {
        return Err(BuildError::InvalidTransition);
    }
    sqlx::query(
        "UPDATE build_jobs SET state = 'failed', failure_reason = $2, result = NULL,
             updated_at = clock_timestamp() WHERE id = $1",
    )
    .bind(job.id.get())
    .bind(reason)
    .execute(&mut *rejected)
    .await?;
    rejected.commit().await?;
    Ok(())
}

/// A Yocto job that needs settlement without importing output.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoctoLostJob {
    /// Composition target the job belongs to.
    pub target: Target,
    /// Observed job attempt to fence when settling.
    pub job: JobAttempt,
    /// Failed, cancelled, or scheduled with no attempts remaining.
    pub state: BuildJobState,
    /// Stored failure reason, if the job recorded one.
    pub failure_reason: Option<String>,
}

/// Discovers up to 256 unsettled lost jobs for the leader's architecture, ordered by job ID.
///
/// Finished jobs belong to the import path. Observed attempts must still be
/// fenced by [`settle_lost`] when applying their results.
///
/// # Errors
///
/// Rejects stale leadership, an architecture outside the epoch, or a database failure.
pub async fn unsettled_lost(
    conn: &mut PgConnection,
    epoch: &SchedulerEpoch,
    arch: &Arch,
    limit: u32,
) -> Result<Vec<YoctoLostJob>, BuildError> {
    if &epoch.arch != arch {
        return Err(BuildError::Fenced);
    }
    let mut tx = conn.begin().await?;
    epoch.fence(&mut tx).await?;
    let rows = sqlx::query!(
        "SELECT j.repository_id, j.id, j.attempt, j.state, j.failure_reason
         FROM build_jobs j
         WHERE j.kind = 'yocto_build' AND j.arch = $1
           AND (j.state IN ('failed', 'cancelled')
                OR (j.state = 'scheduled' AND j.attempt >= j.max_attempts))
           AND NOT EXISTS (SELECT FROM yocto_job_settlements s WHERE s.job_id = j.id)
         ORDER BY j.id LIMIT $2",
        arch.as_str(),
        i64::from(limit.min(256)),
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.into_iter()
        .map(|row| {
            Ok(YoctoLostJob {
                target: Target {
                    repository_id: row.repository_id,
                    arch: arch.clone(),
                },
                job: JobAttempt {
                    id: JobId::new(row.id),
                    attempt: Attempt::new(
                        u32::try_from(row.attempt).map_err(|_| BuildError::Fenced)?,
                    ),
                },
                state: BuildJobState::from_db_str(&row.state).ok_or(BuildError::InvalidInput)?,
                failure_reason: row.failure_reason,
            })
        })
        .collect()
}

/// Accounts for a cancelled, failed, or retry-exhausted job with no importable output.
///
/// Applies failure at each expected signature that is still relevant, advances
/// the settlement watermark, and requests another plan. Replays are a no-op.
///
/// # Errors
///
/// Rejects stale leadership, a stale or nonterminal attempt, an empty reason,
/// or a database failure.
pub async fn settle_lost(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    job: JobAttempt,
    reason: &str,
) -> Result<YoctoImport, BuildError> {
    if reason.is_empty() {
        return Err(BuildError::InvalidInput);
    }
    let mut lost = tx.begin().await?;
    fence_target(&mut lost, epoch, target).await?;
    lock_target(&mut lost, target).await?;
    let row = lock_job(&mut lost, target, job).await?;
    let exhausted = row.state == "scheduled" && row.attempt >= row.max_attempts;
    if !exhausted && !matches!(row.state.as_str(), "failed" | "cancelled") {
        return Err(BuildError::InvalidTransition);
    }
    if let Some(settled) = settlement(&mut lost, job.id).await? {
        if settled.attempt == row.attempt && settled.lease_id.is_none() {
            lost.commit().await?;
            return Ok(YoctoImport::Replay);
        }
        return Err(BuildError::Conflict);
    }
    let planned = load_units(&mut lost, target, job.id).await?;
    if planned.is_empty() {
        return Err(BuildError::InvalidInput);
    }
    let applied = planned
        .into_iter()
        .filter(|unit| unit.accepts_signature(job.id, Some(&unit.expected_signature)))
        .map(|unit| {
            Ok(YoctoAppliedUnit {
                unit: unit.unit.parse()?,
                state: YoctoResultState::Failed,
                actual_signature: None,
                details: Some(reason.to_owned()),
            })
        })
        .collect::<Result<Vec<_>, BuildError>>()?;
    if exhausted {
        // A worker may have released its last live lease without a result.
        sqlx::query(
            "UPDATE build_jobs SET state = 'failed', failure_reason = $2,
                 finished_at = clock_timestamp(), updated_at = clock_timestamp()
             WHERE id = $1",
        )
        .bind(job.id.get())
        .bind(reason)
        .execute(&mut *lost)
        .await?;
    }
    let plan_id = row.task_spec.plan_id;
    write_results(&mut lost, target, job, row.attempt, plan_id, &applied).await?;
    record_settlement(&mut lost, target, job.id, row.attempt, plan_id, None).await?;
    lost.commit().await?;
    Ok(YoctoImport::Applied(applied))
}

async fn fence_target(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
) -> Result<(), BuildError> {
    if epoch.arch != target.arch {
        return Err(BuildError::Fenced);
    }
    epoch.fence(tx).await
}

#[derive(sqlx::FromRow)]
struct LockedJob {
    attempt: i32,
    max_attempts: i32,
    state: String,
    committed_lease_id: Option<i64>,
    repo_shard_id: i64,
    task_spec: Json<YoctoJobSpec>,
}

async fn lock_job(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobAttempt,
) -> Result<LockedJob, BuildError> {
    let attempt = i32::try_from(job.attempt.get()).map_err(|_| BuildError::Fenced)?;
    sqlx::query_as(
        "SELECT attempt, max_attempts, state, committed_lease_id, repo_shard_id, task_spec
         FROM build_jobs
         WHERE id = $1 AND attempt = $2 AND repository_id = $3 AND arch = $4
           AND kind = 'yocto_build' FOR UPDATE",
    )
    .bind(job.id.get())
    .bind(attempt)
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(BuildError::Fenced)
}

#[derive(sqlx::FromRow)]
struct Settlement {
    attempt: i32,
    lease_id: Option<i64>,
    submission: Option<Json<Value>>,
}

async fn settlement(
    tx: &mut PgTransaction<'_>,
    job: JobId,
) -> Result<Option<Settlement>, BuildError> {
    Ok(sqlx::query_as(
        "SELECT attempt, lease_id, submission FROM yocto_job_settlements WHERE job_id = $1",
    )
    .bind(job.get())
    .fetch_optional(&mut **tx)
    .await?)
}

async fn record_settlement(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobId,
    attempt: i32,
    plan_id: i64,
    imported: Option<(i64, Value)>,
) -> Result<(), BuildError> {
    let (lease, submission) = imported.map_or((None, None), |(lease, value)| {
        (Some(lease), Some(Json(value)))
    });
    sqlx::query(
        "WITH receipt AS (
             INSERT INTO yocto_job_settlements (job_id, attempt, lease_id, submission)
             VALUES ($1, $2, $3, $4)
         )
         UPDATE yocto_plans SET
             wave_settled_job_count = wave_settled_job_count + 1,
             wave_completed_at = CASE WHEN wave_settled_job_count + 1 = dispatched_job_count
                                      THEN clock_timestamp() END
         WHERE id = $5 AND wave_enqueued_at IS NOT NULL",
    )
    .bind(job.get())
    .bind(attempt)
    .bind(lease)
    .bind(submission)
    .bind(plan_id)
    .execute(&mut **tx)
    .await?;
    let advanced = sqlx::query(
        "UPDATE yocto_targets SET settle_seq = settle_seq + 1,
                                  requested_generation = requested_generation + 1
         WHERE repository_id = $1 AND arch = $2",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .execute(&mut **tx)
    .await?;
    if advanced.rows_affected() != 1 {
        return Err(BuildError::Conflict);
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct PlannedUnit {
    unit: String,
    expected_signature: String,
    current_plan: bool,
    current_signature: Option<String>,
    prior_job: Option<i64>,
}

impl PlannedUnit {
    fn accepts_signature(&self, job: JobId, signature: Option<&str>) -> bool {
        self.prior_job.is_none_or(|id| id <= job.get())
            && (self.current_plan
                || signature.is_some_and(|sig| Some(sig) == self.current_signature.as_deref()))
    }
}

async fn load_units(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobId,
) -> Result<Vec<PlannedUnit>, BuildError> {
    Ok(sqlx::query_as(
        "SELECT pinned.unit, pinned.expected_signature,
                (pinned.plan_id = target.current_plan_id) IS TRUE AS current_plan,
                current.signature AS current_signature, previous.job_id AS prior_job
         FROM yocto_job_units AS pinned
         JOIN yocto_targets AS target ON target.repository_id = $1 AND target.arch = $2
         LEFT JOIN yocto_plan_units AS current ON current.plan_id = target.current_plan_id
             AND current.unit = pinned.unit
         LEFT JOIN yocto_unit_results AS previous ON previous.repository_id = target.repository_id
             AND previous.arch = target.arch AND previous.unit = pinned.unit
         WHERE pinned.job_id = $3",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(job.get())
    .fetch_all(&mut **tx)
    .await?)
}

async fn write_results(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobAttempt,
    attempt: i32,
    plan_id: i64,
    applied: &[YoctoAppliedUnit],
) -> Result<(), BuildError> {
    if applied.is_empty() {
        return Ok(());
    }
    let mut units = Vec::with_capacity(applied.len());
    let mut signatures = Vec::with_capacity(applied.len());
    let mut statuses = Vec::with_capacity(applied.len());
    let mut details = Vec::with_capacity(applied.len());
    for unit in applied {
        units.push(unit.unit.as_str());
        signatures.push(unit.actual_signature.as_ref().map(Sha256::as_str));
        statuses.push(unit.state.as_str());
        details.push(unit.details.as_deref());
    }
    sqlx::query(
        "INSERT INTO yocto_unit_results (repository_id, arch, unit, plan_id, job_id,
             job_attempt, expected_signature, actual_signature, status, details, last_success_signature)
         SELECT $1, $2, chosen.unit, pinned.plan_id, $3, $4, pinned.expected_signature,
                chosen.actual, chosen.status, chosen.details,
                CASE WHEN chosen.status = 'succeeded' THEN chosen.actual END
         FROM unnest($5::text[], $6::text[], $7::text[], $8::text[]) AS chosen(unit, actual, status, details)
         JOIN yocto_job_units AS pinned ON pinned.job_id = $3 AND pinned.unit = chosen.unit
         ON CONFLICT (repository_id, arch, unit) DO UPDATE SET
             plan_id = EXCLUDED.plan_id, job_id = EXCLUDED.job_id, job_attempt = EXCLUDED.job_attempt,
             expected_signature = EXCLUDED.expected_signature, actual_signature = EXCLUDED.actual_signature,
             status = EXCLUDED.status, details = EXCLUDED.details,
             last_success_signature = COALESCE(EXCLUDED.last_success_signature, yocto_unit_results.last_success_signature)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(job.id.get())
    .bind(attempt)
    .bind(units)
    .bind(signatures)
    .bind(statuses)
    .bind(details)
    .execute(&mut **tx)
    .await?;
    if applied
        .iter()
        .any(|unit| unit.state == YoctoResultState::Succeeded && unit.actual_signature.is_some())
    {
        history::record_success(tx, target, plan_id).await?;
    }
    Ok(())
}
