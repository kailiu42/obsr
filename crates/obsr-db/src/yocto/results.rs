//! Atomic Yocto wave creation and result settlement for a composition target.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::TryStreamExt as _;
use obsr_model::types::{Attempt, JobId, LeaseId, MultibuildName, Sha256};
use obsr_model::yocto::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoJobMode, YoctoJobSpec, YoctoSchemaVersion,
    YoctoUnitResult, YoctoUnitStatus,
};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{Acquire as _, PgConnection, PgTransaction};

use super::plans::lock_target;
use crate::build::jobs::{JobAttempt, NewYoctoBuildJob, PgBuildJobs};
use crate::build::{BuildError, SchedulerEpoch, Target};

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

/// Creates all jobs for the current plan or none of them.
///
/// The caller selects units and, for a precise wave, validates their independence
/// against the plan graph. Returns job IDs in input order. Failed validation or
/// insertion leaves no wave, even if the caller keeps its transaction open.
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
    let batch = spec.mode == YoctoJobMode::Batch;
    if jobs.is_empty()
        || (batch && jobs.len() != 1)
        || jobs
            .iter()
            .any(|job| job.units.is_empty() || (!batch && job.units.len() != 1))
    {
        return Err(BuildError::InvalidInput);
    }
    let mut seen = BTreeSet::new();
    if !jobs
        .iter()
        .flat_map(|job| job.units)
        .all(|unit| seen.insert(unit.as_str()))
    {
        return Err(BuildError::InvalidInput);
    }

    let mut wave = tx.begin().await?;
    fence_target(&mut wave, epoch, target).await?;
    lock_target(&mut wave, target).await?;
    let digest = sqlx::query_scalar::<_, String>(
        "UPDATE yocto_plans AS plan SET dispatched = true
         FROM yocto_targets AS target
         WHERE target.repository_id = $1 AND target.arch = $2
           AND plan.id = target.current_plan_id AND plan.id = $3
           AND NOT plan.dispatched AND plan.settled_at = target.settle_seq
           AND plan.failure IS NULL AND plan.blob_sha256 IS NOT NULL
           AND NOT EXISTS (
               SELECT FROM build_jobs AS job
               WHERE job.repository_id = target.repository_id AND job.arch = target.arch
                 AND job.kind = 'yocto_build'
                 AND NOT EXISTS (SELECT FROM yocto_job_settlements WHERE job_id = job.id)
           )
         RETURNING plan.blob_sha256",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(spec.plan_id)
    .fetch_optional(&mut *wave)
    .await?
    .ok_or(BuildError::Conflict)?;
    let digest: Sha256 = digest.parse()?;
    let mut ids = Vec::with_capacity(jobs.len());
    for (index, job) in jobs.iter().enumerate() {
        let slot = if batch {
            0
        } else {
            u32::try_from(index + 1).map_err(|_| BuildError::InvalidInput)?
        };
        let id = PgBuildJobs
            .create_yocto(
                &mut wave,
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
        .execute(&mut *wave)
        .await?;
        if inserted.rows_affected() != job.units.len() as u64 {
            return Err(BuildError::InvalidInput);
        }
        ids.push(id);
    }
    wave.commit().await?;
    Ok(ids)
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
    /// The reported dependency has a failure at its current signature.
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

    fn parse(status: &str) -> Result<Self, BuildError> {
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

/// Whether a submission produced any new transactional work for the importer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YoctoImport {
    /// First settlement; only these units may update current result indexes.
    Applied(Vec<YoctoAppliedUnit>),
    /// The exact same submission already settled this job attempt and lease.
    Replay,
}

#[derive(serde::Serialize)]
struct Submission<'a> {
    schema_version: YoctoSchemaVersion,
    units: &'a BTreeMap<&'a str, &'a YoctoUnitResult>,
    artifacts: &'a BTreeMap<&'a str, &'a YoctoBuildArtifact>,
}

/// Reconciles the exact unit set of a committed Yocto attempt.
///
/// Invoke before taking any job row locks in the caller's transaction. On
/// [`YoctoImport::Applied`], write history, output indexes, and events in that
/// same transaction; on replay, do not write them again. Roll the transaction
/// back if any downstream write fails. The caller validates the output's graph
/// relationships and artifact references against the trusted plan graph.
///
/// # Errors
///
/// Rejects the wrong target, attempt, or committed lease, invalid unit coverage,
/// conflicting replay, a job not ready for import, or a database failure.
pub async fn import_result(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobAttempt,
    lease: LeaseId,
    output: &YoctoBuildOutput,
) -> Result<YoctoImport, BuildError> {
    let lease = i64::try_from(lease.get()).map_err(|_| BuildError::Fenced)?;
    let mut units = BTreeMap::new();
    for result in &output.units {
        if units.insert(result.unit.as_str(), result).is_some() {
            return Err(BuildError::InvalidInput);
        }
    }
    let mut artifacts = BTreeMap::new();
    for artifact in &output.artifacts {
        if !units.contains_key(artifact.unit.as_str())
            || artifacts.insert(artifact.path.as_str(), artifact).is_some()
        {
            return Err(BuildError::InvalidInput);
        }
    }
    let submission = serde_json::to_value(Submission {
        schema_version: output.schema_version,
        units: &units,
        artifacts: &artifacts,
    })?;

    let mut import = tx.begin().await?;
    lock_target(&mut import, target).await?;
    let row = lock_job(&mut import, target, job).await?;
    if row.committed_lease_id != Some(lease) {
        return Err(BuildError::Fenced);
    }
    if let Some(settled) = settlement(&mut import, job.id).await? {
        if settled.attempt == row.attempt
            && settled.lease_id == Some(lease)
            && settled
                .submission
                .as_ref()
                .is_some_and(|saved| saved.0 == submission)
        {
            import.commit().await?;
            return Ok(YoctoImport::Replay);
        }
        return Err(BuildError::Conflict);
    }
    if row.state != "finished" {
        return Err(BuildError::InvalidTransition);
    }

    let planned = load_units(&mut import, target, job.id).await?;
    if planned.is_empty()
        || planned.len() != units.len()
        || planned
            .iter()
            .any(|unit| !units.contains_key(unit.unit.as_str()))
    {
        return Err(BuildError::InvalidInput);
    }
    let admissible: BTreeMap<_, _> = planned
        .iter()
        .filter(|unit| unit.accepts(job.id, actual_signature(&units[unit.unit.as_str()].status)))
        .map(|unit| (unit.unit.as_str(), unit))
        .collect();
    let blockers: BTreeSet<_> = admissible
        .keys()
        .filter_map(|unit| match &units[unit].status {
            YoctoUnitStatus::Blocked { dependency }
                if !admissible.contains_key(dependency.as_str()) =>
            {
                Some(dependency.as_str())
            }
            _ => None,
        })
        .collect();
    let failed_blockers = failed_dependencies(&mut import, target, blockers).await?;
    let mut applied = Vec::with_capacity(admissible.len());
    for (name, planned) in &admissible {
        let result = units[name];
        let (state, details) = match &result.status {
            YoctoUnitStatus::Succeeded { actual_signature } => {
                let state =
                    if Some(actual_signature.as_str()) == planned.current_signature.as_deref() {
                        YoctoResultState::Succeeded
                    } else {
                        YoctoResultState::Finished
                    };
                (state, None)
            }
            YoctoUnitStatus::Failed { details, .. } => (YoctoResultState::Failed, details.clone()),
            YoctoUnitStatus::Blocked { dependency } => {
                let dependency = dependency.as_str();
                let still_failed = admissible.get(dependency).map_or_else(
                    || failed_blockers.contains(dependency),
                    |planned| {
                        if let YoctoUnitStatus::Failed {
                            actual_signature, ..
                        } = &units[dependency].status
                        {
                            let signature = actual_signature
                                .as_ref()
                                .map_or(planned.expected_signature.as_str(), Sha256::as_str);
                            Some(signature) == planned.current_signature.as_deref()
                        } else {
                            false
                        }
                    },
                );
                if still_failed {
                    (YoctoResultState::Blocked, Some(dependency.to_owned()))
                } else {
                    (
                        YoctoResultState::Failed,
                        Some(format!("blocking dependency {dependency} is not failed")),
                    )
                }
            }
        };
        applied.push(YoctoAppliedUnit {
            unit: result.unit.clone(),
            state,
            actual_signature: actual_signature(&result.status).cloned(),
            details,
        });
    }
    write_results(&mut import, target, job, row.attempt, &applied).await?;
    sqlx::query(
        "UPDATE build_jobs SET state = 'done', updated_at = clock_timestamp() WHERE id = $1",
    )
    .bind(job.id.get())
    .execute(&mut *import)
    .await?;
    record_settlement(
        &mut import,
        target,
        job.id,
        row.attempt,
        Some((lease, submission)),
    )
    .await?;
    import.commit().await?;
    Ok(YoctoImport::Applied(applied))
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
    write_results(&mut lost, target, job, row.attempt, &applied).await?;
    record_settlement(&mut lost, target, job.id, row.attempt, None).await?;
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
}

async fn lock_job(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobAttempt,
) -> Result<LockedJob, BuildError> {
    let attempt = i32::try_from(job.attempt.get()).map_err(|_| BuildError::Fenced)?;
    sqlx::query_as(
        "SELECT attempt, max_attempts, state, committed_lease_id FROM build_jobs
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
    imported: Option<(i64, Value)>,
) -> Result<(), BuildError> {
    let (lease, submission) = imported.map_or((None, None), |(lease, value)| {
        (Some(lease), Some(Json(value)))
    });
    sqlx::query("INSERT INTO yocto_job_settlements (job_id, attempt, lease_id, submission) VALUES ($1, $2, $3, $4)")
        .bind(job.get())
        .bind(attempt)
        .bind(lease)
        .bind(submission)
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
    fn accepts(&self, job: JobId, actual: Option<&Sha256>) -> bool {
        self.accepts_signature(job, actual.map(Sha256::as_str))
    }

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

fn actual_signature(status: &YoctoUnitStatus) -> Option<&Sha256> {
    match status {
        YoctoUnitStatus::Succeeded { actual_signature } => Some(actual_signature),
        YoctoUnitStatus::Failed {
            actual_signature, ..
        } => actual_signature.as_ref(),
        YoctoUnitStatus::Blocked { .. } => None,
    }
}

async fn failed_dependencies(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    dependencies: BTreeSet<&str>,
) -> Result<BTreeSet<String>, BuildError> {
    if dependencies.is_empty() {
        return Ok(BTreeSet::new());
    }
    Ok(sqlx::query_scalar(
        "SELECT result.unit FROM yocto_unit_results AS result
         JOIN yocto_targets AS target USING (repository_id, arch)
         JOIN yocto_plan_units AS current ON current.plan_id = target.current_plan_id
            AND current.unit = result.unit
         WHERE result.repository_id = $1 AND result.arch = $2
           AND result.unit = ANY($3) AND result.status = 'failed'
           AND COALESCE(result.actual_signature, result.expected_signature) = current.signature",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(dependencies.into_iter().collect::<Vec<_>>())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .collect())
}

async fn write_results(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobAttempt,
    attempt: i32,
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
    Ok(())
}
