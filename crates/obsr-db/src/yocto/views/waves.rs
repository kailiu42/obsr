use std::time::Duration;

use futures_util::{StreamExt as _, TryStreamExt as _};
use obsr_model::{
    types::{Attempt, JobId, LeaseId, MultibuildName, Sha256},
    yocto::{YoctoJobMode, YoctoModeReason},
};
use sqlx::{PgConnection, Row, postgres::PgRow};

use crate::{
    build::{
        Target,
        jobs::{BuildJobState, CancelMode, JobAttempt, JobLease},
    },
    transitions::StateMachine as _,
};

use super::super::results::YoctoResultState;
use super::{PlanRef, ViewError, check_limit, decode_optional_json, decode_text};

/// Position of the last wave returned by [`plan_waves`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveCursor {
    /// Plan generation at the target.
    pub generation: i64,
    /// Plan ID; also the wave's identity.
    pub plan_id: i64,
}

/// Page of dispatched plans at a composition target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveFilter {
    /// Return only waves strictly older than this position.
    pub after: Option<WaveCursor>,
    /// Maximum rows, between 1 and [`super::MAX_PAGE`] inclusive.
    pub limit: u32,
}

/// What job retention has left in a dispatched wave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WaveRetention {
    /// All originally dispatched jobs remain.
    Complete,
    /// Some but not all originally dispatched jobs remain.
    PartiallyPruned,
    /// No jobs remain.
    AllJobsPruned,
    /// Jobs remain, but the original job count predates retention tracking.
    Unknown,
}

impl WaveRetention {
    fn from_counts(original: Option<i64>, retained: i64) -> Self {
        match (original, retained) {
            (_, 0) => Self::AllJobsPruned,
            (Some(original), retained) if original == retained => Self::Complete,
            (Some(_), _) => Self::PartiallyPruned,
            (None, _) => Self::Unknown,
        }
    }
}

/// Adoption recorded in immutable history for the retained, settled jobs.
///
/// Units with no matching history are not counted. For example, lost jobs can
/// update live failure status without creating adopted import history.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WaveAdoptionCounts {
    /// Successful units confirmed by a plan.
    pub succeeded: u64,
    /// Failed units.
    pub failed: u64,
    /// Units blocked by a failed dependency.
    pub blocked: u64,
    /// Successful units awaiting signature confirmation.
    pub finished: u64,
}

/// One wave created atomically when a plan was enqueued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanWave {
    /// Identity and position of this wave.
    pub cursor: WaveCursor,
    /// Execution mode, absent for waves dispatched before mode was recorded.
    pub mode: Option<YoctoJobMode>,
    /// Reason the scheduler selected the execution mode, when recorded.
    pub mode_reason: Option<YoctoModeReason>,
    /// Time from enqueue to final settlement, absent when timestamps are missing or inconsistent.
    pub elapsed: Option<Duration>,
    /// Availability of original jobs and their membership.
    pub retention: WaveRetention,
    /// Original job count, if recorded at dispatch.
    pub dispatched_jobs: Option<u64>,
    /// Jobs still present in the queue or terminal job storage.
    pub retained_jobs: u64,
    /// Units assigned to retained jobs.
    pub assigned_units: u64,
    /// Retained jobs with a settlement receipt.
    pub settled_jobs: u64,
    /// Adoption tied to the exact settlement of each retained job.
    pub adoption: WaveAdoptionCounts,
}

/// Page of jobs from one selected wave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveJobFilter {
    /// Return only job IDs strictly greater than this ID.
    pub after: Option<JobId>,
    /// Maximum rows, between 1 and [`super::MAX_PAGE`] inclusive.
    pub limit: u32,
}

/// Page of unit memberships from one job in a selected wave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobUnitFilter {
    /// Return only units strictly after this name in C collation order.
    pub after: Option<MultibuildName>,
    /// Maximum rows, between 1 and [`super::MAX_PAGE`] inclusive.
    pub limit: u32,
}

/// A retained job and its current attempt, without the task or receipt payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaveJobRow {
    /// Job ID and current attempt.
    pub job: JobAttempt,
    /// Queue state at the time of the read.
    pub state: BuildJobState,
    /// Recorded cancellation request, if any.
    pub cancel_mode: Option<CancelMode>,
    /// When cancellation was requested, if recorded.
    pub cancel_requested_at: Option<time::OffsetDateTime>,
    /// Execution mode chosen for this job.
    pub mode: YoctoJobMode,
    /// Scheduler's reason for choosing this mode, if recorded.
    pub mode_reason: Option<YoctoModeReason>,
    /// Match key for a live, unexpired, uncancelled worker lease only.
    pub active_lease: Option<JobLease>,
    /// Attempt recorded in the job's settlement receipt, if settled.
    pub settlement: Option<JobAttempt>,
}

/// Outcome of selecting a plan and paging its jobs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WaveJobs {
    /// No matching plan is retained at this composition target.
    MissingPlan,
    /// A retained plan has not enqueued a wave.
    NotDispatched {
        /// Selected plan.
        plan_id: i64,
    },
    /// A wave was enqueued, even if none of its jobs remain.
    Dispatched {
        /// Selected plan and wave identity.
        plan_id: i64,
        /// Availability of the original jobs, independent of pagination.
        retention: WaveRetention,
        /// Page of retained jobs; may be empty at the end of pagination.
        jobs: Vec<WaveJobRow>,
    },
}

/// One assigned unit and its recorded adoption, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobUnitRow {
    /// Unit name, including a multibuild flavor when applicable.
    pub unit: MultibuildName,
    /// Expected signature pinned at dispatch.
    pub expected_signature: Sha256,
    /// History matched to the job's settlement; `None` means no recorded adoption.
    pub adoption: Option<YoctoResultState>,
}

/// Lists retained dispatched plans, newest first by generation and plan ID.
///
/// Counts describe retained jobs and memberships, not later live unit results.
/// A dispatched plan remains visible while retained even after all its jobs
/// have been pruned. Undispatched and pruned plans are not listed.
///
/// # Errors
///
/// Returns an error for an invalid page limit, malformed stored values, or a
/// database failure.
pub async fn plan_waves(
    conn: &mut PgConnection,
    project_id: i64,
    target: &Target,
    filter: &WaveFilter,
) -> Result<Vec<PlanWave>, ViewError> {
    let limit = check_limit(filter.limit)?;
    sqlx::query(include_str!("plan_waves.sql"))
        .bind(project_id)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(filter.after.map(|cursor| cursor.generation))
        .bind(filter.after.map(|cursor| cursor.plan_id))
        .bind(limit)
        .fetch(conn)
        .map(|row| {
            let row = row?;
            let original: Option<i64> = row.try_get("dispatched_job_count")?;
            let retained: i64 = row.try_get("retained_jobs")?;
            Ok(PlanWave {
                cursor: WaveCursor {
                    generation: row.try_get("generation")?,
                    plan_id: row.try_get("id")?,
                },
                mode: row
                    .try_get::<Option<String>, _>("wave_mode")?
                    .map(decode_text)
                    .transpose()?,
                mode_reason: decode_optional_json(&row, "mode_reason")?,
                elapsed: row
                    .try_get::<Option<i64>, _>("elapsed_micros")?
                    .map(|micros| Duration::from_micros(micros.cast_unsigned())),
                retention: WaveRetention::from_counts(original, retained),
                dispatched_jobs: original.map(i64::cast_unsigned),
                retained_jobs: retained.cast_unsigned(),
                assigned_units: count(&row, "assigned_units")?,
                settled_jobs: count(&row, "settled_jobs")?,
                adoption: WaveAdoptionCounts {
                    succeeded: count(&row, "succeeded")?,
                    failed: count(&row, "failed")?,
                    blocked: count(&row, "blocked")?,
                    finished: count(&row, "finished")?,
                },
            })
        })
        .try_collect()
        .await
}

/// Resolves one plan at the composition target and pages its jobs by ascending ID.
///
/// # Errors
///
/// Returns an error for an invalid page limit, malformed stored values, or a
/// database failure.
pub async fn wave_jobs(
    conn: &mut PgConnection,
    project_id: i64,
    target: &Target,
    selection: PlanRef,
    filter: &WaveJobFilter,
) -> Result<WaveJobs, ViewError> {
    let limit = check_limit(filter.limit)?;
    let mut rows = sqlx::query(include_str!("wave_jobs.sql"))
        .bind(project_id)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(plan_id(selection))
        .bind(filter.after.map(JobId::get))
        .bind(limit)
        .fetch(conn);
    let Some(first) = rows.try_next().await? else {
        return Ok(WaveJobs::MissingPlan);
    };
    let plan_id = first.try_get("plan_id")?;
    if !first.try_get::<bool, _>("dispatched")? {
        return Ok(WaveJobs::NotDispatched { plan_id });
    }
    let retention = WaveRetention::from_counts(
        first.try_get("dispatched_job_count")?,
        first.try_get("retained_jobs")?,
    );
    let mut jobs = Vec::new();
    if let Some(id) = first.try_get::<Option<i64>, _>("id")? {
        jobs.push(read_job(&first, JobId::new(id))?);
    }
    while let Some(row) = rows.try_next().await? {
        jobs.push(read_job(&row, JobId::new(row.try_get("id")?))?);
    }
    Ok(WaveJobs::Dispatched {
        plan_id,
        retention,
        jobs,
    })
}

/// Pages the job's full unit membership in ascending C collation order.
///
/// `None` means the job is not retained in the selected dispatched plan at
/// this composition target; an exhausted page of a retained job is empty.
///
/// # Errors
///
/// Returns an error for an invalid page limit, malformed stored values, or a
/// database failure.
pub async fn job_units(
    conn: &mut PgConnection,
    project_id: i64,
    target: &Target,
    selection: PlanRef,
    job: JobId,
    filter: &JobUnitFilter,
) -> Result<Option<Vec<JobUnitRow>>, ViewError> {
    let limit = check_limit(filter.limit)?;
    let mut rows = sqlx::query(include_str!("job_units.sql"))
        .bind(project_id)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(plan_id(selection))
        .bind(job.get())
        .bind(filter.after.as_ref().map(MultibuildName::as_str))
        .bind(limit)
        .fetch(conn);
    let Some(first) = rows.try_next().await? else {
        return Ok(None);
    };
    let mut units = Vec::new();
    if let Some(unit) = first.try_get::<Option<String>, _>("unit")? {
        units.push(read_unit(&first, unit)?);
    }
    while let Some(row) = rows.try_next().await? {
        units.push(read_unit(&row, row.try_get("unit")?)?);
    }
    Ok(Some(units))
}

fn plan_id(selection: PlanRef) -> Option<i64> {
    match selection {
        PlanRef::Current => None,
        PlanRef::Id(id) => Some(id),
    }
}

fn count(row: &PgRow, field: &str) -> Result<u64, ViewError> {
    Ok(row.try_get::<i64, _>(field)?.cast_unsigned())
}

fn read_job(row: &PgRow, id: JobId) -> Result<WaveJobRow, ViewError> {
    let attempt: i32 = row.try_get("attempt")?;
    let job = JobAttempt {
        id,
        attempt: Attempt::new(attempt.cast_unsigned()),
    };
    let state: &str = row.try_get("state")?;
    let cancel_mode = match row.try_get::<Option<&str>, _>("cancel_mode")? {
        Some("kill") => Some(CancelMode::Kill),
        Some("discard") => Some(CancelMode::Discard),
        Some("badhost") => Some(CancelMode::BadHost),
        Some(_) => return Err(invalid_value("cancel_mode")),
        None => None,
    };
    Ok(WaveJobRow {
        job,
        state: BuildJobState::from_db_str(state).ok_or_else(|| invalid_value("state"))?,
        cancel_mode,
        cancel_requested_at: row.try_get("cancel_requested_at")?,
        mode: decode_text(row.try_get("mode")?)?,
        mode_reason: row
            .try_get::<Option<String>, _>("mode_reason")?
            .map(decode_text)
            .transpose()?,
        active_lease: row
            .try_get::<Option<i64>, _>("active_lease_id")?
            .map(|lease| JobLease {
                job,
                lease_id: LeaseId::new(lease.cast_unsigned()),
            }),
        settlement: row
            .try_get::<Option<i32>, _>("settlement_attempt")?
            .map(|attempt| JobAttempt {
                id,
                attempt: Attempt::new(attempt.cast_unsigned()),
            }),
    })
}

fn read_unit(row: &PgRow, unit: String) -> Result<JobUnitRow, ViewError> {
    Ok(JobUnitRow {
        unit: decode_text(unit)?,
        expected_signature: decode_text(row.try_get("expected_signature")?)?,
        adoption: row
            .try_get::<Option<&str>, _>("status")?
            .map(|status| YoctoResultState::parse(status).map_err(|_| invalid_value("status")))
            .transpose()?,
    })
}

fn invalid_value(field: &str) -> ViewError {
    ViewError::InvalidStoredValue(serde::de::Error::custom(format_args!("invalid {field}")))
}
