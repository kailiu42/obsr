use obsr_model::{
    scc::{ArtifactRef, ViewRevision},
    types::{JobId, MultibuildName},
};
use sqlx::{Acquire, PgConnection, PgTransaction, types::Json};

use super::{Guard, guarded_run};
use crate::build::{
    SchedulerEpoch, Target,
    jobs::{JobLease, NewBuildJob, PgBuildJobs},
    lock_repository_writer,
    scc::{
        SccError, lock_target, require_read_committed,
        views::{self, PinKind, ViewPinId},
    },
};

/// Exact input snapshot and any view pinned for a live job's retrieval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobInputs {
    /// Exact consumption snapshot.
    pub actual: ArtifactRef,
    /// Revision of this target's view and durable pin for the reader to release.
    pub input_view: Option<(ViewRevision, ViewPinId)>,
}

/// Schedules an ordinary package job bound to an immutable stable-only input manifest.
///
/// The caller prepares and verifies the manifest contents; this API validates only
/// the artifact reference. The job, source owner and exact inputs are saved atomically
/// in the caller's transaction without reserving a convergence slot. The scheduler
/// fence and repository writer lock are held until the caller commits.
///
/// # Errors
///
/// Requires READ COMMITTED. Rejects a stale scheduler or inactive target, invalid
/// job data, an invalid producer or artifact reference, and database failures.
pub async fn create_with_stable_inputs(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    job: NewBuildJob<'_>,
    producer_id: i64,
    stable_manifest: &ArtifactRef,
) -> Result<JobId, SccError> {
    let mut tx = tx.begin().await?;
    require_read_committed(&mut tx).await?;
    lock_target(&mut tx, epoch, job.target).await?;
    let id = PgBuildJobs
        .create_with_producer(&mut tx, epoch, job, producer_id)
        .await?;
    record_actual_inputs(&mut tx, id, stable_manifest).await?;
    sqlx::query("UPDATE build_jobs SET stable_inputs_bound = true WHERE id = $1")
        .bind(id.get())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(id)
}

/// Resolves inputs for an already-authorized worker binary download.
///
/// The caller must first verify the worker capability and its read grant for
/// the requested artifact. `target` identifies the job's target, not
/// necessarily the repository being read.
///
/// `None` permits reading the public repository view for a persisted legacy
/// package job, even after settlement. `Some` requires reading the exact fixed
/// or bounded inputs, even if they have no pinned view. Follow [`inputs_for_lease`]
/// for the transaction and reader pin lifecycle.
///
/// # Errors
///
/// Requires READ COMMITTED. Returns stale for an unknown or mismatched job or
/// a fixed or bounded job without a valid live assignment and input snapshot.
pub async fn inputs_for_worker_download(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    lease: JobLease,
) -> Result<Option<JobInputs>, SccError> {
    job_inputs(tx, target, lease, true).await
}

/// Resolves private inputs from a live assignment, not a caller-chosen view or generation.
///
/// The caller must still authorize the existing worker session and requested artifact.
/// Commit the transaction before reading the returned view, then release its reader pin.
/// If reading `actual` may outlive job or repository retention, use
/// [`roots::pin_reader`](crate::build::scc::roots::pin_reader) in the same transaction
/// before reading it outside the transaction. Release that independent pin after reading.
///
/// # Errors
///
/// Requires READ COMMITTED so the generation check sees writes committed before
/// the repository lock was acquired. Returns stale unless the exact live
/// assignment is found, and for a bounded assignment whose run is no longer
/// active or whose slot was retired. Only a live legacy package job returns
/// `None`.
pub async fn inputs_for_lease(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    lease: JobLease,
) -> Result<Option<JobInputs>, SccError> {
    job_inputs(tx, target, lease, false).await
}

async fn job_inputs(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    lease: JobLease,
    allow_unleased_legacy: bool,
) -> Result<Option<JobInputs>, SccError> {
    require_read_committed(tx).await?;
    lock_repository_writer(tx, target).await?;
    // Unrepresentable credentials cannot match a live assignment, but do not
    // disqualify a persisted legacy job from the worker download path.
    let attempt = i32::try_from(lease.job.attempt.get()).ok();
    let lease_id = i64::try_from(lease.lease_id.get()).ok();
    let invalid_lease = attempt.is_none() || lease_id.is_none();
    if !allow_unleased_legacy && invalid_lease {
        return Err(SccError::InvalidInput);
    }
    // Check expiry after taking the job lock: the lease can expire while waiting.
    let (restricted, live, actual, input): (bool, bool, Option<Json<ArtifactRef>>, Option<i64>) =
        sqlx::query_as(
            "WITH locked AS MATERIALIZED (
                SELECT id, scc_generation, stable_inputs_bound, attempt, lease_id,
                       state, cancel_mode, lease_expires_at
                FROM build_jobs
                WHERE id = $1 AND repository_id = $4 AND arch = $5 AND kind = 'package'
                FOR SHARE
             ), assignment AS MATERIALIZED (
                SELECT id, scc_generation, stable_inputs_bound,
                       COALESCE(attempt = $2 AND lease_id = $3 AND cancel_mode IS NULL
                           AND state IN ('dispatched', 'building')
                           AND lease_expires_at > clock_timestamp(), false) AS live
                FROM locked
             )
             SELECT j.scc_generation IS NOT NULL OR j.stable_inputs_bound,
                    j.live, actual.actual_ref, bounded.input_view
             FROM assignment j
             LEFT JOIN LATERAL (
                SELECT s.job_id, s.input_view FROM scc_slot s
                JOIN scc_member m USING (repository_id, arch, generation, member)
                JOIN scc_run r ON r.id = m.run_id
                JOIN scc_generation g ON g.id = s.generation
                JOIN repositories repo ON repo.id = s.repository_id
                JOIN projects p ON p.id = repo.project_id AND p.deleted_at IS NULL
                LEFT JOIN scc_project_policy policy ON policy.project_id = p.id
                WHERE j.live AND s.job_id = j.id AND s.generation = j.scc_generation
                  AND s.repository_id = $4 AND s.arch = $5 AND r.state = 'running'
                  AND coalesce(policy.effective_revision, 0) = g.effective_policy_revision
             ) bounded ON true
             LEFT JOIN scc_job_input actual ON actual.job_id = j.id AND j.live
                AND (j.stable_inputs_bound OR bounded.job_id IS NOT NULL)",
        )
        .bind(lease.job.id.get())
        .bind(attempt)
        .bind(lease_id)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(SccError::Stale)?;
    if !restricted && allow_unleased_legacy {
        return Ok(None);
    }
    if invalid_lease {
        return Err(SccError::InvalidInput);
    }
    if !live {
        return Err(SccError::Stale);
    }
    if !restricted {
        return Ok(None);
    }
    let Json(actual) = actual.ok_or(SccError::Stale)?;
    let input_view = if let Some(revision) = input.map(ViewRevision) {
        let pin = views::pin_view(tx, target, revision, PinKind::Reader)
            .await?
            .ok_or(SccError::Stale)?;
        Some((revision, pin))
    } else {
        None
    };
    Ok(Some(JobInputs { actual, input_view }))
}

/// Pins the exact input snapshot of an existing job, including unbudgeted jobs.
///
/// Repeat writes with identical references are idempotent. A comparison result
/// must never replace the actual input snapshot.
///
/// # Errors
///
/// Rejects conflicting snapshots, invalid artifact envelopes and database errors.
pub async fn record_actual_inputs(
    tx: &mut PgTransaction<'_>,
    job: JobId,
    actual: &ArtifactRef,
) -> Result<(), SccError> {
    if !actual.is_valid() {
        return Err(SccError::InvalidInput);
    }
    let inserted = sqlx::query(
        "INSERT INTO scc_job_input (job_id, repository_id, arch, member, actual_ref)
         SELECT id, repository_id, arch, package_name, $2
         FROM build_jobs WHERE id = $1 FOR KEY SHARE
         ON CONFLICT (job_id) DO NOTHING",
    )
    .bind(job.get())
    .bind(Json(actual))
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if inserted == 0 && actual_inputs(tx, job).await?.as_ref() != Some(actual) {
        return Err(SccError::Conflict);
    }
    Ok(())
}

/// Reads the original input snapshot for one job.
///
/// # Errors
///
/// Returns a database or decoding error.
pub async fn actual_inputs(
    connection: &mut PgConnection,
    job: JobId,
) -> Result<Option<ArtifactRef>, SccError> {
    Ok(sqlx::query_scalar::<_, Json<ArtifactRef>>(
        "SELECT actual_ref FROM scc_job_input WHERE job_id = $1",
    )
    .bind(job.get())
    .fetch_optional(connection)
    .await?
    .map(|reference| reference.0))
}

/// Retires snapshots for a target after their job, slot, comparison and baseline references are gone.
///
/// This releases database references only; the artifact store owns the bytes.
///
/// # Errors
///
/// Requires READ COMMITTED and returns an error if storage cannot be updated.
pub async fn collect_actual_inputs(
    tx: &mut PgTransaction<'_>,
    target: &Target,
) -> Result<u64, SccError> {
    require_read_committed(tx).await?;
    lock_repository_writer(tx, target).await?;
    Ok(sqlx::query(
        "DELETE FROM scc_job_input i WHERE i.repository_id = $1 AND i.arch = $2
         AND NOT EXISTS (SELECT FROM build_jobs j WHERE j.id = i.job_id)
         AND NOT EXISTS (SELECT FROM scc_slot s WHERE s.job_id = i.job_id)
         AND NOT EXISTS (SELECT FROM scc_suppression s WHERE s.baseline_job_id = i.job_id)
         AND NOT EXISTS (SELECT FROM stable_job_input_baseline b WHERE b.input_job_id = i.job_id)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .execute(&mut **tx)
    .await?
    .rows_affected())
}

/// Identifies an exact suppressed comparison relative to real consumption.
#[derive(Debug, Clone, Copy)]
pub struct Suppression<'a> {
    /// Member that consumed the baseline.
    pub member: &'a MultibuildName,
    /// Exact previous consumer job.
    pub baseline: JobId,
    /// Identity of the proposed input vector and algorithm version.
    pub key: &'a str,
    /// Immutable record of the precise suppressed differences.
    pub differences: &'a ArtifactRef,
}

/// Looks up an exact previously suppressed comparison.
///
/// # Errors
///
/// Returns a database or decoding error.
pub async fn suppressed(
    connection: &mut PgConnection,
    target: &Target,
    guard: Guard,
    comparison: Suppression<'_>,
) -> Result<Option<ArtifactRef>, SccError> {
    Ok(sqlx::query_scalar::<_, Json<ArtifactRef>>(
        "SELECT differences_ref FROM scc_suppression WHERE repository_id = $1 AND arch = $2
         AND generation = $3 AND member = $4 AND baseline_job_id = $5 AND comparison_key = $6",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(guard.run.generation.0)
    .bind(comparison.member.as_str())
    .bind(comparison.baseline.get())
    .bind(comparison.key)
    .fetch_optional(connection)
    .await?
    .map(|reference| reference.0))
}

/// Persists the comparison separately from the baseline job's real inputs.
///
/// # Errors
///
/// Rejects stale solver decisions, invalid or conflicting differences, and database errors.
pub async fn record_suppression(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    guard: Guard,
    comparison: Suppression<'_>,
) -> Result<(), SccError> {
    lock_target(tx, epoch, target).await?;
    let run = guarded_run(tx, target, guard).await?;
    if comparison.key.is_empty() || !comparison.differences.is_valid() {
        return Err(SccError::InvalidInput);
    }
    let inserted = sqlx::query(
        "INSERT INTO scc_suppression
         (repository_id, arch, generation, member, baseline_job_id, comparison_key, differences_ref)
         SELECT i.repository_id, i.arch, $3, i.member, i.job_id, $6, $7
         FROM scc_job_input i WHERE i.repository_id = $1 AND i.arch = $2
           AND i.member = $4 AND i.job_id = $5
         ON CONFLICT DO NOTHING",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(run.version.generation.0)
    .bind(comparison.member.as_str())
    .bind(comparison.baseline.get())
    .bind(comparison.key)
    .bind(Json(comparison.differences))
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if inserted == 0
        && suppressed(tx, target, guard, comparison).await?.as_ref() != Some(comparison.differences)
    {
        return Err(SccError::Conflict);
    }
    Ok(())
}
