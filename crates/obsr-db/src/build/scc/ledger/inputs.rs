use obsr_model::{
    scc::{ArtifactRef, ViewRevision},
    types::{JobId, MultibuildName},
};
use sqlx::{PgConnection, PgTransaction, types::Json};

use super::{Guard, guarded_run};
use crate::build::{
    SchedulerEpoch, Target,
    jobs::JobLease,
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

/// Resolves inputs for an already-authorized worker binary download.
///
/// The caller must first verify the worker capability and its read grant for
/// the requested artifact. `target` identifies the job's target, not
/// necessarily the repository being read.
///
/// `None` permits reading the public repository view for a persisted ordinary
/// package job, even after settlement. `Some` requires reading the exact
/// bounded inputs, even if they have no pinned view. Follow [`inputs_for_lease`]
/// for the transaction and reader pin lifecycle.
///
/// # Errors
///
/// Requires READ COMMITTED. Returns stale for an unknown or mismatched job or
/// a bounded job without a valid live assignment and input snapshot.
pub async fn inputs_for_worker_download(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    lease: JobLease,
) -> Result<Option<JobInputs>, SccError> {
    require_read_committed(tx).await?;
    lock_repository_writer(tx, target).await?;
    let bounded: bool = sqlx::query_scalar(
        "SELECT scc_generation IS NOT NULL FROM build_jobs
         WHERE id = $1 AND repository_id = $2 AND arch = $3 AND kind = 'package'
         FOR SHARE",
    )
    .bind(lease.job.id.get())
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SccError::Stale)?;
    if !bounded {
        return Ok(None);
    }
    locked_inputs_for_lease(tx, target, lease)
        .await?
        .map(Some)
        .ok_or(SccError::Stale)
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
/// active or whose slot was retired. Only a live ordinary package job returns
/// `None`.
pub async fn inputs_for_lease(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    lease: JobLease,
) -> Result<Option<JobInputs>, SccError> {
    require_read_committed(tx).await?;
    lock_repository_writer(tx, target).await?;
    locked_inputs_for_lease(tx, target, lease).await
}

// The caller must hold the repository writer lock in a READ COMMITTED transaction.
async fn locked_inputs_for_lease(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    lease: JobLease,
) -> Result<Option<JobInputs>, SccError> {
    let id = lease.job.id.get();
    let attempt = i32::try_from(lease.job.attempt.get()).map_err(|_| SccError::InvalidInput)?;
    let lease_id = i64::try_from(lease.lease_id.get()).map_err(|_| SccError::InvalidInput)?;
    let (generation, actual, input): (Option<i64>, Option<Json<ArtifactRef>>, Option<i64>) =
        sqlx::query_as(
            "WITH locked AS MATERIALIZED (
                SELECT id, scc_generation, lease_expires_at FROM build_jobs
                WHERE id = $1 AND attempt = $2 AND lease_id = $3
                  AND repository_id = $4 AND arch = $5 AND kind = 'package'
                  AND state IN ('dispatched', 'building') AND cancel_mode IS NULL
                FOR SHARE
             )
             SELECT j.scc_generation, input.actual_ref, input.input_view FROM locked j
             LEFT JOIN LATERAL (
                SELECT i.actual_ref, s.input_view FROM scc_slot s
                JOIN scc_member m USING (repository_id, arch, generation, member)
                JOIN scc_run r ON r.id = m.run_id
                JOIN scc_generation g ON g.id = s.generation
                JOIN repositories repo ON repo.id = s.repository_id
                JOIN projects p ON p.id = repo.project_id AND p.deleted_at IS NULL
                LEFT JOIN scc_project_policy policy ON policy.project_id = p.id
                JOIN scc_job_input i ON i.job_id = s.job_id
                WHERE s.job_id = j.id AND s.generation = j.scc_generation
                  AND s.repository_id = $4 AND s.arch = $5 AND r.state = 'running'
                  AND coalesce(policy.effective_revision, 0) = g.effective_policy_revision
             ) input ON true
             WHERE j.lease_expires_at > clock_timestamp()",
        )
        .bind(id)
        .bind(attempt)
        .bind(lease_id)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(SccError::Stale)?;
    if generation.is_none() {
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

/// Retires snapshots for a target after their job, slot and comparison references are gone.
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
         AND NOT EXISTS (SELECT FROM scc_suppression s WHERE s.baseline_job_id = i.job_id)",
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
