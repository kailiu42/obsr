use obsr_model::{
    scc::ArtifactRef,
    types::{Attempt, JobId, MultibuildName},
};
use sqlx::{PgTransaction, types::Json};
use time::OffsetDateTime;

use crate::build::{Target, jobs::JobAttempt, scc::SccError};

/// An imported ordinary outcome that replaces the previous effective baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveInputOutcome {
    /// The job built successfully.
    Succeeded,
    /// The job reported that the previous result was unchanged.
    Unchanged,
}

/// The latest effective ordinary attempt for a target and full member name.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EffectiveInputs {
    /// Exact settled attempt.
    pub job: JobAttempt,
    /// Effective build outcome.
    pub outcome: EffectiveInputOutcome,
    /// When that attempt finished.
    pub finished_at: OffsetDateTime,
    /// Exact snapshot if this job was created with fixed inputs.
    pub actual: Option<ArtifactRef>,
}

#[derive(sqlx::FromRow)]
struct Baseline {
    job_id: i64,
    attempt: i32,
    outcome: String,
    finished_at: OffsetDateTime,
    input_job_id: Option<i64>,
}

/// Reads the latest effective ordinary attempt without consulting older history.
///
/// The caller must validate that this target and member are eligible for
/// scheduling. A baseline without `actual` is authoritative: do not look for
/// evidence in an older attempt. The baseline is share-locked until the
/// transaction ends. To open its artifact, call
/// [`roots::pin_reader`](crate::build::scc::roots::pin_reader) in this same
/// transaction, commit before opening, and call
/// [`roots::release_reader`](crate::build::scc::roots::release_reader) when done.
///
/// # Errors
///
/// Returns an error if locking, reading, or decoding the baseline or snapshot fails.
pub async fn latest_effective_inputs(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    member: &MultibuildName,
) -> Result<Option<EffectiveInputs>, SccError> {
    let Some(row) = sqlx::query_as::<_, Baseline>(
        "SELECT job_id, attempt, outcome, finished_at, input_job_id
         FROM stable_job_input_baseline
         WHERE repository_id = $1 AND arch = $2 AND member = $3
         FOR SHARE",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(member.as_str())
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(None);
    };
    let outcome = match row.outcome.as_str() {
        "succeeded" => EffectiveInputOutcome::Succeeded,
        "unchanged" => EffectiveInputOutcome::Unchanged,
        _ => return Err(SccError::InvalidInput),
    };
    let attempt = u32::try_from(row.attempt).map_err(|_| SccError::InvalidInput)?;
    let actual = if let Some(job) = row.input_job_id {
        let Json(actual) =
            sqlx::query_scalar("SELECT actual_ref FROM scc_job_input WHERE job_id = $1")
                .bind(job)
                .fetch_one(&mut **tx)
                .await?;
        Some(actual)
    } else {
        None
    };
    Ok(Some(EffectiveInputs {
        job: JobAttempt {
            id: JobId::new(row.job_id),
            attempt: Attempt::new(attempt),
        },
        outcome,
        finished_at: row.finished_at,
        actual,
    }))
}

// Ordinary settlement already holds the job lock. Lock target membership before
// touching the baseline so concurrent architecture removal cannot break its FK.
// If removal won, preserve history but do not recreate the target's baseline.
pub(in crate::build) async fn record_effective_inputs(
    tx: &mut PgTransaction<'_>,
    job: i64,
    attempt: i32,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO stable_job_input_baseline AS baseline
             (repository_id, arch, member, job_id, attempt, outcome, finished_at, input_job_id)
         SELECT j.repository_id, j.arch, j.package_name, j.id, j.attempt, j.result, j.finished_at,
                CASE WHEN j.stable_inputs_bound THEN j.id END
         FROM build_jobs j JOIN repository_architectures a USING (repository_id, arch)
         WHERE j.id = $1 AND j.attempt = $2 AND j.kind = 'package' AND j.state = 'done'
           AND j.scc_generation IS NULL AND j.result IN ('succeeded', 'unchanged')
         FOR KEY SHARE OF a
         ON CONFLICT (repository_id, arch, member) DO UPDATE
         SET job_id = EXCLUDED.job_id, attempt = EXCLUDED.attempt, outcome = EXCLUDED.outcome,
             finished_at = EXCLUDED.finished_at, input_job_id = EXCLUDED.input_job_id
         WHERE (baseline.finished_at, baseline.job_id, baseline.attempt)
             < (EXCLUDED.finished_at, EXCLUDED.job_id, EXCLUDED.attempt)",
    )
    .bind(job)
    .bind(attempt)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
