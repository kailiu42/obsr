//! Fenced submission of a Yocto build result.

use obsr_model::types::{BuildOutcome, FailureResolution, ResourceTelemetry};
use obsr_model::yocto::{YoctoBuildOutput, YoctoUnitStatus};
use sqlx::PgTransaction;
use sqlx::types::Json;

use super::super::{
    BADHOST_PENALTY, BuildError, CommitStatus, JobLease, PgBuildJobs, ResultFile, commit_retry,
    fence_updated, job_write, lease_micros, notify_job, notify_shard, record_commit_telemetry,
};
use crate::yocto::results::{job_units, submission::Submission};

/// Result payload whose files have been verified against staging storage.
#[derive(Debug, Clone)]
pub struct YoctoCommit<'a> {
    /// Overall build outcome.
    pub outcome: &'a BuildOutcome,
    /// Verified staging manifest, including artifacts and optional logs/metadata.
    pub manifest: &'a [ResultFile],
    /// Worker report covering every unit assigned to the job, if available.
    pub output: Option<&'a YoctoBuildOutput>,
    /// Optional worker observations for this attempt.
    pub telemetry: Option<ResourceTelemetry>,
    /// Optional resolution for an uncancelled failure.
    pub resolution: Option<FailureResolution>,
}

impl PgBuildJobs {
    /// Settles a Yocto attempt, requeues it, or recognizes a replay.
    ///
    /// Use a READ COMMITTED transaction so concurrent replays can observe the
    /// winning commit. An identical replay needs only the recorded attempt and
    /// fingerprint; this method does not read the staging volume.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Fenced`] for a wrong route or inactive lease,
    /// [`BuildError::Conflict`] for changed content on a committed lease, or
    /// an error for an invalid submission, transition or database failure.
    /// Roll back the caller's transaction on error.
    pub async fn commit_yocto_result(
        &self,
        tx: &mut PgTransaction<'_>,
        repo_shard_id: i64,
        lease: JobLease,
        commit: YoctoCommit<'_>,
    ) -> Result<CommitStatus, BuildError> {
        let (id, attempt, lease_id) = lease.db()?;
        let outcome = match (commit.outcome, commit.output) {
            (BuildOutcome::Succeeded, Some(_))
            | (BuildOutcome::Failed, _)
            | (BuildOutcome::BadHost, None) => commit.outcome.as_str(),
            _ => return Err(BuildError::InvalidInput),
        };
        let submission = commit.output.map(Submission::new).transpose()?;
        let manifest = validated_manifest(commit.manifest, submission.as_ref(), outcome)?;
        let row = sqlx::query!(
            r#"SELECT sign, arch, cancel_mode, committed_lease_id, manifest_digest, max_attempts,
                      resource_retries, weak_retry_used, race_retry_used,
                      sha256(convert_to(jsonb_build_array('obsr.yocto_commit.v1'::text,
                          $1::bigint, $2::integer, $3::bigint, $5::text, $6::jsonb,
                          $7::jsonb)::text, 'UTF8')) AS "digest!"
               FROM build_jobs WHERE id = $1 AND attempt = $2
                   AND (lease_id = $3 OR committed_lease_id = $3)
                   AND kind = 'yocto_build' AND repo_shard_id = $4
               FOR UPDATE"#,
            id,
            attempt,
            lease_id,
            repo_shard_id,
            outcome,
            Json(&manifest) as _,
            Json(&submission) as _,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(BuildError::Fenced)?;
        if row.committed_lease_id == Some(lease_id) {
            return if row.manifest_digest.as_deref() == Some(row.digest.as_slice()) {
                Ok(CommitStatus::AlreadyCommitted)
            } else {
                Err(BuildError::Conflict)
            };
        }

        if let Some(submission) = &submission
            && !submission.matches_members(&job_units(tx, lease.job.id).await?)
        {
            return Err(BuildError::InvalidInput);
        }
        if !matches!(
            (row.cancel_mode.as_deref(), outcome),
            (None, _) | (Some("kill"), "failed") | (Some("badhost"), "badhost"),
        ) {
            return Err(BuildError::Fenced);
        }
        if row.sign {
            return Err(BuildError::InvalidTransition);
        }

        let uncancelled_failure = outcome == "failed" && row.cancel_mode.is_none();
        let retry = commit_retry(
            commit.resolution.as_ref(),
            uncancelled_failure && attempt < row.max_attempts,
            row.resource_retries,
            row.weak_retry_used,
            row.race_retry_used,
        )?;
        let requeued = retry.is_some();
        let import = submission.is_some() && !requeued;
        let lost = outcome == "failed" && !import && !requeued;
        let (state, result) = if import {
            ("finished", Some(outcome))
        } else {
            ("scheduled", None)
        };
        let penalty = (outcome == "badhost")
            .then(|| lease_micros(BADHOST_PENALTY))
            .transpose()?;
        // Sample the clock after taking the row lock and validating membership.
        let updated = sqlx::query!(
            "WITH live AS MATERIALIZED (
                 SELECT id, checked_at FROM build_jobs,
                     (SELECT clock_timestamp() AS checked_at) AS clock
                 WHERE id = $1 AND attempt = $2 AND lease_id = $3
                     AND state IN ('dispatched', 'building') AND lease_expires_at > checked_at
             )
             UPDATE build_jobs j SET state = $4, result = $5, manifest = $6,
                 manifest_digest = $7, committed_lease_id = $3, committed_at = live.checked_at,
                 badhosts = CASE WHEN $8::bigint IS NOT NULL THEN j.badhosts || jsonb_build_object(
                     j.worker_id, live.checked_at + $8::bigint * interval '1 microsecond')
                     ELSE j.badhosts END,
                 badhost_generations = CASE WHEN $8::bigint IS NOT NULL THEN
                     j.badhost_generations || jsonb_build_object(j.worker_id, j.claimed_badhost_generation)
                     ELSE j.badhost_generations END,
                 resource_retries = coalesce($9, j.resource_retries),
                 weak_retry_used = coalesce($10, j.weak_retry_used),
                 race_retry_used = coalesce($11, j.race_retry_used),
                 resource_floor = coalesce($12, j.resource_floor),
                 retry_jobs_cap = coalesce($13, j.retry_jobs_cap),
                 finished_at = CASE WHEN $4 = 'finished' THEN live.checked_at END,
                 updated_at = live.checked_at, lease_id = NULL,
                 session_id = NULL, lease_expires_at = NULL, cancel_requested_at = NULL,
                 cancel_mode = NULL
             FROM live WHERE j.id = live.id",
            id,
            attempt,
            lease_id,
            state,
            result,
            Json(&manifest) as _,
            row.digest,
            penalty,
            retry.map(|retry| i32::from(retry.state.resource_retries)),
            retry.map(|retry| retry.state.weak_used),
            retry.map(|retry| retry.state.race_used),
            retry.map(|retry| Json(retry.floor)) as _,
            retry.map(|retry| retry.jobs_cap),
        )
        .execute(&mut **tx)
        .await
        .map_err(job_write)?;
        fence_updated(updated.rows_affected())?;
        if lost {
            // Preserve the existing live -> scheduled -> failed transitions.
            // The row lock prevents a claim of the intermediate scheduled state.
            sqlx::query!(
                "UPDATE build_jobs SET state = 'failed', failure_reason = 'worker_failed',
                     finished_at = committed_at WHERE id = $1",
                id,
            )
            .execute(&mut **tx)
            .await
            .map_err(job_write)?;
        }
        record_commit_telemetry(
            tx,
            (id, attempt),
            outcome,
            commit.telemetry,
            commit.resolution,
            uncancelled_failure,
            requeued,
        )
        .await?;
        if import {
            notify_shard(tx, "import", repo_shard_id).await?;
        }
        notify_job(tx, &row.arch, false).await?;
        Ok(if requeued {
            CommitStatus::Requeued
        } else {
            CommitStatus::Accepted
        })
    }
}

fn validated_manifest<'a>(
    manifest: &'a [ResultFile],
    submission: Option<&Submission<'_>>,
    outcome: &str,
) -> Result<Vec<&'a ResultFile>, BuildError> {
    if let Some(submission) = submission
        && (!submission.artifacts_have_successful_owners()
            || submission.units.values().any(|unit| {
                // Failure details are the report's only free-form string; jsonb rejects NUL.
                match &unit.status {
                    YoctoUnitStatus::Failed { details, .. } => {
                        details.as_deref().is_some_and(|text| text.contains('\0'))
                    }
                    _ => false,
                }
            }))
    {
        return Err(BuildError::InvalidInput);
    }

    let mut ordered: Vec<_> = manifest.iter().collect();
    ordered.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if ordered
        .windows(2)
        .any(|files| files[0].name == files[1].name)
    {
        return Err(BuildError::InvalidInput);
    }
    let mut matched = 0;
    for file in &ordered {
        match submission.and_then(|submission| submission.artifacts.get(file.name.as_str())) {
            Some(artifact) if artifact.size == file.size && artifact.sha256 == file.sha256 => {
                matched += 1;
            }
            None if file.name == "logfile" || (outcome != "badhost" && file.name == "meta") => {}
            _ => return Err(BuildError::InvalidInput),
        }
    }
    if matched != submission.map_or(0, |submission| submission.artifacts.len()) {
        return Err(BuildError::InvalidInput);
    }
    Ok(ordered)
}
