//! Fenced submission of a complete Yocto build result.

use obsr_model::types::BuildOutcome;
use obsr_model::yocto::{YoctoBuildOutput, YoctoUnitStatus};
use sqlx::PgTransaction;
use sqlx::types::Json;

use super::super::{
    BuildError, CommitStatus, JobLease, PgBuildJobs, ResultFile, fence_updated, job_write,
    notify_shard,
};
use crate::yocto::results::{job_units, submission::Submission};

/// Result payload whose files have been verified against staging storage.
#[derive(Debug, Clone, Copy)]
pub struct YoctoCommit<'a> {
    /// Overall build outcome.
    pub outcome: &'a BuildOutcome,
    /// Verified staging manifest, including artifacts and optional logs/metadata.
    pub manifest: &'a [ResultFile],
    /// Worker report covering every unit assigned to the job.
    pub output: &'a YoctoBuildOutput,
}

impl PgBuildJobs {
    /// Finishes a Yocto attempt and notifies its import shard, or recognizes a replay.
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
        let outcome = match commit.outcome {
            BuildOutcome::Succeeded | BuildOutcome::Failed => commit.outcome.as_str(),
            _ => return Err(BuildError::InvalidInput),
        };
        let submission = Submission::new(commit.output)?;
        let manifest = validated_manifest(commit.manifest, &submission)?;
        let row = sqlx::query!(
            r#"SELECT sign, cancel_mode, committed_lease_id, manifest_digest,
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

        if !submission.matches_members(&job_units(tx, lease.job.id).await?) {
            return Err(BuildError::InvalidInput);
        }
        if !matches!(
            (row.cancel_mode.as_deref(), outcome),
            (None, _) | (Some("kill"), "failed"),
        ) {
            return Err(BuildError::Fenced);
        }
        if row.sign {
            return Err(BuildError::InvalidTransition);
        }

        // Sample the clock after taking the row lock and validating membership.
        let updated = sqlx::query!(
            "WITH live AS MATERIALIZED (
                 SELECT id, checked_at FROM build_jobs,
                     (SELECT clock_timestamp() AS checked_at) AS clock
                 WHERE id = $1 AND attempt = $2 AND lease_id = $3
                     AND state IN ('dispatched', 'building') AND lease_expires_at > checked_at
             )
             UPDATE build_jobs j SET state = 'finished', result = $4, manifest = $5,
                 manifest_digest = $6, committed_lease_id = $3, committed_at = live.checked_at,
                 finished_at = live.checked_at, updated_at = live.checked_at, lease_id = NULL,
                 session_id = NULL, lease_expires_at = NULL, cancel_requested_at = NULL,
                 cancel_mode = NULL
             FROM live WHERE j.id = live.id",
            id,
            attempt,
            lease_id,
            outcome,
            Json(&manifest) as _,
            row.digest,
        )
        .execute(&mut **tx)
        .await
        .map_err(job_write)?;
        fence_updated(updated.rows_affected())?;
        notify_shard(tx, "import", repo_shard_id).await?;
        Ok(CommitStatus::Accepted)
    }
}

fn validated_manifest<'a>(
    manifest: &'a [ResultFile],
    submission: &Submission<'_>,
) -> Result<Vec<&'a ResultFile>, BuildError> {
    if !submission.artifacts_have_successful_owners()
        || submission.units.values().any(|unit| {
            // Failure details are the report's only free-form string; jsonb rejects NUL.
            match &unit.status {
                YoctoUnitStatus::Failed { details, .. } => {
                    details.as_deref().is_some_and(|text| text.contains('\0'))
                }
                _ => false,
            }
        })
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
        match submission.artifacts.get(file.name.as_str()) {
            Some(artifact) if artifact.size == file.size && artifact.sha256 == file.sha256 => {
                matched += 1;
            }
            None if matches!(file.name.as_str(), "logfile" | "meta") => {}
            _ => return Err(BuildError::InvalidInput),
        }
    }
    if matched != submission.artifacts.len() {
        return Err(BuildError::InvalidInput);
    }
    Ok(ordered)
}
