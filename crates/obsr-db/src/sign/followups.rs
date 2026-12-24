//! The immutable inputs and winning claim for a single pesign follow-up.

use std::collections::{HashMap, HashSet};

use obsr_model::types::{Attempt, JobId, Sha256};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgTransaction;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection};

use super::pesign_binding::{load_binding, lock_current_key};
use super::{PesignBinding, PesignBindingError, SignTask};
use crate::build::jobs::ResultFile;
use crate::error::constraint;
use crate::lease::Claim;
use crate::wakeup::{self, Topic};

/// The only recipe accepted for the second build phase.
pub const PESIGN_REPACKAGE_RECIPE: &str = "pesign-repackage.spec";
const REQUEST_SUFFIX: &str = ".cpio.rsasign";

/// A verified file on the repository shard's private volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowupFile {
    /// Worker staging name, including any subdirectory; consumers use its basename.
    pub name: String,
    /// Relative, immutable volume reference to these exact bytes.
    pub volume_ref: String,
    /// Size of the file in bytes.
    pub size: u64,
    /// SHA-256 of the complete file.
    pub sha256: Sha256,
}

/// Versioned inputs to the pesign repackage recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowupManifest {
    /// Only version 1 is supported.
    pub version: u8,
    /// All original files from the committed result.
    pub originals: Vec<FollowupFile>,
    /// One detached signature archive per `.cpio.rsasign` original.
    pub signatures: Vec<FollowupFile>,
}

/// Whether the follow-up can still accept new readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowupState {
    /// The next attempt, an attempt retry, or import is still pending.
    Active,
    /// No further attempts or new readers are permitted.
    Terminal,
}

/// Durable handoff from the first signing attempt to the repackage build.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildFollowup {
    /// Build job reused across both phases.
    pub job_id: JobId,
    /// Attempt that produced the original files.
    pub source_attempt: Attempt,
    /// Signing task that settled the first phase.
    pub source_task_id: i64,
    /// Winning attempt of that signing task.
    pub source_claim_attempt: i32,
    /// One repackage step, independent of build or claim attempts.
    pub step: i32,
    /// Recipe name supplied by the backend to the worker.
    pub recipe: String,
    /// The key and actual certificate used during the first build.
    pub binding: PesignBinding,
    /// Original and signed file references.
    pub manifest: FollowupManifest,
    /// Lifecycle state for dispatch and garbage collection.
    pub state: FollowupState,
}

/// Errors from the pesign handoff and its read leases.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FollowupError {
    /// The operation does not own a live worker lease or signing claim.
    #[error("pesign follow-up lease lost")]
    Fenced,
    /// An immutable handoff already exists with different inputs or origin.
    #[error("conflicting pesign follow-up")]
    Conflict,
    /// A different job is runnable for the same target.
    #[error("a different job is already runnable for the pesign target")]
    RunnableConflict,
    /// The next attempt cannot be allocated without exceeding the database limit.
    #[error("pesign follow-up exceeds the build attempt limit")]
    AttemptLimit,
    /// The input does not describe a valid pesign handoff.
    #[error("invalid pesign follow-up: {0}")]
    InvalidInput(&'static str),
    /// The original project key or certificate does not match.
    #[error(transparent)]
    Binding(#[from] PesignBindingError),
    /// A database operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl FollowupManifest {
    fn validate(&self, result: &[ResultFile]) -> Result<(), FollowupError> {
        use FollowupError::InvalidInput;

        if self.version != 1 {
            return Err(InvalidInput("unsupported manifest version"));
        }
        let mut result: HashMap<_, _> = result
            .iter()
            .map(|file| (file.name.as_str(), file))
            .collect();
        let mut names = HashSet::new();
        let mut refs = HashSet::new();
        let mut requests = HashSet::new();
        let mut has_recipe = false;
        let mut has_rpm = false;
        for file in &self.originals {
            let name = check_file(file, &mut names, &mut refs)?;
            let original = result
                .remove(file.name.as_str())
                .ok_or(InvalidInput("original is absent from the committed result"))?;
            if file.size != original.size || file.sha256 != original.sha256 {
                return Err(InvalidInput("original differs from the committed result"));
            }
            has_recipe |= name == PESIGN_REPACKAGE_RECIPE;
            has_rpm |= name.ends_with(".rpm");
            if let Some(stem) = name.strip_suffix(REQUEST_SUFFIX) {
                if stem.is_empty() || file.size == 0 {
                    return Err(InvalidInput("empty pesign request"));
                }
                requests.insert(name);
            } else if name.ends_with(".rsasign")
                || name.ends_with(".rsasign.sig")
                || name.ends_with(".deb")
                || name.ends_with(".udeb")
                || name.ends_with(".ddeb")
                || super::SignedFormat::for_name(name).is_some()
            {
                return Err(InvalidInput("unexpected signing artifact"));
            }
        }
        if !result.is_empty() || !has_recipe || !has_rpm || requests.is_empty() {
            return Err(InvalidInput(
                "missing original results, recipe, RPM or request",
            ));
        }
        for file in &self.signatures {
            let name = check_file(file, &mut names, &mut refs)?;
            if file.size == 0
                || !name
                    .strip_suffix(".sig")
                    .is_some_and(|request| requests.remove(request))
            {
                return Err(InvalidInput(
                    "signature does not pair with a pesign request",
                ));
            }
        }
        if !requests.is_empty() {
            return Err(InvalidInput("missing signature archive"));
        }
        Ok(())
    }
}

fn check_file<'a>(
    file: &'a FollowupFile,
    names: &mut HashSet<&'a str>,
    refs: &mut HashSet<&'a str>,
) -> Result<&'a str, FollowupError> {
    fn valid_path(path: &str) -> bool {
        !path.contains('\\')
            && !path.chars().any(char::is_control)
            && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
    }
    let name = file.name.rsplit('/').next().unwrap_or_default();
    if !valid_path(&file.name)
        || !valid_path(&file.volume_ref)
        || !names.insert(name)
        || !refs.insert(&file.volume_ref)
    {
        return Err(FollowupError::InvalidInput("invalid or duplicate path"));
    }
    Ok(name)
}

#[derive(FromRow)]
struct Stored {
    source_attempt: i32,
    source_task_id: i64,
    source_claim_attempt: i32,
    step: i32,
    recipe: String,
    manifest: Json<FollowupManifest>,
    state: String,
    key_id: i64,
    fingerprint: String,
    cert_der_sha256: Vec<u8>,
}

pub(super) async fn load_followup(
    conn: &mut PgConnection,
    job_id: i64,
) -> Result<Option<BuildFollowup>, FollowupError> {
    sqlx::query_as::<_, Stored>(
        "SELECT f.source_attempt, f.source_task_id, f.source_claim_attempt, f.step,
                f.recipe, f.manifest, f.state, b.key_id, b.fingerprint, b.cert_der_sha256
         FROM build_followups f JOIN build_pesign_bindings b
           ON (b.job_id, b.attempt) = (f.job_id, f.source_attempt)
         WHERE f.job_id = $1",
    )
    .bind(job_id)
    .fetch_optional(conn)
    .await?
    .map(|row| {
        Ok(BuildFollowup {
            job_id: JobId::new(job_id),
            source_attempt: Attempt::new(
                u32::try_from(row.source_attempt)
                    .map_err(|_| FollowupError::InvalidInput("invalid stored source attempt"))?,
            ),
            source_task_id: row.source_task_id,
            source_claim_attempt: row.source_claim_attempt,
            step: row.step,
            recipe: row.recipe,
            state: match row.state.as_str() {
                "active" => FollowupState::Active,
                "terminal" => FollowupState::Terminal,
                _ => {
                    return Err(FollowupError::InvalidInput(
                        "invalid stored follow-up state",
                    ));
                }
            },
            binding: PesignBinding {
                key_id: row.key_id,
                fingerprint: row.fingerprint,
                cert_der_sha256: row.cert_der_sha256.try_into().map_err(|_| {
                    FollowupError::InvalidInput("invalid stored certificate digest")
                })?,
            },
            manifest: row.manifest.0,
        })
    })
    .transpose()
}

#[derive(FromRow)]
struct SourceJob {
    project_id: i64,
    arch: String,
    repo_shard_id: i64,
}

pub(super) async fn complete(
    tx: &mut PgTransaction<'_>,
    claim: &Claim<SignTask>,
    binding: &PesignBinding,
    manifest: &FollowupManifest,
) -> Result<BuildFollowup, FollowupError> {
    let job_id = claim.item.job_id.get();
    let attempt = i32::try_from(claim.item.job_attempt.get()).map_err(|_| FollowupError::Fenced)?;
    let claim_attempt = claim.attempt.number();
    let job = sqlx::query_as::<_, SourceJob>(
        "SELECT r.project_id, j.arch, j.repo_shard_id
         FROM build_jobs j JOIN repositories r ON r.id = j.repository_id
         WHERE j.id = $1 FOR UPDATE OF j",
    )
    .bind(job_id)
    .fetch_optional(&mut **tx)
    .await?
    .filter(|job| job.repo_shard_id == claim.item.repo_shard_id)
    .ok_or(FollowupError::Fenced)?;
    if let Some(record) = load_followup(tx, job_id).await? {
        return if record.source_task_id == claim.id
            && record.source_claim_attempt == claim_attempt
            && record.source_attempt == claim.item.job_attempt
            && record.binding == *binding
            && record.manifest == *manifest
        {
            Ok(record)
        } else {
            Err(FollowupError::Conflict)
        };
    }

    let (Json(original), max_attempts) = sqlx::query_as::<_, (Json<Vec<ResultFile>>, i32)>(
        "SELECT j.manifest, j.max_attempts FROM sign_tasks t JOIN build_jobs j ON j.id = t.job_id
         WHERE t.id = $1 AND t.attempt = $2 AND t.job_id = $3 AND t.job_attempt = $4
           AND t.state = 'running' AND j.state = 'signing' AND j.attempt = $4
           AND t.repo_shard_id = j.repo_shard_id
           AND j.result = 'succeeded' AND j.cancel_requested_at IS NULL
         FOR UPDATE OF t",
    )
    .bind(claim.id)
    .bind(claim_attempt)
    .bind(job_id)
    .bind(attempt)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(FollowupError::Fenced)?;
    let next_max = max_attempts
        .checked_add(1)
        .ok_or(FollowupError::AttemptLimit)?;
    if load_binding(tx, job_id, attempt).await?.as_ref() != Some(binding) {
        return Err(FollowupError::InvalidInput(
            "missing or mismatched source certificate binding",
        ));
    }
    lock_current_key(tx, job.project_id, binding).await?;
    manifest.validate(&original)?;

    let settled = sqlx::query(
        "UPDATE sign_tasks SET state = 'succeeded', key_fingerprint = $2, signed_outputs = NULL,
             last_error = NULL, lease_owner = NULL, lease_expires_at = NULL,
             updated_at = clock_timestamp(), finished_at = clock_timestamp()
         WHERE id = $1 AND lease_expires_at > clock_timestamp()",
    )
    .bind(claim.id)
    .bind(&binding.fingerprint)
    .execute(&mut **tx)
    .await?;
    if settled.rows_affected() != 1 {
        return Err(FollowupError::Fenced);
    }

    sqlx::query(
        "INSERT INTO build_followups (job_id, source_attempt, source_task_id, source_claim_attempt, manifest)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(job_id)
    .bind(attempt)
    .bind(claim.id)
    .bind(claim_attempt)
    .bind(Json(manifest))
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE build_jobs SET state = 'scheduled', max_attempts = $2,
             result = NULL, manifest = NULL, manifest_digest = NULL, committed_lease_id = NULL,
             worker_id = NULL, host_arch = NULL, failure_reason = NULL, resource_grant = NULL,
             dispatched_at = NULL, started_at = NULL, committed_at = NULL, finished_at = NULL,
             ready_at = clock_timestamp(), updated_at = clock_timestamp()
         WHERE id = $1",
    )
    .bind(job_id)
    .bind(next_max)
    .execute(&mut **tx)
    .await
    .map_err(|error| match constraint(&error) {
        Some("build_jobs_runnable_key") => FollowupError::RunnableConflict,
        _ => FollowupError::Database(error),
    })?;
    wakeup::notify(tx, Topic::Dispatch, &format!("job:{}", job.arch)).await?;
    Ok(BuildFollowup {
        job_id: claim.item.job_id,
        source_attempt: claim.item.job_attempt,
        source_task_id: claim.id,
        source_claim_attempt: claim_attempt,
        step: 1,
        recipe: PESIGN_REPACKAGE_RECIPE.into(),
        binding: binding.clone(),
        manifest: manifest.clone(),
        state: FollowupState::Active,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> FollowupFile {
        FollowupFile {
            name: name.into(),
            volume_ref: format!("attempt/{name}"),
            size: 1,
            sha256: "a".repeat(64).parse().expect("valid SHA-256"),
        }
    }

    #[test]
    fn manifest_requires_exact_committed_files_and_paired_signature_archives() {
        let valid = FollowupManifest {
            version: 1,
            originals: [
                "rpm/example.rpm",
                "other/pesign-repackage.spec",
                "other/a.cpio.rsasign",
            ]
            .map(file)
            .into(),
            signatures: vec![file("signed/a.cpio.rsasign.sig")],
        };
        let committed: Vec<_> = valid
            .originals
            .iter()
            .map(|file| ResultFile {
                name: file.name.clone(),
                size: file.size,
                sha256: file.sha256.clone(),
                md5: "b".repeat(32).parse().expect("valid MD5"),
            })
            .collect();
        valid.validate(&committed).expect("valid paired archives");

        let mut wrong_version = valid.clone();
        wrong_version.version = 2;
        let mut modified = valid.clone();
        modified.originals[0].size += 1;
        let mut missing = valid.clone();
        missing.originals.remove(1);
        let mut duplicate = valid.clone();
        duplicate.originals.push(file("elsewhere/example.rpm"));
        let mut unpaired = valid.clone();
        unpaired.signatures.clear();
        let mut unrelated = valid.clone();
        unrelated.signatures[0] = file("signed/b.cpio.rsasign.sig");
        let mut escaping = valid.clone();
        escaping.signatures[0].volume_ref = "../source".into();

        for invalid in [
            wrong_version,
            modified,
            missing,
            duplicate,
            unpaired,
            unrelated,
            escaping,
        ] {
            assert!(
                matches!(
                    invalid.validate(&committed),
                    Err(FollowupError::InvalidInput(_))
                ),
                "{invalid:?}"
            );
        }
    }
}
