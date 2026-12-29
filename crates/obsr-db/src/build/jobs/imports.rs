//! Import discovery does not take row locks. A directed writer claims one exact attempt.

use obsr_model::events::SccSlotOutcome;
use obsr_model::scc::{Generation, ViewRevision};
use obsr_model::types::{JobId, Md5, SrcMd5};
use sqlx::{Acquire, PgConnection, PgTransaction, types::Json};

use super::{BuildImport, JobAttempt, JobLease, PgBuildJobs, ResultFile, from_db_attempt};
use crate::build::{
    BuildError, Target,
    binaries::BinaryFile,
    history, lock_repository_writer,
    scc::{
        SccError,
        ledger::{self, CompletionStatus, Guard},
        promotion, require_read_committed, views,
    },
};

// Both claim paths must decode the same committed result and signing snapshot.
macro_rules! import_rows {
    ($filter:literal) => {
        concat!(
            "SELECT j.id, j.attempt, j.repository_id, j.arch, j.package_name, j.job_name,
                    j.srcmd5, j.verifymd5, j.meta, j.meta_md5,
                    j.committed_lease_id, j.result, j.manifest, j.scc_generation, t.attempt AS sign_attempt,
                    t.key_fingerprint, t.signed_outputs::text AS signed_outputs
             FROM repositories r JOIN build_jobs j ON j.repository_id = r.id
             LEFT JOIN sign_tasks t ON t.job_id = j.id AND t.job_attempt = j.attempt
                 AND t.state = 'succeeded'
             WHERE j.kind = 'package' AND j.state = 'finished' ",
            $filter
        )
    };
}

/// Routing key only: discovery does not authorize importing an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportKey {
    /// Exact job and attempt to claim.
    pub job: JobAttempt,
    /// Writer lock to acquire before taking the job lock.
    pub target: Target,
    /// Shard holding the committed result.
    pub shard: i64,
}

/// A finished package job claimed under its repository writer lock.
#[derive(Debug)]
pub struct ClaimedImport {
    /// Result payload and signing outputs.
    pub import: BuildImport,
    /// Lease that actually committed the result.
    pub lease: JobLease,
    /// Determines the only safe settlement path.
    pub ownership: ImportOwnership,
}

/// Ownership of a committed result, as checked in the claim transaction.
#[derive(Debug, Clone, Copy)]
pub enum ImportOwnership {
    /// No bounded slot: use the ordinary import path.
    Ordinary,
    /// The current run can consume this result privately.
    Bounded {
        /// Current run version and stable merge base.
        guard: Guard,
        /// Current private view, if any, of the owning run.
        candidate: Option<ViewRevision>,
    },
    /// This job belongs to an inactive generation or run, not the ordinary path.
    Stale {
        /// Generation that owns the slot.
        generation: Generation,
    },
}

/// Importer's decision for a bounded committed result.
#[derive(Debug, Clone, Copy)]
pub enum PrivateImport<'a> {
    /// Apply the actual committed outcome. Failed results cannot attach a candidate.
    Result {
        /// Run and stable base used to prepare the result.
        expected: Guard,
        /// Required for `Succeeded`; optional for `Unchanged` to update metadata
        /// and logs without replacing the last successful artifact receipt.
        candidate: Option<ViewRevision>,
        /// Complete final index files, after signing, excluding log and metadata.
        /// Only a successful build may supply files.
        files: &'a [BinaryFile],
    },
    /// The committed output could not be validated or imported.
    Invalid {
        /// Run and stable base used to validate the result.
        expected: Guard,
        /// Reason to record on the failed job.
        reason: &'a str,
    },
    /// Audit an inactive attempt without importing its artifacts.
    Stale,
}

impl PgBuildJobs {
    /// Lists up to `limit` finished package jobs on `shard`, ordered by job ID.
    ///
    /// Pass the last seen ID as `after` to continue a scan. This takes no job
    /// row locks; consumers must recheck eligibility with [`Self::claim_import`].
    ///
    /// # Errors
    ///
    /// Returns database or routing key decoding errors.
    pub async fn discover_imports(
        &self,
        connection: &mut PgConnection,
        shard: i64,
        after: Option<JobId>,
        limit: u32,
    ) -> Result<Vec<ImportKey>, BuildError> {
        sqlx::query_as::<_, (i64, i32, i64, String)>(
            "SELECT id, attempt, repository_id, arch FROM build_jobs
             WHERE repo_shard_id = $1 AND id > $2 AND kind = 'package' AND state = 'finished'
             ORDER BY id LIMIT $3",
        )
        .bind(shard)
        .bind(after.map_or(0, JobId::get))
        .bind(i64::from(limit))
        .fetch_all(connection)
        .await?
        .into_iter()
        .map(|(id, attempt, repository_id, arch)| {
            Ok(ImportKey {
                job: from_db_attempt(id, attempt)?,
                target: Target {
                    repository_id,
                    arch: arch.try_into()?,
                },
                shard,
            })
        })
        .collect()
    }

    /// Takes the target writer lock (or reuses it), then locks the exact finished job.
    ///
    /// Use a `READ COMMITTED` transaction and retain it for result writes and
    /// settlement. Returns `None` if the key no longer matches or a legacy claim
    /// already holds the row; never claims a different job.
    ///
    /// # Errors
    ///
    /// Returns a fencing, database, or decoding error.
    pub async fn claim_import(
        &self,
        tx: &mut PgTransaction<'_>,
        key: &ImportKey,
    ) -> Result<Option<ClaimedImport>, SccError> {
        let (id, attempt) = key.job.db()?;
        require_read_committed(tx).await?;
        lock_repository_writer(tx, &key.target).await?;
        let Some(row) = sqlx::query_as::<_, ImportRow>(import_rows!(
            "AND j.id = $1 AND j.attempt = $2 AND j.repository_id = $3 AND j.arch = $4
                 AND j.repo_shard_id = $5
             FOR KEY SHARE OF r SKIP LOCKED FOR UPDATE OF j SKIP LOCKED"
        ))
        .bind(id)
        .bind(attempt)
        .bind(key.target.repository_id)
        .bind(key.target.arch.as_str())
        .bind(key.shard)
        .fetch_optional(&mut **tx)
        .await?
        else {
            return Ok(None);
        };
        let ownership = match ledger::import_slot(tx, id).await? {
            None => match row.scc_generation {
                Some(generation) => ImportOwnership::Stale {
                    generation: Generation(generation),
                },
                None => ImportOwnership::Ordinary,
            },
            Some(slot) => {
                if !slot.matches(&key.target) {
                    return Err(SccError::InvalidInput);
                }
                match slot.live_run(tx, &key.target).await? {
                    Some(run) => ImportOwnership::Bounded {
                        guard: Guard {
                            run: run.version,
                            stable: views::stable_revision(tx, &key.target).await?,
                        },
                        candidate: run.candidate_view,
                    },
                    None => ImportOwnership::Stale {
                        generation: slot.generation(),
                    },
                }
            }
        };
        Ok(Some(ClaimedImport {
            lease: JobLease {
                job: key.job,
                lease_id: super::from_db_lease(row.committed_lease_id)?,
            },
            import: row.try_into()?,
            ownership,
        }))
    }

    /// Settles the bounded slot, run, job and history together without public
    /// result indexes, file provenance, or a public completion event. Only an
    /// accepted settlement appends the scheduler's private slot signal.
    ///
    /// Use the claim transaction or start a new `READ COMMITTED` transaction.
    /// The target writer lock is always taken before locking the job. The
    /// caller commits the outer transaction to retain an accepted settlement
    /// and its signal, or to retain the audit for `Stale`. A still-matching
    /// finished attempt with no active run is cancelled to remove it from the
    /// import queue.
    ///
    /// # Errors
    ///
    /// Rejects an invalid result or a changed run or stable base. Roll back the
    /// outer transaction on failure to discard any prepared candidate writes.
    pub async fn settle_private_import(
        &self,
        tx: &mut PgTransaction<'_>,
        key: &ImportKey,
        lease: JobLease,
        result: PrivateImport<'_>,
    ) -> Result<CompletionStatus, SccError> {
        let (id, attempt, lease_id) = lease.db()?;
        if key.job != lease.job {
            return Ok(CompletionStatus::Stale);
        }
        require_read_committed(tx).await?;
        lock_repository_writer(tx, &key.target).await?;
        let slot = ledger::import_slot(tx, id).await?;
        if slot.as_ref().is_some_and(|slot| !slot.matches(&key.target)) {
            return Ok(CompletionStatus::Stale);
        }
        let mut settlement = tx.begin().await?;
        let locked: Option<(String, Option<String>, Option<i64>)> = sqlx::query_as(
            "SELECT state, result, scc_generation FROM build_jobs
             WHERE id = $1 AND attempt = $2 AND committed_lease_id = $3
               AND repository_id = $4 AND arch = $5 AND repo_shard_id = $6 AND kind = 'package'
             FOR UPDATE",
        )
        .bind(id)
        .bind(attempt)
        .bind(lease_id)
        .bind(key.target.repository_id)
        .bind(key.target.arch.as_str())
        .bind(key.shard)
        .fetch_optional(&mut *settlement)
        .await?;
        let Some((state, outcome, generation)) = locked else {
            // Audit a superseded credential only on the correct route; a wrong
            // shard must not consume the audit identity of the real submission.
            let bounded_route = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT FROM build_jobs
                 WHERE id = $1 AND repo_shard_id = $2 AND repository_id = $3 AND arch = $4
                   AND scc_generation IS NOT NULL)",
            )
            .bind(id)
            .bind(key.shard)
            .bind(key.target.repository_id)
            .bind(key.target.arch.as_str())
            .fetch_one(&mut *settlement)
            .await?;
            if bounded_route {
                ledger::audit_late_completion(&mut settlement, id, attempt, lease_id).await?;
            }
            settlement.commit().await?;
            return Ok(CompletionStatus::Stale);
        };
        if slot.is_none() && generation.is_none() {
            settlement.commit().await?;
            return Ok(CompletionStatus::Untracked);
        }
        if slot.as_ref().is_some_and(|slot| slot.outcome.is_some())
            && matches!(state.as_str(), "done" | "failed")
        {
            settlement.commit().await?;
            return Ok(CompletionStatus::Duplicate);
        }
        if let Some(outcome) = outcome.filter(|_| state == "finished") {
            if let Some(slot) = slot
                && let Some(run) = slot.live_run(&mut settlement, &key.target).await?
            {
                if slot.outcome.is_some() {
                    return Err(SccError::Conflict);
                }
                let version = finish_private(
                    &mut settlement,
                    &key.target,
                    run.version,
                    (id, attempt),
                    &outcome,
                    result,
                )
                .await?;
                settlement.commit().await?;
                return Ok(CompletionStatus::Accepted(version));
            }
            update_finished(&mut settlement, id, "cancelled", None).await?;
        }
        ledger::audit_late_completion(&mut settlement, id, attempt, lease_id).await?;
        settlement.commit().await?;
        Ok(CompletionStatus::Stale)
    }
}

async fn finish_private(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    run: ledger::RunVersion,
    (id, attempt): (i64, i32),
    outcome: &str,
    result: PrivateImport<'_>,
) -> Result<ledger::RunVersion, SccError> {
    let (expected, candidate, files, reason) = match result {
        PrivateImport::Result {
            expected,
            candidate,
            files,
        } => {
            let valid = match outcome {
                "succeeded" => candidate.is_some(),
                "unchanged" => files.is_empty(),
                _ => candidate.is_none() && files.is_empty(),
            };
            if !valid {
                return Err(SccError::InvalidInput);
            }
            (expected, candidate, files, None)
        }
        PrivateImport::Invalid { expected, reason } => (expected, None, &[][..], Some(reason)),
        PrivateImport::Stale => return Err(SccError::InvalidInput),
    };
    let slot_outcome = if reason.is_none() && matches!(outcome, "succeeded" | "unchanged") {
        SccSlotOutcome::Succeeded
    } else {
        SccSlotOutcome::Failed
    };
    let version = ledger::apply_outcome(
        tx,
        target,
        run,
        (id, attempt),
        slot_outcome,
        Some((expected, candidate)),
    )
    .await?;
    if let Some(candidate) = candidate.filter(|_| outcome == "succeeded") {
        promotion::record_receipt(tx, run, (id, attempt), candidate, files).await?;
    } else if slot_outcome == SccSlotOutcome::Succeeded {
        sqlx::query("UPDATE scc_slot SET promotion_no_files = true WHERE job_id = $1")
            .bind(id)
            .execute(&mut **tx)
            .await?;
    }
    let (state, history) = if reason.is_some() {
        ("failed", history::Settlement::ImportFailed)
    } else {
        ("done", history::Settlement::Imported)
    };
    update_finished(tx, id, state, reason).await?;
    history::write_settlement(tx, id, attempt, history).await?;
    Ok(version)
}

// Only called after locking and verifying the exact finished attempt and lease.
async fn update_finished(
    connection: &mut PgConnection,
    id: i64,
    state: &str,
    reason: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE build_jobs SET state = $2, result = CASE WHEN $2 = 'done' THEN result END,
             failure_reason = $3, updated_at = clock_timestamp()
         WHERE id = $1",
    )
    .bind(id)
    .bind(state)
    .bind(reason)
    .execute(connection)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct ImportRow {
    id: i64,
    attempt: i32,
    repository_id: i64,
    arch: String,
    package_name: String,
    job_name: String,
    srcmd5: String,
    verifymd5: Option<String>,
    meta: Option<String>,
    meta_md5: Option<String>,
    committed_lease_id: i64,
    result: String,
    manifest: Json<Vec<ResultFile>>,
    scc_generation: Option<i64>,
    sign_attempt: Option<i32>,
    key_fingerprint: Option<String>,
    signed_outputs: Option<String>,
}

pub(super) async fn claim_ordinary(
    tx: &mut PgTransaction<'_>,
    shard: i64,
    limit: u32,
) -> Result<Vec<BuildImport>, BuildError> {
    sqlx::query_as::<_, ImportRow>(import_rows!(
        "AND j.repo_shard_id = $1 AND j.scc_generation IS NULL
         ORDER BY j.id LIMIT $2 FOR KEY SHARE OF r SKIP LOCKED FOR UPDATE OF j SKIP LOCKED"
    ))
    .bind(shard)
    .bind(i64::from(limit))
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(BuildImport::try_from)
    .collect()
}

impl TryFrom<ImportRow> for BuildImport {
    type Error = BuildError;

    fn try_from(row: ImportRow) -> Result<Self, Self::Error> {
        Ok(Self {
            job: from_db_attempt(row.id, row.attempt)?,
            target: Target {
                repository_id: row.repository_id,
                arch: row.arch.try_into()?,
            },
            package_name: row.package_name.try_into()?,
            job_name: row.job_name,
            srcmd5: row.srcmd5.try_into()?,
            verifymd5: row.verifymd5.map(SrcMd5::try_from).transpose()?,
            meta: row.meta,
            meta_md5: row.meta_md5.map(Md5::try_from).transpose()?,
            outcome: row.result.into(),
            manifest: row.manifest.0,
            key_fingerprint: row.key_fingerprint,
            sign_attempt: row.sign_attempt,
            signed_outputs: row
                .signed_outputs
                .ok_or("missing signed files")
                .and_then(|text| {
                    serde_json::from_str(&text).map_err(|_| "malformed signing manifest")
                }),
        })
    }
}
