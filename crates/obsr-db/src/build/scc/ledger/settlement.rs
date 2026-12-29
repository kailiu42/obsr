use obsr_model::events::{EventPayload, SccSlotOutcome, SccSlotSettledV1};
use obsr_model::scc::{Generation, RunState, ViewRevision};
use obsr_model::types::JobId;
use sqlx::{Acquire, PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{
    Guard, Run, RunVersion, attach_candidate, bump, check_policy, check_stable, read_run, views,
};
use crate::build::{
    Target,
    jobs::{JobAttempt, JobLease, from_db_attempt},
    lock_repository_writer,
    scc::{SccError, require_read_committed},
};
use crate::events::{self, NewEvent};

/// Attempt credential and any private candidate prepared by the importer.
#[derive(Debug, Clone, Copy)]
pub enum Completion {
    /// A result submitted under a lease and durably committed by `build_jobs`.
    Imported {
        /// Exact attempt and committing lease, independent of scheduler epoch.
        lease: JobLease,
        /// Inputs at the time this candidate was constructed. A topology or competing
        /// import can invalidate the merge, even though the worker result stays valid.
        expected: super::Guard,
        /// Optional new private view; unchanged or failed results can keep the old one.
        candidate: Option<ViewRevision>,
    },
    /// A current attempt already recorded as cancelled or failed, with no importable result.
    Failed(JobAttempt),
}

/// Result of checking the attempt and applying its logical outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionStatus {
    /// The job is known to be outside the bounded ledger.
    Untracked,
    /// Accepted for the current generation and advanced the run revision.
    Accepted(RunVersion),
    /// This exact logical completion was already recorded.
    Duplicate,
    /// Do not install a candidate or emit success for this stale completion.
    Stale,
}

#[derive(sqlx::FromRow)]
pub(in crate::build) struct Slot {
    repository_id: i64,
    arch: String,
    generation: i64,
    run_id: Option<i64>,
    pub(in crate::build) outcome: Option<String>,
}

impl Slot {
    pub(in crate::build) fn generation(&self) -> Generation {
        Generation(self.generation)
    }

    pub(in crate::build) fn matches(&self, target: &Target) -> bool {
        self.repository_id == target.repository_id && self.arch == target.arch.as_str()
    }

    /// The caller holds the target writer lock.
    pub(in crate::build) async fn live_run(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
    ) -> Result<Option<Run>, SccError> {
        let Some(owner) = self.run_id else {
            return Ok(None);
        };
        let Some(run) = read_run(tx, target, owner).await?.filter(|run| {
            run.state == RunState::Running && run.version.generation == self.generation()
        }) else {
            return Ok(None);
        };
        match check_policy(tx, target, &run).await {
            Ok(()) => Ok(Some(run)),
            Err(SccError::Stale) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Classifies a durable package job on its source target without taking the writer lock.
///
/// Returns `Some(false)` for an ordinary public job, `Some(true)` for a bounded
/// private job, and `None` for a missing job, a different target, or a
/// non-package job. This classification does not authorize artifact access.
///
/// # Errors
///
/// Returns a database error if the lookup fails.
pub async fn package_job_visibility(
    connection: &mut PgConnection,
    target: &Target,
    job: JobId,
) -> Result<Option<bool>, SccError> {
    Ok(sqlx::query_scalar(
        "SELECT scc_generation IS NOT NULL FROM build_jobs
         WHERE id = $1 AND repository_id = $2 AND arch = $3 AND kind = 'package'",
    )
    .bind(job.get())
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(connection)
    .await?)
}

/// Fences import by committed job attempt, lease, target and generation, not scheduler epoch.
///
/// An accepted completion advances the ledger and appends a scheduler outbox
/// signal. A failed completion requires the exact current attempt to already
/// be `cancelled` or `failed`; expiry or a cancellation request is not enough.
/// Use [`crate::build::jobs::PgBuildJobs::settle_private_import`] to also finalize a
/// committed job and its history. The caller commits the outer transaction to
/// retain the settlement and signal, or to retain the audit for `Stale`.
///
/// # Errors
///
/// Requires READ COMMITTED. Returns a merge conflict, an invalid candidate or a
/// database error.
pub async fn settle(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    completion: Completion,
) -> Result<CompletionStatus, SccError> {
    let (job, lease) = match completion {
        Completion::Imported { lease, .. } => (
            lease.job,
            i64::try_from(lease.lease_id.get())
                .ok()
                .filter(|id| *id > 0)
                .ok_or(SccError::InvalidInput)?,
        ),
        Completion::Failed(job) => (job, 0),
    };
    let id = job.id.get();
    let attempt = i32::try_from(job.attempt.get()).map_err(|_| SccError::InvalidInput)?;
    require_read_committed(tx).await?;
    let mut tx = tx.begin().await?;
    lock_repository_writer(&mut tx, target).await?;
    let Some(slot) = import_slot(&mut tx, id).await? else {
        let status = match package_job_visibility(&mut tx, target, job.id).await? {
            Some(false) => CompletionStatus::Untracked,
            Some(true) => {
                audit_late_completion(&mut tx, id, attempt, lease).await?;
                CompletionStatus::Stale
            }
            None => CompletionStatus::Stale,
        };
        tx.commit().await?;
        return Ok(status);
    };
    let outcome = record(&mut tx, target, slot, completion, (id, attempt), lease).await?;
    if outcome == CompletionStatus::Stale {
        audit_late_completion(&mut tx, id, attempt, lease).await?;
    }
    tx.commit().await?;
    Ok(outcome)
}

pub(in crate::build) async fn import_slot(
    connection: &mut PgConnection,
    job: i64,
) -> Result<Option<Slot>, SccError> {
    Ok(sqlx::query_as(
        "SELECT s.repository_id, s.arch, s.generation, s.outcome, m.run_id
         FROM scc_slot s LEFT JOIN scc_member m USING (repository_id, arch, generation, member)
         WHERE s.job_id = $1",
    )
    .bind(job)
    .fetch_optional(connection)
    .await?)
}

pub(in crate::build) async fn audit_late_completion(
    connection: &mut PgConnection,
    job: i64,
    attempt: i32,
    lease: i64,
) -> Result<(), SccError> {
    sqlx::query(
        "INSERT INTO scc_late_completion (job_id, attempt, lease_id) VALUES ($1,$2,$3)
         ON CONFLICT DO NOTHING",
    )
    .bind(job)
    .bind(attempt)
    .bind(lease)
    .execute(connection)
    .await?;
    Ok(())
}

async fn record(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    slot: Slot,
    completion: Completion,
    (job, attempt): (i64, i32),
    lease: i64,
) -> Result<CompletionStatus, SccError> {
    if !slot.matches(target) {
        return Ok(CompletionStatus::Stale);
    }
    let Some(result) = valid_result(tx, job, attempt, lease).await? else {
        return Ok(CompletionStatus::Stale);
    };
    let outcome = if matches!(result.as_str(), "succeeded" | "unchanged") {
        SccSlotOutcome::Succeeded
    } else {
        SccSlotOutcome::Failed
    };
    if let Some(stored) = slot.outcome {
        return Ok(if stored == outcome.as_str() {
            CompletionStatus::Duplicate
        } else {
            CompletionStatus::Stale
        });
    }
    let Some(run) = slot.live_run(tx, target).await? else {
        return Ok(CompletionStatus::Stale);
    };
    let merge = if let Completion::Imported {
        expected,
        candidate,
        ..
    } = completion
    {
        if (result == "succeeded" && candidate.is_none())
            || (outcome == SccSlotOutcome::Failed && candidate.is_some())
        {
            return Err(SccError::InvalidInput);
        }
        Some((expected, candidate))
    } else {
        None
    };
    let version = apply_outcome(tx, target, run.version, (job, attempt), outcome, merge).await?;
    if result == "unchanged" {
        // A replacement needs a receipt even if its file set is empty.
        sqlx::query("UPDATE scc_slot SET promotion_no_files = true WHERE job_id = $1")
            .bind(job)
            .execute(&mut **tx)
            .await?;
    }
    Ok(CompletionStatus::Accepted(version))
}

/// Records a slot outcome after validating the job result and active run under the writer lock.
pub(in crate::build) async fn apply_outcome(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    run: RunVersion,
    (id, attempt): (i64, i32),
    outcome: SccSlotOutcome,
    merge: Option<(Guard, Option<ViewRevision>)>,
) -> Result<RunVersion, SccError> {
    if let Some((expected, candidate)) = merge {
        if expected.run != run {
            return Err(SccError::Conflict);
        }
        check_stable(tx, target, expected.stable).await?;
        if let Some(candidate) = candidate {
            views::ensure_candidate(tx, target, expected.stable, candidate).await?;
            attach_candidate(tx, target, run, candidate, &[]).await?;
            sqlx::query("UPDATE scc_run SET candidate_view = $2, base_view = $3 WHERE id = $1")
                .bind(run.id)
                .bind(candidate.0)
                .bind(expected.stable.map(|view| view.0))
                .execute(&mut **tx)
                .await?;
        }
    }
    let settled = sqlx::query(
        "UPDATE scc_slot SET outcome = $2, input_view = NULL
         WHERE job_id = $1 AND outcome IS NULL",
    )
    .bind(id)
    .bind(outcome.as_str())
    .execute(&mut **tx)
    .await?;
    if settled.rows_affected() == 0 {
        return Err(SccError::Conflict);
    }
    let version = bump(tx, run).await?;
    let job = from_db_attempt(id, attempt)?;
    let payload = serde_json::to_value(SccSlotSettledV1::new(
        target.repository_id,
        target.arch.clone(),
        run.generation,
        job.id,
        job.attempt,
        outcome,
    ))?;
    events::append(
        tx,
        &NewEvent {
            kind: SccSlotSettledV1::TYPE,
            version: i16::try_from(SccSlotSettledV1::VERSION)
                .map_err(|_| SccError::InvalidInput)?,
            payload: &payload,
        },
    )
    .await?;
    Ok(version)
}

async fn valid_result(
    connection: &mut PgConnection,
    job: i64,
    attempt: i32,
    lease: i64,
) -> Result<Option<String>, SccError> {
    Ok(sqlx::query_scalar(
        "SELECT CASE WHEN $3 = 0 THEN 'failed' ELSE coalesce(result, 'failed') END
         FROM build_jobs WHERE id = $1 AND attempt = $2 AND
           (($3 > 0 AND committed_lease_id = $3 AND state IN ('finished', 'done'))
             OR ($3 = 0 AND state IN ('cancelled', 'failed')))
         FOR UPDATE",
    )
    .bind(job)
    .bind(attempt)
    .bind(lease)
    .fetch_optional(connection)
    .await?)
}

/// Retires old terminal runs and slot/view pins, leaving permanent event deduplication.
///
/// Only fully inactive generations without a live job are reclaimed. Callers
/// choose their retention cutoff; clearing `held` references here makes them
/// eligible for normal view GC, not immediate filesystem deletion.
///
/// # Errors
///
/// Returns a database error if retirement fails.
pub async fn retire_terminal(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    older_than: OffsetDateTime,
) -> Result<u64, SccError> {
    lock_repository_writer(tx, target).await?;
    let row: i64 = sqlx::query_scalar(
        "WITH retired AS MATERIALIZED (
             SELECT generation FROM scc_run WHERE repository_id = $1 AND arch = $2
             GROUP BY generation HAVING count(*) = count(finished_at) AND max(finished_at) < $3
             EXCEPT SELECT s.generation FROM scc_slot s JOIN build_jobs j ON j.id = s.job_id
             WHERE s.repository_id = $1 AND s.arch = $2
                 AND j.state NOT IN ('done', 'failed', 'cancelled')
         ), slots AS (
             DELETE FROM scc_slot WHERE generation IN (SELECT generation FROM retired)
         ), comparisons AS (
             DELETE FROM scc_suppression WHERE generation IN (SELECT generation FROM retired)
         ), runs AS (
             DELETE FROM scc_run WHERE generation IN (SELECT generation FROM retired) RETURNING id
         )
         SELECT count(*) FROM runs",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(older_than)
    .fetch_one(&mut **tx)
    .await?;
    u64::try_from(row).map_err(|_| SccError::InvalidInput)
}
