use obsr_model::scc::{Generation, RunState, ViewRevision};
use sqlx::{Acquire, PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{
    RunVersion, active_project, attach_candidate, bump, check_policy, check_stable, read_run, views,
};
use crate::build::{
    Target,
    jobs::{JobAttempt, JobLease},
    lock_repository_writer,
    scc::SccError,
};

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
    /// A cancelled or exhausted job with no importable result.
    Failed(JobAttempt),
}

/// Result of checking the attempt and applying its logical outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionStatus {
    /// Job is outside the bounded ledger.
    Untracked,
    /// Accepted for the current generation and advanced the run revision.
    Accepted(RunVersion),
    /// This exact logical completion was already recorded.
    Duplicate,
    /// Stale completion was audited; do not install its candidate or emit success.
    Stale,
}

#[derive(sqlx::FromRow)]
struct Slot {
    repository_id: i64,
    arch: String,
    generation: i64,
    run_id: Option<i64>,
    outcome: Option<String>,
}

/// Fences import by committed job attempt, lease, target and generation, not scheduler epoch.
///
/// Run this before locking the job for the ordinary import and in the same outer
/// transaction. Commit `Stale` to retain the audit without importing the result;
/// a `Conflict` leaves the attempt recoverable for a recomputed merge.
///
/// # Errors
///
/// Returns a merge conflict, an invalid candidate or a database error.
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
    let mut tx = tx.begin().await?;
    lock_repository_writer(&mut tx, target).await?;
    let slot = sqlx::query_as::<_, Slot>(
        "SELECT s.repository_id, s.arch, s.generation, s.outcome, m.run_id
         FROM scc_slot s LEFT JOIN scc_member m USING (repository_id, arch, generation, member)
         WHERE s.job_id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(slot) = slot else {
        tx.commit().await?;
        return Ok(CompletionStatus::Untracked);
    };
    let outcome = record(&mut tx, target, slot, completion, id, attempt, lease).await?;
    if outcome == CompletionStatus::Stale {
        sqlx::query(
            "INSERT INTO scc_late_completion (job_id, attempt, lease_id) VALUES ($1,$2,$3)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(attempt)
        .bind(lease)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(outcome)
}

async fn record(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    slot: Slot,
    completion: Completion,
    job: i64,
    attempt: i32,
    lease: i64,
) -> Result<CompletionStatus, SccError> {
    if slot.repository_id != target.repository_id || slot.arch != target.arch.as_str() {
        return Ok(CompletionStatus::Stale);
    }
    let Some(result) = valid_result(tx, job, attempt, lease).await? else {
        return Ok(CompletionStatus::Stale);
    };
    let outcome = if matches!(result.as_str(), "succeeded" | "unchanged") {
        "succeeded"
    } else {
        "failed"
    };
    if let Some(stored) = slot.outcome {
        return Ok(if stored == outcome {
            CompletionStatus::Duplicate
        } else {
            CompletionStatus::Stale
        });
    }
    let Some(owner) = slot.run_id else {
        return Ok(CompletionStatus::Stale);
    };
    let Some(run) = read_run(tx, target, owner).await?.filter(|run| {
        run.state == RunState::Running && run.version.generation == Generation(slot.generation)
    }) else {
        return Ok(CompletionStatus::Stale);
    };
    match active_project(tx, target).await {
        Err(SccError::Stale) => return Ok(CompletionStatus::Stale),
        result => result?,
    };
    match check_policy(tx, target, &run).await {
        Err(SccError::Stale) => return Ok(CompletionStatus::Stale),
        result => result?,
    }
    if let Completion::Imported {
        expected,
        candidate,
        ..
    } = completion
    {
        if expected.run != run.version {
            return Err(SccError::Conflict);
        }
        check_stable(tx, target, expected.stable).await?;
        if (result == "succeeded" && candidate.is_none())
            || (outcome == "failed" && candidate.is_some())
        {
            return Err(SccError::InvalidInput);
        }
        if let Some(candidate) = candidate {
            views::ensure_candidate(tx, target, expected.stable, candidate).await?;
            attach_candidate(tx, target, run.version, candidate, &[]).await?;
            sqlx::query("UPDATE scc_run SET candidate_view = $2, base_view = $3 WHERE id = $1")
                .bind(owner)
                .bind(candidate.0)
                .bind(expected.stable.map(|view| view.0))
                .execute(&mut **tx)
                .await?;
        }
    }
    sqlx::query("UPDATE scc_slot SET outcome = $2, input_view = NULL WHERE job_id = $1")
        .bind(job)
        .bind(outcome)
        .execute(&mut **tx)
        .await?;
    Ok(CompletionStatus::Accepted(bump(tx, run.version).await?))
}

async fn valid_result(
    connection: &mut PgConnection,
    job: i64,
    attempt: i32,
    lease: i64,
) -> Result<Option<String>, SccError> {
    Ok(sqlx::query_scalar(
        "SELECT coalesce(result, 'failed')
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
