//! Versioned scheduling decisions persisted with the corresponding package results.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use obsr_model::types::{Attempt, JobId, MultibuildName, PackageCode, Rev, Sha256};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::jobs::JobAttempt;
use super::prpa_state::{DecisionGeneration, PrpaStateUpdate, StoreMode, store_snapshot};
use super::{BuildError, SchedulerEpoch, Target};

const MAX_REASONS: usize = 64;
const MAX_REASON_BYTES: usize = 16 * 1024;

/// One edge or unsatisfied capability observed during dependency solving.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SchedulerReason {
    /// Another package in the solve's repository set blocked the target.
    BlockedBy {
        /// Durable repository ID of the dependency.
        repository_id: i64,
        /// Package or flavor at the other end of the edge.
        package: MultibuildName,
    },
    /// The solver could not find a provider matching a requirement.
    MissingProvider {
        /// Dependency capability.
        capability: String,
        /// Optional version or architecture constraint.
        constraint: Option<String>,
    },
}

/// The exact source revision and aggregate input identifier of a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionInput {
    /// Source revision evaluated for this package.
    pub rev: Rev,
    /// Producer-supplied fingerprint covering source, config, and dependency inputs.
    /// Neither the source revision nor a hash of the resulting status is sufficient.
    pub version: Sha256,
}

/// Evidence captured for a package while computing its result.
#[derive(Debug)]
pub struct DecisionEvidence<'a> {
    /// Exact inputs used by the solver.
    pub input: &'a DecisionInput,
    /// Ordered reasons, in descending importance when known.
    pub reasons: &'a [SchedulerReason],
    /// Optional related job and its exact attempt (zero before first dispatch).
    pub job: Option<JobAttempt>,
}

/// A persisted explanation paired with its result code from the same check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SchedulerDecision {
    /// Epoch of the leader that observed this decision.
    pub epoch: i64,
    /// Package result recorded by the same scheduling pass.
    pub code: PackageCode,
    /// PostgreSQL time at which this evidence was persisted.
    pub observed_at: OffsetDateTime,
    /// Stored prefix of reasons, bounded by number and serialized size.
    pub reasons: Vec<SchedulerReason>,
    /// Whether additional reasons were omitted.
    pub truncated: bool,
    /// Exact job reference, if there was one.
    pub job: Option<JobAttempt>,
}

/// Atomically replaces the snapshot and its explanations inside the caller's transaction.
///
/// Pass the generation from the snapshot read before scheduling (`None` only
/// when absent), and serialize the producer's inputs with its scheduling pass.
/// Supply the complete current set of explanations: omitted packages lose
/// their previous evidence even if the public result did not change.
/// Returns whether the scheduler snapshot's content changed.
///
/// # Errors
///
/// Returns [`BuildError::Conflict`] for a superseded snapshot, or
/// [`BuildError::Fenced`] if the caller lost leadership. Roll back the caller's
/// transaction if storage fails.
pub async fn store_decisions(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    base: Option<DecisionGeneration>,
    update: &PrpaStateUpdate,
    evidence: &BTreeMap<MultibuildName, DecisionEvidence<'_>>,
) -> Result<bool, BuildError> {
    if !evidence.is_empty() && update.dirty
        || evidence.iter().any(|(package, entry)| {
            !update.packstatus.packages.contains_key(package)
                || i64::try_from(entry.input.rev.get()).is_err()
                || entry.job.is_some_and(|job| {
                    job.id.get() <= 0 || i32::try_from(job.attempt.get()).is_err()
                })
        })
    {
        return Err(BuildError::InvalidInput);
    }

    epoch.fence_arch(tx, &target.arch).await?;
    if !evidence.is_empty() {
        // Match repository deletion's parent-first order before locking the
        // snapshot and replacing child rows that reference the configured arch.
        let repository = sqlx::query_scalar!(
            "SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE",
            target.repository_id,
        )
        .fetch_optional(&mut **tx)
        .await?;
        let arch = sqlx::query_scalar!(
            "SELECT arch FROM repository_architectures WHERE repository_id = $1 AND arch = $2
             FOR KEY SHARE",
            target.repository_id,
            target.arch.as_str(),
        )
        .fetch_optional(&mut **tx)
        .await?;
        if repository.is_none() || arch.is_none() {
            return Err(BuildError::Conflict);
        }
    }
    let mode = if let Some(base) = base {
        let generation = sqlx::query_scalar!(
            "SELECT decision_generation FROM prpa_state
             WHERE repository_id = $1 AND arch = $2 FOR UPDATE",
            target.repository_id,
            target.arch.as_str(),
        )
        .fetch_optional(&mut **tx)
        .await?;
        if generation != Some(base.0) {
            return Err(BuildError::Conflict);
        }
        StoreMode::Replace
    } else {
        StoreMode::InsertOnly
    };

    let changed = store_snapshot(tx, epoch, target, update, mode).await?;
    if !changed {
        if base.is_none() {
            return Err(BuildError::Conflict);
        }
        // Invoke the invalidation trigger without changing public timestamps
        // or the epoch of the unchanged snapshot.
        sqlx::query!(
            "UPDATE prpa_state SET decision_generation = decision_generation
             WHERE repository_id = $1 AND arch = $2",
            target.repository_id,
            target.arch.as_str(),
        )
        .execute(&mut **tx)
        .await?;
    }
    if evidence.is_empty() {
        return Ok(changed);
    }
    let mut buffer = Vec::new();
    let observed_at = sqlx::query_scalar!("SELECT statement_timestamp() AS \"as_of!\"")
        .fetch_one(&mut **tx)
        .await?;
    for (package, entry) in evidence {
        let truncated = encode_reasons(&mut buffer, entry.reasons)?;
        let reasons = std::str::from_utf8(&buffer).map_err(|_| BuildError::InvalidInput)?;
        sqlx::query!(
            "INSERT INTO scheduler_decisions
                (repository_id, arch, package_name, rev, input_version, epoch, code,
                 observed_at, expires_at, reasons, truncated, job_id, job_attempt)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz, $8::timestamptz + interval '24 hours',
                     $9::text::json, $10, $11, $12)",
            target.repository_id,
            target.arch.as_str(),
            package.as_str(),
            i64::try_from(entry.input.rev.get()).map_err(|_| BuildError::InvalidInput)?,
            entry.input.version.as_str(),
            epoch.epoch,
            update.packstatus.packages[package].code.as_str(),
            observed_at,
            reasons,
            truncated,
            entry.job.map(|job| job.id.get()),
            entry
                .job
                .map(|job| i32::try_from(job.attempt.get()))
                .transpose()
                .map_err(|_| BuildError::InvalidInput)?,
        )
        .execute(&mut **tx)
        .await?;
    }
    Ok(changed)
}

/// Reads unexpired evidence only for the exact package, source revision and input version.
///
/// `None` means no matching evidence; do not combine it with a different
/// snapshot or infer a successful scheduling outcome from absence.
///
/// # Errors
///
/// Returns an error if PostgreSQL cannot read or decode the row.
pub async fn read_decision(
    conn: &mut PgConnection,
    target: &Target,
    package: &MultibuildName,
    input: &DecisionInput,
) -> Result<Option<SchedulerDecision>, BuildError> {
    let rev = i64::try_from(input.rev.get()).map_err(|_| BuildError::InvalidInput)?;
    let row = sqlx::query!(
        r#"SELECT epoch, code, observed_at, reasons AS "reasons: Json<Vec<SchedulerReason>>",
                  truncated, job_id, job_attempt
           FROM scheduler_decisions
           WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND rev = $4
             AND input_version = $5 AND expires_at > statement_timestamp()"#,
        target.repository_id,
        target.arch.as_str(),
        package.as_str(),
        rev,
        input.version.as_str(),
    )
    .fetch_optional(conn)
    .await?;
    row.map(|row| {
        let job = row
            .job_id
            .zip(row.job_attempt)
            .map(|(id, attempt)| {
                Ok::<_, BuildError>(JobAttempt {
                    id: JobId::new(id),
                    attempt: Attempt::new(
                        u32::try_from(attempt).map_err(|_| BuildError::InvalidInput)?,
                    ),
                })
            })
            .transpose()?;
        Ok(SchedulerDecision {
            epoch: row.epoch,
            code: row.code.into(),
            observed_at: row.observed_at,
            reasons: row.reasons.0,
            truncated: row.truncated,
            job,
        })
    })
    .transpose()
}

/// Deletes one batch of expired projections without waiting for other cleanup workers.
///
/// Call from maintenance, not from a diagnostic read. The caller controls when
/// to commit so this can share a transaction with existing maintenance.
///
/// # Errors
///
/// Returns a database error if the batch cannot be deleted.
pub async fn prune_decisions(
    tx: &mut PgTransaction<'_>,
    batch: NonZeroU32,
) -> Result<u64, BuildError> {
    let result = sqlx::query!(
        "WITH expired AS (
             SELECT repository_id, arch, package_name FROM scheduler_decisions
             WHERE expires_at <= statement_timestamp()
             ORDER BY expires_at, repository_id, arch, package_name
             LIMIT $1 FOR UPDATE SKIP LOCKED
         )
         DELETE FROM scheduler_decisions d USING expired e
         WHERE (d.repository_id, d.arch, d.package_name) = (e.repository_id, e.arch, e.package_name)",
        i64::from(batch.get()),
    )
    .execute(&mut **tx)
    .await?;
    Ok(result.rows_affected())
}

fn encode_reasons(buffer: &mut Vec<u8>, reasons: &[SchedulerReason]) -> Result<bool, BuildError> {
    buffer.clear();
    buffer.push(b'[');
    let mut count = 0;
    for reason in reasons.iter().take(MAX_REASONS) {
        if let SchedulerReason::MissingProvider {
            capability,
            constraint,
        } = reason
            && capability
                .len()
                .saturating_add(constraint.as_deref().map_or(0, str::len))
                >= MAX_REASON_BYTES
        {
            break;
        }
        let before = buffer.len();
        if count != 0 {
            buffer.push(b',');
        }
        serde_json::to_writer(&mut *buffer, reason)?;
        if buffer.len() >= MAX_REASON_BYTES {
            buffer.truncate(before);
            break;
        }
        count += 1;
    }
    buffer.push(b']');
    Ok(count < reasons.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_limit_keeps_a_valid_prefix_for_counts_and_escaped_bytes() {
        let reason = SchedulerReason::MissingProvider {
            capability: "libhello.so".to_owned(),
            constraint: Some(">= 2".to_owned()),
        };
        let mut buffer = Vec::new();
        assert!(encode_reasons(&mut buffer, &vec![reason.clone(); 65]).expect("encode reasons"));
        assert_eq!(
            serde_json::from_slice::<Vec<SchedulerReason>>(&buffer).expect("decode bounded prefix"),
            vec![reason.clone(); 64],
        );
        let escaped = SchedulerReason::MissingProvider {
            capability: "\n".repeat(MAX_REASON_BYTES / 2),
            constraint: None,
        };
        assert!(
            encode_reasons(&mut buffer, &[reason.clone(), escaped]).expect("encode escaped text")
        );
        assert_eq!(
            serde_json::from_slice::<Vec<SchedulerReason>>(&buffer).expect("decode bounded prefix"),
            vec![reason],
        );
    }
}
