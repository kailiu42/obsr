use futures_util::{StreamExt as _, TryStreamExt as _};
use obsr_model::scm::CommitSha;
use obsr_model::types::{Attempt, JobId, MultibuildName, ProjectName, Sha256};
use serde::Deserialize;
use sqlx::{PgConnection, Row, postgres::PgRow};
use time::OffsetDateTime;

use super::{ViewError, check_limit, decode_optional_json, decode_text};
use crate::build::{Target, jobs::JobAttempt};

/// Exclusive position in a unit's history. Reuse only with the same target and unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryCursor {
    /// Adoption time, absent on legacy rows (which sort last).
    pub adopted_at: Option<OffsetDateTime>,
    /// Durable job and attempt, the descending tie-breakers.
    pub job: JobAttempt,
}

/// An adopted successful result for an exact unit, including its flavor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitHistoryRow {
    /// Durable job and attempt; the live job may no longer exist.
    pub job: JobAttempt,
    /// Time the result was adopted, absent on legacy rows.
    pub adopted_at: Option<OffsetDateTime>,
    /// Original pinned plan ID, even if that plan was pruned.
    pub plan_id: i64,
    /// Expected unit signature from the pinned plan.
    pub expected_signature: Sha256,
    /// Signature the worker reported, if recorded.
    pub actual_signature: Option<Sha256>,
    /// Version indexed at the exact pinned recipe path, not a runtime `PV` or `PR`.
    pub recipe_version: Option<String>,
    /// Original attempt metadata, absent on legacy rows.
    pub provenance: Option<HistoryProvenance>,
}

impl UnitHistoryRow {
    /// Continue after this row in the same history.
    #[must_use]
    pub const fn cursor(&self) -> HistoryCursor {
        HistoryCursor {
            adopted_at: self.adopted_at,
            job: self.job,
        }
    }
}

/// Metadata retained independently of live jobs and plans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryProvenance {
    /// Actual finish time recorded by the build job.
    pub finished_at: OffsetDateTime,
    /// Digest of the original pinned plan graph.
    pub plan_digest: Sha256,
    /// Original configuration revision, if known.
    pub config_rev: Option<i64>,
    /// Complete source proof, if available. Missing proof must deny disclosure.
    pub sources: Option<HistorySources>,
}

/// Source identities needed to authorize an original plan's history.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistorySources {
    /// Pinned BitBake tool source.
    pub bitbake: HistorySource,
    /// Pinned bundled oe-core source.
    pub core: HistorySource,
    /// Pinned extra layers in original context order.
    pub layers: Vec<HistorySource>,
}

/// Redacted source identity resolved at adoption.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistorySource {
    /// Project name in the pinned context.
    pub project: ProjectName,
    /// Stable owner of the pinned snapshot; do not authorize by name alone.
    pub project_id: i64,
    /// Immutable pinned snapshot ID.
    pub snapshot_id: i64,
    /// Git commit of the pinned snapshot.
    pub commit: CommitSha,
}

/// Original status written by import, not the current publication state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitAttemptStatus {
    /// The import recorded a successful result.
    Succeeded,
    /// The import recorded a finished result.
    Finished,
}

/// Retained history for one exact unit and job attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitAttemptHistory {
    /// Original pinned plan ID, even if that plan was pruned.
    pub plan_id: i64,
    /// Original status, unchanged by later promotion or imports.
    pub status: UnitAttemptStatus,
    /// Original attempt metadata, absent on legacy rows.
    pub provenance: Option<HistoryProvenance>,
}

/// Reads the original history for an exact unit (including flavor) and attempt.
///
/// Only `succeeded` and `finished` rows in the requested live composition
/// match. The lookup does not consult current results or require the original
/// job or plan to still exist.
///
/// This view does not prove publication. Before disclosing published output,
/// callers must independently verify publication for the same attempt and
/// authorize the composition and all historical sources. Missing provenance
/// or missing source proof does not authorize disclosure.
///
/// # Errors
///
/// Returns an error if the query fails or the stored provenance is malformed.
pub async fn unit_attempt_history(
    conn: &mut PgConnection,
    project_id: i64,
    target: &Target,
    name: &MultibuildName,
    job: JobAttempt,
) -> Result<Option<UnitAttemptHistory>, ViewError> {
    let row = sqlx::query(include_str!("attempt_history.sql"))
        .bind(project_id)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(name.as_str())
        .bind(job.id.get())
        .bind(i64::from(job.attempt.get()))
        .fetch_optional(conn)
        .await?;
    row.map(|row| {
        Ok(UnitAttemptHistory {
            plan_id: row.try_get("plan_id")?,
            status: if row.try_get("succeeded")? {
                UnitAttemptStatus::Succeeded
            } else {
                UnitAttemptStatus::Finished
            },
            provenance: read_provenance(&row, row.try_get("adopted_at")?)?,
        })
    })
    .transpose()
}

/// Lists adopted successes for the exact unit at a composition target.
///
/// Results sort by adoption time descending, then job ID and attempt
/// descending, with legacy rows after all timed rows. The caller must
/// authorize the composition and all historical sources before disclosure.
/// Neither absent provenance nor absent source proof authorizes a row.
///
/// # Errors
///
/// Returns an error for an invalid page limit, malformed stored values or a
/// database failure.
pub async fn unit_history(
    conn: &mut PgConnection,
    project_id: i64,
    target: &Target,
    name: &MultibuildName,
    after: Option<&HistoryCursor>,
    limit: u32,
) -> Result<Vec<UnitHistoryRow>, ViewError> {
    let limit = check_limit(limit)?;
    sqlx::query(include_str!("history.sql"))
        .bind(project_id)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(name.as_str())
        .bind(after.map(|cursor| cursor.job.id.get()))
        .bind(after.map(|cursor| i64::from(cursor.job.attempt.get())))
        .bind(after.and_then(|cursor| cursor.adopted_at))
        .bind(limit)
        .fetch(conn)
        .map(|row| read_row(&row?))
        .try_collect()
        .await
}

fn read_row(row: &PgRow) -> Result<UnitHistoryRow, ViewError> {
    let attempt: i32 = row.try_get("attempt")?;
    let adopted_at: Option<OffsetDateTime> = row.try_get("adopted_at")?;
    Ok(UnitHistoryRow {
        job: JobAttempt {
            id: JobId::new(row.try_get("job_id")?),
            attempt: Attempt::new(attempt.cast_unsigned()),
        },
        adopted_at,
        plan_id: row.try_get("plan_id")?,
        expected_signature: decode_text(row.try_get("expected_signature")?)?,
        actual_signature: row
            .try_get::<Option<String>, _>("actual_signature")?
            .map(decode_text)
            .transpose()?,
        recipe_version: row.try_get("recipe_version")?,
        provenance: read_provenance(row, adopted_at)?,
    })
}

fn read_provenance(
    row: &PgRow,
    adopted_at: Option<OffsetDateTime>,
) -> Result<Option<HistoryProvenance>, ViewError> {
    if adopted_at.is_none() {
        return Ok(None);
    }
    Ok(Some(HistoryProvenance {
        finished_at: row.try_get("finished_at")?,
        plan_digest: decode_text(row.try_get("plan_digest")?)?,
        config_rev: row.try_get("config_rev")?,
        sources: decode_optional_json(row, "sources")?,
    }))
}
