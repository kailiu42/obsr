//! Job history and successful builds for result views and release synchronization.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use obsr_model::events::{BuildFinishedV1, EventPayload};
use obsr_model::types::{
    Arch, Attempt, BuildOutcome, JobId, MultibuildName, ProjectName, Prpa, RepoName,
};
use sqlx::{PgConnection, PgPool, PgTransaction};
use time::OffsetDateTime;

use super::jobs::JobAttempt;
use super::scc::ledger::record_effective_inputs;
use super::{BuildError, Target};
use crate::events::{self, NewEvent};

/// One authorized target and full package (including any flavor).
pub type HistoryScopeEntry<'a> = (&'a Prpa, &'a MultibuildName);

/// Which durable history to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryView {
    /// Successful builds, including those whose attempt records were pruned.
    Successful,
    /// All retained settled attempts, including failed and unchanged builds.
    Settled,
}

/// Optional restrictions within an already authorized scope.
#[derive(Debug, Default, Clone, Copy)]
pub struct HistoryFilter<'a> {
    /// Exact repository name.
    pub repository: Option<&'a RepoName>,
    /// Exact target architecture.
    pub arch: Option<&'a Arch>,
    /// Exact package name including any flavor.
    pub package: Option<&'a MultibuildName>,
    /// Inclusive finish time.
    pub since: Option<OffsetDateTime>,
    /// Exclusive finish time.
    pub before: Option<OffsetDateTime>,
    /// Exact outcome.
    pub outcome: Option<&'a BuildOutcome>,
    /// Inclusive minimum duration in seconds.
    pub min_duration_seconds: Option<i64>,
    /// Inclusive maximum duration in seconds.
    pub max_duration_seconds: Option<i64>,
    /// Exact worker ID.
    pub worker: Option<&'a str>,
    /// Literal substring of the scheduling reason.
    pub reason: Option<&'a str>,
}

/// Exclusive continuation key at PostgreSQL timestamp precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryKey {
    /// Completion time.
    pub finished_at: OffsetDateTime,
    /// Durable job ID, even after pruning.
    pub job_id: i64,
    /// Attempt that produced the row.
    pub attempt: i32,
}

/// One page of history over the authorized target/package pairs.
#[derive(Debug)]
#[non_exhaustive]
pub struct HistoryPage {
    /// Rows in descending completion time, job ID, and attempt order.
    pub items: Vec<HistoryRow>,
    /// Last returned key, present only if another row matched.
    pub next_key: Option<HistoryKey>,
}

/// A retained historical record with metadata from the exact attempt only.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HistoryRow {
    /// Project of the historical target.
    pub project_name: String,
    /// Repository of the historical target.
    pub repository_name: String,
    /// Architecture of the historical target.
    pub arch: String,
    /// Full package name, including any flavor.
    pub package_name: String,
    /// Durable job ID, even after pruning.
    pub job_id: i64,
    /// Attempt that produced the row.
    pub attempt: i32,
    /// Source revision selector.
    pub rev: Option<String>,
    /// Source revision checksum.
    pub srcmd5: String,
    /// Version and release.
    pub versrel: String,
    /// Build counter for the version and release.
    pub bcnt: i32,
    /// Start time, if reported and the attempt remains in history.
    pub started_at: Option<OffsetDateTime>,
    /// Completion time.
    pub finished_at: OffsetDateTime,
    /// Elapsed whole seconds, if known.
    pub duration_seconds: Option<i64>,
    /// Stable OBS wire spelling of the result.
    pub code: String,
    /// Worker ID, when retained.
    pub worker_id: Option<String>,
    /// Scheduling reason, when retained.
    pub reason: Option<String>,
    /// Failure detail from the terminal job for this exact attempt, when retained.
    pub failure_reason: Option<String>,
}

impl HistoryRow {
    /// Returns the row's position in the history order.
    #[must_use]
    pub fn key(&self) -> HistoryKey {
        HistoryKey {
            finished_at: self.finished_at,
            job_id: self.job_id,
            attempt: self.attempt,
        }
    }
}

/// Lists distinct retained target/package pairs in a project, including historical flavors.
///
/// These are retained names, not current source or target inventory. Callers must
/// authorize the project before discovery and each pair before using it as a
/// scope or exposing it.
///
/// # Errors
///
/// Returns an error if reading or decoding a pair fails.
pub async fn history_candidates(
    connection: &mut PgConnection,
    project: &ProjectName,
) -> Result<Vec<(Prpa, MultibuildName)>, BuildError> {
    let candidates = sqlx::query!(
        r#"SELECT repository_name AS "repository_name!", arch AS "arch!",
                  package_name AS "package_name!"
           FROM build_job_history WHERE project_name = $1
           UNION
           SELECT r.name, h.arch, h.package_name
           FROM build_history h
           JOIN repositories r ON r.id = h.repository_id
           JOIN projects p ON p.id = r.project_id
           WHERE p.name = $1"#,
        project.as_str(),
    )
    .fetch_all(connection)
    .await?;
    candidates
        .into_iter()
        .map(|row| {
            let target = Prpa::new(
                project.clone(),
                row.repository_name.parse()?,
                row.arch.parse()?,
            );
            Ok((target, row.package_name.parse()?))
        })
        .collect()
}

/// Reads a history page after restricting both views to the authorized pairs.
///
/// Reauthorize pairs before fetching another page. The key excludes all rows at
/// or above it; it does not freeze a snapshot across requests. An empty scope
/// returns no rows and duplicate pairs do not duplicate rows.
///
/// # Errors
///
/// Returns a database error if reading history fails.
pub async fn history_page(
    connection: &mut PgConnection,
    scope: &[HistoryScopeEntry<'_>],
    view: HistoryView,
    filter: HistoryFilter<'_>,
    after: Option<HistoryKey>,
    limit: NonZeroU32,
) -> Result<HistoryPage, sqlx::Error> {
    if scope.is_empty() {
        return Ok(HistoryPage {
            items: Vec::new(),
            next_key: None,
        });
    }

    // PostgreSQL zips these columns by position, so fill them in lockstep.
    let mut projects = Vec::with_capacity(scope.len());
    let mut repositories = Vec::with_capacity(scope.len());
    let mut arches = Vec::with_capacity(scope.len());
    let mut packages = Vec::with_capacity(scope.len());
    for (target, package) in scope {
        projects.push(target.project().as_str());
        repositories.push(target.repository().as_str());
        arches.push(target.arch().as_str());
        packages.push(package.as_str());
    }
    let mut items = sqlx::query_as!(
        HistoryRow,
        r#"WITH allowed AS (
               SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[])
                   AS a(project_name, repository_name, arch, package_name)
           ), history AS (
               SELECT p.name AS project_name, r.name AS repository_name,
                      b.arch, b.package_name, b.job_id, b.attempt, b.rev, b.srcmd5,
                      b.versrel, b.bcnt, h.started_at, b.finished_at, b.duration_seconds,
                      'succeeded'::text AS code, h.worker_id, h.reason
               FROM build_history b
               JOIN repositories r ON r.id = b.repository_id
               JOIN projects p ON p.id = r.project_id
               LEFT JOIN build_job_history h
                 ON (h.finished_at, h.job_id, h.attempt) = (b.finished_at, b.job_id, b.attempt)
                AND (h.project_name, h.repository_name, h.arch, h.package_name) =
                    (p.name, r.name, b.arch, b.package_name)
                AND h.code = 'succeeded'
               WHERE $5::boolean
               UNION ALL
               SELECT h.project_name, h.repository_name,
                      h.arch, h.package_name, h.job_id, h.attempt, h.rev, h.srcmd5,
                      h.versrel, h.bcnt, h.started_at, h.finished_at,
                      CASE WHEN h.started_at IS NOT NULL THEN
                          GREATEST(0, trunc(extract(epoch FROM h.finished_at - h.started_at)))::bigint
                      END,
                      h.code, h.worker_id, h.reason
               FROM build_job_history h
               WHERE NOT $5
           ), page AS (
               SELECT h.* FROM history h
               WHERE EXISTS (
                   SELECT FROM allowed a
                   WHERE (a.project_name, a.repository_name, a.arch, a.package_name) =
                         (h.project_name, h.repository_name, h.arch, h.package_name)
               )
                 AND ($6::text IS NULL OR h.repository_name = $6)
                 AND ($7::text IS NULL OR h.arch = $7)
                 AND ($8::text IS NULL OR h.package_name = $8)
                 AND ($9::timestamptz IS NULL OR h.finished_at >= $9)
                 AND ($10::timestamptz IS NULL OR h.finished_at < $10)
                 AND ($11::text IS NULL OR h.code = $11)
                 AND ($12::bigint IS NULL OR h.duration_seconds >= $12)
                 AND ($13::bigint IS NULL OR h.duration_seconds <= $13)
                 AND ($14::text IS NULL OR h.worker_id = $14)
                 AND ($15::text IS NULL OR strpos(h.reason, $15) > 0)
                 AND ($16::timestamptz IS NULL OR (h.finished_at, h.job_id, h.attempt) <
                     ($16, $17::bigint, $18::integer))
               ORDER BY h.finished_at DESC, h.job_id DESC, h.attempt DESC
               LIMIT $19
           )
           SELECT h.project_name AS "project_name!", h.repository_name AS "repository_name!",
                  h.arch AS "arch!", h.package_name AS "package_name!",
                  h.job_id AS "job_id!", h.attempt AS "attempt!", h.rev,
                  h.srcmd5 AS "srcmd5!", h.versrel AS "versrel!", h.bcnt AS "bcnt!",
                  h.started_at, h.finished_at AS "finished_at!", h.duration_seconds,
                  h.code AS "code!", h.worker_id, h.reason,
                  CASE WHEN h.code = 'failed' THEN (
                      SELECT j.failure_reason FROM build_jobs j
                      JOIN repositories r ON r.id = j.repository_id
                      JOIN projects p ON p.id = r.project_id
                      WHERE (j.id, j.attempt, j.finished_at) = (h.job_id, h.attempt, h.finished_at)
                        AND (p.name, r.name, j.arch, j.package_name) =
                            (h.project_name, h.repository_name, h.arch, h.package_name)
                        AND (j.state = 'failed' OR (j.state = 'done' AND j.result = 'failed'))
                  ) END AS failure_reason
           FROM page h
           ORDER BY h.finished_at DESC, h.job_id DESC, h.attempt DESC"#,
        &projects as _,
        &repositories as _,
        &arches as _,
        &packages as _,
        view == HistoryView::Successful,
        filter.repository.map(RepoName::as_str),
        filter.arch.map(Arch::as_str),
        filter.package.map(MultibuildName::as_str),
        filter.since,
        filter.before,
        filter.outcome.map(BuildOutcome::as_str),
        filter.min_duration_seconds,
        filter.max_duration_seconds,
        filter.worker,
        filter.reason,
        after.map(|key| key.finished_at),
        after.map(|key| key.job_id),
        after.map(|key| key.attempt),
        i64::from(limit.get()) + 1,
    )
    .fetch_all(connection)
    .await?;

    let next_key = if items.len() > limit.get() as usize {
        items.pop();
        items.last().map(HistoryRow::key)
    } else {
        None
    };
    Ok(HistoryPage { items, next_key })
}

/// Checks exact retained ownership in either history table.
///
/// A positive result does not prove that an archived log still exists. An
/// unauthorized pair or one without surviving history returns `false`.
///
/// # Errors
///
/// Returns a database error if reading history fails.
pub async fn history_attempt(
    connection: &mut PgConnection,
    scope: &[HistoryScopeEntry<'_>],
    target: &Prpa,
    package: &MultibuildName,
    job: JobAttempt,
) -> Result<bool, sqlx::Error> {
    if !scope.contains(&(target, package)) {
        return Ok(false);
    }
    let Ok(attempt) = i32::try_from(job.attempt.get()) else {
        return Ok(false);
    };

    sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT FROM build_job_history
               WHERE project_name = $1 AND repository_name = $2 AND arch = $3
                 AND package_name = $4 AND job_id = $5 AND attempt = $6
               UNION ALL
               SELECT FROM build_history h
               JOIN repositories r ON r.id = h.repository_id
               JOIN projects p ON p.id = r.project_id
               WHERE p.name = $1 AND r.name = $2 AND h.arch = $3
                 AND h.package_name = $4 AND h.job_id = $5 AND h.attempt = $6
           ) AS "found!""#,
        target.project().as_str(),
        target.repository().as_str(),
        target.arch().as_str(),
        package.as_str(),
        job.id.get(),
        attempt,
    )
    .fetch_one(connection)
    .await
}

/// Filters for a repository architecture's completed attempts.
#[derive(Debug, Default, Clone, Copy)]
pub struct JobHistoryFilter<'query> {
    /// Restrict to one package or build flavor.
    pub package: Option<&'query MultibuildName>,
    /// Restrict to this exact outcome.
    pub outcome: Option<&'query BuildOutcome>,
    /// Include jobs finished at or after this instant.
    pub since: Option<OffsetDateTime>,
    /// Exclude jobs finished at or after this instant.
    pub before: Option<OffsetDateTime>,
}

/// A durable record of an imported attempt, including failed builds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JobHistoryRow {
    /// Job ID retained after the job is pruned.
    pub job_id: i64,
    /// Attempt that produced the imported result.
    pub attempt: i32,
    /// Package or flavor as written in the result index.
    pub package_name: String,
    /// Source revision selector.
    pub rev: Option<String>,
    /// Source revision checksum.
    pub srcmd5: String,
    /// Source verification checksum.
    pub verifymd5: Option<String>,
    /// Version and release.
    pub versrel: String,
    /// Build counter for this version and release.
    pub bcnt: i32,
    /// Reason for scheduling the job.
    pub reason: Option<String>,
    /// Time the job became ready.
    pub ready_at: OffsetDateTime,
    /// Time the worker reported starting the build, when available.
    pub started_at: Option<OffsetDateTime>,
    /// Time the worker's result was committed.
    pub finished_at: OffsetDateTime,
    /// Stable OBS wire spelling of the result.
    pub code: String,
    /// Worker assigned to the completed attempt, when available.
    pub worker_id: Option<String>,
    /// Architecture of that worker, when available.
    pub host_arch: Option<String>,
}

/// A record from a package's successful build history.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackageHistoryRow {
    /// Source revision selector.
    pub rev: Option<String>,
    /// Source revision checksum.
    pub srcmd5: String,
    /// Version and release.
    pub versrel: String,
    /// Build counter for the version and release.
    pub bcnt: i32,
    /// Time the result was committed.
    pub finished_at: OffsetDateTime,
    /// Elapsed build time, if the worker reported starting the build.
    pub duration_seconds: Option<i64>,
}

/// A per-package counter used by the scheduler to synchronize releases.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReleaseCounter {
    /// Package or build flavor.
    pub package_name: String,
    /// Highest successfully imported build counter at the requested version and release.
    pub bcnt: i32,
}

/// Reads named job history even after a repository has been removed.
///
/// # Errors
///
/// Returns a database error if reading the history fails.
pub async fn job_history(
    connection: &mut PgConnection,
    prpa: &Prpa,
    filter: JobHistoryFilter<'_>,
    limit: u32,
) -> Result<Vec<JobHistoryRow>, sqlx::Error> {
    sqlx::query_as!(
        JobHistoryRow,
        "SELECT job_id, attempt, package_name, rev, srcmd5, verifymd5, versrel, bcnt,
                reason, ready_at, started_at, finished_at, code, worker_id, host_arch
         FROM build_job_history
         WHERE project_name = $1 AND repository_name = $2 AND arch = $3
           AND ($4::text IS NULL OR package_name = $4)
           AND ($5::text IS NULL OR code = $5)
           AND ($6::timestamptz IS NULL OR finished_at >= $6)
           AND ($7::timestamptz IS NULL OR finished_at < $7)
         ORDER BY finished_at DESC, job_id DESC, attempt DESC LIMIT $8",
        prpa.project().as_str(),
        prpa.repository().as_str(),
        prpa.arch().as_str(),
        filter.package.map(MultibuildName::as_str),
        filter.outcome.map(BuildOutcome::as_str),
        filter.since,
        filter.before,
        i64::from(limit),
    )
    .fetch_all(connection)
    .await
}

/// Returns the last `succeeded` or `unchanged` attempt and the first failure after it.
///
/// Packages that never succeeded contribute only their first failure. Results are
/// ordered by package name (C collation), success first. `None` selects all packages;
/// an empty selection selects none. Intermediate `genbuildreqs` attempts are ignored.
///
/// After [`maintain_partitions`] prunes history, results can differ from upstream's
/// incremental `:lastfailures` cache, which survives job history pruning.
///
/// # Errors
///
/// Returns a database error if reading the history fails.
pub async fn last_failures(
    connection: &mut PgConnection,
    prpa: &Prpa,
    packages: Option<&[MultibuildName]>,
) -> Result<Vec<JobHistoryRow>, sqlx::Error> {
    if let Some([]) = packages {
        return Ok(Vec::new());
    }
    let names = packages.map(|items| items.iter().map(MultibuildName::as_str).collect::<Vec<_>>());
    sqlx::query_as!(
        JobHistoryRow,
        "WITH history AS (
             SELECT job_id, attempt, package_name, rev, srcmd5, verifymd5, versrel, bcnt,
                    reason, ready_at, started_at, finished_at, code, worker_id, host_arch,
                    code IN ('succeeded', 'unchanged') AS ok,
                    count(*) FILTER (WHERE code IN ('succeeded', 'unchanged')) OVER (
                        PARTITION BY package_name ORDER BY finished_at DESC, job_id DESC, attempt DESC
                        ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                    ) AS successes
             FROM build_job_history
             WHERE project_name = $1 AND repository_name = $2 AND arch = $3
               AND ($4::text[] IS NULL OR package_name = ANY($4))
               AND code IN ('succeeded', 'unchanged', 'failed')
         ), candidates AS (
             SELECT *, row_number() OVER (
                 PARTITION BY package_name, ok ORDER BY finished_at, job_id, attempt
             ) AS position
             FROM history WHERE (ok AND successes = 1) OR (NOT ok AND successes = 0)
         )
         SELECT job_id, attempt, package_name, rev, srcmd5, verifymd5, versrel, bcnt,
                reason, ready_at, started_at, finished_at, code, worker_id, host_arch
         FROM candidates WHERE position = 1 ORDER BY package_name, ok DESC",
        prpa.project().as_str(),
        prpa.repository().as_str(),
        prpa.arch().as_str(),
        names.as_deref() as _,
    )
    .fetch_all(connection)
    .await
}

fn distinct_packages<'a>(
    packages: impl IntoIterator<Item = &'a MultibuildName>,
) -> BTreeSet<&'a str> {
    packages.into_iter().map(MultibuildName::as_str).collect()
}

/// Reads the latest retained attempt with a build log per package, in package name order.
///
/// Packages without a matching attempt (including pruned history) are omitted.
/// Codes are returned unchanged: mapping `unchanged` to `succeeded` and supplying
/// `unknown` for missing packages is the caller's responsibility.
///
/// # Errors
///
/// Returns a database error if reading the history fails.
pub async fn lastbuild_results<'a>(
    connection: &mut PgConnection,
    prpa: &Prpa,
    packages: impl IntoIterator<Item = &'a MultibuildName>,
) -> Result<Vec<JobHistoryRow>, sqlx::Error> {
    let names = distinct_packages(packages);
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<_> = names.into_iter().collect();
    sqlx::query_as!(
        JobHistoryRow,
        r#"SELECT h.*
           FROM unnest($4::text[]) AS requested(package_name)
           CROSS JOIN LATERAL (
               SELECT job_id, attempt, package_name, rev, srcmd5, verifymd5, versrel, bcnt,
                      reason, ready_at, started_at, finished_at, code, worker_id, host_arch
               FROM build_job_history
               WHERE project_name = $1 AND repository_name = $2 AND arch = $3
                 AND package_name = requested.package_name COLLATE "C"
                 AND code IN ('succeeded', 'unchanged', 'failed')
               ORDER BY finished_at DESC, job_id DESC, attempt DESC
               LIMIT 1
           ) AS h
           ORDER BY h.package_name"#,
        prpa.project().as_str(),
        prpa.repository().as_str(),
        prpa.arch().as_str(),
        &names as _,
    )
    .fetch_all(connection)
    .await
}

/// Version and release of a package's latest successful build.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackageVersrel {
    /// Package or build flavor.
    pub package_name: String,
    /// Non-empty version and release.
    pub versrel: String,
}

/// Reads the latest successful version and release once per requested package.
///
/// Omits wiped packages and packages whose latest success has no version and release.
///
/// # Errors
///
/// Returns a database error if reading the history or success metadata fails.
pub async fn latest_versrels<'a>(
    connection: &mut PgConnection,
    target: &Target,
    packages: impl IntoIterator<Item = &'a MultibuildName>,
) -> Result<Vec<PackageVersrel>, sqlx::Error> {
    let names = distinct_packages(packages);
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<_> = names.into_iter().collect();
    sqlx::query_as!(
        PackageVersrel,
        r#"SELECT h.package_name, h.versrel
           FROM unnest($3::text[]) AS requested(package_name)
           CROSS JOIN LATERAL (
               SELECT package_name, versrel FROM build_history
               WHERE repository_id = $1 AND arch = $2
                 AND package_name = requested.package_name COLLATE "C"
               ORDER BY finished_at DESC, job_id DESC, attempt DESC
               LIMIT 1
           ) AS h
           WHERE h.versrel <> '' AND EXISTS (
               SELECT FROM build_success_meta
               WHERE repository_id = $1 AND arch = $2 AND package_name = h.package_name
           )
           ORDER BY h.package_name"#,
        target.repository_id,
        target.arch.as_str(),
        &names as _,
    )
    .fetch_all(connection)
    .await
}

/// Reads up to `limit` successful builds, most recent first.
///
/// # Errors
///
/// Returns a database error if reading the history fails.
pub async fn package_history(
    connection: &mut PgConnection,
    target: &Target,
    package: &MultibuildName,
    limit: u32,
) -> Result<Vec<PackageHistoryRow>, sqlx::Error> {
    sqlx::query_as!(
        PackageHistoryRow,
        "SELECT rev, srcmd5, versrel, bcnt, finished_at, duration_seconds
         FROM build_history WHERE repository_id = $1 AND arch = $2 AND package_name = $3
         ORDER BY finished_at DESC, job_id DESC, attempt DESC LIMIT $4",
        target.repository_id,
        target.arch.as_str(),
        package.as_str(),
        i64::from(limit),
    )
    .fetch_all(connection)
    .await
}

/// Returns the next build counter (starting at 1) for a version and release.
///
/// This only reads successful history; the scheduler still owns serialization
/// of job creation for the target.
///
/// # Errors
///
/// Returns an error if the history cannot be read or the counter is exhausted.
pub async fn next_bcnt(
    connection: &mut PgConnection,
    target: &Target,
    package: &MultibuildName,
    versrel: &str,
) -> Result<i32, BuildError> {
    let last = sqlx::query_scalar!(
        "SELECT bcnt FROM build_history
         WHERE repository_id = $1 AND arch = $2 AND versrel = $3 AND package_name = $4
         ORDER BY bcnt DESC LIMIT 1",
        target.repository_id,
        target.arch.as_str(),
        versrel,
        package.as_str(),
    )
    .fetch_optional(connection)
    .await?;
    last.unwrap_or(0)
        .checked_add(1)
        .ok_or(BuildError::InvalidInput)
}

/// Reads successful build counters for a version and release across a target.
///
/// The caller selects the appropriate release synchronization group.
///
/// # Errors
///
/// Returns a database error if the counters cannot be read.
pub async fn relsync(
    connection: &mut PgConnection,
    target: &Target,
    versrel: &str,
) -> Result<Vec<ReleaseCounter>, sqlx::Error> {
    sqlx::query_as!(
        ReleaseCounter,
        r#"SELECT package_name, max(bcnt) AS "bcnt!" FROM build_history
           WHERE repository_id = $1 AND arch = $2 AND versrel = $3
           GROUP BY package_name ORDER BY package_name"#,
        target.repository_id,
        target.arch.as_str(),
        versrel,
    )
    .fetch_all(connection)
    .await
}

/// Precreates twelve UTC months and routes DEFAULT rows into their month.
///
/// If `retention_days` is set, drops whole months that ended at or before
/// the retention cutoff. Successful package history is not affected.
///
/// # Errors
///
/// Returns a database error for nonpositive retention or failed maintenance.
pub async fn maintain_partitions(
    pool: &PgPool,
    retention_days: Option<i32>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    sqlx::query_scalar!(
        r#"SELECT build_job_history_maintain_partitions(true, make_interval(days => $1)) IS NULL AS "ignored!""#,
        retention_days,
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await
}

pub(super) enum Settlement {
    Imported,
    ImportFailed,
}

pub(super) struct SettlementHistory {
    project_name: String,
    repository_name: String,
    arch: String,
    package_name: String,
    code: String,
}

/// Records a public settlement after the same transaction has advanced the attempt.
pub(super) async fn record_settlement(
    tx: &mut PgTransaction<'_>,
    job: i64,
    attempt: i32,
    settlement: Settlement,
) -> Result<(), BuildError> {
    let row = write_settlement(tx, job, attempt, settlement).await?;
    if matches!(row.code.as_str(), "succeeded" | "unchanged") {
        record_effective_inputs(tx, job, attempt).await?;
    }
    let target = Prpa::new(
        row.project_name.parse()?,
        row.repository_name.parse()?,
        row.arch.parse()?,
    );
    let event = BuildFinishedV1::new(
        target,
        row.package_name.parse()?,
        JobId::new(job),
        Attempt::new(u32::try_from(attempt).map_err(|_| BuildError::InvalidInput)?),
        BuildOutcome::from(row.code),
    );
    events::append(
        tx,
        &NewEvent {
            kind: BuildFinishedV1::TYPE,
            version: BuildFinishedV1::VERSION as i16,
            payload: &serde_json::to_value(event)?,
        },
    )
    .await?;
    Ok(())
}

/// Writes settlement history without publishing an outbox event.
pub(super) async fn write_settlement(
    tx: &mut PgTransaction<'_>,
    job: i64,
    attempt: i32,
    settlement: Settlement,
) -> Result<SettlementHistory, BuildError> {
    let (state, code_override) = match settlement {
        Settlement::Imported => ("done", None),
        Settlement::ImportFailed => ("failed", Some("failed")),
    };
    let row = sqlx::query_as!(
        SettlementHistory,
        r#"INSERT INTO build_job_history (
               project_name, repository_name, arch, package_name, job_id, attempt, rev,
               srcmd5, verifymd5, versrel, bcnt, reason, ready_at, started_at, finished_at,
               code, worker_id, host_arch
           )
           SELECT p.name, r.name, j.arch, j.package_name, j.id, j.attempt, j.rev,
                  j.srcmd5, j.verifymd5, j.versrel, j.bcnt, j.reason, j.ready_at,
                  j.started_at, j.finished_at, coalesce($4::text, j.result), j.worker_id, j.host_arch
           FROM build_jobs j JOIN repositories r ON r.id = j.repository_id
           JOIN projects p ON p.id = r.project_id
           WHERE j.id = $1 AND j.attempt = $2 AND j.state = $3
           RETURNING project_name, repository_name, arch, package_name, code"#,
        job,
        attempt,
        state,
        code_override,
    )
    .fetch_one(&mut **tx)
    .await?;

    if row.code == "succeeded" {
        sqlx::query!(
            "INSERT INTO build_history (
                 repository_id, arch, package_name, job_id, attempt, versrel, bcnt,
                 srcmd5, rev, finished_at, duration_seconds
             )
             SELECT repository_id, arch, package_name, id, attempt, versrel, bcnt,
                    srcmd5, rev, finished_at,
                    CASE WHEN started_at IS NOT NULL THEN
                        GREATEST(0, trunc(extract(epoch FROM finished_at - started_at)))::bigint
                    END
             FROM build_jobs WHERE id = $1 AND attempt = $2",
            job,
            attempt,
        )
        .execute(&mut **tx)
        .await?;
    }

    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_packages_keeps_flavors_separate_from_the_base() {
        let packages = ["pkg:debug", "pkg", "pkg:debug", "pkg:release"]
            .map(|name| name.parse().expect("valid multibuild name"));
        assert_eq!(
            distinct_packages(&packages),
            BTreeSet::from(["pkg", "pkg:debug", "pkg:release"])
        );
    }
}
