//! Job history and successful builds for result views and release synchronization.

use std::collections::BTreeSet;

use obsr_model::events::{BuildFinishedV1, EventPayload};
use obsr_model::types::{Attempt, BuildOutcome, JobId, MultibuildName, Prpa};
use sqlx::{PgConnection, PgPool, PgTransaction};
use time::OffsetDateTime;

use super::{BuildError, Target};
use crate::events::{self, NewEvent};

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

/// Records a settlement after the same transaction has advanced the attempt.
pub(super) async fn record_settlement(
    tx: &mut PgTransaction<'_>,
    job: i64,
    attempt: i32,
    settlement: Settlement,
) -> Result<(), BuildError> {
    let (state, code_override) = match settlement {
        Settlement::Imported => ("done", None),
        Settlement::ImportFailed => ("failed", Some("failed")),
    };
    let row = sqlx::query!(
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

    let outcome = BuildOutcome::from(row.code);
    if outcome == BuildOutcome::Succeeded {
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
        outcome,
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
