use std::collections::{BTreeMap, BTreeSet};

use obsr_db::build::history::{JobHistoryFilter, JobHistoryRow, job_history, latest_versrels};
use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, PgBuildJobs};
use obsr_db::build::prpa_state::{PackageStatus, PgPrpaState, PrpaStateRepository};
use obsr_db::build::scheduling::list_target_jobs;
use obsr_db::build::{BuildError, resolve_target};
use obsr_model::types::{
    Arch, BuildOutcome, JobId, MultibuildName, PackageCode, ProjectName, Prpa, RepoName,
    RepoStateCode,
};
use obsr_model::xml::ResultList;
use obsr_model::xml::result::{BuildRepoStatus, BuildStatus, RepositoryResult, ResultEntry};
use sqlx::PgConnection;

use super::overlay;
use crate::{Backend, BackendError, build_targets};

/// Selects repository and package status rows within an authorized project.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResultQuery {
    /// Project to query.
    pub project: ProjectName,
    /// Limit results to this repository.
    pub repository: Option<RepoName>,
    /// Limit results to this architecture.
    pub arch: Option<Arch>,
    /// Limit results to these packages or flavors; empty selects the scheduler snapshot.
    pub packages: Vec<MultibuildName>,
    /// Limit results to these effective status codes; empty selects all codes.
    pub codes: Vec<PackageCode>,
    /// Report the last build with a log result instead of the current package status.
    pub lastbuild: bool,
    /// Include version and release only for packages with a retained success since the last wipe.
    pub versrel: bool,
}

impl ResultQuery {
    /// Selects current status for the whole project.
    #[must_use]
    pub fn new(project: ProjectName) -> Self {
        Self {
            project,
            repository: None,
            arch: None,
            packages: Vec::new(),
            codes: Vec::new(),
            lastbuild: false,
            versrel: false,
        }
    }
}

pub(super) async fn repository_status(
    backend: &Backend,
    prpa: &Prpa,
) -> Result<BuildRepoStatus, BackendError> {
    let mut conn = backend
        .db
        .pool()
        .acquire()
        .await
        .map_err(BuildError::from)?;
    let target = resolve_target(&mut conn, prpa)
        .await?
        .ok_or_else(BackendError::not_found)?;
    let (code, dirty, details) = match PgPrpaState.load(&mut conn, &target).await? {
        Some(snapshot) => {
            let content = snapshot.content;
            let dirty = content.dirty || content.state == RepoStateCode::Scheduling;
            (content.state, dirty.then_some(true), content.details)
        }
        None => (RepoStateCode::Unknown, None, None),
    };
    Ok(BuildRepoStatus {
        code,
        dirty,
        details,
        build_id: None,
    })
}

pub(super) async fn status(
    backend: &Backend,
    query: &ResultQuery,
) -> Result<ResultList, BackendError> {
    let mut tx = backend
        .db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(BuildError::from)?;
    let targets = build_targets::targets(
        &mut tx,
        &query.project,
        query.repository.as_ref(),
        query.arch.as_ref(),
    )
    .await?;
    let include_packages = !query.lastbuild
        || query.codes.is_empty()
        || query.codes.iter().any(|code| {
            matches!(
                code,
                PackageCode::Succeeded | PackageCode::Failed | PackageCode::Unknown
            )
        });
    let requested = if include_packages {
        query.packages.iter().collect::<BTreeSet<_>>()
    } else {
        BTreeSet::new()
    };
    let mut results = Vec::with_capacity(targets.len());
    let mut targets = targets.into_iter().peekable();
    let mut repo_start = 0;
    while let Some((prpa, target)) = targets.next() {
        let snapshot = PgPrpaState.load(&mut tx, &target).await?;
        let (code, details, dirty, checked_at, mut packages) = match snapshot {
            Some(snapshot) => (
                snapshot.content.state,
                snapshot.content.details,
                snapshot.content.dirty.then_some(true),
                Some(snapshot.checked_at),
                snapshot.content.packstatus.packages,
            ),
            None => (RepoStateCode::Unknown, None, None, None, BTreeMap::new()),
        };
        if !include_packages {
            packages.clear();
        } else if !requested.is_empty() {
            packages.retain(|package, _| requested.contains(package));
            for &package in &requested {
                if !packages.contains_key(package) {
                    packages.insert(package.clone(), unknown());
                }
            }
        }
        let mut versrels = if query.versrel && !packages.is_empty() {
            latest_versrels(&mut tx, &target, packages.keys())
                .await
                .map_err(BuildError::from)?
                .into_iter()
                .map(|row| (row.package_name, row.versrel))
                .collect::<BTreeMap<_, _>>()
        } else {
            BTreeMap::new()
        };
        let mut jobs = if !query.lastbuild
            && packages
                .values()
                .any(|status| status.code == PackageCode::Scheduled)
        {
            list_target_jobs(&mut tx, &target).await?
        } else {
            Vec::new()
        }
        .into_iter()
        .peekable();
        let mut entries = Vec::with_capacity(packages.len());
        for (package, mut status) in packages {
            if query.lastbuild {
                status.code = lastbuild_code(&mut tx, &prpa, &package).await?;
                status.details = None;
            } else if status.code == PackageCode::Scheduled {
                while jobs.next_if(|job| job.package_name < package).is_some() {}
                // A committed attempt may still be importing after a newer job
                // has been queued. Rows for a package are ordered by job ID.
                let mut latest = None;
                while let Some(job) = jobs.next_if(|job| job.package_name == package) {
                    latest = Some(job);
                }
                if let Some(job) = latest {
                    overlay::job(&mut status, &job);
                } else {
                    // Import can settle the runnable job before the scheduler updates
                    // packstatus. A history row older than this check is not that job.
                    let mut history = job_history(
                        &mut tx,
                        &prpa,
                        JobHistoryFilter {
                            package: Some(&package),
                            since: checked_at,
                            ..JobHistoryFilter::default()
                        },
                        1,
                    )
                    .await
                    .map_err(BuildError::from)?;
                    if let Some(row) = history.pop()
                        && PgBuildJobs
                            .locate(&mut tx, JobId::new(row.job_id))
                            .await?
                            .is_some_and(|job| job.state == BuildJobState::Done)
                    {
                        status.code = PackageCode::Finished;
                        status.details = Some(row.code);
                    }
                }
            }
            if query.codes.is_empty() || query.codes.contains(&status.code) {
                entries.push(ResultEntry::Status(BuildStatus {
                    versrel: versrels.remove(package.as_str()),
                    package: Some(package),
                    code: Some(status.code),
                    details: status.details.into_iter().collect(),
                    ..BuildStatus::default()
                }));
            }
        }
        let (project, repository, arch) = prpa.into_parts();
        results.push(RepositoryResult {
            project,
            repository,
            arch,
            state: Some(code.clone()),
            code: Some(code),
            details,
            dirty,
            scm_sync: None,
            scm_info: None,
            entries,
        });
        // Targets follow metadata order. Apply one decision to all the finished
        // architectures of a repository after their scheduler states are known.
        if targets
            .peek()
            .is_none_or(|(_, next)| next.repository_id != target.repository_id)
        {
            overlay::publication(
                &mut tx,
                target.repository_id,
                &mut results[repo_start..],
                query.arch.as_ref(),
            )
            .await?;
            repo_start = results.len();
        }
    }
    tx.commit().await.map_err(BuildError::from)?;
    Ok(ResultList {
        results,
        ..ResultList::default()
    })
}

async fn lastbuild_code(
    conn: &mut PgConnection,
    prpa: &Prpa,
    package: &MultibuildName,
) -> Result<PackageCode, BuildError> {
    let filter = JobHistoryFilter {
        package: Some(package),
        ..JobHistoryFilter::default()
    };
    let Some(newest) = job_history(conn, prpa, filter, 1).await?.pop() else {
        return Ok(PackageCode::Unknown);
    };
    let logged_outcomes = [
        (BuildOutcome::Failed, PackageCode::Failed),
        (BuildOutcome::Succeeded, PackageCode::Succeeded),
        (BuildOutcome::Unchanged, PackageCode::Succeeded),
    ];
    if let Some((_, code)) = logged_outcomes
        .iter()
        .find(|(outcome, _)| outcome.as_str() == newest.code)
    {
        return Ok(code.clone());
    }

    // A requirements-generation job does not replace the last build log. The
    // history API can select one outcome at a time, not a set of outcomes.
    let mut latest: Option<(JobHistoryRow, PackageCode)> = None;
    for (outcome, code) in logged_outcomes {
        let filter = JobHistoryFilter {
            outcome: Some(&outcome),
            since: latest.as_ref().map(|(row, _)| row.finished_at),
            ..filter
        };
        if let Some(row) = job_history(conn, prpa, filter, 1).await?.pop()
            && latest.as_ref().is_none_or(|(previous, _)| {
                (row.finished_at, row.job_id, row.attempt)
                    > (previous.finished_at, previous.job_id, previous.attempt)
            })
        {
            latest = Some((row, code));
        }
    }
    Ok(latest.map_or(PackageCode::Unknown, |(_, code)| code))
}

fn unknown() -> PackageStatus {
    PackageStatus {
        code: PackageCode::Unknown,
        details: None,
    }
}
