use std::collections::{BTreeMap, BTreeSet, HashMap};

use obsr_db::build::BuildError;
use obsr_db::build::history::{JobHistoryFilter, job_history};
use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, PgBuildJobs};
use obsr_db::build::prpa_state::{PackageStatus, PgPrpaState, PrpaStateRepository};
use obsr_db::build::scheduling::list_target_jobs;
use obsr_db::publish::{PgPublishedRepos, PublishedRepoRepository};
use obsr_model::types::{
    Arch, JobId, MultibuildName, PackageCode, ProjectName, RepoName, RepoStateCode,
};
use obsr_model::xml::ResultList;
use obsr_model::xml::result::{BuildStatus, RepositoryResult, ResultEntry};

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
    /// Report the most recent completed attempt instead of the current package status.
    pub lastbuild: bool,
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
        }
    }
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
    let requested: BTreeSet<_> = query.packages.iter().collect();
    let mut results = Vec::with_capacity(targets.len());
    let mut publication = HashMap::new();
    for (prpa, target) in targets {
        let snapshot = PgPrpaState.load(&mut tx, &target).await?;
        let (mut code, mut details, dirty, checked_at, mut packages) = match snapshot {
            Some(snapshot) => (
                snapshot.content.state,
                snapshot.content.details,
                Some(snapshot.content.dirty),
                Some(snapshot.checked_at),
                snapshot.content.packstatus.packages,
            ),
            None => (RepoStateCode::Unknown, None, None, None, BTreeMap::new()),
        };
        if !requested.is_empty() {
            packages.retain(|package, _| requested.contains(package));
            for &package in &requested {
                if !packages.contains_key(package) {
                    packages.insert(package.clone(), unknown());
                }
            }
        }
        if code == RepoStateCode::Finished {
            let published = match publication.entry(target.repository_id) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(PgPublishedRepos.get(&mut tx, target.repository_id).await?)
                }
            };
            if let Some(published) = published {
                overlay::publication(&mut code, &mut details, published);
            }
        }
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
                let mut history = job_history(
                    &mut tx,
                    &prpa,
                    JobHistoryFilter {
                        package: Some(&package),
                        ..JobHistoryFilter::default()
                    },
                    1,
                )
                .await
                .map_err(BuildError::from)?;
                status.code = history
                    .pop()
                    .map_or(PackageCode::Unknown, |row| row.code.into());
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
    }
    tx.commit().await.map_err(BuildError::from)?;
    Ok(ResultList {
        results,
        ..ResultList::default()
    })
}

fn unknown() -> PackageStatus {
    PackageStatus {
        code: PackageCode::Unknown,
        details: None,
    }
}
