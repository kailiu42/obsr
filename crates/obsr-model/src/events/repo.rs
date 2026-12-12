use serde::{Deserialize, Serialize};

use crate::types::{Arch, MultibuildName, PackageCode, ProjectName, Prpa, RepoName};

use super::EventPayload;

/// Requests a rebuild within a project, optionally narrowed by filters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoRebuildV1 {
    /// Project in which to rebuild.
    pub project: ProjectName,
    /// Limit the rebuild to this package or build flavor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Limit the rebuild to this repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Limit the rebuild to this architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Limit the rebuild to packages with this build status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<PackageCode>,
}

impl RepoRebuildV1 {
    /// Creates a project-wide rebuild request with no filters.
    #[must_use]
    pub fn new(project: ProjectName) -> Self {
        Self {
            project,
            package: None,
            repository: None,
            arch: None,
            code: None,
        }
    }
}

impl EventPayload for RepoRebuildV1 {
    const TYPE: &'static str = "repo.rebuild";
    const VERSION: u16 = 1;
}

/// Requests wiping build results, optionally narrowed by filters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoWipeV1 {
    /// Project whose build results should be wiped.
    pub project: ProjectName,
    /// Limit the wipe to this package or build flavor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Limit the wipe to this repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Limit the wipe to this architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
}

impl RepoWipeV1 {
    /// Creates a project-wide wipe request with no filters.
    #[must_use]
    pub fn new(project: ProjectName) -> Self {
        Self {
            project,
            package: None,
            repository: None,
            arch: None,
        }
    }
}

impl EventPayload for RepoWipeV1 {
    const TYPE: &'static str = "repo.wipe";
    const VERSION: u16 = 1;
}

/// Requests aborting build jobs within a project, optionally narrowed by filters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoAbortV1 {
    /// Project in which to abort builds.
    pub project: ProjectName,
    /// Limit the abort request to this package or build flavor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Limit the abort request to this repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Limit the abort request to this architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
}

impl RepoAbortV1 {
    /// Creates a project-wide abort request with no filters.
    #[must_use]
    pub fn new(project: ProjectName) -> Self {
        Self {
            project,
            package: None,
            repository: None,
            arch: None,
        }
    }
}

impl EventPayload for RepoAbortV1 {
    const TYPE: &'static str = "repo.abort";
    const VERSION: u16 = 1;
}

/// Requests a high-priority rescan of one repository and architecture.
///
/// The repository store sends this event to the scheduler, which rescans the
/// target and queues repositories that include it in their build path
/// (upstream `event_scanrepo`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoScanV1 {
    /// Project owning the repository.
    pub project: ProjectName,
    /// Repository to rescan.
    pub repository: RepoName,
    /// Architecture to rescan.
    pub arch: Arch,
}

impl RepoScanV1 {
    /// Creates a rescan request for one build target.
    #[must_use]
    pub fn new(target: Prpa) -> Self {
        let (project, repository, arch) = target.into_parts();
        Self {
            project,
            repository,
            arch,
        }
    }
}

impl EventPayload for RepoScanV1 {
    const TYPE: &'static str = "repo.scan";
    const VERSION: u16 = 1;
}

/// Identifies a repository and architecture that the scheduler finished.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoFinishedV1 {
    /// Project owning the repository.
    pub project: ProjectName,
    /// Finished repository.
    pub repository: RepoName,
    /// Finished architecture.
    pub arch: Arch,
}

impl RepoFinishedV1 {
    /// Creates a repository completion notification for one build target.
    #[must_use]
    pub fn new(target: Prpa) -> Self {
        let (project, repository, arch) = target.into_parts();
        Self {
            project,
            repository,
            arch,
        }
    }
}

impl EventPayload for RepoFinishedV1 {
    const TYPE: &'static str = "repo.finished";
    const VERSION: u16 = 1;
}
