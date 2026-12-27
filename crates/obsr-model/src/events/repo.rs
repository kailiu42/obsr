use serde::{Deserialize, Serialize};

use crate::types::{
    Arch, Attempt, JobId, MultibuildName, PackageCode, ProjectName, Prpa, PublicationGeneration,
    RepoName, RepositoryId,
};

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
    /// Ignore the request if a different repository now has this name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<i64>,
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
            repository_id: None,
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
    /// Ignore the request if a different repository now has this name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<i64>,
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
            repository_id: None,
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

/// How the scheduler should cancel the selected build jobs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AbortMode {
    /// Like [`RepoAbortV1`]: cancel scheduled, dispatched, and building jobs
    /// using `CancelMode::Kill`.
    Kill,
    /// Cancel only dispatched and building jobs using `CancelMode::Discard`.
    /// Normal scheduling creates replacement jobs with new IDs.
    Restart,
}

/// Requests cancellation or restart within a project, optionally narrowed by filters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoAbortV2 {
    /// Project whose jobs should be cancelled.
    pub project: ProjectName,
    /// Limit the request to this package or build flavor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Limit the request to this repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Limit the request to this architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Required cancellation mode.
    pub mode: AbortMode,
}

impl RepoAbortV2 {
    /// Creates a project-wide request with no filters.
    #[must_use]
    pub fn new(project: ProjectName, mode: AbortMode) -> Self {
        Self {
            project,
            package: None,
            repository: None,
            arch: None,
            mode,
        }
    }
}

impl From<RepoAbortV1> for RepoAbortV2 {
    fn from(event: RepoAbortV1) -> Self {
        Self {
            project: event.project,
            package: event.package,
            repository: event.repository,
            arch: event.arch,
            mode: AbortMode::Kill,
        }
    }
}

impl EventPayload for RepoAbortV2 {
    const TYPE: &'static str = "repo.abort";
    const VERSION: u16 = 2;
}

/// A package job selected for cancellation by durable identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RepoAbortJob {
    /// Package or build flavor of the selected job.
    pub package: MultibuildName,
    /// Only this job may be cancelled, even if a replacement is now runnable.
    pub job_id: JobId,
}

/// Requests cancellation or restart of exact package jobs in one repository and architecture.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoAbortV3 {
    /// Name of the target whose jobs were selected.
    pub target: Prpa,
    /// Identity of the target repository at acceptance.
    pub repository_id: i64,
    /// How to cancel the selected jobs.
    pub mode: AbortMode,
    /// Jobs accepted for cancellation. No other job may be cancelled.
    pub jobs: Vec<RepoAbortJob>,
}

impl RepoAbortV3 {
    /// Creates a request bound to the accepted repository and job IDs.
    #[must_use]
    pub fn new(target: Prpa, repository_id: i64, mode: AbortMode, jobs: Vec<RepoAbortJob>) -> Self {
        Self {
            target,
            repository_id,
            mode,
            jobs,
        }
    }
}

impl EventPayload for RepoAbortV3 {
    const TYPE: &'static str = "repo.abort";
    const VERSION: u16 = 3;
}

/// Requests cancellation of a single running job attempt without restarting it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoAbortV4 {
    /// Name of the selected build target.
    pub target: Prpa,
    /// Identity of the target repository at acceptance.
    pub repository_id: i64,
    /// Package or build flavor of the selected job.
    pub package: MultibuildName,
    /// Job selected for cancellation.
    pub job_id: JobId,
    /// Running attempt selected for cancellation. Do not cancel a different attempt.
    pub attempt: Attempt,
}

impl RepoAbortV4 {
    /// Creates a request bound to the accepted repository, job, and running attempt.
    #[must_use]
    pub fn new(
        target: Prpa,
        repository_id: i64,
        package: MultibuildName,
        job_id: JobId,
        attempt: Attempt,
    ) -> Self {
        Self {
            target,
            repository_id,
            package,
            job_id,
            attempt,
        }
    }
}

impl EventPayload for RepoAbortV4 {
    const TYPE: &'static str = "repo.abort";
    const VERSION: u16 = 4;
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
///
/// This legacy event has no fence and cannot prove it followed `Unpublish`.
/// Treat it as withdrawn while unpublished. New producers should use [`RepoFinishedV2`].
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

/// A scheduler completion fenced by repository identity and publication generation.
///
/// In the outbox transaction, take the per-repository transaction lock shared
/// with `Unpublish` before reading `PgPublishedRepos::get` and appending the event.
/// Use a separate namespace (e.g. `publish-request`) from the publisher's
/// `publish` session lock so signing cannot block scheduler completion.
///
/// Discard the request if the repository no longer exists or its name now
/// resolves to a different ID. Each publication write advances the generation;
/// the row disappears only with the repository. While the row is `unpublished`,
/// a generation newer than the captured fence means the request was withdrawn.
/// `None` precedes every generation. Never replace the fence with a delivery-time read.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RepoFinishedV2 {
    /// Project owning the repository.
    pub project: ProjectName,
    /// Finished repository.
    pub repository: RepoName,
    /// Finished architecture.
    pub arch: Arch,
    /// Persistent identity from the scheduler's target.
    pub repository_id: RepositoryId,
    /// Required key: `null` means the producer observed no publication row.
    #[serde(deserialize_with = "Option::deserialize")]
    pub publication_generation: Option<PublicationGeneration>,
}

impl RepoFinishedV2 {
    /// Captures the target and publication state observed at production time.
    #[must_use]
    pub fn new(
        target: Prpa,
        repository_id: RepositoryId,
        publication_generation: Option<PublicationGeneration>,
    ) -> Self {
        let (project, repository, arch) = target.into_parts();
        Self {
            project,
            repository,
            arch,
            repository_id,
            publication_generation,
        }
    }
}

impl EventPayload for RepoFinishedV2 {
    const TYPE: &'static str = "repo.finished";
    const VERSION: u16 = 2;
}
