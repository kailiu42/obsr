use serde::{Deserialize, Serialize};

use crate::types::{
    Arch, Attempt, BuildOutcome, JobId, MultibuildName, ProjectName, Prpa, RepoName,
};

use super::EventPayload;

/// Reports the outcome of a single build job attempt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BuildFinishedV1 {
    /// Project owning the build target.
    pub project: ProjectName,
    /// Target repository.
    pub repository: RepoName,
    /// Target architecture.
    pub arch: Arch,
    /// Built package or build flavor.
    pub package: MultibuildName,
    /// Build job identifier.
    pub job_id: JobId,
    /// Attempt within the job; use it with `job_id` for deduplication.
    pub attempt: Attempt,
    /// Outcome reported by the repository store.
    pub outcome: BuildOutcome,
}

impl BuildFinishedV1 {
    /// Creates a completion notification for a build job attempt.
    #[must_use]
    pub fn new(
        target: Prpa,
        package: MultibuildName,
        job_id: JobId,
        attempt: Attempt,
        outcome: BuildOutcome,
    ) -> Self {
        let (project, repository, arch) = target.into_parts();
        Self {
            project,
            repository,
            arch,
            package,
            job_id,
            attempt,
            outcome,
        }
    }
}

impl EventPayload for BuildFinishedV1 {
    const TYPE: &'static str = "build.finished";
    const VERSION: u16 = 1;
}

/// Reports that a build job entered the cancelled state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BuildCancelledV1 {
    /// Project owning the build target.
    pub project: ProjectName,
    /// Target repository.
    pub repository: RepoName,
    /// Target architecture.
    pub arch: Arch,
    /// Cancelled package or build flavor.
    pub package: MultibuildName,
    /// Build job identifier.
    pub job_id: JobId,
    /// Attempt at cancellation (zero if never dispatched); deduplicate with `job_id`.
    pub attempt: Attempt,
}

impl BuildCancelledV1 {
    /// Creates a cancellation notification for a build job attempt.
    #[must_use]
    pub fn new(target: Prpa, package: MultibuildName, job_id: JobId, attempt: Attempt) -> Self {
        let (project, repository, arch) = target.into_parts();
        Self {
            project,
            repository,
            arch,
            package,
            job_id,
            attempt,
        }
    }
}

impl EventPayload for BuildCancelledV1 {
    const TYPE: &'static str = "build.cancelled";
    const VERSION: u16 = 1;
}
