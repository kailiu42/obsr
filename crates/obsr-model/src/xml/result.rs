//! Repository and package build statuses returned by the result and status endpoints.

use serde::{Deserialize, Serialize};

use super::binary::BinaryList;
use super::serde_helpers::{UnknownXmlElement, booltf, without_unknown};
use crate::types::{
    Arch, FileName, Md5, MultibuildName, PackageCode, ProjectName, RepoName, RepoStateCode,
    RevSpec, SrcMd5,
};

/// Repository results selected by a build query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "resultlist")]
pub struct ResultList {
    /// Result fingerprint used by incremental polling.
    #[serde(rename = "@state", skip_serializing_if = "Option::is_none")]
    pub state: Option<Md5>,
    /// Delay suggested before polling again.
    #[serde(rename = "@retryafter", skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
    /// Results in response order.
    #[serde(rename = "result", default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<RepositoryResult>,
}

/// Results for one project, repository, and architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryResult {
    /// Project owning the repository.
    #[serde(rename = "@project")]
    pub project: ProjectName,
    /// Name of the repository.
    #[serde(rename = "@repository")]
    pub repository: RepoName,
    /// Target architecture.
    #[serde(rename = "@arch")]
    pub arch: Arch,
    /// Current repository state.
    #[serde(rename = "@code", skip_serializing_if = "Option::is_none")]
    pub code: Option<RepoStateCode>,
    /// Deprecated alias for `code`, preserved independently.
    #[serde(rename = "@state", skip_serializing_if = "Option::is_none")]
    pub state: Option<RepoStateCode>,
    /// Reason for the repository state, when reported.
    #[serde(rename = "@details", skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Whether scheduling has invalidated the last calculated result.
    #[serde(
        rename = "@dirty",
        default,
        skip_serializing_if = "Option::is_none",
        with = "booltf"
    )]
    pub dirty: Option<bool>,
    /// SCM synchronization reference.
    #[serde(rename = "scmsync", skip_serializing_if = "Option::is_none")]
    pub scm_sync: Option<String>,
    /// Extra SCM synchronization information.
    #[serde(rename = "scminfo", skip_serializing_if = "Option::is_none")]
    pub scm_info: Option<String>,
    /// View entries, preserving the order of interleaved child elements.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "without_unknown"
    )]
    pub entries: Vec<ResultEntry>,
}

/// One entry of a repository result view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ResultEntry {
    /// A package's build status.
    Status(BuildStatus),
    /// A package's artifacts.
    BinaryList(BinaryList),
    /// Data about a package's last recorded build.
    Info(BuildResultInfo),
    /// Counts of packages by status.
    Summary(ResultSummary),
    /// Scheduler timestamps.
    Stats(SchedulerStats),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for ResultEntry {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Package build status, both standalone and nested inside a repository result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "status")]
pub struct BuildStatus {
    /// Package or multibuild flavor; internal scheduler statuses can omit it.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Current build state.
    #[serde(rename = "@code", skip_serializing_if = "Option::is_none")]
    pub code: Option<PackageCode>,
    /// Obsolete attribute carrying a legacy build state.
    #[serde(rename = "@status", skip_serializing_if = "Option::is_none")]
    pub legacy_status: Option<PackageCode>,
    /// Obsolete attribute for a status explanation.
    #[serde(rename = "@error", skip_serializing_if = "Option::is_none")]
    pub legacy_error: Option<String>,
    /// Whether this status is marked for recalculation.
    #[serde(
        rename = "@dirty",
        default,
        skip_serializing_if = "Option::is_none",
        with = "booltf"
    )]
    pub dirty: Option<bool>,
    /// Version and release of the last successful build when requested.
    #[serde(rename = "@versrel", skip_serializing_if = "Option::is_none")]
    pub versrel: Option<String>,
    /// Status of the associated reproducibility check.
    #[serde(rename = "@reproduciblecheck", skip_serializing_if = "Option::is_none")]
    pub reproducible_check: Option<PackageCode>,
    /// Status explanations, repeatable in the result view.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    /// Worker that last ran the job.
    #[serde(rename = "workerid", skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    /// Architecture of the worker host.
    #[serde(rename = "hostarch", skip_serializing_if = "Option::is_none")]
    pub host_arch: Option<Arch>,
    /// Unix time at which the job became ready.
    #[serde(rename = "readytime", skip_serializing_if = "Option::is_none")]
    pub ready_time: Option<u64>,
    /// Unix time at which the job started running.
    #[serde(rename = "starttime", skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
    /// Unix time at which the job finished.
    #[serde(rename = "endtime", skip_serializing_if = "Option::is_none")]
    pub end_time: Option<u64>,
    /// Opaque identifier of the reported build.
    #[serde(rename = "buildid", skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    /// Internal job name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    /// Obsolete worker address.
    #[serde(rename = "uri", skip_serializing_if = "Option::is_none")]
    pub legacy_uri: Option<String>,
    /// Obsolete architecture element.
    #[serde(rename = "arch", skip_serializing_if = "Option::is_none")]
    pub legacy_arch: Option<Arch>,
}

/// Build status of a repository for one architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "status")]
pub struct BuildRepoStatus {
    /// State reported by the scheduler.
    #[serde(rename = "@code")]
    pub code: RepoStateCode,
    /// Whether the scheduler has marked the repository for recalculation.
    #[serde(
        rename = "@dirty",
        default,
        skip_serializing_if = "Option::is_none",
        with = "booltf"
    )]
    pub dirty: Option<bool>,
    /// Explanation supplied by the scheduler.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Identifier of the reported build, which may end in `-inprogress`.
    #[serde(rename = "buildid", skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
}

/// Package build metadata included in the `withinfo` result view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildResultInfo {
    /// Package for which this build was performed.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// Identifier of the worker that ran the build.
    #[serde(rename = "workerid", skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    /// Architecture of the worker host.
    #[serde(rename = "hostarch", skip_serializing_if = "Option::is_none")]
    pub host_arch: Option<Arch>,
    /// Source checksum or Git revision of the build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub srcmd5: Option<SrcMd5>,
    /// Checksum used to verify the fetched sources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifymd5: Option<SrcMd5>,
    /// Source revision of the build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rev: Option<RevSpec>,
    /// Source control reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vcs: Option<String>,
    /// Build recipe filename.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<FileName>,
    /// Build recipe type.
    #[serde(rename = "buildtype", skip_serializing_if = "Option::is_none")]
    pub build_type: Option<String>,
    /// Unix time at which the job became ready.
    #[serde(rename = "readytime", skip_serializing_if = "Option::is_none")]
    pub ready_time: Option<u64>,
    /// Unix time at which the job started running.
    #[serde(rename = "starttime", skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
    /// Unix time at which the job finished.
    #[serde(rename = "endtime", skip_serializing_if = "Option::is_none")]
    pub end_time: Option<u64>,
    /// Backend job identifier; not the integer outbox job ID.
    #[serde(rename = "jobid", skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
}

/// Per-code counts in a repository result's summary view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultSummary {
    /// Status counts in server order.
    #[serde(rename = "statuscount", default, skip_serializing_if = "Vec::is_empty")]
    pub counts: Vec<StatusCount>,
}

/// Number of packages assigned one status code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCount {
    /// Package build status.
    #[serde(rename = "@code")]
    pub code: PackageCode,
    /// Number of packages with that status.
    #[serde(rename = "@count")]
    pub count: u64,
}

/// Repository scheduler statistics returned when requested.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerStats {
    /// Unix time of the last scheduler check.
    #[serde(rename = "@lastchecked", skip_serializing_if = "Option::is_none")]
    pub last_checked: Option<u64>,
    /// Time spent checking the repository.
    #[serde(rename = "@checktime", skip_serializing_if = "Option::is_none")]
    pub check_time: Option<u64>,
    /// Unix time of the last completed build.
    #[serde(rename = "@lastfinished", skip_serializing_if = "Option::is_none")]
    pub last_finished: Option<u64>,
    /// Unix time of the last publication.
    #[serde(rename = "@lastpublished", skip_serializing_if = "Option::is_none")]
    pub last_published: Option<u64>,
}
