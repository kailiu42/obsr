//! Successful build history and the more detailed job history.

use serde::{Deserialize, Serialize};

use super::WireValue;
use crate::types::{Arch, BuildOutcome, MultibuildName, RepoName, RevSpec, SrcMd5};

/// Successful builds of a package.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "buildhistory")]
pub struct BuildHistory {
    /// Historical builds in server order.
    #[serde(rename = "entry", default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<BuildHistoryEntry>,
}

/// Source and version information for one successful build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildHistoryEntry {
    /// Revision of the built sources.
    #[serde(rename = "@rev", skip_serializing_if = "Option::is_none")]
    pub rev: Option<WireValue<RevSpec>>,
    /// Checksum or Git revision of the built sources.
    #[serde(rename = "@srcmd5", skip_serializing_if = "Option::is_none")]
    pub srcmd5: Option<WireValue<SrcMd5>>,
    /// Version and release of the resulting binaries.
    #[serde(rename = "@versrel", skip_serializing_if = "Option::is_none")]
    pub versrel: Option<String>,
    /// Build counter for the version and release.
    #[serde(rename = "@bcnt", skip_serializing_if = "Option::is_none")]
    pub build_count: Option<WireValue<u64>>,
    /// Unix time of the build.
    #[serde(rename = "@time", skip_serializing_if = "Option::is_none")]
    pub time: Option<u64>,
    /// Elapsed build time in seconds, when recorded by the backend.
    #[serde(rename = "@duration", skip_serializing_if = "Option::is_none")]
    pub duration: Option<u64>,
}

/// Job history returned for a project or a repository architecture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "jobhistlist")]
pub struct JobHistList {
    /// Recorded jobs in server order.
    #[serde(rename = "jobhist", default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<JobHistoryEntry>,
}

/// A recorded job, including build failures and unchanged builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobHistoryEntry {
    /// Repository, supplied by the project-wide history endpoint.
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Target architecture, supplied by the project-wide history endpoint.
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Package or multibuild flavor.
    #[serde(rename = "@package")]
    pub package: MultibuildName,
    /// Revision of the sources.
    #[serde(rename = "@rev", skip_serializing_if = "Option::is_none")]
    pub rev: Option<WireValue<RevSpec>>,
    /// Checksum or Git revision of the sources.
    #[serde(rename = "@srcmd5", skip_serializing_if = "Option::is_none")]
    pub srcmd5: Option<WireValue<SrcMd5>>,
    /// Version and release used for the job.
    #[serde(rename = "@versrel", skip_serializing_if = "Option::is_none")]
    pub versrel: Option<String>,
    /// Build counter at the time of the job.
    #[serde(rename = "@bcnt", skip_serializing_if = "Option::is_none")]
    pub build_count: Option<WireValue<u64>>,
    /// Unix time at which the job became ready.
    #[serde(rename = "@readytime", skip_serializing_if = "Option::is_none")]
    pub ready_time: Option<WireValue<u64>>,
    /// Unix time at which the job started running.
    #[serde(rename = "@starttime", skip_serializing_if = "Option::is_none")]
    pub start_time: Option<WireValue<u64>>,
    /// Unix time at which the job finished.
    #[serde(rename = "@endtime", skip_serializing_if = "Option::is_none")]
    pub end_time: Option<WireValue<u64>>,
    /// Result of the job.
    #[serde(rename = "@code")]
    pub code: BuildOutcome,
    /// Worker endpoint, when recorded.
    #[serde(rename = "@uri", skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Identifier of the worker.
    #[serde(rename = "@workerid", skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    /// Architecture of the worker host.
    #[serde(rename = "@hostarch", skip_serializing_if = "Option::is_none")]
    pub host_arch: Option<WireValue<Arch>>,
    /// Why the scheduler started the build.
    #[serde(rename = "@reason", skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Checksum used to verify the fetched sources.
    #[serde(rename = "@verifymd5", skip_serializing_if = "Option::is_none")]
    pub verifymd5: Option<SrcMd5>,
}
