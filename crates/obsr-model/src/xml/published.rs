//! Publication status and download locations for published repositories.

use serde::{Deserialize, Serialize};

use crate::types::{ProjectName, PublishCode, RepoName};

/// Download location of a published repository or one of its media.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "publishedpath")]
pub struct PublishedPath {
    /// Project owning the repository.
    #[serde(rename = "@project")]
    pub project: ProjectName,
    /// Name of the published repository.
    #[serde(rename = "@repository")]
    pub repository: RepoName,
    /// Requested medium, when specified.
    #[serde(rename = "@medium", skip_serializing_if = "Option::is_none")]
    pub medium: Option<String>,
    /// Path reported by the publisher's repository mapping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Public download URL, when configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Status of a repository's publication, regardless of architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "status")]
pub struct PublishedRepoStatus {
    /// State reported by the publisher.
    #[serde(rename = "@code")]
    pub code: PublishCode,
    /// Explanation supplied by the publisher.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Unix time at which publication started.
    #[serde(rename = "starttime", skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
    /// Unix time at which publication ended.
    #[serde(rename = "endtime", skip_serializing_if = "Option::is_none")]
    pub end_time: Option<u64>,
    /// Publication attempt identifier, reported as `buildid` on the wire.
    #[serde(rename = "buildid", skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
}
