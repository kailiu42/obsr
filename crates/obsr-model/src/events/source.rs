use serde::{Deserialize, Serialize};

use crate::types::{PackageName, ProjectName, Rev, SrcMd5};

use super::EventPayload;

/// Kind of source change understood by `source.changed` v1.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceChange {
    /// A revision of the package sources was committed.
    Commit,
    /// Package metadata changed.
    Meta,
    /// A package was deleted.
    Deleted,
}

/// Identifies a source package change that the scheduler must process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SourceChangedV1 {
    /// Project containing the package.
    pub project: ProjectName,
    /// Changed source package, without a build flavor.
    pub package: PackageName,
    /// Kind of change.
    pub change: SourceChange,
    /// Source revision, when supplied by the producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<Rev>,
    /// Source tree digest, when supplied by the producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srcmd5: Option<SrcMd5>,
}

impl SourceChangedV1 {
    /// Creates a package change notification without revision or digest details.
    #[must_use]
    pub fn new(project: ProjectName, package: PackageName, change: SourceChange) -> Self {
        Self {
            project,
            package,
            change,
            rev: None,
            srcmd5: None,
        }
    }
}

impl EventPayload for SourceChangedV1 {
    const TYPE: &'static str = "source.changed";
    const VERSION: u16 = 1;
}
