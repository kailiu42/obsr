use serde::{Deserialize, Serialize};

use crate::scm::CommitSha;
use crate::service::{ServiceMark, ServiceRunId};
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

/// Invalidates cached source service state; consumers reread the current revision and run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SourceServiceChangedV1 {
    /// Project containing the package.
    pub project: ProjectName,
    /// Source package, without a build flavor.
    pub package: PackageName,
    /// Source revision associated with the changed run, not necessarily HEAD.
    pub rev: Rev,
    /// Changed service run.
    pub run_id: ServiceRunId,
    /// Service expansion key for the revision.
    pub mark: ServiceMark,
}

impl SourceServiceChangedV1 {
    /// Creates an invalidation for the service state of a source revision.
    #[must_use]
    pub fn new(
        project: ProjectName,
        package: PackageName,
        rev: Rev,
        run_id: ServiceRunId,
        mark: ServiceMark,
    ) -> Self {
        Self {
            project,
            package,
            rev,
            run_id,
            mark,
        }
    }
}

impl EventPayload for SourceServiceChangedV1 {
    const TYPE: &'static str = "source.service.changed";
    const VERSION: u16 = 1;
}

/// Identifies the new snapshot of a Yocto layer or BitBake project.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct LayerSyncedV1 {
    /// Project that owns the synchronized source.
    pub project: ProjectName,
    /// Git commit captured by the snapshot.
    pub commit_sha: CommitSha,
    /// New snapshot identity.
    pub snapshot_id: i64,
}

impl LayerSyncedV1 {
    /// Creates a layer synchronization notification.
    #[must_use]
    pub fn new(project: ProjectName, commit_sha: CommitSha, snapshot_id: i64) -> Self {
        Self {
            project,
            commit_sha,
            snapshot_id,
        }
    }
}

impl EventPayload for LayerSyncedV1 {
    const TYPE: &'static str = "layer.synced";
    const VERSION: u16 = 1;
}

/// Invalidates a Yocto project's composition configuration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct YoctoConfigChangedV1 {
    /// Project that owns the changed configuration.
    pub project: ProjectName,
    /// New configuration revision.
    pub revision: i64,
}

impl YoctoConfigChangedV1 {
    /// Creates a composition configuration notification.
    #[must_use]
    pub fn new(project: ProjectName, revision: i64) -> Self {
        Self { project, revision }
    }
}

impl EventPayload for YoctoConfigChangedV1 {
    const TYPE: &'static str = "yocto.config.changed";
    const VERSION: u16 = 1;
}
