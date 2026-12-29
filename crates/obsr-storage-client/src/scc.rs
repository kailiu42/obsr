//! Internal storage protocol for SCC repository views and exact job inputs.

use std::collections::{BTreeMap, BTreeSet};

use obsr_model::{
    scc::{ArtifactRef, Generation, ViewRevision},
    types::{Arch, Attempt, FileName, JobId, Md5, MultibuildName, Producer, Prpa, Sha256, SrcMd5},
};
use serde::{Deserialize, Serialize};

use crate::ShardId;

mod topology;
pub use topology::{Component, ReconcileRequest};

/// Maximum size of a serialized job input manifest.
pub const MAX_INPUT_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of an immutable repository view manifest.
pub const MAX_VIEW_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
/// Maximum size of a single freeze or verification request and its response.
pub const MAX_INPUT_OPERATION_BYTES: usize = 8 * 1024;
/// Maximum size of a scheduler repository mutation or snapshot request.
pub const MAX_SCC_SCHEDULER_REQUEST_BYTES: usize = 16 * 1024 * 1024;
/// Maximum snapshot response: two view manifests plus the changed-producer index.
pub const MAX_SCC_SNAPSHOT_BYTES: usize = 3 * MAX_VIEW_MANIFEST_BYTES;
/// Response header advertising the scheduler SCC storage contract.
pub const SCC_SCHEDULER_VERSION_HEADER: &str = "x-obsr-scc-scheduler";
/// Current scheduler SCC storage contract version.
pub const SCC_SCHEDULER_VERSION: &str = "1";

/// Exact public catalog selection whose bytes are not yet immutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyInput {
    /// Solver package name, as recorded in the job's dependency.
    pub name: String,
    /// Origin of the selected file, including its repository architecture.
    pub prpa: Prpa,
    /// Producer selected by the solver.
    pub producer: Producer,
    /// Full stored basename, not a `:full` alias.
    pub filename: FileName,
    /// SHA-256 recorded in the selected catalog entry.
    pub sha256: Sha256,
    /// Exact length recorded in the selected catalog entry.
    pub size: u64,
    /// Owning repository shard from the solver's view.
    pub shard: ShardId,
}

impl LegacyInput {
    /// Checks metadata that must be valid before the source is opened.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.name.is_empty() && self.shard.0 > 0 && i64::try_from(self.size).is_ok()
    }

    /// Checks that a frozen reference preserves the exact catalog selection.
    #[must_use]
    pub fn matches(&self, input: &FixedInput) -> bool {
        input.is_valid()
            && input.name == self.name
            && input.prpa == self.prpa
            && input.producer == self.producer
            && input.filename == self.filename
            && input.sha256 == self.sha256
            && input.size == self.size
            && input.shard == self.shard.0
    }
}

/// Source of an exact dependency in a newly assembled SCC job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputSelection {
    /// Bootstrap from the current legacy catalog, only if the selected entry still matches.
    Legacy(LegacyInput),
    /// Reuse and verify an existing immutable object.
    Fixed(FixedInput),
}

/// The caller's architecture leadership token, checked by PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerEpoch {
    /// Architecture covered by the token.
    pub arch: Arch,
    /// Epoch obtained from the leader elector.
    pub epoch: i64,
}

/// Optimistic version of a persisted run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunVersion {
    /// Run identity.
    pub id: i64,
    /// External-input generation.
    pub generation: Generation,
    /// Solver-input and state revision.
    pub revision: i64,
}

/// Solver observations used to fence a publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    /// Exact run being published.
    pub run: RunVersion,
    /// Stable pointer observed by the solver.
    pub stable: Option<ViewRevision>,
}

/// All public source and solver inputs that must still match at publication.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Promotion {
    /// The private view that was just compared.
    pub guard: Guard,
    /// Solver generations by durable repository ID.
    pub repositories: std::collections::BTreeMap<i64, u64>,
    /// Exact source revisions behind the component.
    pub source_heads:
        std::collections::BTreeMap<i64, (obsr_model::types::Rev, obsr_model::types::SrcMd5)>,
    /// Effective prjconf text by project ID.
    pub configs: std::collections::BTreeMap<i64, Option<String>>,
}

/// Target, leadership and preconditions for a scheduler storage operation.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerRequest<T, P = Prpa, E = SchedulerEpoch> {
    /// Repository target.
    pub prpa: P,
    /// Leadership token.
    pub epoch: E,
    /// Operation-specific preconditions.
    pub operation: T,
}

/// Selections to protect and store on the consumer shard.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareRequest<T, P = Prpa> {
    /// Consumer target.
    pub prpa: P,
    /// Exact selections in solver order.
    pub selections: T,
}

/// Stable repository with one run's private results merged over it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Owner of the immutable files and metadata objects.
    pub shard: ShardId,
    /// Current stable pointer, even if the run was assembled over a previous base.
    pub stable: Option<ViewRevision>,
    /// Exact candidate pointer, absent if the run has no results.
    pub candidate: Option<ViewRevision>,
    /// Producers whose binary files have a private replacement.
    pub changed: BTreeSet<MultibuildName>,
    /// Effective immutable results, by producer.
    pub packages: BTreeMap<MultibuildName, SnapshotPackage>,
    /// Metadata from completed unchanged attempts in the private candidate.
    pub last: BTreeMap<MultibuildName, SnapshotSuccess>,
}

/// Files and successful metadata of a producer.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPackage {
    /// Indexed files and their exact backing objects.
    pub files: Vec<SnapshotFile>,
    /// Last successful metadata, if a build produced this result.
    pub success: Option<SnapshotSuccess>,
}

/// Indexed immutable file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFile {
    /// Stored basename.
    pub filename: FileName,
    /// Exact SHA-256.
    pub sha256: Sha256,
    /// Exact byte length.
    pub size: u64,
    /// Backing object on the snapshot shard.
    pub artifact: ArtifactRef,
    /// Header facts for an installable package, absent for supplementary files.
    pub package: Option<SnapshotHeader>,
}

/// Indexed header of an installable result.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotHeader {
    /// Binary package name.
    pub name: String,
    /// Package epoch.
    pub epoch: u32,
    /// Package version.
    pub version: String,
    /// Package release.
    pub release: String,
    /// Header architecture.
    pub arch: Arch,
    /// Header checksum.
    pub hdrmd5: Md5,
    /// Indexed header dependencies.
    pub deps: SnapshotDeps,
}

/// Indexed dependency capabilities and source identity.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotDeps {
    /// Provided capabilities.
    pub provides: Vec<String>,
    /// Required capabilities.
    pub requires: Vec<String>,
    /// Conflicting capabilities.
    pub conflicts: Vec<String>,
    /// Replaced capabilities.
    pub obsoletes: Vec<String>,
    /// Recommended capabilities.
    pub recommends: Vec<String>,
    /// Suggested capabilities.
    pub suggests: Vec<String>,
    /// Supplemented capabilities.
    pub supplements: Vec<String>,
    /// Enhanced capabilities.
    pub enhances: Vec<String>,
    /// Source package identity from the header.
    pub source: Option<String>,
}

/// Exact metadata and build identity for a completed attempt.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSuccess {
    /// Source checksum.
    pub srcmd5: SrcMd5,
    /// Metadata checksum.
    pub meta_md5: Md5,
    /// Attempt whose consumed inputs produced the metadata.
    pub job_id: JobId,
    /// Attempt number.
    pub job_attempt: Attempt,
    /// Whether the latest attempt metadata is synthetic.
    pub is_fake: bool,
    /// Metadata text or its immutable backing object.
    pub contents: SnapshotMeta,
}

/// Storage of an exact metadata document.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotMeta {
    /// UTF-8 metadata text.
    Inline(String),
    /// Exact UTF-8 metadata object on the snapshot shard.
    Object(ArtifactRef),
}

/// Immutable manifest and the preparation whose lifetime guards it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareResponse {
    /// Durable exact manifest.
    pub reference: ArtifactRef,
    /// Database preparation identity.
    pub pin_id: i64,
}

/// One immutable file selected in the solve recorded for a bounded job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedInput {
    /// Solver package name, as recorded in the job's dependency.
    pub name: String,
    /// Origin of the selected file, including its repository architecture.
    pub prpa: Prpa,
    /// Producer selected by the solver.
    pub producer: Producer,
    /// Full stored basename, not a `:full` alias.
    pub filename: FileName,
    /// SHA-256 expected in the worker's response.
    pub sha256: Sha256,
    /// Exact length in bytes.
    pub size: u64,
    /// Immutable object to serve, on `shard`.
    pub artifact: ArtifactRef,
    /// Repository shard holding the immutable object.
    pub shard: i64,
}

impl FixedInput {
    /// Checks that the advertised file matches the reference and its storage class.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.name.is_empty()
            && self.shard > 0
            && self.artifact.is_valid()
            && self.artifact.key.strip_prefix("scc/objects/") == Some(self.sha256.as_str())
            && self.artifact.sha256 == self.sha256.as_str()
            && u64::try_from(self.artifact.size_bytes) == Ok(self.size)
    }
}
