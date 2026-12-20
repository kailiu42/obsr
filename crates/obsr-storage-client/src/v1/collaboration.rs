//! The storage protocol for pinned source collaboration commands.

use obsr_model::types::{
    LinkRev, Login, PackageName, ProjectName, Rev, RevSpec, Sha256, SrcMd5, VRev,
};
use serde::{Deserialize, Serialize};

use super::ErrorBody;

/// A source identity, never a build flavor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePackage {
    pub project: ProjectName,
    pub package: PackageName,
}

/// A stable lookup, including precedence misses, and the versions selected from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadObservation {
    pub project: ProjectName,
    pub package: Option<PackageName>,
    pub project_id: Option<i64>,
    pub package_id: Option<i64>,
    pub shard: Option<i64>,
    pub selections: Vec<ReadSelection>,
    /// Binds authorization-relevant metadata without returning it in the protocol.
    pub metadata: Sha256,
}

/// The version requested and the exact revision or upload found by that selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSelection {
    pub selector: String,
    pub rev: Option<Rev>,
    pub srcmd5: Option<SrcMd5>,
    pub upload: Option<SrcMd5>,
}

/// A source-dependent failure to release only after the accompanying read gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandFailure {
    pub status: u16,
    pub body: ErrorBody,
}

/// A discovery phase, not an authorization decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observed<T> {
    pub read: Vec<ReadObservation>,
    pub outcome: Result<T, CommandFailure>,
}

/// The target gate for a mutation whose discovery could not finish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationTarget {
    pub source: SourcePackage,
    pub source_project_id: Option<i64>,
    pub source_package_id: Option<i64>,
    pub target: SourcePackage,
    pub project_id: Option<i64>,
    pub package_id: Option<i64>,
    pub head: Option<Rev>,
    pub upload: Option<SrcMd5>,
    pub update_project_meta: bool,
    pub new_project_noaccess: bool,
    /// Binds the target's metadata and write conditions even on failure.
    pub fingerprint: Sha256,
}

/// Read dependencies and, if known, the target of an unsuccessful discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationDiscovery {
    pub preview: Observed<MutationPreview>,
    pub failed_target: Option<MutationTarget>,
}

/// Options for target-side copy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyOptions {
    pub target: SourcePackage,
    pub source: SourcePackage,
    pub orev: Option<RevSpec>,
    pub olinkrev: Option<LinkRev>,
    pub expand: bool,
    pub keeplink: bool,
}

/// Options for source-side independent branching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchOptions {
    pub source: SourcePackage,
    pub target_project: Option<ProjectName>,
    pub target_package: Option<PackageName>,
    pub rev: Option<RevSpec>,
    pub linkrev: Option<LinkRev>,
    pub ignoredevel: bool,
    pub force: bool,
    pub noaccess: bool,
    /// Instance policy for creating projects; never changes an existing project.
    #[serde(default)]
    pub protect_new_project: bool,
    pub missingok: bool,
    pub newinstance: bool,
    pub add_repositories: bool,
}

/// Options for source and link diff. An omitted old identity is not an explicit latest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffOptions {
    pub new: SourcePackage,
    pub old_project: Option<ProjectName>,
    pub old_package: Option<PackageName>,
    pub rev: Option<RevSpec>,
    pub orev: Option<RevSpec>,
    pub linkrev: Option<LinkRev>,
    /// Old link selector, including the diff-specific `linkrev` alias.
    pub olinkrev: Option<String>,
    pub link_diff: bool,
    pub expand: bool,
    pub meta: bool,
    pub missingok: bool,
    pub files: Vec<String>,
    pub unified: bool,
    pub xml: bool,
    pub file_limit: Option<usize>,
    pub tar_limit: Option<usize>,
    pub with_issues: bool,
    pub only_issues: bool,
}

/// A mutation command and its audit context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceMutation {
    pub operation: Mutation,
    pub user: Login,
    pub comment: Option<String>,
    pub request_id: Option<u64>,
    pub expected_rev: Option<Rev>,
}

/// Supported source mutations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Mutation {
    Copy(CopyOptions),
    Branch(BranchOptions),
}

/// Canonical metadata bytes rendered by the caller from the exact normalized plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderedMetadata {
    pub fingerprint: Sha256,
    pub project: Option<String>,
    pub package: Option<String>,
}

/// The state and conditions to authorize before handing control to the receiving shard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationPreview {
    pub fingerprint: Sha256,
    pub metadata: Sha256,
    pub target_shard: i64,
    pub source: SourcePackage,
    pub source_project_id: Option<i64>,
    pub source_package_id: Option<i64>,
    pub source_shard: Option<i64>,
    pub target: SourcePackage,
    pub project_id: Option<i64>,
    pub package_id: Option<i64>,
    pub head: Option<Rev>,
    pub upload: Option<SrcMd5>,
    pub update_project_meta: bool,
    /// Whether this operation will create a project with access disabled.
    pub new_project_noaccess: bool,
}

/// A staged, invisible mutation with its source service prerequisites.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedMutation {
    pub fingerprint: Sha256,
    pub read: Vec<ReadObservation>,
}

/// Audit fields and real names of a published source revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationResult {
    pub source: SourcePackage,
    pub target: SourcePackage,
    pub rev: Rev,
    pub srcmd5: SrcMd5,
    pub vrev: Option<VRev>,
    pub version: Option<String>,
    pub time: i64,
}

/// An authorized optimistic mutation phase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardedMutation {
    pub request: SourceMutation,
    pub preview: Sha256,
    pub apply: Option<(Sha256, RenderedMetadata)>,
}

/// Data to authorize before source diff payloads are read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffPreview {
    pub fingerprint: Sha256,
    pub read: Vec<ReadObservation>,
}

/// Initial diff discovery or rendering of the previously authorized versions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffRequest {
    pub options: DiffOptions,
    pub approved: Option<Sha256>,
}

/// Either an authorization preview or a finished text/XML payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DiffResponse {
    Preview(DiffPreview),
    Rendered { body: String },
}
