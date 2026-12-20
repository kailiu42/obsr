//! The storage protocol for pinned source collaboration commands.

use obsr_model::types::{
    LinkRev, Login, MultibuildName, PackageName, ProjectName, Rev, RevSpec, Sha256, SrcMd5, VRev,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256 as Sha256Hasher};

use super::{BlobInfo, CommitRepositoryMap, ErrorBody, matches_sha256};

/// Maximum size of an aggregate manifest used for mutation authorization.
pub const MAX_AGGREGATE_BYTES: u64 = 64 * 1024;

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

/// A staged, invisible mutation and the dependencies to authorize in-process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedMutation {
    pub authorization: MutationAuthorization,
    pub read: Vec<ReadObservation>,
}

/// Authorization facts bound to one prepared collaboration mutation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationAuthorization {
    /// Value to echo in the apply phase after checking the candidate.
    pub fingerprint: Sha256,
    /// The effective aggregate, not necessarily a file in the raw tree.
    pub candidate: AggregateCandidate,
    /// Fingerprint of the final normalized target project metadata.
    pub project_meta: Sha256,
}

/// The binary inputs selected by one package reference in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateInput {
    /// Effective source project (defaulting to the destination project).
    pub project: ProjectName,
    /// Base package or selected flavor.
    pub package: MultibuildName,
}

/// The effective aggregate manifest at the destination, including explicit absence.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "manifest", rename_all = "snake_case")]
pub enum AggregateCandidate {
    Absent,
    Present {
        blob: BlobInfo,
        // A not-yet-created project may have no project route. Carry the bounded
        // bytes from preparation instead of resolving the name again to fetch them.
        bytes: Vec<u8>,
        inputs: Vec<AggregateInput>,
        repositories: Vec<CommitRepositoryMap>,
    },
}

impl std::fmt::Debug for AggregateCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Present {
                blob,
                inputs,
                repositories,
                ..
            } => f
                .debug_struct("Present")
                .field("blob", blob)
                .field("inputs", inputs)
                .field("repositories", repositories)
                .finish_non_exhaustive(),
        }
    }
}

impl AggregateCandidate {
    /// Confirms the inline manifest is bounded and matches its immutable blob reference.
    #[must_use]
    pub fn verified(&self) -> bool {
        match self {
            Self::Absent => true,
            Self::Present { blob, bytes, .. } => {
                blob.size <= MAX_AGGREGATE_BYTES
                    && usize::try_from(blob.size) == Ok(bytes.len())
                    && matches_sha256(&Sha256Hasher::digest(bytes), &blob.sha256)
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_manifest_requires_the_prepared_bytes_and_size() {
        let mut candidate = AggregateCandidate::Present {
            blob: BlobInfo {
                md5: "900150983cd24fb0d6963f7d28e17f72"
                    .parse()
                    .expect("MD5 of abc"),
                sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    .parse()
                    .expect("SHA-256 of abc"),
                size: 3,
            },
            bytes: b"abc".to_vec(),
            inputs: Vec::new(),
            repositories: Vec::new(),
        };
        assert!(candidate.verified());
        if let AggregateCandidate::Present { bytes, .. } = &mut candidate {
            bytes[0] = b'd';
        }
        assert!(
            !candidate.verified(),
            "same-length bytes must match SHA-256"
        );
        if let AggregateCandidate::Present { bytes, blob, .. } = &mut candidate {
            bytes[0] = b'a';
            blob.size = 4;
        }
        assert!(!candidate.verified(), "declared length must match");
    }

    #[test]
    fn absent_aggregate_is_explicit_not_a_missing_prepare_field() {
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let mut body = serde_json::json!({
            "fingerprint": digest,
            "project_meta": digest,
            "candidate": { "manifest": "absent" }
        });
        assert!(matches!(
            serde_json::from_value::<MutationAuthorization>(body.clone())
                .expect("explicit absent manifest")
                .candidate,
            AggregateCandidate::Absent
        ));
        body.as_object_mut()
            .expect("prepare object")
            .remove("candidate");
        assert!(serde_json::from_value::<MutationAuthorization>(body).is_err());
    }
}
