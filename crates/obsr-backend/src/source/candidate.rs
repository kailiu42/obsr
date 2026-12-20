//! Request-scoped inspection of the exact trees proposed by a source commit.

use bytes::Bytes;
use obsr_model::types::{FileName, PackageName, ProjectName, RepoName, Rev, Sha256, SrcMd5};
use obsr_storage_client::{StorageClient, v1 as wire};

use super::collaboration::ReadObservation;
use super::{SourceErrorKind, SourceFuture, SourceServiceError};

/// The caller's policy for ordinary commit dependencies and candidate control files.
///
/// Opt in with [`super::ServiceAccess::commit_policy`]. The caller still authorizes the
/// requested operation itself; these checks authorize its actual observed inputs.
pub trait CommitAccess: Sync {
    /// Authorizes a stable observation, including any relevant negative lookup.
    fn check_dependency<'a>(&'a self, observation: &'a ReadObservation) -> SourceFuture<'a, ()>;

    /// Checks one candidate in write order, including absent controls.
    fn validate_candidate<'a>(&'a self, candidate: &'a CommitCandidate<'_>)
    -> SourceFuture<'a, ()>;
}

/// Whether this tree is a staged predecessor, numbered revision or upload tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitCandidateKind {
    /// An implicit commit of the old upload, preceding the requested revision.
    Staged,
    /// The numbered revision requested by the caller.
    Revision,
    /// An upload pointer update, without a numbered revision.
    Upload,
}

/// The control slot to inspect within a specific candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitControl {
    /// The `_link` definition.
    Link,
    /// The `_aggregate` definition.
    Aggregate,
    /// The `_multibuild` definition.
    Multibuild,
}

impl CommitControl {
    fn filename(self) -> &'static str {
        match self {
            Self::Link => "_link",
            Self::Aggregate => "_aggregate",
            Self::Multibuild => "_multibuild",
        }
    }
}

/// Strong identity and size of a present candidate control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitControlInfo<'a> {
    /// SHA-256 of the exact blob proposed by this candidate.
    pub sha256: &'a Sha256,
    /// File size in bytes.
    pub size: u64,
}

/// Package revision actually selected by candidate link resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitLink<'a> {
    /// Project that owns the resolved target.
    pub project: &'a ProjectName,
    /// The selected package in that project.
    pub package: &'a PackageName,
    /// Stable target ID; absent when a missing link target was accepted.
    pub package_id: Option<i64>,
    /// Resolved numbered revision, when applicable.
    pub rev: Option<Rev>,
    /// Digest of the target's selected source tree.
    pub srcmd5: &'a SrcMd5,
    /// Base tree for a branch link, if declared.
    pub baserev: Option<&'a SrcMd5>,
    /// Whether the link follows the target's latest revision.
    pub floating: bool,
    /// Whether the link accepts an absent target.
    pub missingok: bool,
}

/// Resolved repository mapping for an aggregate entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitRepositoryMap<'a> {
    /// Project owning the source repository.
    pub project: &'a ProjectName,
    /// Source repository, if explicitly selected.
    pub source: Option<&'a RepoName>,
    /// Destination repository, if explicitly selected.
    pub target: Option<&'a RepoName>,
    /// Presence of the named source repository, absent for a wildcard.
    pub source_exists: Option<bool>,
    /// Presence of the named destination repository, absent for a wildcard.
    pub target_exists: Option<bool>,
}

impl<'a> From<&'a wire::CommitRepositoryMap> for CommitRepositoryMap<'a> {
    fn from(repo: &'a wire::CommitRepositoryMap) -> Self {
        Self {
            project: &repo.project,
            source: repo.source.as_ref(),
            target: repo.target.as_ref(),
            source_exists: repo.source_exists,
            target_exists: repo.target_exists,
        }
    }
}

/// Access to one candidate's immutable controls and actual references during authorization.
#[derive(Debug)]
pub struct CommitCandidate<'a> {
    pub(super) storage: &'a StorageClient,
    pub(super) project: &'a ProjectName,
    pub(super) package: &'a PackageName,
    pub(super) package_id: i64,
    pub(super) proposed: &'a wire::CommitCandidate,
}

impl CommitCandidate<'_> {
    /// The requested project that would receive the tree.
    pub fn project(&self) -> &ProjectName {
        self.project
    }

    /// The requested package that would receive the tree.
    pub fn package(&self) -> &PackageName {
        self.package
    }

    /// The stable incarnation that would receive the proposed tree.
    pub fn package_id(&self) -> i64 {
        self.package_id
    }

    /// The tree's place in the commit.
    pub fn kind(&self) -> CommitCandidateKind {
        match self.proposed.kind {
            wire::CommitCandidateKind::Staged => CommitCandidateKind::Staged,
            wire::CommitCandidateKind::Revision => CommitCandidateKind::Revision,
            wire::CommitCandidateKind::Upload => CommitCandidateKind::Upload,
        }
    }

    fn blob(&self, control: CommitControl) -> Option<&wire::BlobInfo> {
        match control {
            CommitControl::Link => self.proposed.link.as_ref(),
            CommitControl::Aggregate => self.proposed.aggregate.as_ref(),
            CommitControl::Multibuild => self.proposed.multibuild.as_ref(),
        }
    }

    /// Reports `None` when the resulting tree has no file in this slot.
    pub fn control(&self, control: CommitControl) -> Option<CommitControlInfo<'_>> {
        self.blob(control).map(|blob| CommitControlInfo {
            sha256: &blob.sha256,
            size: blob.size,
        })
    }

    /// Reads the exact candidate object, not the committed head or live upload.
    ///
    /// # Errors
    /// Rejects digests not bound to this slot of this candidate, and fails if
    /// the immutable storage object cannot be read or verified.
    pub async fn read_control(
        &self,
        control: CommitControl,
        sha256: &Sha256,
    ) -> Result<Bytes, SourceServiceError> {
        let blob = self
            .blob(control)
            .filter(|blob| blob.sha256 == *sha256)
            .ok_or_else(|| {
                SourceServiceError::new(
                    SourceErrorKind::NotFound,
                    "candidate_blob_not_found",
                    "control digest is not part of this commit candidate",
                )
            })?;
        let filename = FileName::try_from(control.filename()).expect("static control filename");
        self.storage
            .read_commit_blob(self.project, self.package, &filename, blob)
            .await?
            .ok_or_else(|| {
                SourceServiceError::new(
                    SourceErrorKind::Conflict,
                    "stale_revision",
                    "candidate control no longer matches its observed digest",
                )
            })
    }

    /// Actual link targets in resolution order.
    pub fn links(&self) -> impl Iterator<Item = CommitLink<'_>> {
        self.proposed.links.iter().map(|link| CommitLink {
            project: &link.project,
            package: &link.package,
            package_id: link.package_id,
            rev: link.rev,
            srcmd5: &link.srcmd5,
            baserev: link.baserev.as_ref(),
            floating: link.floating,
            missingok: link.missingok,
        })
    }

    /// Repository selectors and the existence of each named endpoint.
    pub fn repositories(&self) -> impl Iterator<Item = CommitRepositoryMap<'_>> {
        self.proposed
            .repositories
            .iter()
            .map(CommitRepositoryMap::from)
    }
}
