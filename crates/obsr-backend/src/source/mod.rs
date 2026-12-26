//! Source operations used by the public API after authorizing the caller.

mod build_error;
mod candidate;
pub mod collaboration;
mod deletion;
mod error;
pub mod layers;
mod listing;
mod metadata;
mod pin;
pub mod release;
mod service;
mod services;

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;

use bytes::Bytes;
use futures_util::Stream;
use obsr_db::source::Visibility;
use obsr_db::source::packages::{Package, PackageMetaSpec};
use obsr_db::source::prjconf::{NewProjectConfig, ProjectConfigRevision};
use obsr_db::source::project_services::{NewProjectService, ProjectServiceRevision};
use obsr_db::source::projects::{Project, ProjectMetaSpec};
use obsr_model::service::ServiceMark;
use obsr_model::types::{
    FileName, LinkRev, Login, Md5, PackageName, ProjectName, Rev, RevSpec, Sha256,
};
use obsr_model::xml::revision::Revision;
use obsr_model::xml::{Directory, RevisionList};

pub use candidate::{
    CommitAccess, CommitCandidate, CommitCandidateKind, CommitControl, CommitControlInfo,
    CommitLink, CommitRepositoryMap,
};
pub use deletion::{
    ArchiveImpact, DeleteMode, DeleteOptions, MetaRenderer, MetaVersion, PackageArchiveCondition,
    PackageArchivePreview, PackageIdentity, ProjectArchiveCondition, ProjectArchivePreview,
};
pub use error::{SourceErrorKind, SourceServiceError};
pub use metadata::render_package_meta;
pub use pin::{ExpansionPin, HopPin, SourcePin, StoredTreePin};
pub use service::BackendSourceService;

/// One source operation, borrowing its arguments until completion.
pub type SourceFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, SourceServiceError>> + Send + 'a>>;

/// An owned byte stream for source uploads and downloads.
pub type SourceStream = Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>;

/// Authorizes an inherited source service dependency before its definition is used.
///
/// The API must authorize the command's own target separately. A project-only
/// dependency does not imply access to every package in that project.
pub trait ServiceAccess: Sync {
    /// Checks read access to one project or to one package within that project.
    fn check<'a>(
        &'a self,
        project: &'a ProjectName,
        package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()>;

    /// Enables exact dependency and control validation for ordinary source writes.
    ///
    /// `None` keeps the legacy service-authorization policy. New callers that
    /// must authorize package controls supply a policy explicitly.
    fn commit_policy(&self) -> Option<&dyn CommitAccess> {
        None
    }

    /// Authorizes the exact observed source identity before releasing a collaboration result.
    /// Callers can override this to check stable IDs instead of resolving names again.
    fn check_observed<'a>(
        &'a self,
        observation: &'a collaboration::ReadObservation,
    ) -> SourceFuture<'a, ()> {
        let exists = if observation.package.is_some() {
            observation.package_id.is_some()
        } else {
            observation.project_id.is_some()
        };
        if exists {
            self.check(&observation.project, observation.package.as_ref())
        } else {
            Box::pin(async { Ok(()) })
        }
    }
}

/// A single requested interval of a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// Both bounds are zero-based and inclusive.
    Inclusive {
        /// Index of the first byte.
        start: u64,
        /// Index of the last byte.
        end: u64,
    },
    /// All bytes starting at the given index.
    From(u64),
    /// The given number of bytes from the end of the file.
    Suffix(u64),
}

impl ByteRange {
    fn wire(self) -> obsr_storage_client::v1::ByteRange {
        use obsr_storage_client::v1::ByteRange as Wire;
        match self {
            Self::Inclusive { start, end } => Wire::Inclusive { start, end },
            Self::From(start) => Wire::From(start),
            Self::Suffix(length) => Wire::Suffix(length),
        }
    }
}

/// The selected interval, or the file length if it did not satisfy a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentRange {
    /// A successfully selected interval.
    Satisfied {
        /// Zero-based first byte.
        start: u64,
        /// Zero-based last byte, inclusive.
        end: u64,
        /// Length of the file before slicing.
        complete_length: u64,
    },
    /// None of the requested bytes exist.
    Unsatisfied {
        /// Length of the complete file.
        complete_length: u64,
    },
}

impl ContentRange {
    fn from_wire(range: obsr_storage_client::v1::ContentRange) -> Self {
        use obsr_storage_client::v1::ContentRange as WireRange;
        match range {
            WireRange::Satisfied {
                start,
                end,
                complete_length,
            } => Self::Satisfied {
                start,
                end,
                complete_length,
            },
            WireRange::Unsatisfied { complete_length } => Self::Unsatisfied { complete_length },
        }
    }
}

impl fmt::Display for ContentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Satisfied {
                start,
                end,
                complete_length,
            } => {
                write!(f, "bytes {start}-{end}/{complete_length}")
            }
            Self::Unsatisfied { complete_length } => write!(f, "bytes */{complete_length}"),
        }
    }
}

/// Recognized source options whose behavior is deferred.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeferredOptions {
    /// Retain the `_link` while checking in expanded files.
    pub keeplink: bool,
    /// Repair broken links while checking in expanded files.
    pub repairlink: bool,
    /// Look for the last working expansion.
    pub lastworking: bool,
    /// Expand a link without applying its patches.
    pub emptylink: bool,
    /// Select a revision by its timestamp.
    pub time: Option<u64>,
}

impl DeferredOptions {
    fn check(self) -> Result<(), SourceServiceError> {
        for (active, name) in [
            (self.keeplink, "keeplink"),
            (self.repairlink, "repairlink"),
            (self.lastworking, "lastworking"),
            (self.emptylink, "emptylink"),
            (self.time.is_some(), "time"),
        ] {
            if active {
                return Err(SourceServiceError::unsupported(name));
            }
        }
        Ok(())
    }
}

/// Selects the source or metadata tree to list or open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadOptions {
    /// A source revision number, digest, `latest`, `build`, `upload`, or `repository`.
    /// If omitted, staged sources take precedence over the committed head.
    ///
    /// In metadata mode, the choices are a decimal revision number, a metadata
    /// `srcmd5`, or `latest`. Omitting the selector reads the latest metadata revision.
    pub rev: Option<RevSpec>,
    /// Select the linked source tree's expanded files.
    pub expand: bool,
    /// Override the first source link's target revision.
    pub linkrev: Option<LinkRev>,
    /// Select the package's `_meta` history, or the project's when the package is `_project`.
    /// Metadata reads do not resolve links or fall back to current normalized metadata.
    pub meta: bool,
    /// Deferred options are rejected before loading a tree.
    pub deferred: DeferredOptions,
}

/// Selects a directory for a read that never materializes source links in storage.
pub type PureRead = ReadOptions;

/// Directory contents and the observed identities needed to authorize and replay the read.
#[derive(Debug)]
pub struct PureDirectory {
    /// Selected directory. Ephemeral files need not have a storage modification time.
    pub directory: Directory,
    /// Actual file selected by the `_multibuild` alias in an effective source view.
    pub effective_multibuild: Option<FileName>,
    /// Replay identity for the files in `directory`. `None` means this view
    /// cannot be replayed as a pure read; do not fall back to `open_file`.
    pub pin: Option<SourcePin>,
    /// Authorization observations, including inheritance and negative lookups.
    /// Carry these in a revision-bound handle and reauthorize them on each read.
    pub read: Vec<collaboration::ReadObservation>,
}

/// A normalized metadata update and the matching XML snapshot supplied by the API.
#[derive(Debug)]
pub struct MetaUpdate<'a, T> {
    /// Validated project or package metadata to store as the current state.
    pub spec: &'a T,
    /// Exact `_meta` bytes to store in history without re-rendering.
    pub xml: &'a [u8],
    /// Login making the change.
    pub user: &'a Login,
    /// Optional commit message.
    pub comment: Option<&'a str>,
    /// Accepted request that caused the change.
    pub request_id: Option<u64>,
}

/// Audit data and optimistic concurrency guard for a source change.
#[derive(Debug, Clone, Copy)]
pub struct CommitOptions<'a> {
    /// Login making the change.
    pub user: &'a Login,
    /// Optional commit message.
    pub comment: Option<&'a str>,
    /// Accepted request that caused the change.
    pub request_id: Option<u64>,
    /// Expected head revision; zero requires an empty history.
    /// When set, numbered full and delta commits return `Conflict` (`upload_pending`)
    /// if an upload is pending, leaving the staged tree intact.
    pub expected_rev: Option<Rev>,
    /// Deferred options are rejected before writing any files.
    pub deferred: DeferredOptions,
}

/// The effect of uploading a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadTarget {
    /// Upload the blob for a later commitfilelist, without changing the source tree.
    Repository,
    /// Update the uncommitted upload tree.
    Upload,
    /// Commit the file to a new revision.
    Commit,
}

/// The tree to update when committing a file list or deleting a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitTarget {
    /// Create a numbered source revision.
    Revision,
    /// Update the staged source tree.
    Upload,
}

/// An entry in the file list submitted for a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitEntry {
    /// Source file name.
    pub name: FileName,
    /// MD5 of the file content.
    pub md5: Md5,
    /// Optional SHA-256 checksum in OBS `sha256:` notation.
    pub hash: Option<String>,
}

/// A bounded read of a blob by file name and content checksum.
#[derive(Debug, Clone, Copy)]
pub struct BlobRead<'a> {
    /// Source file name used to store the blob.
    pub name: &'a FileName,
    /// MD5 of the complete file.
    pub md5: &'a Md5,
    /// Maximum number of bytes to buffer.
    pub max_len: u64,
}

/// A streaming single-file write.
#[derive(Debug, Clone, Copy)]
pub struct UploadFile<'a> {
    /// Source file name.
    pub name: &'a FileName,
    /// Destination for the file.
    pub target: UploadTarget,
    /// If given, reject a body that does not match this hash.
    pub digest: Option<&'a Sha256>,
    /// Audit data and revision guard for changes to the source tree.
    pub commit: CommitOptions<'a>,
}

/// Result of uploading a file and optionally updating the source tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileUpload {
    /// Digests and length of the uploaded blob.
    pub blob: BlobInfo,
    /// Updated tree; absent when only uploading to the blob repository.
    pub directory: Option<Directory>,
}

/// Representation metadata of the content received during a file upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobInfo {
    /// Content-addressing checksum.
    pub md5: Md5,
    /// Integrity checksum.
    pub sha256: Sha256,
    /// File length in bytes.
    pub size: u64,
}

/// A file representation ready for streaming, either in full or as a byte range.
pub struct FileDownload {
    /// MD5 of the complete file; usable as its strong ETag.
    pub md5: Md5,
    /// SHA-256 of the complete file when recorded.
    pub sha256: Option<Sha256>,
    /// Length of the complete file.
    pub size: u64,
    /// Length of this response's body.
    pub content_length: u64,
    /// Selected byte interval of a partial response.
    pub content_range: Option<ContentRange>,
    /// Body, which may still report I/O errors after headers have been delivered.
    pub body: SourceStream,
}

impl fmt::Debug for FileDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileDownload")
            .field("md5", &self.md5)
            .field("sha256", &self.sha256)
            .field("size", &self.size)
            .field("content_length", &self.content_length)
            .field("content_range", &self.content_range)
            .finish_non_exhaustive()
    }
}

/// A full file list to submit to the source store.
#[derive(Debug, Clone)]
pub struct FileListCommit<'a> {
    /// Requested entries, including optional validation hashes.
    pub entries: Vec<CommitEntry>,
    /// Negotiate validation hashes for files not in the previous tree.
    pub validate: bool,
    /// Destination for the submitted tree.
    pub target: CommitTarget,
    /// Audit data and revision guard.
    pub commit: CommitOptions<'a>,
}

/// Project and source operations. The API is responsible for caller authorization.
///
/// Errors carry an OBS status code and summary. Read operations never look up sources
/// in archived incarnations of a reused name.
///
/// Metadata writes commit the normalized state, supplied XML snapshot, and change
/// event in the same transaction.
pub trait SourceService: Send + Sync {
    /// Previews the actual source chain and all selected manual release destinations.
    fn preview_release<'a>(
        &'a self,
        request: &'a release::ReleaseOptions,
        actor: &'a Login,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, release::ReleasePreview>;
    /// Authorizes and completes one manual package release across every selected target.
    fn release<'a>(
        &'a self,
        request: &'a release::ReleaseOptions,
        actor: &'a Login,
        access: &'a dyn release::ReleaseAccess,
    ) -> SourceFuture<'a, release::ReleaseResult>;
    /// Copies a pinned source tree after authorizing both sides and the effective aggregate.
    fn copy_sources<'a>(
        &'a self,
        request: collaboration::CopyOptions,
        options: CommitOptions<'a>,
        renderer: &'a dyn MetaRenderer,
        access: &'a dyn collaboration::CollaborationAccess,
    ) -> SourceFuture<'a, Revision>;
    /// Creates or updates an independent branch after authorizing the effective aggregate.
    fn branch_sources<'a>(
        &'a self,
        request: collaboration::BranchOptions,
        options: CommitOptions<'a>,
        renderer: &'a dyn MetaRenderer,
        access: &'a dyn collaboration::CollaborationAccess,
    ) -> SourceFuture<'a, collaboration::BranchResult>;
    /// Compares two authorized pinned trees in OBS text or XML form.
    fn diff_sources<'a>(
        &'a self,
        request: collaboration::DiffOptions,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, collaboration::SourceDiff>;
    /// Compares sources with the same two-phase authorization as `diff_sources`,
    /// without persisting either preview or render expansions.
    fn diff_sources_pure<'a>(
        &'a self,
        request: collaboration::DiffOptions,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, collaboration::SourceDiff>;
    /// Lists project records in name order.
    fn list_projects(&self, visibility: Visibility) -> SourceFuture<'_, Vec<Project>>;
    /// Creates a project with its initial normalized metadata and `_meta` revision.
    fn create_project<'a>(
        &'a self,
        project: &'a ProjectName,
        update: MetaUpdate<'a, ProjectMetaSpec>,
    ) -> SourceFuture<'a, Project>;
    /// Loads the normalized metadata of a live project.
    fn project_meta<'a>(&'a self, project: &'a ProjectName) -> SourceFuture<'a, ProjectMetaSpec>;
    /// Replaces a live project's normalized metadata and appends a `_meta` revision.
    fn put_project_meta<'a>(
        &'a self,
        project: &'a ProjectName,
        update: MetaUpdate<'a, ProjectMetaSpec>,
    ) -> SourceFuture<'a, ()>;
    /// Reads a project's configuration at the selected revision, or at its head.
    fn project_config<'a>(
        &'a self,
        project: &'a ProjectName,
        rev: Option<Rev>,
    ) -> SourceFuture<'a, Option<ProjectConfigRevision>>;
    /// Appends a project configuration revision; empty text records its deletion.
    fn put_project_config<'a>(
        &'a self,
        project: &'a ProjectName,
        config: NewProjectConfig<'a>,
    ) -> SourceFuture<'a, ProjectConfigRevision>;
    /// Reads a project's `_service` definition or one of its previous revisions.
    fn project_service_definition<'a>(
        &'a self,
        project: &'a ProjectName,
        rev: Option<Rev>,
    ) -> SourceFuture<'a, Option<ProjectServiceRevision>>;
    /// Records a new project `_service` definition or deletes it without queuing a run.
    fn put_project_service_definition<'a>(
        &'a self,
        project: &'a ProjectName,
        definition: NewProjectService<'a>,
    ) -> SourceFuture<'a, ProjectServiceRevision>;
    /// Archives a project and its live packages.
    fn delete_project<'a>(&'a self, project: &'a ProjectName) -> SourceFuture<'a, ()>;
    /// Archives the authorized project instance only if it has no live local packages.
    ///
    /// The archive and its deletion event commit together.
    ///
    /// # Errors
    ///
    /// Returns `unknown_project` if the ID does not identify a live project
    /// with the given name, or `project_not_empty` if a live local package exists.
    fn delete_project_if_empty<'a>(
        &'a self,
        project_id: i64,
        project: &'a ProjectName,
    ) -> SourceFuture<'a, ()>;
    /// Archives a project with an audit snapshot. External package devel references
    /// always block deletion; repository paths and host systems require force.
    fn delete_project_checked<'a>(
        &'a self,
        project: &'a ProjectName,
        options: DeleteOptions<'a>,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, ()>;
    /// Previews a live project archive. Call only after authorizing the target,
    /// and use the same canonical renderer for confirmation.
    ///
    /// # Errors
    ///
    /// Returns `unknown_project` for a missing live project, or propagates read
    /// and rendering errors.
    fn preview_project_archive<'a>(
        &'a self,
        project: &'a ProjectName,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, ProjectArchivePreview>;
    /// Archives a project only if its identity, metadata and live local package
    /// set match the confirmation. Snapshots and events commit with the archive.
    ///
    /// # Errors
    ///
    /// Returns `archive_target_changed` on a missing or mismatched target,
    /// `delete_error` for external development references, or
    /// `repo_dependency` for blocking repository references in normal mode.
    fn delete_project_if_unchanged<'a>(
        &'a self,
        project: &'a ProjectName,
        condition: &'a ProjectArchiveCondition,
        options: DeleteOptions<'a>,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, ()>;
    /// Archives the confirmed project only if its metadata version still
    /// matches and storage finds no live local packages.
    /// This uses the storage emptiness guard instead of comparing the impact digest.
    ///
    /// # Errors
    ///
    /// Returns `archive_target_changed` for a missing or mismatched identity or
    /// metadata version, and `project_not_empty` for any live local package.
    fn delete_empty_project_if_unchanged<'a>(
        &'a self,
        project: &'a ProjectName,
        condition: &'a ProjectArchiveCondition,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, ()>;
    /// Restores the most recently archived incarnation of a project.
    fn undelete_project<'a>(&'a self, project: &'a ProjectName) -> SourceFuture<'a, ()>;
    /// Lists package records belonging to a live project.
    fn list_packages<'a>(
        &'a self,
        project: &'a ProjectName,
        visibility: Visibility,
    ) -> SourceFuture<'a, Vec<Package>>;
    /// Creates a package with its initial normalized metadata and `_meta` revision.
    fn create_package<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        update: MetaUpdate<'a, PackageMetaSpec>,
    ) -> SourceFuture<'a, Package>;
    /// Loads the normalized metadata of a live package.
    fn package_meta<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, PackageMetaSpec>;
    /// Replaces a live package's normalized metadata and appends a `_meta` revision.
    fn put_package_meta<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        update: MetaUpdate<'a, PackageMetaSpec>,
    ) -> SourceFuture<'a, ()>;
    /// Archives a package without discarding its source history.
    fn delete_package<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, ()>;
    /// Archives a package with an audit snapshot, requiring force for live devel referrers.
    fn delete_package_checked<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: DeleteOptions<'a>,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, ()>;
    /// Previews a live local package archive. Call only after authorizing the
    /// target, and use the same canonical renderer for confirmation.
    ///
    /// # Errors
    ///
    /// Returns `unknown_project` or `unknown_package` for an absent local target,
    /// or propagates read and rendering errors.
    fn preview_package_archive<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, PackageArchivePreview>;
    /// Archives the local package only if its owning project, identity and
    /// metadata version match the confirmation.
    ///
    /// # Errors
    ///
    /// Returns `archive_target_changed` on a missing or mismatched target, or
    /// `delete_error` for blocking development references in normal mode.
    fn delete_package_if_unchanged<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        condition: &'a PackageArchiveCondition,
        options: DeleteOptions<'a>,
        renderer: &'a dyn MetaRenderer,
    ) -> SourceFuture<'a, ()>;
    /// Restores the most recently archived incarnation of a package.
    fn undelete_package<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, ()>;
    /// Lists the selected tree, including link information for source trees.
    fn list_files<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: &'a ReadOptions,
    ) -> SourceFuture<'a, Directory>;
    /// Lists sources without persisting an expansion. Authorize the selected
    /// root; `access` gates observed dependencies before returning the result.
    fn list_files_pure<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: &'a PureRead,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, PureDirectory>;
    /// Returns the inherited project portion of the package's service XML.
    fn get_project_services<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, String>;
    /// Creates one numbered revision of the current files and schedules its source services.
    fn run_service<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, ()>;
    /// Waits for the source service run selected by the current committed revision.
    fn wait_service<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, ()>;
    /// Commits the current successful service output as ordinary source files.
    ///
    /// Pass the observed `expected_mark` along with the expected revision to
    /// prevent merging a different run after deleting and recreating the package.
    fn merge_service<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
        expected_mark: Option<&'a ServiceMark>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Revision>;
    /// Returns build log text when the latest committed source service or link fails.
    ///
    /// Callers must strip any multibuild flavor from `package` first. The returned text
    /// is the `_log` response body as-is; for `view=entry`, use its byte length as `size`.
    /// Returns `None` if no source error is recorded.
    ///
    /// # Errors
    ///
    /// Propagates database and storage failures rather than reporting them as build log text.
    fn build_source_error<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, Option<String>>;
    /// Returns the same build source diagnostic without persisting an expansion.
    ///
    /// Authorize the root first; `access` checks the observed linked targets
    /// before any diagnostic is returned. For `_log?view=entry`, use the byte length.
    fn build_source_error_pure<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Option<String>>;
    /// Reads committed source revisions in ascending order.
    fn history<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
    ) -> SourceFuture<'a, RevisionList>;
    /// Opens a file in the selected tree and streams the requested byte range.
    fn open_file<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        name: &'a FileName,
        options: &'a ReadOptions,
        range: Option<ByteRange>,
    ) -> SourceFuture<'a, FileDownload>;
    /// Streams the exact named entry from a pure directory, optionally with a byte range.
    ///
    /// Reauthorize the root and all directory `read` observations for every
    /// call, including range requests. `access` gates fresh observations when
    /// replaying a stored link diagnostic. Supply the entry MD5, not the tree
    /// digest.
    #[expect(
        clippy::too_many_arguments,
        reason = "names, replay identity and access are explicit"
    )]
    fn open_file_pure<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        name: &'a FileName,
        pin: &'a SourcePin,
        md5: &'a Md5,
        range: Option<ByteRange>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, FileDownload>;
    /// Reads a blob without selecting a revision, returning `None` if the blob is absent.
    ///
    /// # Errors
    ///
    /// Returns `blob_too_large` if the body exceeds `max_len`, an internal error if
    /// the bytes do not match the requested MD5, or an error from storage.
    fn read_blob<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: BlobRead<'a>,
    ) -> SourceFuture<'a, Option<Bytes>>;
    /// Uploads a file without buffering its contents in the facade.
    ///
    /// A numbered commit may not queue inherited services that require authorization.
    fn upload_file<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: UploadFile<'a>,
        body: SourceStream,
    ) -> SourceFuture<'a, FileUpload>;
    /// Uploads a file, checking service dependencies and any supplied commit policy.
    ///
    /// Repository-only staging does not produce a commit candidate.
    fn upload_file_authorized<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: UploadFile<'a>,
        body: SourceStream,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, FileUpload>;
    /// Removes a file from the upload tree or commits the deletion.
    ///
    /// A numbered commit may not queue inherited services that require authorization.
    fn delete_file<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        name: &'a FileName,
        target: CommitTarget,
        options: CommitOptions<'a>,
    ) -> SourceFuture<'a, Directory>;
    /// Deletes a file, checking service dependencies and any supplied commit policy.
    fn delete_file_authorized<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        name: &'a FileName,
        target: CommitTarget,
        options: CommitOptions<'a>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Directory>;
    /// Submits a complete file list and returns a directory (including `error="missing"`).
    ///
    /// A numbered commit may not queue inherited services that require authorization.
    fn commit_filelist<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: FileListCommit<'a>,
    ) -> SourceFuture<'a, Directory>;
    /// Authorizes dependencies of the submitted file list and any upload committed with it.
    ///
    /// A supplied commit policy checks each candidate in write order. Missing-file negotiation
    /// does not commit either tree.
    fn commit_filelist_authorized<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        request: FileListCommit<'a>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Directory>;
    /// Commits the staged upload tree as a revision.
    ///
    /// A numbered commit may not queue inherited services that require authorization.
    fn commit_upload<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
    ) -> SourceFuture<'a, Directory>;
    /// Authorizes dependencies and applies any supplied commit policy to the staged tree.
    fn commit_upload_authorized<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
        access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, Directory>;
    /// Discards the staged source tree without affecting committed history.
    fn delete_upload<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        options: CommitOptions<'a>,
    ) -> SourceFuture<'a, ()>;

    /// Discards the exact upload observed by the caller's required commit policy.
    fn delete_upload_authorized<'a>(
        &'a self,
        _project: &'a ProjectName,
        _package: &'a PackageName,
        _options: CommitOptions<'a>,
        _access: &'a dyn ServiceAccess,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async { Err(SourceServiceError::unsupported("authorized upload discard")) })
    }
}
