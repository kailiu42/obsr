//! Wire types and representation headers shared by v1 storage peers.

use std::fmt;
use std::ops::RangeInclusive;
use std::str::FromStr;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_model::service::ServiceMark;
use obsr_model::types::{
    Attempt, BuildOutcome, FailureResolution, FileName, JobId, LeaseId, Login, Md5, MultibuildName,
    PackageName, ProjectName, Prpa, RepoName, ResourceTelemetry, Rev, Sha256, SrcMd5, VRev,
};
use obsr_model::yocto::YoctoBuildOutput;
use obsr_proto::dataplane::MAX_RESULT_NAME_BYTES;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256 as Sha256Hasher};
use thiserror::Error;
use url::Url;

pub mod collaboration;
pub mod layers;
pub mod scmsync;
pub mod services;
pub mod transfer;

/// Maximum number of request-body bytes in one result upload PATCH.
pub const MAX_UPLOAD_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of files in a staged attempt or a commit manifest.
pub const MAX_RESULT_FILES: usize = 4096;

/// Maximum JSON bytes for up to 4,096 original file checksums and as many sidecars.
pub const MAX_FOLLOWUP_METADATA_BYTES: usize = 3 * 1024 * 1024;

// A mismatch can contain the union of two disjoint sets: missing manifest
// entries and unlisted staged files. Valid names need no JSON escapes.
pub(crate) const MAX_COMMIT_RESPONSE_BYTES: usize = br#"{"status":"mismatch","mismatched":[]}"#
    .len()
    + 2 * MAX_RESULT_FILES * (MAX_RESULT_NAME_BYTES + 3); // two quotes and a comma

/// Current `:full` index generation on a solver cache response.
pub const OBSR_FULL_GENERATION: &str = "obsr-full-generation";

/// Percent-encoded filename selected by a `_repository` read.
pub const OBSR_BINARY_NAME: &str = "obsr-binary-name";

const ENCODE_NAME: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub(crate) fn matches_sha256(digest: &[u8], expected: &Sha256) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    digest
        .iter()
        .flat_map(|&byte| [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0f)]])
        .eq(expected.as_str().bytes())
}

/// Encode all but RFC 3986 unreserved bytes, including literal percent signs.
#[must_use]
pub fn encode_binary_name(name: &FileName) -> String {
    utf8_percent_encode(name.as_str(), ENCODE_NAME).to_string()
}

/// Decode a resolved name, rejecting malformed escapes, UTF-8 or filenames.
#[must_use]
pub fn decode_binary_name(value: &str) -> Option<FileName> {
    for escape in value.split('%').skip(1) {
        if !escape
            .as_bytes()
            .get(..2)?
            .iter()
            .all(u8::is_ascii_hexdigit)
        {
            return None;
        }
    }
    let name = percent_decode_str(value).decode_utf8().ok()?;
    FileName::try_from(name.into_owned()).ok()
}

/// Ordered, repeatable selectors for a newc archive. Repository binaries are
/// package names; package result binaries are exact filenames. Non-modular
/// packages remain visible for every module selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioQuery {
    /// Empty selects all members.
    pub binaries: Vec<String>,
    /// Repository-only module selectors.
    pub modules: Vec<String>,
}

impl CpioQuery {
    /// Parse the raw query without collapsing repeated parameters.
    ///
    /// # Errors
    ///
    /// Returns the storage error code for an unsupported view or invalid selector.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut binaries = Vec::new();
        let mut modules = Vec::new();
        let mut cpio = false;
        let mut invalid = false;
        for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
            let selectors = match key.as_ref() {
                "view" if !cpio && value == "cpio" => {
                    cpio = true;
                    continue;
                }
                "view" => return Err("unsupported_view"),
                "binary" => &mut binaries,
                "module" => &mut modules,
                _ => {
                    invalid = true;
                    continue;
                }
            };
            match FileName::try_from(value.into_owned()) {
                Ok(name) => selectors.push(String::from(name)),
                Err(_) => invalid = true,
            }
        }
        if !cpio {
            return Err("unsupported_view");
        }
        if invalid {
            return Err("invalid_query");
        }
        // Form decoding replaces invalid UTF-8. Disambiguate that from a
        // genuine U+FFFD before using the selectors for exact lookups.
        if binaries
            .iter()
            .chain(&modules)
            .any(|s| s.contains('\u{fffd}'))
            && percent_decode_str(raw).decode_utf8().is_err()
        {
            return Err("invalid_query");
        }
        Ok(Self { binaries, modules })
    }

    pub(crate) fn append_to<'a>(
        url: &mut Url,
        binaries: impl Iterator<Item = &'a str>,
        modules: &[String],
    ) {
        let mut query = url.query_pairs_mut();
        query.append_pair("view", "cpio");
        for binary in binaries {
            query.append_pair("binary", binary);
        }
        for module in modules {
            query.append_pair("module", module);
        }
    }
}

/// A direct child of a directory in the current published snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedListEntry {
    /// Basename, not a path relative to the repository root.
    pub name: String,
    /// Whether this child can itself be listed.
    pub directory: bool,
    /// File length in bytes, or zero for a directory.
    pub size: u64,
}

/// Selects the package build metadata to read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildMetaKind {
    /// Metadata from the latest imported build that wrote metadata.
    #[default]
    Last,
    /// Metadata from the latest successful build.
    Success,
}

/// Maximum number of packages in a single wipe request.
pub const MAX_WIPE_PACKAGES: usize = 1000;

/// Maximum JSON body size for a wipe request.
pub const MAX_WIPE_JSON_BYTES: usize = 512 * 1024;

/// Packages whose build results should be removed from the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WipeRequest {
    /// Package names, including individual multibuild flavors.
    pub packages: Vec<MultibuildName>,
}

/// The target state after a wipe request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeResponse {
    /// Current `:full` index generation, unchanged if no binaries were removed.
    pub generation: u64,
}

/// Maximum number of packages in a single guarded wipe request.
pub const MAX_GUARDED_WIPE_PACKAGES: usize = 5000;

/// Bounded JSON size for one complete guarded wipe and its response.
pub const MAX_GUARDED_WIPE_JSON_BYTES: usize = 4 * 1024 * 1024;

/// The build attempt that produced a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultVersion {
    /// Originating job.
    pub job_id: JobId,
    /// Attempt that produced the result.
    pub attempt: Attempt,
}

/// A package and the exact result metadata it is safe to wipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardedWipePackage {
    /// Package or individual multibuild flavor.
    pub name: MultibuildName,
    /// Expected last imported metadata version; `None` requires absence.
    pub last: Option<ResultVersion>,
    /// Expected successful metadata version; `None` requires absence.
    pub success: Option<ResultVersion>,
}

/// Results to wipe only if the named target and result versions still match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardedWipeRequest {
    /// Durable ID of the named repository.
    pub repository_id: i64,
    /// Packages to check, each listed once.
    pub packages: Vec<GuardedWipePackage>,
}

/// Outcome of a guarded wipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardedWipeResponse {
    /// Applied package names. Any requested name omitted here was stale.
    pub applied: Vec<MultibuildName>,
}

/// Query flags for uploading files to a repository.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepositoryUploadOptions {
    /// Clear existing uploads before importing the new files.
    pub wipe: bool,
    /// Skip RPMs that would replace a newer upload of the same name.
    pub ignore_older: bool,
}

/// The target state after a repository upload or deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryChange {
    /// Current `:full` index generation.
    pub generation: u64,
    /// Whether the upload set changed.
    pub changed: bool,
}

/// Strong ETag for the direct repository upload set.
///
/// Its HTTP and JSON string form is `"0"` for the empty set or a quoted
/// lowercase hexadecimal SHA-256 fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RepositoryVersion(Option<[u8; 32]>);

impl RepositoryVersion {
    /// Version of a repository with no direct uploads.
    pub const EMPTY: Self = Self(None);

    /// Constructs the version of a nonempty upload set from its fingerprint.
    #[must_use]
    pub const fn from_digest(digest: [u8; 32]) -> Self {
        Self(Some(digest))
    }
}

impl fmt::Display for RepositoryVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(digest) = &self.0 else {
            return f.write_str("\"0\"");
        };
        f.write_str("\"")?;
        for byte in digest {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("\"")
    }
}

/// An invalid direct repository upload version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("expected a strong repository upload ETag (quoted 0 or lowercase SHA-256)")]
pub struct ParseRepositoryVersionError;

impl FromStr for RepositoryVersion {
    type Err = ParseRepositoryVersionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "\"0\"" {
            return Ok(Self::EMPTY);
        }
        let Some(hex) = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
        else {
            return Err(ParseRepositoryVersionError);
        };
        let mut digest = [0; 32];
        if hex.len() != digest.len() * 2
            || !hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ParseRepositoryVersionError);
        }
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        for (byte, pair) in digest.iter_mut().zip(pairs) {
            *byte = hex_digit(pair[0]) << 4 | hex_digit(pair[1]);
        }
        Ok(Self::from_digest(digest))
    }
}

impl Serialize for RepositoryVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RepositoryVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct VersionVisitor;

        impl serde::de::Visitor<'_> for VersionVisitor {
            type Value = RepositoryVersion;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a repository upload version string")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                value.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(VersionVisitor)
    }
}

/// Fingerprints the direct uploads in filename order.
///
/// The caller supplies preordered files. Each entry contributes its UTF-8 filename,
/// a NUL separator, and its lowercase hexadecimal SHA-256.
#[must_use]
pub fn repository_upload_fingerprint<'a>(
    files: impl IntoIterator<Item = (&'a FileName, &'a Sha256)>,
) -> [u8; 32] {
    let mut hash = Sha256Hasher::new();
    for (name, sha256) in files {
        hash.update(name.as_str().as_bytes());
        hash.update([0]);
        hash.update(sha256.as_str().as_bytes());
    }
    hash.finalize().into()
}

/// Metadata for one direct repository upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryUpload {
    /// Original filename of the upload.
    pub name: FileName,
    /// SHA-256 checksum of the uploaded file.
    pub sha256: Sha256,
    /// Uploaded file length in bytes.
    pub size: u64,
}

/// One consistent snapshot of the target's direct uploads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryUploadSet {
    /// Strong validator of the snapshot.
    pub version: RepositoryVersion,
    /// Direct uploads in filename order.
    pub files: Vec<RepositoryUpload>,
}

/// Selects an archived package logfile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogSelect {
    /// The latest imported package logfile.
    #[default]
    #[serde(rename = "last")]
    Last,
    /// The most recent successful build's archived logfile.
    #[serde(rename = "succeeded")]
    LastSucceeded,
}

/// Identifies the attempt holding a Yocto unit's published success view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct YoctoPublishedSuccess {
    /// Durable job identity for looking up the original provenance.
    pub job_id: JobId,
    /// Exact published attempt, including attempts adopted by promotion.
    pub attempt: Attempt,
}

/// Identifies one imported Yocto build attempt on its repository shard.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct YoctoDownloadKey {
    /// Build target that owns the archive.
    pub prpa: Prpa,
    /// Build unit that produced the archive.
    pub unit: MultibuildName,
    /// Durable job identity.
    pub job: JobId,
    /// Exact imported attempt.
    pub attempt: Attempt,
}

/// A result file that the service must verify against the staging volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitFile {
    /// Relative result path, including any nested directories.
    pub name: String,
    /// Exact size in bytes.
    pub size: u64,
    /// Expected full-file SHA-256.
    pub sha256: Sha256,
    /// Expected full-file MD5.
    pub md5: Md5,
}

/// A dispatcher request to settle the attempt identified by the commit URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitRequest {
    /// The lease generation authorized to settle the attempt.
    pub lease_id: LeaseId,
    /// The worker-reported outcome.
    pub outcome: BuildOutcome,
    /// Complete manifest of staged results. Package builds must include a log.
    pub files: Vec<CommitFile>,
    /// Observations for the first accepted submission; not part of the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<ResourceTelemetry>,
    /// Advisory failure decision for settlement; not part of the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<FailureResolution>,
    /// Typed report for a Yocto build, retained in the sealed manifest for import.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yocto_output: Option<YoctoBuildOutput>,
}

/// The result of checking and accepting a commit. Fencing and conflicts are HTTP errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[non_exhaustive]
pub enum CommitResponse {
    /// The service accepted the result for this attempt.
    Accepted,
    /// The service settled this failed attempt and requeued the job.
    Requeued,
    /// The same result was previously accepted.
    AlreadyCommitted,
    /// No result was accepted because some staged files did not match the manifest.
    Mismatch {
        /// Relative paths whose file size or digest did not match, or that were missing.
        mismatched: Vec<String>,
    },
}

/// Modification time of a service-read source blob, in Unix seconds.
///
/// For an entire tree, use the [batch endpoint](crate::routes::SOURCE_TREE_MTIMES_PATH).
pub const SOURCE_MTIME: &str = "x-obsr-source-mtime";

/// Maximum JSON body size for package requests and success responses.
pub const MAX_PACKAGE_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Modification times for the files in a source tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceTreeMtimes {
    /// Unix seconds, one per file in the tree, in bytewise filename order.
    ///
    /// Tree markers are omitted, so the length equals the number of actual files.
    pub mtimes: Vec<u64>,
}

/// The service that owns a registered shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShardKind {
    /// Source storage.
    #[serde(rename = "src")]
    Source,
    /// Binary repository storage.
    #[serde(rename = "repo")]
    Repository,
}

impl fmt::Display for ShardKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Source => "src",
            Self::Repository => "repo",
        })
    }
}

/// Stable catalog identifier for a storage shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ShardId(pub i64);

impl fmt::Display for ShardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An endpoint registered in the shard catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardEndpoint {
    /// Service that owns the shard.
    pub kind: ShardKind,
    /// Stable shard identifier.
    pub id: ShardId,
    /// Shard name.
    pub name: String,
    /// Service base URL used by internal callers.
    pub internal_url: Url,
    /// Gateway base URL used by workers, potentially with a path prefix.
    pub external_url: Url,
}

/// Identity reported by `GET /v1/shard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardDescription {
    /// Service that owns the shard.
    pub kind: ShardKind,
    /// Stable shard identifier.
    pub id: ShardId,
    /// Shard name.
    pub name: String,
}

/// Full representation metadata returned by a successful blob upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobInfo {
    /// Content-addressing checksum.
    pub md5: Md5,
    /// Integrity checksum.
    pub sha256: Sha256,
    /// Size in bytes.
    pub size: u64,
}

/// A source-read authorization check required before exposing an inherited plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceTarget {
    /// Project defining the services or owning the linked package.
    pub project: ProjectName,
    /// Absent for project definitions.
    pub package: Option<PackageName>,
}

/// Ordered authorization dependencies and the snapshot to fence a service command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicePlanPreview {
    /// Check these resources before exposing any plan content.
    pub authorization: Vec<ServiceTarget>,
    /// Binds the action to the versions observed during authorization.
    pub fingerprint: Sha256,
    /// Project steps only, in execution order.
    pub project_plan: obsr_model::service::ServicePlan,
    /// Stable package identity, absent for a project-only lookup.
    pub package_id: Option<i64>,
    /// Current numeric revision, if present.
    pub head: Option<Rev>,
}

/// Authorization snapshot of an ordinary commit, including its staged predecessor.
pub const OBSR_SERVICE_PLAN: &str = "obsr-service-plan";

/// Preview of the exact trees that a package operation would publish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CommitPreview {
    /// The caller must check all listed resources before returning the fingerprint.
    Ready {
        /// Stable identity of the package that would receive the trees.
        package_id: i64,
        /// Read checks required for inherited source service plans.
        authorization: Vec<ServiceTarget>,
        /// Stable observations behind the candidates, including negative lookups.
        observations: Vec<collaboration::ReadObservation>,
        /// Write order, with a staged predecessor first when present.
        candidates: Vec<CommitCandidate>,
        /// Binds the request, file sets and inputs to one package incarnation.
        fingerprint: Sha256,
    },
    /// Preparation failed after consulting observed resources. Authorize them before reporting it.
    Blocked {
        /// Read checks required for inherited source service plans.
        authorization: Vec<ServiceTarget>,
        /// Observations made before preparation stopped.
        observations: Vec<collaboration::ReadObservation>,
        /// HTTP status of the preparation error.
        http_status: u16,
        /// Original failure to release once the observations are authorized.
        error: ErrorBody,
    },
    /// Negotiation is incomplete. No candidate revision can be authorized yet.
    Missing {
        /// Files that must be supplied before trying again.
        entries: Vec<CommitEntry>,
        /// Read dependencies consulted by validation, if any.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        observations: Vec<collaboration::ReadObservation>,
    },
}

/// Which tree a commit publishes at a candidate's position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitCandidateKind {
    /// Previously staged tree inserted as the first numbered revision.
    Staged,
    /// Numbered revision requested by the caller.
    Revision,
    /// Tree written only to the upload pointer.
    Upload,
}

/// Controls and resolved references for one candidate in write order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitCandidate {
    /// The tree's role in this operation.
    pub kind: CommitCandidateKind,
    /// The exact `_link` blob, if present.
    pub link: Option<BlobInfo>,
    /// The exact `_aggregate` blob, if present.
    pub aggregate: Option<BlobInfo>,
    /// The exact `_multibuild` blob, if present.
    pub multibuild: Option<BlobInfo>,
    /// Actual package link targets followed by source resolution.
    pub links: Vec<LinkHop>,
    /// Aggregate repository mappings in document order.
    pub repositories: Vec<CommitRepositoryMap>,
}

/// The source and destination of an aggregate repository mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRepositoryMap {
    /// Source project named by the aggregate, defaulting to the candidate project.
    pub project: ProjectName,
    /// Explicit source repository, if specified.
    pub source: Option<RepoName>,
    /// Explicit target repository, if specified.
    pub target: Option<RepoName>,
    /// Whether the named source repository exists; absent for a wildcard.
    pub source_exists: Option<bool>,
    /// Whether the named target repository exists; absent for a wildcard.
    pub target_exists: Option<bool>,
}

/// Request to update a package's source files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageCommitRequest {
    /// Full file list, changes to the current list, or an operation on the upload revision.
    pub files: CommitFiles,
    /// Whether to create a numbered revision or update the upload revision.
    pub target: CommitTarget,
    /// Include validation markers in the missing-file negotiation.
    pub validate: bool,
    /// User credited with the commit.
    pub user: Login,
    /// Optional commit description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Associated OBS request, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
    /// Reject the commit unless the current numbered revision matches this value.
    /// When set, numbered `Full` and `Delta` commits also reject a pending upload
    /// with 409 `upload_pending`, leaving the upload tree intact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_rev: Option<Rev>,
}

/// Source changes to apply to a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitFiles {
    /// Commit the current files with a fresh service mark.
    RerunServices {
        /// Authorized plan fingerprint.
        plan: Sha256,
    },
    /// Replace the head with the merged files of its successful run.
    MergeServices {
        /// Complete merged file list.
        put: Vec<CommitEntry>,
        /// Expected service result.
        mark: obsr_model::service::ServiceMark,
        /// Stable identity at authorization.
        package_id: i64,
        /// Authorized plan fingerprint.
        plan: Sha256,
    },
    /// Replace the entire file list.
    Full(Vec<CommitEntry>),
    /// Apply changes to the upload revision if present, or to the current revision otherwise.
    Delta {
        /// New or replaced files.
        put: Vec<CommitEntry>,
        /// Files to remove.
        delete: Vec<FileName>,
    },
    /// Commit the existing upload revision.
    Upload,
    /// Discard the existing upload revision.
    DeleteUpload,
}

/// A file checked during source commit negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitEntry {
    /// Name within the package.
    pub name: FileName,
    /// Content-addressing checksum.
    pub md5: Md5,
    /// A supplied `sha256:` digest or a validation marker returned by the shard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

/// Destination for the resulting source tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitTarget {
    /// Write a numbered revision.
    Revision,
    /// Update the upload revision without creating a numbered revision.
    Upload,
}

/// Outcome of a package commit or upload revision operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PackageCommitResponse {
    /// The source tree is registered.
    Committed {
        /// The newly committed revision, or none for an upload revision.
        #[serde(skip_serializing_if = "Option::is_none")]
        revision: Option<Rev>,
        /// Digest of the registered source tree.
        srcmd5: SrcMd5,
        /// Successful link expansion pinned alongside an authorized commit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link: Option<CommitLink>,
    },
    /// The caller must supply files before retrying the commit.
    Missing {
        /// Entries participating in the missing-file negotiation.
        entries: Vec<CommitEntry>,
    },
    /// The upload revision was discarded.
    UploadDeleted,
}

/// Digests of the authorized link target and the registered expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitLink {
    /// Digest of the effective target tree (`/LINK`).
    pub srcmd5: SrcMd5,
    /// Digest of the expanded committed tree.
    pub xsrcmd5: SrcMd5,
}

/// Request to expand a package's source link, if present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandRequest {
    /// Digest of the unexpanded source tree.
    pub srcmd5: SrcMd5,
    /// Optional revision override for the first link in the chain.
    /// A checksum, including one selected via `base`, contributes no target vrev.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linkrev: Option<String>,
}

/// Link expansion result, including link-chain metadata and any expansion error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandResponse {
    /// Digest of the expanded tree, or of the error tree if expansion failed.
    /// When a source service blocks expansion, this is the requested digest
    /// rather than an expanded result.
    pub xsrcmd5: SrcMd5,
    /// Version revision after accounting for the link chain.
    /// Checksum-selected targets contribute zero unless the link overrides vrev.
    /// Selecting an expanded checksum also excludes revisions below that tree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrev: Option<VRev>,
    /// Digest of the expanded tree's real files, excluding link bookkeeping entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifymd5: Option<SrcMd5>,
    /// Resolved link targets in traversal order.
    pub hops: Vec<LinkHop>,
    /// Source service state affecting this expansion, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ExpandService>,
    /// The link expansion failure, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Immutable root and target identities for replaying an expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionPin {
    /// Digest of the unexpanded root tree.
    pub srcmd5: SrcMd5,
    /// Stable identity of the root package.
    pub package_id: i64,
    /// Digest expected from the expanded tree.
    pub xsrcmd5: SrcMd5,
    /// Visibility observations made during expansion. This is a consistency
    /// check, not a grant of access; callers must still reauthorize the subject.
    pub authorization: Sha256,
    /// Target identities in link traversal order.
    pub hops: Vec<HopPin>,
}

/// The actual target tree and resource identity selected for one link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HopPin {
    /// Target project.
    pub project: ProjectName,
    /// Target package.
    pub package: PackageName,
    /// Stable target package identity, absent for a missingok target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_id: Option<i64>,
    /// Digest of the target tree used in expansion.
    pub tree: SrcMd5,
}

/// Requests source link expansion without persisting its result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PureExpandRequest {
    /// Digest of the unexpanded root tree.
    pub srcmd5: SrcMd5,
    /// Optional revision override for the first link when no pin is supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linkrev: Option<String>,
    /// Replay the pinned target selection instead of resolving current revisions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin: Option<ExpansionPin>,
}

/// A read-only expansion and the entries it produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PureExpandResponse {
    /// Link chain, service state, and expansion metadata.
    pub expansion: ExpandResponse,
    /// Files and bookkeeping entries in the expanded manifest.
    pub entries: Vec<ExpansionEntry>,
    /// Observed identities and misses, including project-link lookup precedence.
    pub read: Vec<collaboration::ReadObservation>,
    /// Selection to replay when opening a file from a successful expansion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin: Option<ExpansionPin>,
}

/// One entry in the expanded source manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExpansionEntry {
    /// A real file that can be opened from the pinned expansion.
    File {
        /// Name in the expanded manifest.
        name: FileName,
        /// OBS file checksum.
        md5: Md5,
        /// Content integrity checksum.
        sha256: Sha256,
        /// File length in bytes.
        size: u64,
    },
    /// The `/LINK` bookkeeping entry.
    Link {
        /// Target tree digest.
        md5: SrcMd5,
    },
    /// The `/LOCAL` bookkeeping entry.
    Local {
        /// Local tree digest.
        md5: SrcMd5,
    },
}

/// Selects one file from a pinned expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpandedBlobRequest {
    /// The expansion to replay.
    pub pin: ExpansionPin,
    /// Name in the expanded manifest.
    pub name: FileName,
    /// Expected OBS file checksum.
    pub md5: Md5,
}

/// Source service state for the root package or a linked package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandService {
    /// Project owning the service run.
    pub project: ProjectName,
    /// Package owning the service run.
    pub package: PackageName,
    /// Marker for this run's tree.
    pub mark: ServiceMark,
    /// Execution state of the run.
    pub state: ExpandServiceState,
    /// Safe failure description, if the run failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Source service execution state observed during link expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpandServiceState {
    /// Awaiting execution.
    Pending,
    /// Claimed by a runner.
    Running,
    /// The generated tree was published.
    Succeeded,
    /// Execution ended without publishing a generated tree.
    Failed,
}

/// Resolved target of one link in a linked source tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkHop {
    /// Target project.
    pub project: ProjectName,
    /// Target package.
    pub package: PackageName,
    /// Stable target package ID, if the package exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_id: Option<i64>,
    /// Whether this hop selected the target's current revision.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub floating: bool,
    /// Numbered revision of the target, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rev: Option<Rev>,
    /// Digest of the selected target tree before substituting any service result.
    pub srcmd5: SrcMd5,
    /// Base tree for the link, if specified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baserev: Option<SrcMd5>,
    /// Whether the link permits a missing target.
    pub missingok: bool,
}

/// JSON envelope returned by a storage endpoint on error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Machine-readable error code.
    pub error: String,
    /// Human-readable description without private data.
    pub message: String,
}

/// One byte range from a `Range` request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// An inclusive first and last byte.
    Inclusive {
        /// Index of the first byte.
        start: u64,
        /// Index of the last byte.
        end: u64,
    },
    /// All bytes from the given index through the end.
    From(u64),
    /// The given number of bytes at the end.
    Suffix(u64),
}

impl ByteRange {
    /// Resolves this range against the representation length.
    ///
    /// # Errors
    ///
    /// Returns [`UnsatisfiableRange`] if there are no bytes in the requested range.
    pub fn resolve(self, complete_length: u64) -> Result<RangeInclusive<u64>, UnsatisfiableRange> {
        let last = complete_length.checked_sub(1).ok_or(UnsatisfiableRange)?;
        let (start, end) = match self {
            Self::Inclusive { start, end } if start <= end => (start, end.min(last)),
            Self::From(start) => (start, last),
            Self::Suffix(length) if length > 0 => (complete_length.saturating_sub(length), last),
            _ => return Err(UnsatisfiableRange),
        };
        if start > end {
            return Err(UnsatisfiableRange);
        }
        Ok(start..=end)
    }
}

/// The supplied `Range` header is outside the v1 single-byte-range subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ParseRangeError {
    /// The range unit is not `bytes`.
    #[error("unsupported range unit")]
    UnsupportedUnit,
    /// A multipart response would be required, so the v1 server ignores this header.
    #[error("multiple byte ranges are not supported")]
    MultipleRanges,
    /// No valid byte range was supplied.
    #[error("invalid byte range")]
    InvalidRange,
}

/// A syntactically valid byte range selects no bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("byte range is not satisfiable")]
pub struct UnsatisfiableRange;

impl FromStr for ByteRange {
    type Err = ParseRangeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (unit, spec) = value
            .trim_ascii()
            .split_once('=')
            .ok_or(ParseRangeError::InvalidRange)?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return Err(ParseRangeError::UnsupportedUnit);
        }
        if spec.contains(',') {
            return Err(ParseRangeError::MultipleRanges);
        }
        let (start, end) = spec.split_once('-').ok_or(ParseRangeError::InvalidRange)?;
        match (start, end) {
            ("", end) => Ok(Self::Suffix(range_decimal(end)?)),
            (start, "") => Ok(Self::From(range_decimal(start)?)),
            (start, end) => {
                let start = range_decimal(start)?;
                let end = range_decimal(end)?;
                if start > end {
                    return Err(ParseRangeError::InvalidRange);
                }
                Ok(Self::Inclusive { start, end })
            }
        }
    }
}

impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inclusive { start, end } => write!(f, "bytes={start}-{end}"),
            Self::From(start) => write!(f, "bytes={start}-"),
            Self::Suffix(length) => write!(f, "bytes=-{length}"),
        }
    }
}

fn range_decimal(value: &str) -> Result<u64, ParseRangeError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ParseRangeError::InvalidRange);
    }
    // Any larger start is out of bounds; any larger end/suffix covers the longest possible blob.
    Ok(value.parse().unwrap_or(u64::MAX))
}

/// The `Content-Range` header of a v1 `206` or `416` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentRange {
    /// The inclusive range within a representation of known length.
    Satisfied {
        /// Index of the first returned byte.
        start: u64,
        /// Index of the last returned byte.
        end: u64,
        /// Length of the entire representation.
        complete_length: u64,
    },
    /// No range was satisfiable for a representation of this length.
    Unsatisfied {
        /// Length of the entire representation.
        complete_length: u64,
    },
}

/// The supplied `Content-Range` did not describe a v1 response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid content range")]
pub struct ParseContentRangeError;

impl FromStr for ContentRange {
    type Err = ParseContentRangeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (unit, spec) = value
            .trim_ascii()
            .split_once(' ')
            .ok_or(ParseContentRangeError)?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return Err(ParseContentRangeError);
        }
        let (positions, complete_length) = spec.split_once('/').ok_or(ParseContentRangeError)?;
        let complete_length = content_decimal(complete_length)?;
        if positions == "*" {
            return Ok(Self::Unsatisfied { complete_length });
        }
        let (start, end) = positions.split_once('-').ok_or(ParseContentRangeError)?;
        let start = content_decimal(start)?;
        let end = content_decimal(end)?;
        if start > end || end >= complete_length {
            return Err(ParseContentRangeError);
        }
        Ok(Self::Satisfied {
            start,
            end,
            complete_length,
        })
    }
}

impl fmt::Display for ContentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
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

fn content_decimal(value: &str) -> Result<u64, ParseContentRangeError> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ParseContentRangeError);
    }
    value.parse().map_err(|_| ParseContentRangeError)
}

/// The digest header was not a v1 SHA-256 byte sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid sha-256 representation digest")]
pub struct ReprDigestError;

/// Encodes the raw SHA-256 of a full representation for `Repr-Digest`.
#[must_use]
pub fn encode_repr_digest(digest: &[u8; 32]) -> String {
    let mut encoded = [0; 44];
    let len = STANDARD
        .encode_slice(digest, &mut encoded)
        .expect("32 bytes fit in 44 base64 bytes");
    let encoded = std::str::from_utf8(&encoded[..len]).expect("base64 is ASCII");
    format!("sha-256=:{encoded}:")
}

/// Extracts the raw SHA-256 from the v1 single-digest header.
///
/// # Errors
///
/// Returns [`ReprDigestError`] for other algorithms, invalid base64 or the wrong digest length.
pub fn decode_repr_digest(value: &str) -> Result<[u8; 32], ReprDigestError> {
    let encoded = value
        .trim_ascii()
        .strip_prefix("sha-256=:")
        .and_then(|value| value.strip_suffix(':'))
        .ok_or(ReprDigestError)?;
    let mut digest = [0; 32];
    let len = STANDARD
        .decode_slice(encoded, &mut digest)
        .map_err(|_| ReprDigestError)?;
    if len != digest.len() {
        return Err(ReprDigestError);
    }
    Ok(digest)
}

/// Parses a `Repr-Digest` SHA-256 value as a content identifier.
///
/// # Errors
///
/// Returns [`ReprDigestError`] if the header does not contain a valid SHA-256 digest.
pub fn repr_digest_sha256(value: &str) -> Result<Sha256, ReprDigestError> {
    let bytes = decode_repr_digest(value)?;
    Ok(lower_hex(&bytes)
        .parse()
        .expect("32 digest bytes form SHA-256"))
}

/// Formats a SHA-256 digest of the entire selected representation.
pub fn repr_digest_header(sha256: &Sha256) -> String {
    let mut digest = [0; 32];
    let (pairs, _) = sha256.as_str().as_bytes().as_chunks::<2>();
    for (output, pair) in digest.iter_mut().zip(pairs) {
        *output = hex_digit(pair[0]) << 4 | hex_digit(pair[1]);
    }
    encode_repr_digest(&digest)
}

fn hex_digit(byte: u8) -> u8 {
    if byte <= b'9' {
        byte - b'0'
    } else {
        byte - b'a' + 10
    }
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    hex
}
