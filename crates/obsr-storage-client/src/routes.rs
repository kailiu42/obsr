//! Route templates and safe URL construction for `obsr.storage.v1`.

use obsr_model::types::{
    Attempt, FileName, JobId, Md5, MultibuildName, PackageName, Producer, ProjectName, Prp, Prpa,
    Sha256, SrcMd5,
};
use obsr_model::yocto::LayerPath;
use obsr_proto::dataplane::{InvalidResultName, validate_result_name};
use thiserror::Error;
use url::Url;

use crate::v1::layers::TreePath;
use crate::v1::services::{ServiceAttempt, ServiceInput};
use crate::v1::{BuildMetaKind, CpioQuery, LogSelect, RepositoryUploadOptions, YoctoDownloadKey};

/// Service shard identity.
pub const SHARD_PATH: &str = "/v1/shard";
/// Worker access to an immutable cache object.
pub const CACHE_OBJECT_PATH: &str = "/v1/cache/{domain}/{class}/{*path}";
/// Trusted fetch service ingestion, the only download mirror write route.
pub const CACHE_FETCH_PATH: &str = "/v1/cache-fetch/{domain}/{class}/{*path}";
/// Service-only reads of immutable plans and attribution.
pub const CACHE_INTERNAL_PATH: &str = "/v1/cache-internal/{domain}/{class}/{*path}";
/// Planner writes of plan artifacts, `GET`/`HEAD` for inherited sstate, and `HEAD` only for downloads.
pub const CACHE_PLAN_PATH: &str = "/v1/cache-plan/{domain}/{class}/{*path}";
/// Worker access to BitBake hash equivalence and PR services.
pub const BBSERV_PATH: &str = "/v1/bbserv/{domain}/{service}";
/// Planner read-only access to BitBake hash equivalence.
pub const PLANNER_BBSERV_PATH: &str = "/v1/planner-bbserv/{domain}/hashequiv";
/// Planner read-only access to BitBake package revisions.
pub const PLANNER_PRSERV_PATH: &str = "/v1/planner-bbserv/{domain}/prserv";
/// Absolute upstream session deadline, in Unix milliseconds, supplied by the planner.
pub const BBSERV_DEADLINE: &str = "obsr-bbserv-deadline";
/// HTTP/1.1 Upgrade protocol for a BitBake service session.
pub const BBSERV_UPGRADE: &str = "obsr-bbserv.v1";
/// Service-side source blob upload.
pub const SOURCE_PUT_PATH: &str = "/v1/src/{project}/{package}/{name}";
/// Service-side source blob download or metadata lookup.
pub const SOURCE_READ_PATH: &str = "/v1/src/{project}/{package}/{md5}/{name}";
/// Service-side source commit and upload revision operations.
pub const SOURCE_COMMIT_PATH: &str = "/v1/package/{project}/{package}/commit";
/// Preview the proposed upload or numbered commit, including any automatic predecessor.
pub const SOURCE_COMMIT_PREVIEW_PATH: &str = "/v1/package/{project}/{package}/commit-preview";
/// Resolve inherited project services before authorizing a source command.
pub const SOURCE_SERVICES_PATH: &str = "/v1/package/{project}/{package}/services";
/// Service-side source link expansion.
pub const SOURCE_EXPAND_PATH: &str = "/v1/package/{project}/{package}/expand";
/// Service-side source link expansion without persisting the expanded tree.
pub const SOURCE_EXPAND_PURE_PATH: &str = "/v1/package/{project}/{package}/expand-pure";
/// Service-side streaming read of a pinned expanded file.
pub const SOURCE_EXPANDED_BLOB_PATH: &str = "/v1/package/{project}/{package}/expanded-blob";
/// Service-side source collaboration previews, preparation and settlement.
pub const SOURCE_COLLABORATION_PATH: &str = "/v1/source-collaboration/{action}";
/// Service-side diff discovery and rendering.
pub const SOURCE_DIFF_PATH: &str = "/v1/source-collaboration/diff";
/// Service-side diff discovery and rendering without persisting expansions.
pub const SOURCE_DIFF_PURE_PATH: &str = "/v1/source-collaboration/diff-pure";
/// Coordinator endpoint on a transfer's first destination repository shard.
pub const TRANSFER_EXECUTE_PATH: &str = "/v1/transfers/{transfer_id}/execute";
/// Instructs a destination repository shard to prepare its own receipts.
pub const TRANSFER_PREPARE_PATH: &str = "/v1/transfers/prepare";
/// Prepares receipts together with immutable stable-view updates.
pub const TRANSFER_PREPARE_VIEWS_PATH: &str = "/v1/transfers/prepare-views";
/// Reconciles a destination repository shard's committed files and views.
pub const TRANSFER_FINALIZE_PATH: &str = "/v1/transfers/{transfer_id}/{attempt}/finalize";
/// Opens a file pinned by the selected transfer attempt.
pub const TRANSFER_INPUT_PATH: &str = "/v1/transfers/inputs/{binary_id}";
/// Transfer marker for an installed package view on a repository shard.
pub const TRANSFER_VIEW_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/{package}/_transfer";
/// Service-only access to immutable SCC inputs, views, and backing objects.
pub const SCC_MANIFEST_PATH: &str = "/v1/scc/{kind}/{sha256}";
/// Service-only readiness probe for the SCC repository storage contract.
pub const SCC_READINESS_PATH: &str = "/v1/scc/readiness";
/// Service-only freeze of an exact public catalog entry on its source shard.
pub const SCC_FREEZE_INPUT_PATH: &str = "/v1/scc/freeze-input";
/// Service-only verification of an immutable dependency on its owning shard.
pub const SCC_VERIFY_INPUT_PATH: &str = "/v1/scc/verify-input";
/// Scheduler-only view snapshot with optional private overlay.
pub const SCC_SNAPSHOT_PATH: &str = "/v1/scc/snapshot";
/// Scheduler-only rebase of a revalidated run.
pub const SCC_REBASE_PATH: &str = "/v1/scc/rebase";
/// Scheduler-only publication of a fixed point.
pub const SCC_PROMOTE_PATH: &str = "/v1/scc/promote";
/// Scheduler-only retirement of superseded policy state.
pub const SCC_ROLLBACK_PATH: &str = "/v1/scc/rollback";
/// Scheduler-only exact input preparation.
pub const SCC_PREPARE_PATH: &str = "/v1/scc/prepare";
/// Explicit, idempotent cleanup of a preparation on its original shard.
pub const SCC_RELEASE_PREPARE_PATH: &str = "/v1/scc/release-prepare";
/// Scheduler-only topology reconciliation.
pub const SCC_RECONCILE_PATH: &str = "/v1/scc/reconcile";

pub(crate) fn scc_scheduler_url(base: &Url, operation: &str) -> Result<Url, RouteError> {
    append(base, ["v1", "scc", operation])
}

pub(crate) fn scc_readiness_url(base: &Url) -> Result<Url, RouteError> {
    append(base, ["v1", "scc", "readiness"])
}

pub(crate) fn scc_freeze_input_url(base: &Url) -> Result<Url, RouteError> {
    append(base, ["v1", "scc", "freeze-input"])
}

pub(crate) fn scc_verify_input_url(base: &Url) -> Result<Url, RouteError> {
    append(base, ["v1", "scc", "verify-input"])
}

pub(crate) fn scc_manifest_url(base: &Url, kind: &str, digest: &str) -> Result<Url, RouteError> {
    append(base, ["v1", "scc", kind, digest])
}
/// Asks the source shard to stage a self-contained source tree before release.
pub const RELEASE_TREE_PATH: &str = "/v1/transfers/release-tree";
/// Resolves the actual source chain before release authorization.
pub const RELEASE_SOURCE_PREVIEW_PATH: &str = "/v1/package/{project}/{package}/release-preview";
/// Service-side modification times for the files in a source tree.
pub const SOURCE_TREE_MTIMES_PATH: &str = "/v1/package/{project}/{package}/trees/{srcmd5}/mtimes";
/// Runner-only manifest of a claimed source service attempt.
pub const SERVICE_MANIFEST_PATH: &str = "/v1/runner/services/{run}/{task}/{attempt}/manifest";
/// Runner-only streaming newc input for a claimed source service attempt.
pub const SERVICE_ARCHIVE_PATH: &str = "/v1/runner/services/{run}/{task}/{attempt}/archive";
/// Runner-only upload of one source service output file.
pub const SERVICE_UPLOAD_PATH: &str =
    "/v1/runner/services/{run}/{task}/{attempt}/files/{step}/{name}";
/// Runner-only settlement of a claimed source service attempt.
pub const SERVICE_FINISH_PATH: &str = "/v1/runner/services/{run}/{task}/{attempt}/finish";
/// Runner-only negotiation of missing blobs for a claimed layer attempt.
pub const LAYER_NEGOTIATE_PATH: &str = "/v1/runner/layers/{source}/{attempt}/negotiate";
/// Runner-only upload of a content-addressed blob.
pub const LAYER_UPLOAD_PATH: &str = "/v1/runner/layers/{source}/{attempt}/blobs/{sha256}";
/// Runner-only settlement of a claimed layer attempt.
pub const LAYER_FINISH_PATH: &str = "/v1/runner/layers/{source}/{attempt}/finish";
/// Runner-only negotiation of missing source files for a package SCM attempt.
pub const SCMSYNC_NEGOTIATE_PATH: &str = "/v1/runner/scmsync/{source}/{attempt}/negotiate";
/// Runner-only transfer of a package SCM output blob.
pub const SCMSYNC_UPLOAD_PATH: &str = "/v1/runner/scmsync/{source}/{attempt}/files/{md5}/{name}";
/// Runner-only settlement of a package SCM attempt.
pub const SCMSYNC_FINISH_PATH: &str = "/v1/runner/scmsync/{source}/{attempt}/finish";
/// Runner-only settlement of a project SCM attempt and its package projection.
pub const SCMSYNC_PROJECT_PATH: &str = "/v1/runner/scmsync/{source}/{attempt}/project";
/// Complete repository manifest for an immutable snapshot.
pub const LAYER_MANIFEST_PATH: &str = "/v1/layers/{project}/{snapshot}/manifest";
/// Blob scoped to an immutable snapshot.
pub const LAYER_BLOB_PATH: &str = "/v1/layers/{project}/{snapshot}/blobs/{sha256}";
/// Layer-relative directory listing or file metadata.
pub const LAYER_TREE_PATH: &str = "/v1/layers/{project}/{snapshot}/tree";
/// File contents selected by a layer-relative path.
pub const LAYER_FILE_PATH: &str = "/v1/layers/{project}/{snapshot}/file";
/// Layer-relative difference between two snapshots.
pub const LAYER_DIFF_PATH: &str = "/v1/layers/{project}/diff";
/// Capability-authenticated source input access.
pub const WORKER_SOURCE_READ_PATH: &str = "/v1/worker/src/{project}/{package}/{srcmd5}/{name}";
/// Worker-facing resumable upload of one result file.
pub const WORKER_UPLOAD_PATH: &str = "/v1/worker/incoming/{job}/{attempt}/{*name}";
/// Worker-facing read of a build dependency.
pub const WORKER_BINARY_PATH: &str = "/v1/worker/repo/{project}/{repo}/{arch}/{package}/{name}";
/// Capability-authenticated read of one frozen repackage input by basename.
pub const WORKER_FOLLOWUP_PATH: &str = "/v1/worker/followup/{job}/{attempt}/{name}";
/// Capability-authenticated checksums for a repackage attempt's frozen inputs.
pub const WORKER_FOLLOWUP_METADATA_PATH: &str = "/v1/worker/followup-metadata/{job}/{attempt}";
/// Service-facing package result file.
pub const REPO_BINARY_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/{package}/{name}";
/// Service-facing read by `_repository` filename, or write of a repository upload.
pub const REPOSITORY_BINARY_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/_repository/{name}";
/// Service-facing snapshot of a target's direct repository uploads.
pub const REPOSITORY_UPLOADS_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/_repository-uploads";
/// Service-facing conditional modification of a direct repository upload.
pub const REPOSITORY_UPLOAD_PATH: &str =
    "/v1/repo/{project}/{repo}/{arch}/_repository-uploads/{name}";
/// Service-facing archive of selected repository binaries.
pub const REPOSITORY_CPIO_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/_repository";
/// Service-facing archive of package results.
pub const PACKAGE_CPIO_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/{package}";
/// Service-facing root directory of a published repository.
pub const PUBLISHED_ROOT: &str = "/v1/published/{project}/{repo}";
/// Service-facing file or subdirectory in a published repository.
pub const PUBLISHED_PATH: &str = "/v1/published/{project}/{repo}/{*path}";
/// Service-facing solver cache for a build target.
pub const FULL_SOLV_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/_full.solv";
/// Service-facing last or successful build metadata for a package.
pub const BUILD_META_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/_meta/{package}";
/// Service-facing removal of package build results from a target.
pub const WIPE_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/_wipe";
/// Version-bound removal of package build results from a target.
pub const CONDITIONAL_WIPE_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/_wipe-guarded";
/// Service-facing archived package logfile.
pub const PACKAGE_LOG_PATH: &str = "/v1/repo/{project}/{repo}/{arch}/{package}/_log";
/// Service-facing logfile archived from one exact imported package attempt.
pub const ATTEMPT_LOG_PATH: &str =
    "/v1/repo/{project}/{repo}/{arch}/{package}/_log/{job}/{attempt}";
/// Service-facing logfile staged by a committed job attempt.
pub const JOB_LOG_PATH: &str = "/v1/jobs/{job}/{attempt}/_log";
/// Service-facing identity of a Yocto unit's currently published success.
pub const YOCTO_SUCCESS_PATH: &str = "/v1/yocto/{project}/{repo}/{arch}/{unit}/success";
/// Service-facing artifact archived from an imported Yocto attempt.
pub const YOCTO_ARTIFACT_PATH: &str =
    "/v1/yocto/{project}/{repo}/{arch}/{unit}/{job}/{attempt}/artifact";
/// Service-facing logfile archived from an imported Yocto attempt.
pub const YOCTO_LOG_PATH: &str = "/v1/yocto/{project}/{repo}/{arch}/{unit}/{job}/{attempt}/log";
/// Service-facing generated build requirements for a package.
pub const GENBUILDREQS_PATH: &str =
    "/v1/repo/{project}/{repo}/{arch}/{package}/_generated_buildreqs";
/// Service-facing settlement of staged result files.
pub const COMMIT_PATH: &str = "/v1/jobs/{job}/{attempt}/commit";

/// A shard endpoint is not a valid HTTP base URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("storage base URL must be HTTP(S) with a host and without credentials, query or fragment")]
pub struct RouteError;

/// An invalid upload base URL or result path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum UploadRouteError {
    /// A result path cannot be represented in the staging protocol.
    #[error(transparent)]
    Name(#[from] InvalidResultName),
    /// The upload endpoint is not a valid HTTP base URL.
    #[error(transparent)]
    Route(#[from] RouteError),
}

/// Appends the shard identity route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn shard_url(base: &Url) -> Result<Url, RouteError> {
    append(base, ["v1", "shard"])
}

pub(crate) fn layer_runner_url<const N: usize>(
    base: &Url,
    source: i64,
    attempt: i32,
    tail: [&str; N],
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "runner",
            "layers",
            &source.to_string(),
            &attempt.to_string(),
        ]
        .into_iter()
        .chain(tail),
    )
}

pub(crate) fn scmsync_runner_url<const N: usize>(
    base: &Url,
    source: i64,
    attempt: i32,
    tail: [&str; N],
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "runner",
            "scmsync",
            &source.to_string(),
            &attempt.to_string(),
        ]
        .into_iter()
        .chain(tail),
    )
}

pub(crate) fn layer_snapshot_url<const N: usize>(
    base: &Url,
    project: &ProjectName,
    snapshot: i64,
    tail: [&str; N],
) -> Result<Url, RouteError> {
    append(
        base,
        ["v1", "layers", project.as_str(), &snapshot.to_string()]
            .into_iter()
            .chain(tail),
    )
}

pub(crate) fn layer_path_url(
    base: &Url,
    project: &ProjectName,
    snapshot: i64,
    endpoint: &str,
    path: Option<&TreePath>,
) -> Result<Url, RouteError> {
    let mut url = layer_snapshot_url(base, project, snapshot, [endpoint])?;
    if let Some(path) = path {
        url.query_pairs_mut().append_pair("path", path.as_str());
    }
    Ok(url)
}

pub(crate) fn layer_diff_url(
    base: &Url,
    project: &ProjectName,
    from: i64,
    to: i64,
    path: Option<&TreePath>,
) -> Result<Url, RouteError> {
    let mut url = append(base, ["v1", "layers", project.as_str(), "diff"])?;
    let mut query = url.query_pairs_mut();
    query
        .append_pair("from", &from.to_string())
        .append_pair("to", &to.to_string());
    if let Some(path) = path {
        query.append_pair("path", path.as_str());
    }
    drop(query);
    Ok(url)
}

pub(crate) fn source_collaboration_url(base: &Url, action: &str) -> Result<Url, RouteError> {
    append(base, ["v1", "source-collaboration", action])
}

pub(crate) fn transfer_execute_url(base: &Url, id: i64) -> Result<Url, RouteError> {
    append(base, ["v1", "transfers", &id.to_string(), "execute"])
}

pub(crate) fn transfer_prepare_url(base: &Url) -> Result<Url, RouteError> {
    append(base, ["v1", "transfers", "prepare"])
}

pub(crate) fn transfer_prepare_views_url(base: &Url) -> Result<Url, RouteError> {
    append(base, ["v1", "transfers", "prepare-views"])
}

pub(crate) fn transfer_finalize_url(base: &Url, id: i64, attempt: i64) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "transfers",
            &id.to_string(),
            &attempt.to_string(),
            "finalize",
        ],
    )
}

pub(crate) fn transfer_input_url(base: &Url, binary_id: i64) -> Result<Url, RouteError> {
    append(base, ["v1", "transfers", "inputs", &binary_id.to_string()])
}

pub(crate) fn transfer_view_url(
    base: &Url,
    target: &Prpa,
    producer: &MultibuildName,
) -> Result<Url, RouteError> {
    repo_url(base, target, [producer.as_str(), "_transfer"])
}

pub(crate) fn release_preview_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "package",
            project.as_str(),
            package.as_str(),
            "release-preview",
        ],
    )
}

pub(crate) fn release_tree_url(base: &Url) -> Result<Url, RouteError> {
    append(base, ["v1", "transfers", "release-tree"])
}

/// Appends the source blob upload route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn source_put_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
    name: &FileName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "src",
            project.as_str(),
            package.as_str(),
            name.as_str(),
        ],
    )
}

/// Appends the source blob read route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn source_read_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
    md5: &Md5,
    name: &FileName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "src",
            project.as_str(),
            package.as_str(),
            md5.as_str(),
            name.as_str(),
        ],
    )
}

/// Appends the package commit route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn source_commit_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "package",
            project.as_str(),
            package.as_str(),
            "commit",
        ],
    )
}

pub(crate) fn source_commit_preview_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "package",
            project.as_str(),
            package.as_str(),
            "commit-preview",
        ],
    )
}

pub(crate) fn source_services_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "package",
            project.as_str(),
            package.as_str(),
            "services",
        ],
    )
}

/// Appends the package expansion route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn source_expand_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "package",
            project.as_str(),
            package.as_str(),
            "expand",
        ],
    )
}

pub(crate) fn source_expand_pure_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "package",
            project.as_str(),
            package.as_str(),
            "expand-pure",
        ],
    )
}

pub(crate) fn source_expanded_blob_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "package",
            project.as_str(),
            package.as_str(),
            "expanded-blob",
        ],
    )
}

/// Appends the source tree modification times route to a service endpoint.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn source_tree_mtimes_url(
    base: &Url,
    project: &ProjectName,
    package: &PackageName,
    srcmd5: &SrcMd5,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "package",
            project.as_str(),
            package.as_str(),
            "trees",
            srcmd5.as_str(),
            "mtimes",
        ],
    )
}

/// Appends the capability-only source route without changing the gateway authority or prefix.
///
/// # Errors
///
/// Returns [`RouteError`] if `external_url` is not a valid HTTP base URL.
pub fn worker_source_url(
    external_url: &Url,
    project: &ProjectName,
    package: &PackageName,
    srcmd5: &SrcMd5,
    name: &FileName,
) -> Result<Url, RouteError> {
    append(
        external_url,
        [
            "v1",
            "worker",
            "src",
            project.as_str(),
            package.as_str(),
            srcmd5.as_str(),
            name.as_str(),
        ],
    )
}

/// Appends the [`LAYER_MANIFEST_PATH`] route without changing the gateway authority or prefix.
///
/// # Errors
///
/// Returns [`RouteError`] if `external_url` is not a valid HTTP base URL.
pub fn worker_layer_manifest_url(
    external_url: &Url,
    project: &ProjectName,
    snapshot: i64,
) -> Result<Url, RouteError> {
    layer_snapshot_url(external_url, project, snapshot, ["manifest"])
}

/// Appends the [`LAYER_BLOB_PATH`] route without changing the gateway authority or prefix.
///
/// # Errors
///
/// Returns [`RouteError`] if `external_url` is not a valid HTTP base URL.
pub fn worker_layer_blob_url(
    external_url: &Url,
    project: &ProjectName,
    snapshot: i64,
    sha256: &Sha256,
) -> Result<Url, RouteError> {
    layer_snapshot_url(external_url, project, snapshot, ["blobs", sha256.as_str()])
}

/// Builds the attempt base returned to the worker by `BeginUpload`.
///
/// # Errors
///
/// Returns [`RouteError`] if `external_url` is not a valid HTTP base URL.
pub fn worker_upload_url(
    external_url: &Url,
    job: JobId,
    attempt: Attempt,
) -> Result<Url, RouteError> {
    append(
        external_url,
        [
            "v1",
            "worker",
            "incoming",
            &job.to_string(),
            &attempt.to_string(),
        ],
    )
}

/// Builds the download URL for one frozen input of the current repackage attempt.
///
/// # Errors
///
/// Returns [`RouteError`] if `external_url` is not a valid HTTP base URL.
pub fn worker_followup_url(
    external_url: &Url,
    job: JobId,
    attempt: Attempt,
    name: &FileName,
) -> Result<Url, RouteError> {
    append(
        external_url,
        [
            "v1",
            "worker",
            "followup",
            &job.to_string(),
            &attempt.to_string(),
            name.as_str(),
        ],
    )
}

/// Builds the URL for a repackage attempt's frozen input checksums.
///
/// # Errors
///
/// Returns [`RouteError`] if `external_url` is not a valid HTTP base URL.
pub fn worker_followup_metadata_url(
    external_url: &Url,
    job: JobId,
    attempt: Attempt,
) -> Result<Url, RouteError> {
    append(
        external_url,
        [
            "v1",
            "worker",
            "followup-metadata",
            &job.to_string(),
            &attempt.to_string(),
        ],
    )
}

/// Appends a result path segment by segment to a `BeginUpload` URL.
///
/// # Errors
///
/// Returns an error for an invalid base URL or result name.
pub fn worker_result_url(upload_url: &Url, name: &str) -> Result<Url, UploadRouteError> {
    validate_result_name(name)?;
    Ok(append(upload_url, name.split('/'))?)
}

/// Builds a worker dependency URL under the shard's external gateway prefix.
///
/// # Errors
///
/// Returns [`RouteError`] if `external_url` is not a valid HTTP base URL.
pub fn worker_binary_url(
    external_url: &Url,
    target: &Prpa,
    producer: &Producer,
    name: &FileName,
) -> Result<Url, RouteError> {
    append(
        external_url,
        [
            "v1",
            "worker",
            "repo",
            target.project().as_str(),
            target.repository().as_str(),
            target.arch().as_str(),
            producer.as_str(),
            name.as_str(),
        ],
    )
}

/// Builds the service URL for one package result file.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn binary_url(
    base: &Url,
    target: &Prpa,
    package: &MultibuildName,
    name: &FileName,
) -> Result<Url, RouteError> {
    repo_url(base, target, [package.as_str(), name.as_str()])
}

/// Builds the service URL for reading by `_repository` filename or deleting an upload.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn repository_binary_url(
    base: &Url,
    target: &Prpa,
    name: &FileName,
) -> Result<Url, RouteError> {
    repo_url(base, target, ["_repository", name.as_str()])
}

/// Builds the service URL for the direct repository upload snapshot.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn repository_uploads_url(base: &Url, target: &Prpa) -> Result<Url, RouteError> {
    repo_url(base, target, ["_repository-uploads"])
}

/// Builds the service URL for a conditional repository upload deletion.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn repository_upload_url(
    base: &Url,
    target: &Prpa,
    name: &FileName,
) -> Result<Url, RouteError> {
    repo_url(base, target, ["_repository-uploads", name.as_str()])
}

/// Builds the repository archive URL, preserving package name order and duplicates.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn repository_cpio_url(
    base: &Url,
    target: &Prpa,
    binaries: &[String],
    modules: &[String],
) -> Result<Url, RouteError> {
    let mut url = repo_url(base, target, ["_repository"])?;
    CpioQuery::append_to(&mut url, binaries.iter().map(String::as_str), modules);
    Ok(url)
}

/// Builds the archive URL for a package's result files.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn package_cpio_url(
    base: &Url,
    target: &Prpa,
    package: &MultibuildName,
    binaries: &[FileName],
) -> Result<Url, RouteError> {
    let mut url = repo_url(base, target, [package.as_str()])?;
    CpioQuery::append_to(&mut url, binaries.iter().map(FileName::as_str), &[]);
    Ok(url)
}

/// Builds a published file or directory URL. An empty path selects the root.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn published_url(base: &Url, prp: &Prp, path: &[FileName]) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "published",
            prp.project().as_str(),
            prp.repository().as_str(),
        ]
        .into_iter()
        .chain(path.iter().map(FileName::as_str)),
    )
}

/// Builds the service URL for uploading a repository binary or archive.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn repository_binary_put_url(
    base: &Url,
    target: &Prpa,
    name: &FileName,
    options: RepositoryUploadOptions,
) -> Result<Url, RouteError> {
    Ok(with_repository_upload_options(
        repository_binary_url(base, target, name)?,
        options,
    ))
}

/// Builds the service URL for a conditional repository upload.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn repository_upload_put_url(
    base: &Url,
    target: &Prpa,
    name: &FileName,
    options: RepositoryUploadOptions,
) -> Result<Url, RouteError> {
    Ok(with_repository_upload_options(
        repository_upload_url(base, target, name)?,
        options,
    ))
}

fn with_repository_upload_options(mut url: Url, options: RepositoryUploadOptions) -> Url {
    if options.wipe || options.ignore_older {
        let mut query = url.query_pairs_mut();
        if options.wipe {
            query.append_pair("wipe", "1");
        }
        if options.ignore_older {
            query.append_pair("ignoreolder", "1");
        }
    }
    url
}

/// Builds the service URL for a target's solver cache.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn full_solv_url(base: &Url, target: &Prpa) -> Result<Url, RouteError> {
    repo_url(base, target, ["_full.solv"])
}

/// Builds the service URL for the selected package build metadata.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn build_meta_url(
    base: &Url,
    target: &Prpa,
    package: &MultibuildName,
    kind: BuildMetaKind,
) -> Result<Url, RouteError> {
    let mut url = repo_url(base, target, ["_meta", package.as_str()])?;
    url.query_pairs_mut().append_pair(
        "kind",
        match kind {
            BuildMetaKind::Last => "last",
            BuildMetaKind::Success => "success",
        },
    );
    Ok(url)
}

/// Builds the service URL for wiping package build results on a target.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn wipe_url(base: &Url, target: &Prpa) -> Result<Url, RouteError> {
    repo_url(base, target, ["_wipe"])
}

/// Builds the service URL for wiping only matching build results.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn wipe_guarded_url(base: &Url, target: &Prpa) -> Result<Url, RouteError> {
    repo_url(base, target, ["_wipe-guarded"])
}

/// Builds the service URL for the selected archived package logfile.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn package_log_url(
    base: &Url,
    target: &Prpa,
    package: &MultibuildName,
    which: LogSelect,
) -> Result<Url, RouteError> {
    let mut url = repo_url(base, target, [package.as_str(), "_log"])?;
    url.query_pairs_mut()
        .append_pair("which", log_select_value(which));
    Ok(url)
}

/// Builds the service URL for a package logfile from the exact imported attempt.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn attempt_log_url(
    base: &Url,
    target: &Prpa,
    package: &MultibuildName,
    job: JobId,
    attempt: Attempt,
) -> Result<Url, RouteError> {
    repo_url(
        base,
        target,
        [
            package.as_str(),
            "_log",
            &job.to_string(),
            &attempt.to_string(),
        ],
    )
}

/// Builds the service URL for one committed job attempt's staged logfile.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn job_log_url(base: &Url, job: JobId, attempt: Attempt) -> Result<Url, RouteError> {
    job_url(base, job, attempt, "_log")
}

/// Builds the service URL for a Yocto unit's published success identity.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn yocto_success_url(
    base: &Url,
    target: &Prpa,
    unit: &MultibuildName,
) -> Result<Url, RouteError> {
    yocto_url(base, target, unit, ["success"])
}

/// Builds the service URL for an artifact from the exact imported Yocto attempt.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn yocto_artifact_url(
    base: &Url,
    key: &YoctoDownloadKey,
    path: &LayerPath,
    sha256: &Sha256,
) -> Result<Url, RouteError> {
    let mut url = yocto_download_url(base, key, "artifact")?;
    url.query_pairs_mut()
        .append_pair("path", path.as_str())
        .append_pair("sha256", sha256.as_str());
    Ok(url)
}

/// Builds the service URL for an archived logfile from the exact imported Yocto attempt.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn yocto_log_url(
    base: &Url,
    key: &YoctoDownloadKey,
    select: LogSelect,
) -> Result<Url, RouteError> {
    let mut url = yocto_download_url(base, key, "log")?;
    url.query_pairs_mut()
        .append_pair("select", log_select_value(select));
    Ok(url)
}

fn log_select_value(select: LogSelect) -> &'static str {
    match select {
        LogSelect::Last => "last",
        LogSelect::LastSucceeded => "succeeded",
    }
}

/// Builds the service URL for a package's generated build requirements.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn genbuildreqs_url(
    base: &Url,
    target: &Prpa,
    package: &MultibuildName,
) -> Result<Url, RouteError> {
    repo_url(base, target, [package.as_str(), "_generated_buildreqs"])
}

/// Builds the internal result-commit URL for a particular attempt.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn commit_url(base: &Url, job: JobId, attempt: Attempt) -> Result<Url, RouteError> {
    job_url(base, job, attempt, "commit")
}

/// Builds the URL for a claimed source service's frozen manifest.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn service_manifest_url(base: &Url, attempt: ServiceAttempt) -> Result<Url, RouteError> {
    service_url(base, attempt, ["manifest"])
}

/// Builds the URL for a claimed source service's frozen input archive.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn service_archive_url(
    base: &Url,
    attempt: ServiceAttempt,
    input: &ServiceInput,
) -> Result<Url, RouteError> {
    let mut url = service_url(base, attempt, ["archive"])?;
    append_service_input(&mut url, input);
    Ok(url)
}

/// Builds the URL for staging a single output from the selected service step.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn service_upload_url(
    base: &Url,
    attempt: ServiceAttempt,
    input: &ServiceInput,
    step: usize,
    name: &FileName,
) -> Result<Url, RouteError> {
    let mut url = service_url(base, attempt, ["files", &step.to_string(), name.as_str()])?;
    append_service_input(&mut url, input);
    Ok(url)
}

/// Builds the URL for settling a claimed source service attempt.
///
/// # Errors
///
/// Returns [`RouteError`] if `base` is not a valid HTTP base URL.
pub fn service_finish_url(base: &Url, attempt: ServiceAttempt) -> Result<Url, RouteError> {
    service_url(base, attempt, ["finish"])
}

fn service_url<const N: usize>(
    base: &Url,
    attempt: ServiceAttempt,
    tail: [&str; N],
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "runner",
            "services",
            &attempt.run_id.to_string(),
            &attempt.task_id.to_string(),
            &attempt.attempt.to_string(),
        ]
        .into_iter()
        .chain(tail),
    )
}

fn append_service_input(url: &mut Url, input: &ServiceInput) {
    let mut query = url.query_pairs_mut();
    query
        .append_pair("srcmd5", input.srcmd5.as_str())
        .append_pair("mark", input.mark.as_str())
        .append_pair("plan_digest", input.plan_digest.as_str());
    if let Some(lsrcmd5) = &input.lsrcmd5 {
        query.append_pair("lsrcmd5", lsrcmd5.as_str());
    }
}

fn job_url(base: &Url, job: JobId, attempt: Attempt, name: &str) -> Result<Url, RouteError> {
    append(
        base,
        ["v1", "jobs", &job.to_string(), &attempt.to_string(), name],
    )
}

fn yocto_download_url(
    base: &Url,
    key: &YoctoDownloadKey,
    representation: &str,
) -> Result<Url, RouteError> {
    yocto_url(
        base,
        &key.prpa,
        &key.unit,
        [
            &key.job.to_string(),
            &key.attempt.to_string(),
            representation,
        ],
    )
}

fn yocto_url<'a>(
    base: &Url,
    target: &'a Prpa,
    unit: &'a MultibuildName,
    tail: impl IntoIterator<Item = &'a str>,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "yocto",
            target.project().as_str(),
            target.repository().as_str(),
            target.arch().as_str(),
            unit.as_str(),
        ]
        .into_iter()
        .chain(tail),
    )
}

fn repo_url<'a>(
    base: &Url,
    target: &'a Prpa,
    tail: impl IntoIterator<Item = &'a str>,
) -> Result<Url, RouteError> {
    append(
        base,
        [
            "v1",
            "repo",
            target.project().as_str(),
            target.repository().as_str(),
            target.arch().as_str(),
        ]
        .into_iter()
        .chain(tail),
    )
}

fn append<'a>(base: &Url, parts: impl IntoIterator<Item = &'a str>) -> Result<Url, RouteError> {
    if !matches!(base.scheme(), "http" | "https")
        || !base.has_host()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(RouteError);
    }
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|()| RouteError)?
        .pop_if_empty()
        .extend(parts);
    Ok(url)
}
