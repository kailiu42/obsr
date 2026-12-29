use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::TryStream;
use obsr_model::types::{
    Attempt, FileName, JobId, Md5, MultibuildName, PackageName, ProjectName, Prp, Prpa, Sha256,
    SrcMd5,
};
use obsr_model::yocto::LayerPath;
use obsr_proto::dataplane::REPR_DIGEST;
use reqwest::header;
use reqwest::{Body, Method, RequestBuilder, Response, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256 as Sha256Hasher};
use thiserror::Error;
use url::Url;

use crate::cache::single_header;
use crate::routes::{self, RouteError};
use crate::scc::{FixedInput, LegacyInput, MAX_INPUT_OPERATION_BYTES};
use crate::v1::{
    BuildMetaKind, ByteRange, CommitRequest, CommitResponse, ContentRange, ErrorBody,
    ExpandRequest, ExpandResponse, ExpandedBlobRequest, GuardedWipeRequest, GuardedWipeResponse,
    LogSelect, MAX_FOLLOWUP_METADATA_BYTES, MAX_GUARDED_WIPE_JSON_BYTES, MAX_GUARDED_WIPE_PACKAGES,
    MAX_PACKAGE_JSON_BYTES, MAX_WIPE_PACKAGES, PackageCommitRequest, PackageCommitResponse,
    PublishedListEntry, PureExpandRequest, PureExpandResponse, RepositoryVersion, SourceTreeMtimes,
    WipeResponse, YoctoDownloadKey, YoctoPublishedSuccess, matches_sha256, repr_digest_header,
};
use crate::{
    BlobInfo, RoutingError, ServiceToken, ServiceTokenError, ShardDescription, ShardEndpoint,
    ShardId, ShardKind, ShardRouter,
};

mod collaboration;
mod layers;
mod repository;
mod runner;
mod scc;
mod scmsync;
mod transfer;

pub use layers::LayerUploadError;
pub use runner::RunnerClient;
pub use scc::PreparedInputs;
pub use scmsync::ScmsyncUploadError;

// Error documents, shard descriptions, and blob upload metadata have a smaller limit.
const MAX_RESPONSE_JSON_BYTES: usize = 8 * 1024;
// Matches the largest control source storage expands (`_link`).
const MAX_COMMIT_CONTROL_BYTES: usize = 64 * 1024 * 1024;
// A single architecture directory can contain hundreds of thousands of RPMs.
const MAX_REPOSITORY_LIST_BYTES: usize = 64 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A storage HTTP request failed before its expected success response.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The project or requested shard is not routable.
    #[error(transparent)]
    Routing(#[from] RoutingError),
    /// An endpoint URL was not suitable for a v1 request.
    #[error(transparent)]
    Route(#[from] RouteError),
    /// The client could not load its current service token.
    #[error(transparent)]
    ServiceToken(#[from] ServiceTokenError),
    /// Sending a request or reading its metadata failed.
    #[error("storage transport failed")]
    Transport(#[source] reqwest::Error),
    /// The receiving shard rejected the cached route. The next operation resolves it again.
    #[error("request was misdirected to the wrong storage shard")]
    Misdirected,
    /// The shard identity returned by the service did not match the catalog.
    #[error("storage endpoint reported a different shard identity")]
    ShardIdentityMismatch,
    /// The service returned an unexpected HTTP status.
    #[error(transparent)]
    Http(HttpError),
    /// A metadata response exceeded its protocol limit.
    #[error("storage metadata response is too large")]
    MetadataTooLarge,
    /// A directory was requested as a file or a file as a directory.
    #[error("unexpected published path type")]
    PublishedPathKind,
    /// A success response did not contain the expected v1 JSON document.
    #[error("invalid storage metadata response")]
    Metadata(#[source] serde_json::Error),
    /// An SCC manifest did not match its immutable reference.
    #[error("invalid SCC job input manifest")]
    InvalidSccManifest,
    /// An SCC input or freeze response did not match the exact selection.
    #[error("invalid SCC input selection")]
    InvalidSccInput,
    /// The route does not implement the scheduler SCC storage contract.
    #[error("scheduler SCC storage is not supported by this shard")]
    SccUnsupported,
    /// A conditional repository mutation returned no unique, valid version ETag.
    #[error("missing or invalid repository upload version ETag")]
    InvalidRepositoryVersion,
    /// An exact attempt log range is reversed or its inclusive length overflows.
    #[error("invalid attempt log range")]
    InvalidAttemptLogRange,
    /// An exact attempt log response does not describe the requested byte range.
    #[error("attempt log response does not match the requested byte range")]
    InvalidAttemptLogResponse,
    /// A JSON request exceeded its protocol limit.
    #[error("storage metadata request is too large")]
    RequestTooLarge,
    /// A JSON request could not be serialized.
    #[error("cannot encode storage metadata request")]
    Encode(#[source] serde_json::Error),
}

impl From<reqwest::Error> for ClientError {
    fn from(error: reqwest::Error) -> Self {
        Self::Transport(error.without_url())
    }
}

impl ClientError {
    /// Restores a command failure returned inside a successful authorization preview.
    pub fn from_command_failure(status: u16, body: ErrorBody) -> Self {
        Self::Http(HttpError {
            status: StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            body: Some(body),
            content_range: None,
            etag: None,
        })
    }
}

/// HTTP status and optional v1 error details from the shard.
#[derive(Error)]
#[error("unexpected storage HTTP status {status}")]
pub struct HttpError {
    status: StatusCode,
    body: Option<ErrorBody>,
    content_range: Option<ContentRange>,
    etag: Option<RepositoryVersion>,
}

impl fmt::Debug for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Intermediaries need not honor the v1 contract; do not log their response text.
        f.debug_struct("HttpError")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl HttpError {
    /// Returns the status received from the endpoint.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the server's v1 error document if it supplied one.
    #[must_use]
    pub fn body(&self) -> Option<&ErrorBody> {
        self.body.as_ref()
    }

    /// Returns the byte-range description supplied with a rejected range request.
    #[must_use]
    pub fn content_range(&self) -> Option<ContentRange> {
        self.content_range
    }

    /// Returns the current direct repository upload version if supplied.
    #[must_use]
    pub fn etag(&self) -> Option<RepositoryVersion> {
        self.etag
    }
}

/// A service-authenticated streaming client for v1 storage endpoints.
#[derive(Debug, Clone)]
pub struct StorageClient {
    http: reqwest::Client,
    router: ShardRouter,
    token: ServiceToken,
}

impl StorageClient {
    /// Constructs a client that connects to catalog endpoints directly and never follows redirects.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP transport cannot be initialized.
    pub fn new(router: ShardRouter, token: ServiceToken) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()?;
        Ok(Self {
            http,
            router,
            token,
        })
    }

    /// Reads and checks the identity of a catalog endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the shard cannot be reached or reports a different identity.
    pub async fn shard_info(
        &self,
        kind: ShardKind,
        id: ShardId,
    ) -> Result<ShardDescription, ClientError> {
        let (endpoint, response) = self
            .send_read(
                ReadTarget::Shard { kind, id },
                Method::GET,
                routes::shard_url,
                None,
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        let description: ShardDescription = decode_json(response, MAX_RESPONSE_JSON_BYTES).await?;
        if description.kind != endpoint.kind
            || description.id != endpoint.id
            || description.name != endpoint.name
        {
            self.router.invalidate_endpoints().await;
            return Err(ClientError::ShardIdentityMismatch);
        }
        Ok(description)
    }

    /// Reads the immutable input checksums with the current worker capability.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the repository shard rejects the capability or
    /// does not return bounded checksum metadata.
    pub async fn worker_followup_metadata(
        &self,
        shard: ShardId,
        job: JobId,
        attempt: Attempt,
        capability: &str,
    ) -> Result<BTreeMap<FileName, Md5>, ClientError> {
        let endpoint = self.router.endpoint(ShardKind::Repository, shard).await?;
        let url = routes::worker_followup_metadata_url(&endpoint.internal_url, job, attempt)?;
        let response = self
            .http
            .get(url)
            .bearer_auth(capability)
            .header(header::ACCEPT_ENCODING, "identity")
            .send()
            .await?;
        let response = self.check_misdirected(None, response).await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, MAX_FOLLOWUP_METADATA_BYTES).await
    }

    /// Streams a source blob to its assigned shard, without retrying any failed upload.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the blob could not be uploaded or validated.
    pub async fn put_source_blob<S>(
        &self,
        project: &ProjectName,
        package: &PackageName,
        name: &FileName,
        stream: S,
        digest: Option<&Sha256>,
    ) -> Result<BlobInfo, ClientError>
    where
        S: TryStream<Ok = Bytes> + Send + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>>,
    {
        let endpoint = self.router.route(project, ShardKind::Source).await?;
        let url = routes::source_put_url(&endpoint.internal_url, project, package, name)?;
        let mut request = self
            .request(Method::PUT, url)
            .await?
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::wrap_stream(stream));
        if let Some(digest) = digest {
            request = request.header(REPR_DIGEST, repr_digest_header(digest));
        }
        let response = request.send().await?;
        let response = self.check_misdirected(Some(project), response).await?;
        let response = expect_status(response, &[StatusCode::OK, StatusCode::CREATED]).await?;
        decode_json(response, MAX_RESPONSE_JSON_BYTES).await
    }

    /// Settles a staged attempt on its job's repository shard without retrying the POST.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, transport, fencing, conflicts, or invalid metadata.
    pub async fn commit_result(
        &self,
        shard: ShardId,
        job: JobId,
        attempt: Attempt,
        result: &CommitRequest,
    ) -> Result<CommitResponse, ClientError> {
        let endpoint = self.router.endpoint(ShardKind::Repository, shard).await?;
        let url = routes::commit_url(&endpoint.internal_url, job, attempt)?;
        let response = self
            .request(Method::POST, url)
            .await?
            .json(result)
            .send()
            .await?;
        let response = self.check_misdirected(None, response).await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, crate::v1::MAX_COMMIT_RESPONSE_BYTES).await
    }

    /// Submits source changes to the package's assigned shard without retrying the request.
    ///
    /// A missing-file response is returned as a negotiation outcome, not an HTTP error.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, transport, unexpected status, or invalid
    /// JSON, and if a request or success response exceeds the 4 MiB package limit.
    pub async fn commit_package(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: &PackageCommitRequest,
    ) -> Result<PackageCommitResponse, ClientError> {
        self.post_package(project, package, routes::source_commit_url, request, None)
            .await
    }

    /// Resolves authorization targets and candidate trees before an ordinary source write.
    ///
    /// # Errors
    /// Returns a routing, transport, status or metadata error.
    pub async fn preview_commit(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: &PackageCommitRequest,
    ) -> Result<crate::v1::CommitPreview, ClientError> {
        self.post_package(
            project,
            package,
            routes::source_commit_preview_url,
            request,
            None,
        )
        .await
    }

    /// Commits exactly the proposed trees whose dependencies the caller authorized.
    ///
    /// # Errors
    /// Returns a conflict for a stale preview, or a routing, transport or metadata error.
    pub async fn commit_authorized(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: &PackageCommitRequest,
        fingerprint: &Sha256,
    ) -> Result<PackageCommitResponse, ClientError> {
        self.post_package(
            project,
            package,
            routes::source_commit_url,
            request,
            Some(fingerprint),
        )
        .await
    }

    /// Reads and verifies a control object from a commit candidate, without consulting HEAD.
    ///
    /// Returns `None` if the downloaded bytes do not match the candidate's strong digest
    /// and size. The caller supplies the address from its candidate preview.
    ///
    /// # Errors
    /// Returns a routing, transport or status error, or rejects oversized controls.
    pub async fn read_commit_blob(
        &self,
        project: &ProjectName,
        package: &PackageName,
        name: &FileName,
        blob: &BlobInfo,
    ) -> Result<Option<Bytes>, ClientError> {
        let length = usize::try_from(blob.size)
            .ok()
            .filter(|&size| size <= MAX_COMMIT_CONTROL_BYTES)
            .ok_or(ClientError::MetadataTooLarge)?;
        let mut response = self
            .get_source_blob(project, package, &blob.md5, name, None)
            .await?;
        let mut bytes = BytesMut::new();
        let mut hash = Sha256Hasher::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > length - bytes.len() {
                return Ok(None);
            }
            hash.update(&chunk);
            bytes.extend_from_slice(&chunk);
        }
        Ok(
            (bytes.len() == length && matches_sha256(&hash.finalize(), &blob.sha256))
                .then(|| bytes.freeze()),
        )
    }

    /// Discovers the service plan snapshot and ordered resources requiring authorization.
    ///
    /// # Errors
    /// Returns a routing, transport, status or decoding error.
    pub async fn discover_services(
        &self,
        project: &ProjectName,
        package: &PackageName,
    ) -> Result<crate::v1::ServicePlanPreview, ClientError> {
        self.post_package(project, package, routes::source_services_url, &(), None)
            .await
    }

    /// Requests expansion of the package's source link from its assigned shard.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, transport, unexpected status, or invalid
    /// JSON, and if a request or success response exceeds the 4 MiB package limit.
    pub async fn expand_package(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: &ExpandRequest,
    ) -> Result<ExpandResponse, ClientError> {
        self.post_package(project, package, routes::source_expand_url, request, None)
            .await
    }

    /// Expands the package's source link without persisting the result.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, transport, unexpected status, or invalid
    /// or oversized JSON. A stale pin can return a conflict.
    pub async fn expand_package_pure(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: &PureExpandRequest,
    ) -> Result<PureExpandResponse, ClientError> {
        self.post_package(
            project,
            package,
            routes::source_expand_pure_url,
            request,
            None,
        )
        .await
    }

    /// Opens a file from a pinned expansion without persisting the expanded tree.
    ///
    /// Consume the returned response incrementally. For a partial response,
    /// the original `Content-Range` header is available on the response.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, transport, oversized request JSON,
    /// or an unsuccessful response, including a conflict if the expansion changed.
    pub async fn get_expanded_blob(
        &self,
        project: &ProjectName,
        package: &PackageName,
        request: &ExpandedBlobRequest,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        let mut post = self
            .package_post(project, package, routes::source_expanded_blob_url, request)
            .await?;
        if let Some(range) = range {
            post = post.header(header::RANGE, range.to_string());
        }
        let response = self
            .check_misdirected(Some(project), post.send().await?)
            .await?;
        expect_status(response, &[StatusCode::OK, StatusCode::PARTIAL_CONTENT]).await
    }

    async fn post_package<T: DeserializeOwned>(
        &self,
        project: &ProjectName,
        package: &PackageName,
        url: impl FnOnce(&Url, &ProjectName, &PackageName) -> Result<Url, RouteError>,
        request: &impl Serialize,
        fingerprint: Option<&Sha256>,
    ) -> Result<T, ClientError> {
        let mut post = self.package_post(project, package, url, request).await?;
        if let Some(fingerprint) = fingerprint {
            post = post.header(crate::v1::OBSR_SERVICE_PLAN, fingerprint.as_str());
        }
        let response = self
            .check_misdirected(Some(project), post.send().await?)
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, MAX_PACKAGE_JSON_BYTES).await
    }

    async fn package_post(
        &self,
        project: &ProjectName,
        package: &PackageName,
        url: impl FnOnce(&Url, &ProjectName, &PackageName) -> Result<Url, RouteError>,
        request: &impl Serialize,
    ) -> Result<RequestBuilder, ClientError> {
        let body = encode_json(request, MAX_PACKAGE_JSON_BYTES)?;
        let endpoint = self.router.route(project, ShardKind::Source).await?;
        let url = url(&endpoint.internal_url, project, package)?;
        Ok(self
            .request(Method::POST, url)
            .await?
            .header(header::CONTENT_TYPE, "application/json")
            .body(body))
    }

    /// Reads the modification times of all files in a source tree from its assigned shard.
    ///
    /// Connection establishment can be retried once.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, transport, unexpected status, invalid JSON,
    /// or a success response that exceeds the 4 MiB package limit.
    pub async fn source_tree_mtimes(
        &self,
        project: &ProjectName,
        package: &PackageName,
        srcmd5: &SrcMd5,
    ) -> Result<SourceTreeMtimes, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(project, ShardKind::Source),
                Method::GET,
                |base| routes::source_tree_mtimes_url(base, project, package, srcmd5),
                None,
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, MAX_PACKAGE_JSON_BYTES).await
    }

    /// Opens a source blob for streaming reads; consume the returned response incrementally.
    ///
    /// Connection establishment can be retried once. A body error after headers have arrived
    /// is returned by the stream and is never transparently restarted.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for failures in routing, connection establishment, or response status.
    pub async fn get_source_blob(
        &self,
        project: &ProjectName,
        package: &PackageName,
        md5: &Md5,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.read_source(Method::GET, project, package, md5, name, range)
            .await
    }

    /// Reads a source blob's headers without downloading its bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for failures in routing, connection establishment, or response status.
    pub async fn head_source_blob(
        &self,
        project: &ProjectName,
        package: &PackageName,
        md5: &Md5,
        name: &FileName,
    ) -> Result<Response, ClientError> {
        self.read_source(Method::HEAD, project, package, md5, name, None)
            .await
    }

    async fn read_source(
        &self,
        method: Method,
        project: &ProjectName,
        package: &PackageName,
        md5: &Md5,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(project, ShardKind::Source),
                method,
                |base| routes::source_read_url(base, project, package, md5, name),
                range,
                None,
            )
            .await?;
        expect_status(response, &[StatusCode::OK, StatusCode::PARTIAL_CONTENT]).await
    }

    /// Opens a repository package result file for streaming download.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the result cannot be located or read.
    pub async fn get_binary(
        &self,
        target: &Prpa,
        package: &MultibuildName,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(target.project(), ShardKind::Repository),
            Method::GET,
            |base| routes::binary_url(base, target, package, name),
            range,
        )
        .await
    }

    /// Opens a file by its OBS `_repository` filename for streaming download.
    ///
    /// Builds use canonical `:full` names and uploads use their original names
    /// (see `FullBinary::listed_name`). Older uploads and `.meta` or `.iso`
    /// files are downloadable even when not listed. A package name can also
    /// resolve to the selected binary; see [`crate::v1::OBSR_BINARY_NAME`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the result cannot be located or read.
    pub async fn get_repository_binary(
        &self,
        target: &Prpa,
        name: &FileName,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(target.project(), ShardKind::Repository),
            Method::GET,
            |base| routes::repository_binary_url(base, target, name),
            range,
        )
        .await
    }

    /// Streams selected repository binaries by package name, or all for `&[]`.
    /// Missing entries are reported in the archive's `.errors` member.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the archive cannot be opened.
    pub async fn get_repository_cpio(
        &self,
        target: &Prpa,
        binaries: &[String],
        modules: &[String],
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(target.project(), ShardKind::Repository),
            Method::GET,
            |base| routes::repository_cpio_url(base, target, binaries, modules),
            None,
        )
        .await
    }

    /// Streams a package's results, optionally restricted to exact filenames.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the archive cannot be opened.
    pub async fn get_package_cpio(
        &self,
        target: &Prpa,
        package: &MultibuildName,
        binaries: &[FileName],
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(target.project(), ShardKind::Repository),
            Method::GET,
            |base| routes::package_cpio_url(base, target, package, binaries),
            None,
        )
        .await
    }

    /// Lists the immediate children of a published directory, or the root for `&[]`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the directory cannot be read or decoded.
    pub async fn list_published(
        &self,
        prp: &Prp,
        path: &[FileName],
    ) -> Result<Vec<PublishedListEntry>, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(prp.project(), ShardKind::Repository),
                Method::GET,
                |base| routes::published_url(base, prp, path),
                None,
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        if !is_directory_listing(&response) {
            return Err(ClientError::PublishedPathKind);
        }
        decode_json(response, MAX_REPOSITORY_LIST_BYTES).await
    }

    /// Streams a published file, preserving partial and not-modified responses.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the file cannot be located or read.
    pub async fn get_published(
        &self,
        prp: &Prp,
        path: &[FileName],
        range: Option<ByteRange>,
        if_none_match: Option<&str>,
    ) -> Result<Response, ClientError> {
        self.read_published(Method::GET, prp, path, range, if_none_match)
            .await
    }

    /// Reads published file headers without downloading the file.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the file cannot be located or read.
    pub async fn head_published(
        &self,
        prp: &Prp,
        path: &[FileName],
        range: Option<ByteRange>,
        if_none_match: Option<&str>,
    ) -> Result<Response, ClientError> {
        self.read_published(Method::HEAD, prp, path, range, if_none_match)
            .await
    }

    async fn read_published(
        &self,
        method: Method,
        prp: &Prp,
        path: &[FileName],
        range: Option<ByteRange>,
        if_none_match: Option<&str>,
    ) -> Result<Response, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(prp.project(), ShardKind::Repository),
                method,
                |base| routes::published_url(base, prp, path),
                range,
                if_none_match,
            )
            .await?;
        if if_none_match.is_some() && response.status() == StatusCode::NOT_MODIFIED {
            return Ok(response);
        }
        let response =
            expect_status(response, &[StatusCode::OK, StatusCode::PARTIAL_CONTENT]).await?;
        if is_directory_listing(&response) {
            return Err(ClientError::PublishedPathKind);
        }
        Ok(response)
    }

    /// Opens the solver cache, accepting `304` if the caller already has the given generation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the target cannot be routed or the solver cache cannot be read.
    pub async fn get_full_solv(
        &self,
        target: &Prpa,
        known_generation: Option<u64>,
    ) -> Result<Response, ClientError> {
        let etag = known_generation.map(|generation| format!("\"{generation}\""));
        let (_, response) = self
            .send_read(
                ReadTarget::Project(target.project(), ShardKind::Repository),
                Method::GET,
                |base| routes::full_solv_url(base, target),
                None,
                etag.as_deref(),
            )
            .await?;
        expect_status(response, &[StatusCode::OK, StatusCode::NOT_MODIFIED]).await
    }

    /// Freezes the exact public catalog selection on its source repository shard.
    ///
    /// Keep a committed preparation pin until its returned reference is bound to
    /// a durable root. The source pins the write itself, but not the assembly
    /// interval after returning to this caller.
    ///
    /// # Errors
    ///
    /// Rejects missing, stale, misrouted or inconsistent selections.
    pub async fn freeze_scc_input(&self, input: &LegacyInput) -> Result<FixedInput, ClientError> {
        if !input.is_valid() {
            return Err(ClientError::InvalidSccInput);
        }
        let response = self
            .scc_input_operation(input.shard, routes::scc_freeze_input_url, input)
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        let fixed = decode_json(response, MAX_INPUT_OPERATION_BYTES).await?;
        if !input.matches(&fixed) {
            return Err(ClientError::InvalidSccInput);
        }
        Ok(fixed)
    }

    /// Checks that the exact immutable dependency exists and matches on its owning shard.
    ///
    /// Call under a committed preparation pin when assembling a new manifest.
    ///
    /// # Errors
    ///
    /// Rejects invalid, unavailable, or inconsistent immutable objects.
    pub async fn verify_scc_input(&self, input: &FixedInput) -> Result<(), ClientError> {
        if !input.is_valid() {
            return Err(ClientError::InvalidSccInput);
        }
        let response = self
            .scc_input_operation(ShardId(input.shard), routes::scc_verify_input_url, input)
            .await?;
        expect_status(response, &[StatusCode::NO_CONTENT]).await?;
        Ok(())
    }

    async fn scc_input_operation(
        &self,
        shard: ShardId,
        url: impl FnOnce(&Url) -> Result<Url, RouteError>,
        input: &impl Serialize,
    ) -> Result<Response, ClientError> {
        let body = encode_json(input, MAX_INPUT_OPERATION_BYTES)?;
        let endpoint = self.router.endpoint(ShardKind::Repository, shard).await?;
        let response = self
            .request(Method::POST, url(&endpoint.internal_url)?)
            .await?
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?;
        self.check_misdirected(None, response).await
    }

    /// Reads the exact consumption manifest from its owning repository shard.
    ///
    /// # Errors
    ///
    /// Rejects invalid, unavailable, oversized, or inconsistent manifests.
    pub async fn scc_inputs(
        &self,
        shard: ShardId,
        artifact: &obsr_model::scc::ArtifactRef,
    ) -> Result<Vec<crate::scc::FixedInput>, ClientError> {
        if !artifact.is_valid()
            || artifact.key.strip_prefix("scc/inputs/") != Some(artifact.sha256.as_str())
        {
            return Err(ClientError::InvalidSccManifest);
        }
        let bytes = self
            .scc_manifest(shard, artifact)
            .await?
            .ok_or(ClientError::InvalidSccManifest)?;
        let inputs: Vec<crate::scc::FixedInput> =
            serde_json::from_slice(&bytes).map_err(ClientError::Metadata)?;
        if !inputs.iter().all(crate::scc::FixedInput::is_valid) {
            return Err(ClientError::InvalidSccManifest);
        }
        Ok(inputs)
    }

    /// Checks that a repository shard can use the SCC storage contract.
    ///
    /// This is one part of capability negotiation; the caller must check the
    /// dispatcher and publisher rollout independently.
    ///
    /// # Errors
    ///
    /// Returns an error if the shard lacks the contract or cannot accept candidate writes.
    pub async fn check_scc_readiness(&self, shard: ShardId) -> Result<(), ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Shard {
                    kind: ShardKind::Repository,
                    id: shard,
                },
                Method::GET,
                routes::scc_readiness_url,
                None,
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::NO_CONTENT])
            .await
            .map_err(scc::scheduler_capability_error)?;
        if single_header(response.headers(), crate::scc::SCC_SCHEDULER_VERSION_HEADER)
            .and_then(|value| value.to_str().ok())
            != Some(crate::scc::SCC_SCHEDULER_VERSION)
        {
            return Err(ClientError::SccUnsupported);
        }
        Ok(())
    }

    /// Reads and verifies an immutable SCC manifest, returning `None` on a missing local key.
    ///
    /// # Errors
    ///
    /// Rejects invalid references, excessive size, and responses not matching the reference.
    pub async fn scc_manifest(
        &self,
        shard: ShardId,
        artifact: &obsr_model::scc::ArtifactRef,
    ) -> Result<Option<Bytes>, ClientError> {
        let kind = match artifact.key.split('/').nth(1) {
            Some("inputs") => "inputs",
            Some("views") => "views",
            _ => return Err(ClientError::InvalidSccManifest),
        };
        if !artifact.is_valid() || artifact.key != format!("scc/{kind}/{}", artifact.sha256) {
            return Err(ClientError::InvalidSccManifest);
        }
        let limit = if kind == "inputs" {
            crate::scc::MAX_INPUT_MANIFEST_BYTES
        } else {
            crate::scc::MAX_VIEW_MANIFEST_BYTES
        };
        let size = usize::try_from(artifact.size_bytes)
            .ok()
            .filter(|size| *size <= limit)
            .ok_or(ClientError::MetadataTooLarge)?;
        let (_, response) = self
            .send_read(
                ReadTarget::Shard {
                    kind: ShardKind::Repository,
                    id: shard,
                },
                Method::GET,
                |base| routes::scc_manifest_url(base, kind, &artifact.sha256),
                None,
                None,
            )
            .await?;
        let mut response = match expect_status(response, &[StatusCode::OK]).await {
            Err(ClientError::Http(error))
                if error.status() == StatusCode::NOT_FOUND
                    && error
                        .body()
                        .is_some_and(|body| body.error == "scc_manifest_missing") =>
            {
                return Ok(None);
            }
            result => result?,
        };
        let mut bytes = BytesMut::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > size - bytes.len() {
                return Err(ClientError::InvalidSccManifest);
            }
            bytes.extend_from_slice(&chunk);
        }
        let digest: Sha256 = artifact
            .sha256
            .parse()
            .map_err(|_| ClientError::InvalidSccManifest)?;
        if bytes.len() != size || !matches_sha256(&Sha256Hasher::digest(&bytes), &digest) {
            return Err(ClientError::InvalidSccManifest);
        }
        Ok(Some(bytes.freeze()))
    }

    /// Opens build metadata for streaming, accepting `304` for the caller's known checksum.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the target cannot be routed or the metadata cannot be read.
    pub async fn get_build_meta(
        &self,
        target: &Prpa,
        package: &MultibuildName,
        kind: BuildMetaKind,
        known_md5: Option<&Md5>,
    ) -> Result<Response, ClientError> {
        let etag = known_md5.map(|md5| format!("\"{md5}\""));
        let (_, response) = self
            .send_read(
                ReadTarget::Project(target.project(), ShardKind::Repository),
                Method::GET,
                |base| routes::build_meta_url(base, target, package, kind),
                None,
                etag.as_deref(),
            )
            .await?;
        expect_status(response, &[StatusCode::OK, StatusCode::NOT_MODIFIED]).await
    }

    /// Wipes packages in sequential batches and returns the final target generation.
    ///
    /// An empty request still returns the current generation without removing any results.
    ///
    /// # Errors
    ///
    /// Stops at the first routing, transport, HTTP, or decoding error without replaying
    /// the request. Earlier batches may already have been applied.
    pub async fn wipe(
        &self,
        target: &Prpa,
        packages: &[MultibuildName],
    ) -> Result<WipeResponse, ClientError> {
        let mut batches = packages.chunks(MAX_WIPE_PACKAGES);
        let mut response = self
            .wipe_batch(target, batches.next().unwrap_or_default())
            .await?;
        for batch in batches {
            response = self.wipe_batch(target, batch).await?;
        }
        Ok(response)
    }

    async fn wipe_batch(
        &self,
        target: &Prpa,
        packages: &[MultibuildName],
    ) -> Result<WipeResponse, ClientError> {
        #[derive(Serialize)]
        struct WipeBatch<'a> {
            packages: &'a [MultibuildName],
        }

        let project = target.project();
        let endpoint = self.router.route(project, ShardKind::Repository).await?;
        let url = routes::wipe_url(&endpoint.internal_url, target)?;
        let response = self
            .request(Method::POST, url)
            .await?
            .json(&WipeBatch { packages })
            .send()
            .await?;
        let response = self.check_misdirected(Some(project), response).await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, MAX_RESPONSE_JSON_BYTES).await
    }

    /// Wipes matching results in one target request, without falling back to unconditional wipe.
    ///
    /// # Errors
    ///
    /// Returns an error on request size, routing, transport, HTTP or decoding failure.
    pub async fn wipe_guarded(
        &self,
        prpa: &Prpa,
        request: &GuardedWipeRequest,
    ) -> Result<GuardedWipeResponse, ClientError> {
        if request.packages.len() > MAX_GUARDED_WIPE_PACKAGES {
            return Err(ClientError::RequestTooLarge);
        }
        let body = encode_json(request, MAX_GUARDED_WIPE_JSON_BYTES)?;
        let project = prpa.project();
        let endpoint = self.router.route(project, ShardKind::Repository).await?;
        let url = routes::wipe_guarded_url(&endpoint.internal_url, prpa)?;
        let response = self
            .request(Method::POST, url)
            .await?
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?;
        let response = self.check_misdirected(Some(project), response).await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, MAX_GUARDED_WIPE_JSON_BYTES).await
    }

    /// Opens the selected archived package logfile for streaming download.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the logfile cannot be located or read.
    pub async fn get_package_log(
        &self,
        target: &Prpa,
        package: &MultibuildName,
        which: LogSelect,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(target.project(), ShardKind::Repository),
            Method::GET,
            |base| routes::package_log_url(base, target, package, which),
            range,
        )
        .await
    }

    /// Reads archived package logfile metadata without downloading the logfile.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the logfile cannot be located or read.
    pub async fn head_package_log(
        &self,
        target: &Prpa,
        package: &MultibuildName,
        which: LogSelect,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(target.project(), ShardKind::Repository),
            Method::HEAD,
            |base| routes::package_log_url(base, target, package, which),
            None,
        )
        .await
    }

    /// Reads metadata for the logfile of one exact imported package attempt.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the exact attempt's log cannot be located or read.
    pub async fn head_attempt_log(
        &self,
        target: &Prpa,
        package: &MultibuildName,
        job: JobId,
        attempt: Attempt,
    ) -> Result<Response, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(target.project(), ShardKind::Repository),
                Method::HEAD,
                |base| routes::attempt_log_url(base, target, package, job, attempt),
                None,
                None,
            )
            .await?;
        expect_status(response, &[StatusCode::OK]).await
    }

    /// Opens exactly the requested inclusive byte range of an imported attempt's logfile.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the bounds are invalid or the shard cannot serve the exact range.
    pub async fn get_attempt_log(
        &self,
        target: &Prpa,
        package: &MultibuildName,
        job: JobId,
        attempt: Attempt,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Response, ClientError> {
        let length = end_inclusive
            .checked_sub(start)
            .and_then(|span| span.checked_add(1))
            .ok_or(ClientError::InvalidAttemptLogRange)?;
        let range = ByteRange::Inclusive {
            start,
            end: end_inclusive,
        };
        let (_, response) = self
            .send_read(
                ReadTarget::Project(target.project(), ShardKind::Repository),
                Method::GET,
                |base| routes::attempt_log_url(base, target, package, job, attempt),
                Some(range),
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::PARTIAL_CONTENT]).await?;
        let headers = response.headers();
        let range = single_header(headers, header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<ContentRange>().ok());
        let content_length = single_header(headers, header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if !matches!(range, Some(ContentRange::Satisfied { start: first, end, .. })
            if first == start && end == end_inclusive)
            || content_length != Some(length)
        {
            return Err(ClientError::InvalidAttemptLogResponse);
        }
        Ok(response)
    }

    /// Opens the sealed logfile for an attempt still awaiting signing or import.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the attempt or logfile is not available on the shard.
    pub async fn get_job_log(
        &self,
        shard: ShardId,
        job: JobId,
        attempt: Attempt,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Shard {
                kind: ShardKind::Repository,
                id: shard,
            },
            Method::GET,
            |base| routes::job_log_url(base, job, attempt),
            range,
        )
        .await
    }

    /// Reads sealed logfile metadata for an attempt still awaiting signing or import.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the attempt or logfile is not available on the shard.
    pub async fn head_job_log(
        &self,
        shard: ShardId,
        job: JobId,
        attempt: Attempt,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Shard {
                kind: ShardKind::Repository,
                id: shard,
            },
            Method::HEAD,
            |base| routes::job_log_url(base, job, attempt),
            None,
        )
        .await
    }

    /// Resolves the attempt currently holding the Yocto unit's published success view.
    ///
    /// This key identifies the original attempt for provenance lookup; it is not
    /// authorization to disclose its data. Downloads revalidate it on each request.
    ///
    /// # Errors
    ///
    /// Returns HTTP 404 if there is no confirmed public success, or another
    /// [`ClientError`] if the identity cannot be read.
    pub async fn get_yocto_success(
        &self,
        target: &Prpa,
        unit: &MultibuildName,
    ) -> Result<YoctoDownloadKey, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(target.project(), ShardKind::Repository),
                Method::GET,
                |base| routes::yocto_success_url(base, target, unit),
                None,
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        let success: YoctoPublishedSuccess = decode_json(response, MAX_RESPONSE_JSON_BYTES).await?;
        Ok(YoctoDownloadKey {
            prpa: target.clone(),
            unit: unit.clone(),
            job: success.job_id,
            attempt: success.attempt,
        })
    }

    /// Opens an archived Yocto artifact from the exact imported attempt.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the artifact or requested byte range cannot be read.
    pub async fn get_yocto_artifact(
        &self,
        key: &YoctoDownloadKey,
        path: &LayerPath,
        sha256: &Sha256,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(key.prpa.project(), ShardKind::Repository),
            Method::GET,
            |base| routes::yocto_artifact_url(base, key, path, sha256),
            range,
        )
        .await
    }

    /// Reads archived Yocto artifact metadata without downloading the artifact.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the artifact cannot be located or read.
    pub async fn head_yocto_artifact(
        &self,
        key: &YoctoDownloadKey,
        path: &LayerPath,
        sha256: &Sha256,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(key.prpa.project(), ShardKind::Repository),
            Method::HEAD,
            |base| routes::yocto_artifact_url(base, key, path, sha256),
            None,
        )
        .await
    }

    /// Opens an archived Yocto logfile from the exact imported attempt.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the selected log or requested byte range cannot be read.
    pub async fn get_yocto_log(
        &self,
        key: &YoctoDownloadKey,
        select: LogSelect,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(key.prpa.project(), ShardKind::Repository),
            Method::GET,
            |base| routes::yocto_log_url(base, key, select),
            range,
        )
        .await
    }

    /// Reads archived Yocto logfile metadata without downloading the log.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the selected log cannot be located or read.
    pub async fn head_yocto_log(
        &self,
        key: &YoctoDownloadKey,
        select: LogSelect,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(key.prpa.project(), ShardKind::Repository),
            Method::HEAD,
            |base| routes::yocto_log_url(base, key, select),
            None,
        )
        .await
    }

    /// Opens the package's generated build requirements for streaming download.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if no generated requirements are available.
    pub async fn get_generated_buildreqs(
        &self,
        target: &Prpa,
        package: &MultibuildName,
    ) -> Result<Response, ClientError> {
        self.read_repo(
            ReadTarget::Project(target.project(), ShardKind::Repository),
            Method::GET,
            |base| routes::genbuildreqs_url(base, target, package),
            None,
        )
        .await
    }

    async fn read_repo(
        &self,
        target: ReadTarget<'_>,
        method: Method,
        url: impl Fn(&Url) -> Result<Url, RouteError>,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        let (_, response) = self.send_read(target, method, url, range, None).await?;
        expect_status(response, &[StatusCode::OK, StatusCode::PARTIAL_CONTENT]).await
    }

    async fn request(&self, method: Method, url: Url) -> Result<RequestBuilder, ServiceTokenError> {
        let authorization = self.token.authorization().await?;
        Ok(self
            .http
            .request(method, url)
            .header(header::AUTHORIZATION, authorization)
            .header(header::ACCEPT_ENCODING, "identity"))
    }

    async fn send_read(
        &self,
        target: ReadTarget<'_>,
        method: Method,
        url: impl Fn(&Url) -> Result<Url, RouteError>,
        range: Option<ByteRange>,
        if_none_match: Option<&str>,
    ) -> Result<(std::sync::Arc<ShardEndpoint>, Response), ClientError> {
        let mut retry_available = true;
        loop {
            let endpoint = match target {
                ReadTarget::Project(project, kind) => self.router.route(project, kind).await?,
                ReadTarget::Shard { kind, id } => self.router.endpoint(kind, id).await?,
            };
            let mut request = self
                .request(method.clone(), url(&endpoint.internal_url)?)
                .await?;
            if let Some(range) = range {
                request = request.header(header::RANGE, range.to_string());
            }
            if let Some(etag) = if_none_match {
                request = request.header(header::IF_NONE_MATCH, etag);
            }
            match request.send().await {
                Err(error) if error.is_connect() && retry_available => {
                    retry_available = false;
                    self.router.invalidate_endpoints().await;
                }
                result => {
                    let project = match target {
                        ReadTarget::Project(project, _) => Some(project),
                        ReadTarget::Shard { .. } => None,
                    };
                    let response = self.check_misdirected(project, result?).await?;
                    return Ok((endpoint, response));
                }
            }
        }
    }

    async fn check_misdirected(
        &self,
        project: Option<&ProjectName>,
        response: Response,
    ) -> Result<Response, ClientError> {
        if response.status() == StatusCode::MISDIRECTED_REQUEST {
            if let Some(project) = project {
                self.router.invalidate(project).await;
            }
            self.router.invalidate_endpoints().await;
            return Err(ClientError::Misdirected);
        }
        Ok(response)
    }
}

#[derive(Clone, Copy)]
enum ReadTarget<'a> {
    Project(&'a ProjectName, ShardKind),
    Shard { kind: ShardKind, id: ShardId },
}

fn is_directory_listing(response: &Response) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
}

pub(crate) async fn expect_status(
    response: Response,
    expected: &[StatusCode],
) -> Result<Response, ClientError> {
    let status = response.status();
    if expected.contains(&status) {
        return Ok(response);
    }
    let content_range = response
        .headers()
        .get(header::CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    let etag = repository_version(&response);
    // Some errors originate at intermediaries, and HEAD errors have no body.
    let body = decode_json(response, MAX_RESPONSE_JSON_BYTES).await.ok();
    Err(ClientError::Http(HttpError {
        status,
        body,
        content_range,
        etag,
    }))
}

fn repository_version(response: &Response) -> Option<RepositoryVersion> {
    let values = response.headers().get_all(header::ETAG);
    let mut iter = values.iter();
    let value = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    value.to_str().ok()?.parse().ok()
}

pub(crate) async fn decode_json<T: DeserializeOwned>(
    mut response: Response,
    limit: usize,
) -> Result<T, ClientError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit - bytes.len() {
            return Err(ClientError::MetadataTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(ClientError::Metadata)
}

fn encode_json(value: &impl Serialize, limit: usize) -> Result<Vec<u8>, ClientError> {
    let mut body = BoundedJson {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut body, value).map_err(|error| {
        if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            ClientError::RequestTooLarge
        } else {
            ClientError::Encode(error)
        }
    })?;
    Ok(body.bytes)
}

struct BoundedJson {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for BoundedJson {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
