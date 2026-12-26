use std::error::Error as StdError;

use bytes::Bytes;
use futures_util::TryStream;
use obsr_model::types::{ProjectName, Sha256};
use reqwest::header::CONTENT_TYPE;
use reqwest::{Body, Method, Response, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use url::Url;

use super::{
    ClientError, HttpError, MAX_RESPONSE_JSON_BYTES, ReadTarget, RunnerClient, StorageClient,
    decode_json, encode_json, expect_status,
};
use crate::routes::{self, RouteError};
use crate::v1::layers::{
    LayerDiffSummary, LayerFileDiff, LayerFinish, LayerManifest, LayerMissing, LayerRejection,
    LayerTree, LayerUpload, MAX_LAYER_COMMIT_BYTES, MAX_LAYER_JSON_BYTES, TreePath,
};
use crate::v1::{ByteRange, ErrorBody};
use crate::{ShardId, ShardKind};

// A listing can compare two complete manifests. A selected patch can also
// expand substantially when escaped as a JSON string.
const MAX_LAYER_READ_JSON_BYTES: usize = 2 * MAX_LAYER_JSON_BYTES;

/// A layer upload failed or needs more blobs before it can be settled.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LayerUploadError {
    /// The attempt or its proposed output was rejected.
    #[error(transparent)]
    Rejected(#[from] LayerRejection),
    /// Upload these blobs before resubmitting the same finish request.
    #[error("layer snapshot is missing blobs")]
    Missing(LayerMissing),
    /// Routing, HTTP transport or the storage protocol failed.
    #[error(transparent)]
    Client(#[from] ClientError),
}

impl RunnerClient {
    /// Negotiates which blobs the source shard still needs for this layer attempt.
    ///
    /// # Errors
    ///
    /// Returns [`LayerUploadError`] if negotiation cannot proceed.
    pub async fn negotiate_layer(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        upload: &LayerUpload,
    ) -> Result<LayerMissing, LayerUploadError> {
        self.submit_layer(shard, source, attempt, "negotiate", upload)
            .await
    }

    /// Streams one layer blob to the source shard without retrying the request.
    ///
    /// # Errors
    ///
    /// Returns [`LayerUploadError`] if the blob cannot be verified or the attempt is fenced.
    pub async fn upload_layer_blob<S>(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        sha256: &Sha256,
        stream: S,
    ) -> Result<(), LayerUploadError>
    where
        S: TryStream<Ok = Bytes> + Send + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>>,
    {
        let response = self
            .write_request(shard, Method::PUT, |base| {
                routes::layer_runner_url(base, source, attempt, ["blobs", sha256.as_str()])
            })
            .await?
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Body::wrap_stream(stream))
            .send()
            .await
            .map_err(ClientError::from)?;
        self.expect_layer_status(
            response,
            &[StatusCode::OK, StatusCode::CREATED, StatusCode::NO_CONTENT],
            false,
        )
        .await?;
        Ok(())
    }

    /// Settles the current layer attempt using the same manifest sent at negotiation.
    ///
    /// # Errors
    ///
    /// Missing blobs are returned as [`LayerUploadError::Missing`] so the runner can
    /// upload them and resubmit; all other failures are typed separately.
    pub async fn finish_layer(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        upload: &LayerUpload,
    ) -> Result<LayerFinish, LayerUploadError> {
        self.submit_layer(shard, source, attempt, "finish", upload)
            .await
    }

    async fn submit_layer<T: DeserializeOwned>(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        endpoint: &str,
        upload: &LayerUpload,
    ) -> Result<T, LayerUploadError> {
        if upload.commit.len() > MAX_LAYER_COMMIT_BYTES {
            return Err(LayerRejection::LimitExceeded.into());
        }
        let body = encode_json(upload, MAX_LAYER_JSON_BYTES).map_err(|error| match error {
            ClientError::RequestTooLarge => {
                LayerUploadError::Rejected(LayerRejection::LimitExceeded)
            }
            other => LayerUploadError::Client(other),
        })?;
        let response = self
            .write_request(shard, Method::POST, |base| {
                routes::layer_runner_url(base, source, attempt, [endpoint])
            })
            .await?
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(ClientError::from)?;
        let response = self
            .expect_layer_status(response, &[StatusCode::OK], endpoint == "finish")
            .await?;
        Ok(decode_json(response, MAX_LAYER_JSON_BYTES).await?)
    }

    async fn expect_layer_status(
        &self,
        response: Response,
        expected: &[StatusCode],
        accepts_missing: bool,
    ) -> Result<Response, LayerUploadError> {
        let response = self.0.check_misdirected(None, response).await?;
        let status = response.status();
        if expected.contains(&status) {
            return Ok(response);
        }
        let missing_allowed = accepts_missing && status == StatusCode::CONFLICT;
        let limit = if missing_allowed {
            MAX_LAYER_JSON_BYTES
        } else {
            MAX_RESPONSE_JSON_BYTES
        };
        let body = match decode_json(response, limit).await {
            Ok(LayerFailureBody::Rejected { error }) => return Err(error.into()),
            Ok(LayerFailureBody::Missing(missing)) if missing_allowed => {
                return Err(LayerUploadError::Missing(missing));
            }
            Ok(LayerFailureBody::Other(body)) => Some(body),
            _ => None,
        };
        Err(ClientError::Http(HttpError {
            status,
            body,
            content_range: None,
            etag: None,
        })
        .into())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LayerFailureBody {
    Rejected { error: LayerRejection },
    Missing(LayerMissing),
    Other(ErrorBody),
}

impl StorageClient {
    /// Retrieves the complete manifest for a snapshot owned by this project.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the snapshot or manifest is unavailable.
    pub async fn get_layer_manifest(
        &self,
        project: &ProjectName,
        snapshot: i64,
    ) -> Result<LayerManifest, ClientError> {
        self.layer_json(project, MAX_LAYER_JSON_BYTES, |base| {
            routes::layer_snapshot_url(base, project, snapshot, ["manifest"])
        })
        .await
    }

    /// Opens a blob belonging to this project's snapshot for streaming download.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the blob or requested byte range is unavailable.
    pub async fn get_layer_blob(
        &self,
        project: &ProjectName,
        snapshot: i64,
        sha256: &Sha256,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.layer_content(project, Method::GET, range, |base| {
            routes::layer_snapshot_url(base, project, snapshot, ["blobs", sha256.as_str()])
        })
        .await
    }

    /// Reads representation headers for a blob without downloading the contents.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the blob or requested byte range is unavailable.
    pub async fn head_layer_blob(
        &self,
        project: &ProjectName,
        snapshot: i64,
        sha256: &Sha256,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.layer_content(project, Method::HEAD, range, |base| {
            routes::layer_snapshot_url(base, project, snapshot, ["blobs", sha256.as_str()])
        })
        .await
    }

    /// Lists the direct children of a layer-relative directory, or a single leaf.
    ///
    /// An omitted path lists the selected layer root.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the snapshot, path or metadata is unavailable.
    pub async fn layer_tree(
        &self,
        project: &ProjectName,
        snapshot: i64,
        path: Option<&TreePath>,
    ) -> Result<LayerTree, ClientError> {
        self.layer_json(project, MAX_LAYER_READ_JSON_BYTES, |base| {
            routes::layer_path_url(base, project, snapshot, "tree", path)
        })
        .await
    }

    /// Opens a layer-relative file for streaming download.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the file or requested byte range is unavailable.
    pub async fn layer_file(
        &self,
        project: &ProjectName,
        snapshot: i64,
        path: &TreePath,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.layer_content(project, Method::GET, range, |base| {
            routes::layer_path_url(base, project, snapshot, "file", Some(path))
        })
        .await
    }

    /// Reads representation headers for a layer-relative file without downloading it.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the file or requested byte range is unavailable.
    pub async fn head_layer_file(
        &self,
        project: &ProjectName,
        snapshot: i64,
        path: &TreePath,
        range: Option<ByteRange>,
    ) -> Result<Response, ClientError> {
        self.layer_content(project, Method::HEAD, range, |base| {
            routes::layer_path_url(base, project, snapshot, "file", Some(path))
        })
        .await
    }

    /// Summarizes changes between the selected layer roots of two snapshots.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if either snapshot or the difference is unavailable.
    pub async fn layer_diff(
        &self,
        project: &ProjectName,
        from: i64,
        to: i64,
    ) -> Result<LayerDiffSummary, ClientError> {
        self.layer_json(project, MAX_LAYER_READ_JSON_BYTES, |base| {
            routes::layer_diff_url(base, project, from, to, None)
        })
        .await
    }

    /// Retrieves the difference for one layer-relative path.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the difference is unavailable or exceeds server limits.
    pub async fn layer_file_diff(
        &self,
        project: &ProjectName,
        from: i64,
        to: i64,
        path: &TreePath,
    ) -> Result<LayerFileDiff, ClientError> {
        self.layer_json(project, MAX_LAYER_READ_JSON_BYTES, |base| {
            routes::layer_diff_url(base, project, from, to, Some(path))
        })
        .await
    }

    async fn layer_json<T: DeserializeOwned>(
        &self,
        project: &ProjectName,
        limit: usize,
        url: impl Fn(&Url) -> Result<Url, RouteError>,
    ) -> Result<T, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(project, ShardKind::Source),
                Method::GET,
                url,
                None,
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, limit).await
    }

    async fn layer_content(
        &self,
        project: &ProjectName,
        method: Method,
        range: Option<ByteRange>,
        url: impl Fn(&Url) -> Result<Url, RouteError>,
    ) -> Result<Response, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(project, ShardKind::Source),
                method,
                url,
                range,
                None,
            )
            .await?;
        expect_status(response, &[StatusCode::OK, StatusCode::PARTIAL_CONTENT]).await
    }
}
