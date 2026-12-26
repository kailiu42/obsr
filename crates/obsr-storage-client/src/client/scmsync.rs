use std::error::Error as StdError;

use bytes::Bytes;
use futures_util::TryStream;
use obsr_proto::dataplane::REPR_DIGEST;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Body, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    ClientError, HttpError, MAX_RESPONSE_JSON_BYTES, RunnerClient, decode_json, encode_json,
};
use crate::ShardId;
use crate::routes::scmsync_runner_url;
use crate::v1::scmsync::{
    MAX_SCMSYNC_JSON_BYTES, ScmsyncFile, ScmsyncManifest, ScmsyncMissing, ScmsyncPackage,
    ScmsyncProject, ScmsyncRejection,
};
use crate::v1::{ErrorBody, repr_digest_header};

/// Failure to transfer or settle a leased ordinary SCM result.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ScmsyncUploadError {
    /// Storage rejected the attempt or its output.
    #[error(transparent)]
    Rejected(#[from] ScmsyncRejection),
    /// Package finish needs these files before it can be resubmitted.
    #[error("SCM synchronization is missing source files")]
    Missing(ScmsyncMissing),
    /// Routing, authentication, or the HTTP transport failed.
    #[error(transparent)]
    Client(#[from] ClientError),
}

impl RunnerClient {
    /// Negotiates which files must be uploaded for a complete package SCM result.
    ///
    /// # Errors
    ///
    /// Fails if the manifest or attempt is rejected, or the shard cannot be reached.
    pub async fn negotiate_scmsync(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        manifest: &ScmsyncManifest,
    ) -> Result<ScmsyncMissing, ScmsyncUploadError> {
        let response = self
            .submit_scmsync(shard, source, attempt, "negotiate", manifest)
            .await?;
        let response = self
            .expect_scmsync(response, &[StatusCode::OK], false)
            .await?;
        Ok(decode_json(response, MAX_SCMSYNC_JSON_BYTES).await?)
    }

    /// Streams one requested file with its expected SHA-256 representation digest.
    ///
    /// # Errors
    ///
    /// Fails if the transfer cannot be verified or the attempt is no longer valid.
    pub async fn upload_scmsync_file<S>(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        file: &ScmsyncFile,
        stream: S,
    ) -> Result<(), ScmsyncUploadError>
    where
        S: TryStream<Ok = Bytes> + Send + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>>,
    {
        let response = self
            .write_request(shard, Method::PUT, |base| {
                scmsync_runner_url(
                    base,
                    source,
                    attempt,
                    ["files", file.md5.as_str(), file.name.as_str()],
                )
            })
            .await?
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(REPR_DIGEST, repr_digest_header(&file.sha256))
            .body(Body::wrap_stream(stream))
            .send()
            .await
            .map_err(ClientError::from)?;
        self.expect_scmsync(response, &[StatusCode::OK, StatusCode::CREATED], false)
            .await?;
        Ok(())
    }

    /// Publishes the complete package source tree and settles the attempt.
    ///
    /// # Errors
    ///
    /// Returns [`ScmsyncUploadError::Missing`] if the shard still needs files.
    /// Other failures indicate a rejected or unsuccessful request.
    pub async fn finish_scmsync_package(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        result: &ScmsyncPackage,
    ) -> Result<(), ScmsyncUploadError> {
        let response = self
            .submit_scmsync(shard, source, attempt, "finish", result)
            .await?;
        self.expect_scmsync(response, &[StatusCode::NO_CONTENT], true)
            .await?;
        Ok(())
    }

    /// Publishes a complete successful project bridge run and settles the attempt.
    ///
    /// Keep renewing the claim while this request is in progress. Missing `.xml`
    /// outputs denote removed packages; never submit a partial bridge run.
    ///
    /// # Errors
    ///
    /// Fails if the attempt is fenced, the request is rejected, or transport fails.
    pub async fn finish_scmsync_project(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        result: &ScmsyncProject,
    ) -> Result<(), ScmsyncUploadError> {
        let response = self
            .submit_scmsync(shard, source, attempt, "project", result)
            .await?;
        self.expect_scmsync(response, &[StatusCode::NO_CONTENT], false)
            .await?;
        Ok(())
    }

    async fn submit_scmsync(
        &self,
        shard: ShardId,
        source: i64,
        attempt: i32,
        endpoint: &str,
        payload: &impl Serialize,
    ) -> Result<Response, ScmsyncUploadError> {
        let body = encode_json(payload, MAX_SCMSYNC_JSON_BYTES).map_err(|error| match error {
            ClientError::RequestTooLarge => {
                ScmsyncUploadError::Rejected(ScmsyncRejection::LimitExceeded)
            }
            other => other.into(),
        })?;
        Ok(self
            .write_request(shard, Method::POST, |base| {
                scmsync_runner_url(base, source, attempt, [endpoint])
            })
            .await?
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(ClientError::from)?)
    }

    async fn expect_scmsync(
        &self,
        response: Response,
        expected: &[StatusCode],
        accepts_missing: bool,
    ) -> Result<Response, ScmsyncUploadError> {
        let response = self.0.check_misdirected(None, response).await?;
        let status = response.status();
        if expected.contains(&status) {
            return Ok(response);
        }
        let missing_allowed = accepts_missing && status == StatusCode::CONFLICT;
        let limit = if missing_allowed {
            MAX_SCMSYNC_JSON_BYTES
        } else {
            MAX_RESPONSE_JSON_BYTES
        };
        let body = match decode_json(response, limit).await {
            Ok(FailureBody::Rejected { error }) => return Err(error.into()),
            Ok(FailureBody::Missing(missing)) if missing_allowed => {
                return Err(ScmsyncUploadError::Missing(missing));
            }
            Ok(FailureBody::Other(body)) => Some(body),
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
enum FailureBody {
    Rejected { error: ScmsyncRejection },
    Missing(ScmsyncMissing),
    Other(ErrorBody),
}
