use std::error::Error as StdError;

use bytes::Bytes;
use futures_util::TryStream;
use obsr_model::types::FileName;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Body, Method, RequestBuilder, Response, StatusCode};
use url::Url;

use super::{
    ClientError, MAX_RESPONSE_JSON_BYTES, ReadTarget, StorageClient, decode_json, encode_json,
    expect_status,
};
use crate::routes::{self, RouteError};
use crate::v1::services::{
    MAX_SERVICE_JSON_BYTES, ServiceAttempt, ServiceFinishRequest, ServiceInput, ServiceManifest,
    ServiceOutputFile,
};
use crate::{ServiceToken, ShardId, ShardKind, ShardRouter};

/// Streaming storage client restricted to claimed source service and layer attempts.
#[derive(Debug, Clone)]
pub struct RunnerClient(pub(super) StorageClient);

impl RunnerClient {
    /// Connects directly to source shards using a projected runner credential.
    ///
    /// This client does not follow redirects or retry writes.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP transport cannot be initialized.
    pub fn new(router: ShardRouter, token: ServiceToken) -> Result<Self, reqwest::Error> {
        StorageClient::new(router, token).map(Self)
    }

    /// Retrieves the frozen plan and revision for an attempt owned by this runner.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on routing, authentication, fencing or invalid metadata.
    pub async fn manifest(
        &self,
        shard: ShardId,
        attempt: ServiceAttempt,
    ) -> Result<ServiceManifest, ClientError> {
        let response = self
            .read(shard, |base| routes::service_manifest_url(base, attempt))
            .await?;
        decode_json(response, MAX_SERVICE_JSON_BYTES).await
    }

    /// Opens a streaming newc archive of the frozen inputs and any prior `.old` files.
    ///
    /// Entries under `.old/` are hints from an earlier run, not current source files.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the archive is unavailable or the attempt is fenced.
    pub async fn archive(
        &self,
        shard: ShardId,
        attempt: ServiceAttempt,
        input: &ServiceInput,
    ) -> Result<Response, ClientError> {
        self.read(shard, |base| {
            routes::service_archive_url(base, attempt, input)
        })
        .await
    }

    /// Streams one file from a plan step and returns its storage-computed receipt.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the file cannot be staged or the attempt is fenced.
    pub async fn upload<S>(
        &self,
        shard: ShardId,
        attempt: ServiceAttempt,
        input: &ServiceInput,
        step: usize,
        name: &FileName,
        stream: S,
    ) -> Result<ServiceOutputFile, ClientError>
    where
        S: TryStream<Ok = Bytes> + Send + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>>,
    {
        let response = self
            .write_request(shard, Method::PUT, |base| {
                routes::service_upload_url(base, attempt, input, step, name)
            })
            .await?
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(Body::wrap_stream(stream))
            .send()
            .await?;
        let response = self.0.check_misdirected(None, response).await?;
        let response = expect_status(response, &[StatusCode::OK, StatusCode::CREATED]).await?;
        decode_json(response, MAX_RESPONSE_JSON_BYTES).await
    }

    /// Settles a claimed attempt with its declared output receipts or a failure reason.
    ///
    /// Replaying the same accepted result is permitted by storage.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, transport, fencing or conflicting results.
    pub async fn finish(
        &self,
        shard: ShardId,
        attempt: ServiceAttempt,
        result: &ServiceFinishRequest,
    ) -> Result<(), ClientError> {
        let body = encode_json(result, MAX_SERVICE_JSON_BYTES)?;
        let response = self
            .write_request(shard, Method::POST, |base| {
                routes::service_finish_url(base, attempt)
            })
            .await?
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?;
        let response = self.0.check_misdirected(None, response).await?;
        expect_status(response, &[StatusCode::NO_CONTENT]).await?;
        Ok(())
    }

    async fn read(
        &self,
        shard: ShardId,
        url: impl Fn(&Url) -> Result<Url, RouteError>,
    ) -> Result<Response, ClientError> {
        let (_, response) = self
            .0
            .send_read(
                ReadTarget::Shard {
                    kind: ShardKind::Source,
                    id: shard,
                },
                Method::GET,
                url,
                None,
                None,
            )
            .await?;
        expect_status(response, &[StatusCode::OK]).await
    }

    pub(super) async fn write_request(
        &self,
        shard: ShardId,
        method: Method,
        url: impl FnOnce(&Url) -> Result<Url, RouteError>,
    ) -> Result<RequestBuilder, ClientError> {
        let endpoint = self.0.router.endpoint(ShardKind::Source, shard).await?;
        Ok(self.0.request(method, url(&endpoint.internal_url)?).await?)
    }
}
