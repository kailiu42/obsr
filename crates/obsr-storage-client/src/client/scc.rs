use obsr_model::scc::{ArtifactRef, ViewRevision};

use super::{
    ClientError, Method, Prpa, ReadTarget, Response, Serialize, ShardId, ShardKind, StatusCode,
    StorageClient, decode_json, encode_json, expect_status, header, routes,
};
use crate::scc::{
    InputSelection, MAX_INPUT_MANIFEST_BYTES, MAX_INPUT_OPERATION_BYTES,
    MAX_SCC_SCHEDULER_REQUEST_BYTES, MAX_SCC_SNAPSHOT_BYTES, PrepareRequest, PrepareResponse,
    Promotion, RunVersion, SchedulerEpoch, SchedulerRequest, Snapshot,
};

/// Holds a shard's preparation until PostgreSQL dispatch commits or aborts.
#[derive(Debug)]
pub struct PreparedInputs {
    client: StorageClient,
    shard: ShardId,
    prepared: PrepareResponse,
    // Dropping the response closes the ownership stream, including on cancellation.
    _owner: Response,
}

impl PreparedInputs {
    /// Exact ordered job input manifest for dispatch.
    #[must_use]
    pub fn reference(&self) -> &ArtifactRef {
        &self.prepared.reference
    }

    /// Original shard storing the manifest.
    #[must_use]
    pub fn shard(&self) -> ShardId {
        self.shard
    }

    /// Preparation identity. Dispatch must consume this still-live pin in the
    /// same PostgreSQL transaction that binds the manifest and require success.
    #[must_use]
    pub fn pin_id(&self) -> i64 {
        self.prepared.pin_id
    }

    /// Ends the shard preparation after dispatch commits or aborts.
    ///
    /// # Errors
    ///
    /// Returns an error if explicit cleanup cannot be confirmed. Closing the
    /// ownership stream still requests cleanup independently.
    pub async fn release(self) -> Result<(), ClientError> {
        let response = self
            .client
            .scc_input_operation(
                self.shard,
                |base| routes::scc_scheduler_url(base, "release-prepare"),
                &self.pin_id(),
            )
            .await?;
        expect_status(response, &[StatusCode::NO_CONTENT]).await?;
        Ok(())
    }
}

impl StorageClient {
    /// Reads the current stable view and optionally overlays one exact running revision.
    ///
    /// # Errors
    ///
    /// Returns an error if the caller is fenced, the run is stale, or its view is unreadable.
    pub async fn scc_snapshot(
        &self,
        prpa: &Prpa,
        epoch: &SchedulerEpoch,
        run: Option<RunVersion>,
    ) -> Result<Snapshot, ClientError> {
        let (shard, response) = self.scheduler_request(prpa, epoch, "snapshot", run).await?;
        let snapshot: Snapshot = decode_json(response, MAX_SCC_SNAPSHOT_BYTES).await?;
        if snapshot.shard != shard {
            return Err(ClientError::ShardIdentityMismatch);
        }
        Ok(snapshot)
    }

    /// Reattaches a revalidated private candidate to the expected stable view.
    ///
    /// # Errors
    ///
    /// Callers must observe and replan after conflicts or an ambiguous transport
    /// failure. This method never retries the mutation.
    pub async fn rebase_scc_candidate(
        &self,
        prpa: &Prpa,
        epoch: &SchedulerEpoch,
        run: RunVersion,
        expected: Option<ViewRevision>,
    ) -> Result<RunVersion, ClientError> {
        let (_, response) = self
            .scheduler_request(prpa, epoch, "rebase", (run, expected))
            .await?;
        decode_json(response, MAX_INPUT_OPERATION_BYTES).await
    }

    /// Promotes a fixed point without emitting a repository-finished event.
    ///
    /// # Errors
    ///
    /// Callers must observe and replan after conflicts or an ambiguous transport
    /// failure. This method never retries the mutation.
    pub async fn promote_scc(
        &self,
        prpa: &Prpa,
        epoch: &SchedulerEpoch,
        promotion: &Promotion,
    ) -> Result<ViewRevision, ClientError> {
        let (_, response) = self
            .scheduler_request(prpa, epoch, "promote", promotion)
            .await?;
        decode_json(response, MAX_INPUT_OPERATION_BYTES).await
    }

    /// Retires runs from superseded policies and repairs the stable projection.
    ///
    /// # Errors
    ///
    /// Returns an error if fenced or the shard cannot retire old policy state or repair the view.
    pub async fn rollback_scc_policy(
        &self,
        prpa: &Prpa,
        epoch: &SchedulerEpoch,
    ) -> Result<u64, ClientError> {
        let (_, response) = self.scheduler_request(prpa, epoch, "rollback", ()).await?;
        decode_json(response, MAX_INPUT_OPERATION_BYTES).await
    }

    /// Prepares the ordered exact job input manifest on its consumer shard.
    ///
    /// # Errors
    ///
    /// Returns an error if any selection is stale, unavailable or invalid, or if
    /// the preparation cannot be durably staged or the response is lost.
    pub async fn prepare_scc_selections(
        &self,
        prpa: &Prpa,
        selections: &[InputSelection],
    ) -> Result<PreparedInputs, ClientError> {
        let (shard, mut response) = self
            .scc_project_operation(
                prpa,
                "prepare",
                &PrepareRequest { prpa, selections },
                MAX_SCC_SCHEDULER_REQUEST_BYTES,
            )
            .await?;
        let mut bytes = Vec::new();
        let prepared = loop {
            let Some(chunk) = response.chunk().await? else {
                return Err(ClientError::InvalidSccManifest);
            };
            let end = chunk.iter().position(|byte| *byte == b'\n');
            let data = &chunk[..end.unwrap_or(chunk.len())];
            if data.len() > MAX_INPUT_OPERATION_BYTES - bytes.len() {
                return Err(ClientError::MetadataTooLarge);
            }
            bytes.extend_from_slice(data);
            if end.is_some() {
                break serde_json::from_slice::<PrepareResponse>(&bytes)
                    .map_err(ClientError::Metadata)?;
            }
        };
        if prepared.pin_id <= 0
            || !prepared.reference.is_valid()
            || prepared.reference.size_bytes > MAX_INPUT_MANIFEST_BYTES as i64
            || prepared.reference.key.strip_prefix("scc/inputs/")
                != Some(prepared.reference.sha256.as_str())
        {
            return Err(ClientError::InvalidSccManifest);
        }
        Ok(PreparedInputs {
            client: self.clone(),
            shard,
            prepared,
            _owner: response,
        })
    }

    /// Streams exact immutable bytes, including candidate binaries and external metadata.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid references, incorrect length, missing or corrupt objects,
    /// or unavailable storage. The caller must treat any stream error as a failed read.
    pub async fn scc_object(
        &self,
        shard: ShardId,
        artifact: &ArtifactRef,
    ) -> Result<Response, ClientError> {
        if !artifact.is_valid()
            || artifact.key.strip_prefix("scc/objects/") != Some(artifact.sha256.as_str())
        {
            return Err(ClientError::InvalidSccManifest);
        }
        let (_, response) = self
            .send_read(
                ReadTarget::Shard {
                    kind: ShardKind::Repository,
                    id: shard,
                },
                Method::GET,
                |base| routes::scc_manifest_url(base, "objects", &artifact.sha256),
                None,
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        if response.content_length() != u64::try_from(artifact.size_bytes).ok() {
            return Err(ClientError::InvalidSccManifest);
        }
        Ok(response)
    }

    async fn scheduler_request<T: Serialize>(
        &self,
        prpa: &Prpa,
        epoch: &SchedulerEpoch,
        name: &'static str,
        operation: T,
    ) -> Result<(ShardId, Response), ClientError> {
        self.scc_project_operation(
            prpa,
            name,
            &SchedulerRequest {
                prpa,
                epoch,
                operation,
            },
            MAX_INPUT_OPERATION_BYTES,
        )
        .await
    }

    pub(crate) async fn scc_project_operation(
        &self,
        prpa: &Prpa,
        operation: &'static str,
        input: &impl Serialize,
        limit: usize,
    ) -> Result<(ShardId, Response), ClientError> {
        let body = encode_json(input, limit)?;
        let project = prpa.project();
        let shard = self.router.route(project, ShardKind::Repository).await?;
        let response = self
            .request(
                Method::POST,
                routes::scc_scheduler_url(&shard.internal_url, operation)?,
            )
            .await?
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?;
        let response = self.check_misdirected(Some(project), response).await?;
        let response = expect_status(response, &[StatusCode::OK])
            .await
            .map_err(scheduler_capability_error)?;
        Ok((shard.id, response))
    }
}

pub(super) fn scheduler_capability_error(error: ClientError) -> ClientError {
    match &error {
        ClientError::Http(http)
            if matches!(
                http.status(),
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ) && http.body().is_none() =>
        {
            ClientError::SccUnsupported
        }
        _ => error,
    }
}
