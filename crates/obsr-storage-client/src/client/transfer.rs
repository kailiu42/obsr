use super::{
    ClientError, MAX_PACKAGE_JSON_BYTES, MAX_RESPONSE_JSON_BYTES, Method, MultibuildName,
    PackageName, ProjectName, Prpa, ReadTarget, Response, ShardId, ShardKind, StatusCode,
    StorageClient, Url, decode_json, encode_json, expect_status, header, routes,
};
use crate::routes::RouteError;
use crate::v1::transfer::{ReleaseTreeRequest, TransferAttempt, TransferView};
use serde_json::Value;

impl StorageClient {
    /// Executes a registered transfer. On timeout retry by the same transfer ID.
    ///
    /// # Errors
    /// Returns storage routing, transport, or transfer settlement errors.
    pub async fn execute_transfer(&self, shard: ShardId, id: i64) -> Result<(), ClientError> {
        let response = self
            .transfer_post(
                ShardKind::Repository,
                shard,
                |base| routes::transfer_execute_url(base, id),
                None,
            )
            .await?;
        expect_status(response, &[StatusCode::NO_CONTENT]).await?;
        Ok(())
    }

    /// Prepares and verifies the binary receipts on one destination shard.
    ///
    /// # Errors
    /// Returns an error for a fenced attempt, invalid staged contents, or transport failure.
    pub async fn prepare_transfer(
        &self,
        shard: ShardId,
        attempt: &TransferAttempt,
    ) -> Result<Value, ClientError> {
        let body = encode_json(attempt, MAX_PACKAGE_JSON_BYTES)?;
        let response = self
            .transfer_post(
                ShardKind::Repository,
                shard,
                routes::transfer_prepare_url,
                Some(body),
            )
            .await?;
        decode_json(
            expect_status(response, &[StatusCode::OK]).await?,
            MAX_PACKAGE_JSON_BYTES,
        )
        .await
    }

    /// Prepares receipts and stable-view updates on a destination shard.
    ///
    /// # Errors
    /// Returns an error for a fenced attempt, invalid contents, or transport failure.
    pub async fn prepare_transfer_views(
        &self,
        shard: ShardId,
        attempt: &TransferAttempt,
    ) -> Result<Value, ClientError> {
        let body = encode_json(attempt, MAX_PACKAGE_JSON_BYTES)?;
        let response = self
            .transfer_post(
                ShardKind::Repository,
                shard,
                routes::transfer_prepare_views_url,
                Some(body),
            )
            .await?;
        decode_json(
            expect_status(response, &[StatusCode::OK]).await?,
            MAX_PACKAGE_JSON_BYTES,
        )
        .await
    }

    /// Reconciles the owning shard's journal with the committed attempt.
    ///
    /// # Errors
    /// Returns an error if the attempt is uncommitted or the shard cannot finish recovery.
    pub async fn finalize_transfer(
        &self,
        shard: ShardId,
        id: i64,
        attempt: i64,
    ) -> Result<(), ClientError> {
        let response = self
            .transfer_post(
                ShardKind::Repository,
                shard,
                |base| routes::transfer_finalize_url(base, id, attempt),
                None,
            )
            .await?;
        expect_status(response, &[StatusCode::NO_CONTENT]).await?;
        Ok(())
    }

    /// Opens exactly one selected transfer input for a size- and digest-checked read.
    ///
    /// # Errors
    /// Returns an error if the input does not belong to the active attempt or cannot be read.
    pub async fn transfer_input(
        &self,
        shard: ShardId,
        attempt: &TransferAttempt,
        binary_id: i64,
    ) -> Result<Response, ClientError> {
        let body = encode_json(attempt, MAX_RESPONSE_JSON_BYTES)?;
        let response = self
            .transfer_post(
                ShardKind::Repository,
                shard,
                |base| routes::transfer_input_url(base, binary_id),
                Some(body),
            )
            .await?;
        expect_status(response, &[StatusCode::OK]).await
    }

    /// Reads the installed transfer marker, if the live producer is a transfer.
    ///
    /// # Errors
    /// Returns an error if the repository view is not yet readable.
    pub async fn transfer_view(
        &self,
        shard: ShardId,
        target: &Prpa,
        producer: &MultibuildName,
    ) -> Result<Option<TransferView>, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Shard {
                    kind: ShardKind::Repository,
                    id: shard,
                },
                Method::GET,
                |base| routes::transfer_view_url(base, target, producer),
                None,
                None,
            )
            .await?;
        decode_json(
            expect_status(response, &[StatusCode::OK]).await?,
            MAX_RESPONSE_JSON_BYTES,
        )
        .await
    }

    /// Discovers the frozen source and its effective link or service inputs.
    ///
    /// # Errors
    /// Returns an error if the package or its effective source is unavailable.
    pub async fn preview_release_source(
        &self,
        project: &ProjectName,
        package: &PackageName,
    ) -> Result<Value, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(project, ShardKind::Source),
                Method::GET,
                |base| routes::release_preview_url(base, project, package),
                None,
                None,
            )
            .await?;
        decode_json(
            expect_status(response, &[StatusCode::OK]).await?,
            MAX_PACKAGE_JSON_BYTES,
        )
        .await
    }

    /// Prepares a verified, self-contained release tree on the destination source shard.
    ///
    /// # Errors
    /// Returns an error for a stale source or destination, lost lease, or storage failure.
    pub async fn prepare_release_tree(
        &self,
        shard: ShardId,
        request: &ReleaseTreeRequest,
    ) -> Result<Value, ClientError> {
        let body = encode_json(request, MAX_PACKAGE_JSON_BYTES)?;
        let response = self
            .transfer_post(
                ShardKind::Source,
                shard,
                routes::release_tree_url,
                Some(body),
            )
            .await?;
        decode_json(
            expect_status(response, &[StatusCode::OK]).await?,
            MAX_PACKAGE_JSON_BYTES,
        )
        .await
    }

    async fn transfer_post(
        &self,
        kind: ShardKind,
        shard: ShardId,
        path: impl FnOnce(&Url) -> Result<Url, RouteError>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, ClientError> {
        let endpoint = self.router.endpoint(kind, shard).await?;
        let mut request = self
            .request(Method::POST, path(&endpoint.internal_url)?)
            .await?;
        if let Some(body) = body {
            request = request
                .header(header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let response = request.send().await?;
        self.check_misdirected(None, response).await
    }
}
