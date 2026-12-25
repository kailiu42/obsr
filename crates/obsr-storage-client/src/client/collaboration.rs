use super::{
    ClientError, DeserializeOwned, MAX_PACKAGE_JSON_BYTES, Method, Serialize, ShardId, ShardKind,
    StatusCode, StorageClient, decode_json, encode_json, expect_status, header,
};
use crate::v1::collaboration::{
    CommandFailure, DiffRequest, DiffResponse, GuardedMutation, MutationAuthorization,
    MutationDiscovery, MutationResult, Observed, SourceMutation,
};

const MAX_DIFF_JSON_BYTES: usize = 32 * 1024 * 1024;

impl StorageClient {
    /// Discovers a mutation on a known shard, including targets that have no project route yet.
    ///
    /// # Errors
    /// Returns protocol or transport errors. Source selection errors carry their observations.
    pub async fn preview_source_mutation(
        &self,
        shard: ShardId,
        request: &SourceMutation,
    ) -> Result<MutationDiscovery, ClientError> {
        self.collaboration(shard, "preview", request, MAX_PACKAGE_JSON_BYTES)
            .await
    }

    /// Stages a mutation and its authorization candidate without publishing any revision.
    ///
    /// # Errors
    /// Staging errors carry any additional observations that must be authorized.
    pub async fn prepare_source_mutation(
        &self,
        shard: ShardId,
        request: &GuardedMutation,
    ) -> Result<Observed<MutationAuthorization>, ClientError> {
        self.collaboration(shard, "prepare", request, MAX_PACKAGE_JSON_BYTES)
            .await
    }

    /// Publishes a prepared mutation on the owning shard.
    ///
    /// # Errors
    /// Returns a conflict for stale authorization, input or target conditions.
    pub async fn apply_source_mutation(
        &self,
        shard: ShardId,
        request: &GuardedMutation,
    ) -> Result<MutationResult, ClientError> {
        self.collaboration(shard, "apply", request, MAX_PACKAGE_JSON_BYTES)
            .await
    }

    /// Discovers or renders a diff on the new project's source shard.
    ///
    /// # Errors
    /// Returns source selection, authorization fence, or storage errors.
    pub async fn diff_sources(
        &self,
        new_shard: ShardId,
        request: &DiffRequest,
    ) -> Result<DiffResponse, ClientError> {
        self.collaboration(new_shard, "diff", request, MAX_DIFF_JSON_BYTES)
            .await
    }

    /// Discovers or renders a diff without persisting any link expansion it needs.
    ///
    /// # Errors
    /// Returns source selection, authorization fence, or storage errors.
    pub async fn diff_sources_pure(
        &self,
        new_shard: ShardId,
        request: &DiffRequest,
    ) -> Result<DiffResponse, ClientError> {
        self.collaboration(new_shard, "diff-pure", request, MAX_DIFF_JSON_BYTES)
            .await
    }

    async fn collaboration<T: DeserializeOwned>(
        &self,
        shard: ShardId,
        action: &str,
        request: &impl Serialize,
        response_limit: usize,
    ) -> Result<T, ClientError> {
        let endpoint = self.router.endpoint(ShardKind::Source, shard).await?;
        let url = crate::routes::source_collaboration_url(&endpoint.internal_url, action)?;
        let response = self
            .request(Method::POST, url)
            .await?
            .header(header::CONTENT_TYPE, "application/json")
            .body(encode_json(request, MAX_PACKAGE_JSON_BYTES)?)
            .send()
            .await?;
        let response = self.check_misdirected(None, response).await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, response_limit).await
    }
}

impl From<CommandFailure> for ClientError {
    fn from(failure: CommandFailure) -> Self {
        Self::from_command_failure(failure.status, failure.body)
    }
}
