use super::{
    Body, Bytes, ClientError, FileName, MAX_REPOSITORY_LIST_BYTES, MAX_RESPONSE_JSON_BYTES, Method,
    ProjectName, Prpa, ReadTarget, RequestBuilder, ShardKind, StatusCode, StdError, StorageClient,
    TryStream, decode_json, expect_status, header, repository_version, routes,
};
use crate::v1::{
    RepositoryChange, RepositoryUploadOptions, RepositoryUploadSet, RepositoryVersion,
};

impl StorageClient {
    /// Lists the target's direct repository uploads and their current version.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the snapshot cannot be read or decoded.
    pub async fn get_repository_uploads(
        &self,
        target: &Prpa,
    ) -> Result<RepositoryUploadSet, ClientError> {
        let (_, response) = self
            .send_read(
                ReadTarget::Project(target.project(), ShardKind::Repository),
                Method::GET,
                |base| routes::repository_uploads_url(base, target),
                None,
                None,
            )
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        decode_json(response, MAX_REPOSITORY_LIST_BYTES).await
    }

    /// Streams an upload to its repository shard, without replaying a failed request.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if routing, upload or response decoding fails.
    pub async fn put_repository_binary<S>(
        &self,
        target: &Prpa,
        name: &FileName,
        stream: S,
        options: RepositoryUploadOptions,
    ) -> Result<RepositoryChange, ClientError>
    where
        S: TryStream<Ok = Bytes> + Send + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>>,
    {
        let (change, _) = self
            .put_repository_binary_with_version(target, name, stream, options)
            .await?;
        Ok(change)
    }

    /// Streams an unconditional upload, returning its ETag if the shard supplies one.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if routing, upload or response decoding fails.
    pub async fn put_repository_binary_with_version<S>(
        &self,
        target: &Prpa,
        name: &FileName,
        stream: S,
        options: RepositoryUploadOptions,
    ) -> Result<(RepositoryChange, Option<RepositoryVersion>), ClientError>
    where
        S: TryStream<Ok = Bytes> + Send + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>>,
    {
        self.put_repository_upload(target, name, Body::wrap_stream(stream), options, None)
            .await
    }

    /// Streams an upload only if the direct upload set still has the expected version.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, upload or response failures, including a stale version.
    pub async fn put_repository_binary_if<S>(
        &self,
        target: &Prpa,
        name: &FileName,
        stream: S,
        options: RepositoryUploadOptions,
        expected: RepositoryVersion,
    ) -> Result<(RepositoryChange, RepositoryVersion), ClientError>
    where
        S: TryStream<Ok = Bytes> + Send + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>>,
    {
        let (change, version) = self
            .put_repository_upload(
                target,
                name,
                Body::wrap_stream(stream),
                options,
                Some(expected),
            )
            .await?;
        Ok((
            change,
            version.ok_or(ClientError::InvalidRepositoryVersion)?,
        ))
    }

    async fn put_repository_upload(
        &self,
        target: &Prpa,
        name: &FileName,
        body: Body,
        options: RepositoryUploadOptions,
        expected: Option<RepositoryVersion>,
    ) -> Result<(RepositoryChange, Option<RepositoryVersion>), ClientError> {
        let project = target.project();
        let endpoint = self.router.route(project, ShardKind::Repository).await?;
        let url = if expected.is_some() {
            routes::repository_upload_put_url(&endpoint.internal_url, target, name, options)?
        } else {
            routes::repository_binary_put_url(&endpoint.internal_url, target, name, options)?
        };
        let request = self
            .request(Method::PUT, url)
            .await?
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(body);
        self.send_repository_change(project, request, expected)
            .await
    }

    /// Deletes a repository upload by its original filename.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the upload does not exist or the request fails.
    pub async fn delete_repository_binary(
        &self,
        target: &Prpa,
        name: &FileName,
    ) -> Result<RepositoryChange, ClientError> {
        let (change, _) = self
            .delete_repository_binary_with_version(target, name)
            .await?;
        Ok(change)
    }

    /// Deletes an upload unconditionally, returning its ETag if the shard supplies one.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the upload does not exist or the request fails.
    pub async fn delete_repository_binary_with_version(
        &self,
        target: &Prpa,
        name: &FileName,
    ) -> Result<(RepositoryChange, Option<RepositoryVersion>), ClientError> {
        self.delete_repository_upload(target, name, None).await
    }

    /// Deletes an upload only if the direct upload set still has the expected version.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for routing, deletion or response failures, including a stale version.
    pub async fn delete_repository_binary_if(
        &self,
        target: &Prpa,
        name: &FileName,
        expected: RepositoryVersion,
    ) -> Result<(RepositoryChange, RepositoryVersion), ClientError> {
        let (change, version) = self
            .delete_repository_upload(target, name, Some(expected))
            .await?;
        Ok((
            change,
            version.ok_or(ClientError::InvalidRepositoryVersion)?,
        ))
    }

    async fn delete_repository_upload(
        &self,
        target: &Prpa,
        name: &FileName,
        expected: Option<RepositoryVersion>,
    ) -> Result<(RepositoryChange, Option<RepositoryVersion>), ClientError> {
        let project = target.project();
        let endpoint = self.router.route(project, ShardKind::Repository).await?;
        let url = if expected.is_some() {
            routes::repository_upload_url(&endpoint.internal_url, target, name)?
        } else {
            routes::repository_binary_url(&endpoint.internal_url, target, name)?
        };
        let request = self.request(Method::DELETE, url).await?;
        self.send_repository_change(project, request, expected)
            .await
    }

    async fn send_repository_change(
        &self,
        project: &ProjectName,
        request: RequestBuilder,
        expected: Option<RepositoryVersion>,
    ) -> Result<(RepositoryChange, Option<RepositoryVersion>), ClientError> {
        let request = if let Some(expected) = expected {
            request.header(header::IF_MATCH, expected.to_string())
        } else {
            request
        };
        let response = self
            .check_misdirected(Some(project), request.send().await?)
            .await?;
        let response = expect_status(response, &[StatusCode::OK]).await?;
        let version = repository_version(&response);
        let change = decode_json(response, MAX_RESPONSE_JSON_BYTES).await?;
        Ok((change, version))
    }
}
