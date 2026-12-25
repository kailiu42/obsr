use obsr_model::types::ProjectName;
use reqwest::{Response, StatusCode, header::ACCEPT_ENCODING};
use url::Url;

use super::{CapabilitySource, DataPlaneError, Retry, WorkerDataPlane};
use crate::routes;
use crate::v1::layers::{LayerManifest, MAX_LAYER_JSON_BYTES};

impl WorkerDataPlane {
    /// Fetches and validates a manifest from the snapshot's storage shard.
    ///
    /// The capability must grant access to this exact project and snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL is untrusted, the request fails, or the
    /// manifest is oversized or invalid.
    pub async fn layer_manifest(
        &self,
        external_url: &Url,
        project: &ProjectName,
        snapshot: i64,
        cap: &impl CapabilitySource,
    ) -> Result<LayerManifest, DataPlaneError> {
        let url = routes::worker_layer_manifest_url(external_url, project, snapshot)
            .map_err(|_| DataPlaneError::UntrustedUrl)?;
        let mut response = self.open_layer(&url, cap).await?;
        if response
            .content_length()
            .is_some_and(|size| size > MAX_LAYER_JSON_BYTES as u64)
        {
            return Err(DataPlaneError::TooLarge);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_LAYER_JSON_BYTES - bytes.len() {
                return Err(DataPlaneError::TooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        let manifest: LayerManifest =
            serde_json::from_slice(&bytes).map_err(|_| DataPlaneError::Protocol)?;
        manifest.validate().map_err(|_| DataPlaneError::Protocol)?;
        Ok(manifest)
    }

    async fn open_layer(
        &self,
        url: &Url,
        cap: &impl CapabilitySource,
    ) -> Result<Response, DataPlaneError> {
        let mut retry = Retry::new(&self.retry);
        let mut requests = 0;
        loop {
            let request = self
                .client
                .get(url.clone())
                .header(ACCEPT_ENCODING, "identity");
            let error = match self.send(request, cap, &mut requests).await {
                Ok(response) if response.status() == StatusCode::OK => return Ok(response),
                Ok(response) if response.status().is_success() => {
                    return Err(DataPlaneError::Protocol);
                }
                Ok(response) => DataPlaneError::response(response).await,
                Err(error) => error,
            };
            retry.failed(error).await?;
        }
    }
}

#[cfg(all(feature = "layer-tree", unix))]
pub use blob::WorkerLayerSource;

#[cfg(all(feature = "layer-tree", unix))]
mod blob {
    use std::{collections::HashMap, io};

    use bytes::Bytes;
    use futures_util::{Stream, stream};
    use obsr_model::types::Sha256;
    use obsr_proto::dataplane::REPR_DIGEST;
    use reqwest::header::{CONTENT_LENGTH, HeaderName};
    use sha2::{Digest as _, Sha256 as Sha256Hasher};

    use super::{
        CapabilitySource, DataPlaneError, LayerManifest, ProjectName, Response, Url,
        WorkerDataPlane, routes,
    };
    use crate::{
        layer_tree::LayerBlobSource,
        v1::{decode_repr_digest, matches_sha256},
        worker::{
            decimal,
            download::{require_identity, single_header},
        },
    };

    /// Streams and verifies blobs listed in a worker's layer snapshot manifest.
    pub struct WorkerLayerSource<'a, C: CapabilitySource> {
        plane: &'a WorkerDataPlane,
        external_url: &'a Url,
        project: &'a ProjectName,
        snapshot: i64,
        cap: &'a C,
        sizes: HashMap<Sha256, u64>,
    }

    impl<'a, C: CapabilitySource> WorkerLayerSource<'a, C> {
        /// Scopes downloads to a validated manifest for this project and snapshot.
        ///
        /// Pass the manifest returned by [`WorkerDataPlane::layer_manifest`].
        #[must_use]
        pub fn new(
            plane: &'a WorkerDataPlane,
            external_url: &'a Url,
            project: &'a ProjectName,
            snapshot: i64,
            cap: &'a C,
            manifest: &LayerManifest,
        ) -> Self {
            let sizes = manifest
                .entries
                .iter()
                .filter_map(|entry| entry.kind.blob())
                .map(|(sha256, size)| (sha256.clone(), size))
                .collect();
            Self {
                plane,
                external_url,
                project,
                snapshot,
                cap,
                sizes,
            }
        }

        async fn open(&self, sha256: &Sha256, size: u64) -> Result<Response, DataPlaneError> {
            let url = routes::worker_layer_blob_url(
                self.external_url,
                self.project,
                self.snapshot,
                sha256,
            )
            .map_err(|_| DataPlaneError::UntrustedUrl)?;
            let response = self.plane.open_layer(&url, self.cap).await?;
            let headers = response.headers();
            require_identity(headers)?;
            if single_header(headers, CONTENT_LENGTH).and_then(decimal) != Some(size) {
                return Err(DataPlaneError::Protocol);
            }
            if headers.contains_key(REPR_DIGEST) {
                let digest = single_header(headers, HeaderName::from_static(REPR_DIGEST))
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| decode_repr_digest(value).ok())
                    .ok_or(DataPlaneError::Protocol)?;
                if !matches_sha256(&digest, sha256) {
                    return Err(DataPlaneError::DigestMismatch);
                }
            }
            Ok(response)
        }
    }

    impl<C: CapabilitySource> LayerBlobSource for WorkerLayerSource<'_, C> {
        async fn download(
            &self,
            sha256: &Sha256,
        ) -> io::Result<impl Stream<Item = io::Result<Bytes>> + Send> {
            let remaining = *self
                .sizes
                .get(sha256)
                .ok_or_else(|| io::Error::other(DataPlaneError::NotFound))?;
            let response = self
                .open(sha256, remaining)
                .await
                .map_err(io::Error::other)?;
            let hasher = Sha256Hasher::new();
            Ok(stream::try_unfold(
                (response, remaining, hasher),
                move |(mut response, remaining, mut hasher)| async move {
                    // HTTP framing errors (including premature EOF) can surface
                    // here rather than as a short or overlong sequence of chunks.
                    let chunk = response
                        .chunk()
                        .await
                        .map_err(|error| {
                            if error.is_timeout() {
                                DataPlaneError::Timeout
                            } else {
                                DataPlaneError::Protocol
                            }
                        })
                        .map_err(io::Error::other)?;
                    if let Some(chunk) = chunk {
                        let remaining = remaining
                            .checked_sub(chunk.len() as u64)
                            .ok_or_else(|| io::Error::other(DataPlaneError::Protocol))?;
                        hasher.update(&chunk);
                        Ok(Some((chunk, (response, remaining, hasher))))
                    } else if remaining != 0 {
                        Err(io::Error::other(DataPlaneError::Protocol))
                    } else if !matches_sha256(&hasher.finalize(), sha256) {
                        Err(io::Error::other(DataPlaneError::DigestMismatch))
                    } else {
                        Ok(None)
                    }
                },
            ))
        }
    }
}
