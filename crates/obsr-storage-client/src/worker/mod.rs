//! Job-scoped storage transfers. Configure trusted origins independently of jobs.
//! Pass a `watch::Receiver<CapabilityToken>` to pick up lease renewals between requests.
//!
//! ```no_run
//! use std::path::Path;
//! use obsr_proto::{capability::CapabilityToken, worker::v1::{BeginUploadResponse, ResultFile, SourceInput}};
//! use obsr_storage_client::worker::{DataPlaneError, InputFile, TrustedOrigins, WorkerDataPlane};
//!
//! async fn fetch(source: &SourceInput, cap: &CapabilityToken, temp: &Path) -> Result<(), DataPlaneError> {
//!     let origins = TrustedOrigins::new(["https://src.example.org"])?;
//!     let plane = WorkerDataPlane::builder(origins).build()?;
//!     plane.download(&InputFile::try_from(source)?, cap, temp).await?;
//!     // Only now publish the verified temporary file to the cache.
//!     Ok(())
//! }
//!
//! async fn stage(plane: &WorkerDataPlane, begin: &BeginUploadResponse,
//!                cap: &tokio::sync::watch::Receiver<CapabilityToken>, log: &Path)
//!                -> Result<ResultFile, DataPlaneError> {
//!     let target = plane.upload_target(begin)?;
//!     let file = plane.upload_file(&target, "logfile", cap, log).await?;
//!     Ok(ResultFile::from(&file))
//! }
//! ```
//!
//! With `layer-tree` on Unix, fetch a snapshot and assemble it into the local cache:
//!
//! ```no_run
//! # #[cfg(all(feature = "layer-tree", unix))]
//! async fn assemble(
//!     plane: &obsr_storage_client::worker::WorkerDataPlane,
//!     shard_url: &url::Url,
//!     project: &obsr_model::types::ProjectName,
//!     snapshot: i64,
//!     cap: &impl obsr_storage_client::worker::CapabilitySource,
//!     cache: &obsr_storage_client::layer_tree::LayerCache,
//! ) -> Result<obsr_storage_client::layer_tree::LayerTree, Box<dyn std::error::Error>> {
//!     use obsr_storage_client::worker::WorkerLayerSource;
//!
//!     let manifest = plane.layer_manifest(shard_url, project, snapshot, cap).await?;
//!     let source = WorkerLayerSource::new(plane, shard_url, project, snapshot, cap, &manifest);
//!     Ok(cache.assemble(manifest, &source).await?)
//! }
//! ```

mod cache;
mod capability;
mod download;
mod error;
mod layers;
mod retry;
mod trust;
mod upload;

use reqwest::{Certificate, Client, ClientBuilder, Identity, redirect};
use retry::{Retry, decimal};
use std::time::Duration;

pub use cache::{BbservService, CacheClient, CacheClientBuilder, CacheError, PlannerCacheClient};
pub use capability::CapabilitySource;
pub use download::{DownloadOutcome, InputFile};
pub use error::{ConflictKind, DataPlaneError};
#[cfg(all(feature = "layer-tree", unix))]
pub use layers::WorkerLayerSource;
pub use retry::RetryPolicy;
pub use trust::TrustedOrigins;
pub use upload::{UploadTarget, UploadedFile};

/// Reusable across jobs. Each operation owns its transfer and retry state.
#[derive(Clone)]
pub struct WorkerDataPlane {
    client: Client,
    trusted: TrustedOrigins,
    request_timeout: Duration,
    retry: RetryPolicy,
}

impl WorkerDataPlane {
    pub fn builder<'a>(trusted: TrustedOrigins) -> WorkerDataPlaneBuilder<'a> {
        WorkerDataPlaneBuilder {
            trusted,
            ca: None,
            identity: None,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(60),
            request_timeout: Duration::from_secs(120),
            retry: RetryPolicy::default(),
        }
    }
}

#[must_use]
pub struct WorkerDataPlaneBuilder<'a> {
    trusted: TrustedOrigins,
    ca: Option<&'a [u8]>,
    identity: Option<&'a [u8]>,
    connect_timeout: Duration,
    read_timeout: Duration,
    request_timeout: Duration,
    retry: RetryPolicy,
}

impl<'a> WorkerDataPlaneBuilder<'a> {
    /// Replace platform trust roots with this PEM bundle.
    pub fn ca_pem(mut self, pem: &'a [u8]) -> Self {
        self.ca = Some(pem);
        self
    }

    /// Client certificate chain and private key for mutual TLS.
    pub fn client_identity_pem(mut self, pem: &'a [u8]) -> Self {
        self.identity = Some(pem);
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Idle timeout, not a deadline for the whole download.
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Deadline for an individual PATCH request.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn retry(mut self, policy: RetryPolicy) -> Self {
        self.retry = policy;
        self
    }

    pub fn build(self) -> Result<WorkerDataPlane, DataPlaneError> {
        Ok(WorkerDataPlane {
            client: self
                .client_builder()?
                .build()
                .map_err(|_| DataPlaneError::Configuration)?,
            trusted: self.trusted,
            request_timeout: self.request_timeout,
            retry: self.retry,
        })
    }

    fn client_builder(&self) -> Result<ClientBuilder, DataPlaneError> {
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .connect_timeout(self.connect_timeout)
            .read_timeout(self.read_timeout);
        if let Some(pem) = self.ca {
            let roots =
                Certificate::from_pem_bundle(pem).map_err(|_| DataPlaneError::Configuration)?;
            if roots.is_empty() {
                return Err(DataPlaneError::Configuration);
            }
            builder = builder.tls_certs_only(roots);
        }
        if let Some(pem) = self.identity {
            let identity = Identity::from_pem(pem).map_err(|_| DataPlaneError::Configuration)?;
            builder = builder.identity(identity);
        }
        Ok(builder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_tls_material_never_falls_back_to_platform_defaults() {
        let origins = TrustedOrigins::new(["https://store.example"]).expect("origin");
        for builder in [
            WorkerDataPlane::builder(origins.clone()).ca_pem(b""),
            WorkerDataPlane::builder(origins.clone()).ca_pem(b"not a certificate"),
            WorkerDataPlane::builder(origins).client_identity_pem(b"not a private key"),
        ] {
            assert!(matches!(
                builder.build(),
                Err(DataPlaneError::Configuration)
            ));
        }
    }
}
