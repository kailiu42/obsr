//! Routes read-only buildinfo requests to the scheduler for the target architecture.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use obsr_model::types::{MultibuildName, Prpa};
use obsr_model::xml::{self, BuildInfo};
use obsr_storage_client::buildinfo::proto::{GetBuildInfoRequest, get_build_info_request::Subject};
use obsr_storage_client::buildinfo::{BuildInfoClient, MAX_UPLOAD_BYTES};
use reqwest::Url;
use tonic::Status;

use crate::BackendError;

/// Maximum allowed size in bytes of a recipe or cpio upload.
pub const MAX_BUILDINFO_UPLOAD_BYTES: usize = MAX_UPLOAD_BYTES;

/// The package or repository against which to calculate build inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildInfoSubject {
    /// A named package or one of its build flavors.
    Package(MultibuildName),
    /// An uploaded recipe without a named OBS package (`_repository`).
    Repository {
        /// The optional flavor from `_repository:flavor`.
        flavor: Option<String>,
    },
}

/// Options for an on-demand buildinfo calculation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildInfoRequest {
    /// Extra direct build dependencies, not recorded in build metadata.
    pub add: Vec<String>,
    /// Return the scheduler's job view instead of the public view.
    pub internal: bool,
    /// Include the dependency expander's trace in the response.
    pub debug: bool,
    /// Remove header checksums from non-container build dependencies.
    pub strip_hdrmd5: bool,
    /// Recipe or cpio data for POST, or `None` to use the package sources.
    pub upload: Option<Vec<u8>>,
}

/// On-demand buildinfo facade for an architecture-to-scheduler endpoint map.
#[derive(Debug, Clone)]
pub struct BuildInfoService {
    clients: Arc<BTreeMap<String, BuildInfoClient>>,
}

impl BuildInfoService {
    /// Configures lazy scheduler connections using the same projected token file.
    ///
    /// # Errors
    ///
    /// Returns an internal error if a scheduler endpoint cannot be configured.
    ///
    /// # Panics
    ///
    /// Must be called within a Tokio runtime when endpoints are configured.
    pub fn new(
        endpoints: BTreeMap<String, Url>,
        token_path: impl Into<PathBuf>,
    ) -> Result<Self, BackendError> {
        let token_path = token_path.into();
        let clients = endpoints
            .into_iter()
            .map(|(arch, url)| {
                BuildInfoClient::new(url.as_str(), token_path.clone())
                    .map(|client| (arch, client))
                    .map_err(BackendError::buildinfo_endpoint)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            clients: Arc::new(clients),
        })
    }

    /// Calculates build inputs without enqueueing a build.
    ///
    /// A calculation error contained in the document is returned as buildinfo, not
    /// as a request failure.
    ///
    /// # Errors
    ///
    /// Returns an error if the upload is too large, the target scheduler is
    /// unavailable, the scheduler rejects the request, or its XML is invalid.
    pub async fn buildinfo(
        &self,
        prpa: &Prpa,
        subject: BuildInfoSubject,
        request: BuildInfoRequest,
    ) -> Result<BuildInfo, BackendError> {
        if request
            .upload
            .as_ref()
            .is_some_and(|upload| upload.len() > MAX_BUILDINFO_UPLOAD_BYTES)
        {
            return Err(BackendError::buildinfo_upload_too_large());
        }
        let client = self.clients.get(prpa.arch().as_str()).ok_or_else(|| {
            BackendError::buildinfo(Status::unavailable(format!(
                "no buildinfo scheduler configured for architecture {}",
                prpa.arch()
            )))
        })?;
        let subject = match subject {
            BuildInfoSubject::Package(package) => Subject::Package(package.into()),
            BuildInfoSubject::Repository { flavor } => {
                Subject::RepositoryFlavor(flavor.unwrap_or_default())
            }
        };
        let response = client
            .get_build_info(GetBuildInfoRequest {
                project: prpa.project().as_str().to_owned(),
                repository: prpa.repository().as_str().to_owned(),
                arch: prpa.arch().as_str().to_owned(),
                subject: Some(subject),
                add: request.add,
                internal: request.internal,
                debug: request.debug,
                upload: request.upload,
            })
            .await
            .map_err(BackendError::buildinfo)?;
        let mut buildinfo: BuildInfo =
            xml::from_str(&response).map_err(BackendError::buildinfo_xml)?;
        if request.strip_hdrmd5 {
            for dependency in &mut buildinfo.build_dependencies {
                if dependency
                    .name
                    .as_deref()
                    .is_none_or(|name| !name.starts_with("container:"))
                {
                    dependency.hdrmd5 = None;
                }
            }
        }
        Ok(buildinfo)
    }
}
