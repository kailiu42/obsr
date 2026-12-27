use std::path::PathBuf;
use std::sync::Arc;

use obsr_db::build::BuildError;
use obsr_db::pool::Db;
use obsr_db::publish::PublishError;
use obsr_db::redis::Redis;
use obsr_db::source::projects::ProjectError;
use obsr_db::tasks::TaskError;
use obsr_db::yocto::plans::PlanError;
use obsr_model::xml::XmlError;
use obsr_source::buildconfig::BuildConfigError;
use obsr_source::placement::PgShardCatalog;
use obsr_storage_client::v1::ContentRange;
use obsr_storage_client::{ClientError, RoutingError, ServiceToken, ShardRouter, StorageClient};
use reqwest::StatusCode;
use reqwest::header::HeaderName;
use thiserror::Error;
use tonic::{Code, Status, transport};

use crate::RepositoryVersion;

/// Controls and reads builds through PostgreSQL and repository shards.
#[derive(Debug, Clone)]
pub struct Backend {
    pub(crate) db: Db,
    pub(crate) storage: StorageClient,
    pub(crate) redis: Option<Redis>,
}

impl Backend {
    /// Uses the supplied database and service-authenticated storage client.
    #[must_use]
    pub fn new(db: Db, storage: StorageClient) -> Self {
        Self {
            db,
            storage,
            redis: None,
        }
    }

    /// Uses the application database as the shard catalog and reads credentials from `token_path`.
    ///
    /// The token file is not opened until a storage request is made.
    ///
    /// # Errors
    ///
    /// Returns an internal error if the storage HTTP client cannot be initialized.
    pub fn connect(db: Db, token_path: impl Into<PathBuf>) -> Result<Self, BackendError> {
        let storage = service_storage_client(&db, token_path.into())
            .map_err(|error| BackendError(Failure::Client(error)))?;
        Ok(Self::new(db, storage))
    }

    /// Enables best-effort live log reads and worker heartbeat lookups.
    #[must_use]
    pub fn with_redis(mut self, redis: Redis) -> Self {
        self.redis = Some(redis);
        self
    }
}

pub(crate) fn service_storage_client(
    db: &Db,
    token_path: PathBuf,
) -> Result<StorageClient, reqwest::Error> {
    let router = ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone())));
    StorageClient::new(router, ServiceToken::new(token_path)).map_err(reqwest::Error::without_url)
}

/// Build backend initialization or an operation failed.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct BackendError(Failure);

/// Failure classes callers can act on without depending on the storage protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendErrorKind {
    /// The request was invalid.
    InvalidInput,
    /// The requested build target or file does not exist.
    NotFound,
    /// The upload or selection exceeded the request size limit.
    PayloadTooLarge,
    /// The repository upload set did not match the expected version.
    PreconditionFailed {
        /// The current version reported by the shard.
        current: RepositoryVersion,
    },
    /// The requested byte range did not select any bytes.
    RangeNotSatisfiable {
        /// The representation length, if provided by the shard.
        complete_length: Option<u64>,
    },
    /// A service is temporarily unavailable or its materialized view is not ready.
    Unavailable,
    /// A backend operation or service configuration failed unexpectedly.
    Internal,
}

impl BackendError {
    /// Classifies the failure for a public API response.
    #[must_use]
    pub fn kind(&self) -> BackendErrorKind {
        match &self.0 {
            Failure::NotFound
            | Failure::BuildConfig(BuildConfigError::MissingProject(_))
            | Failure::Storage(ClientError::PublishedPathKind)
            | Failure::Storage(ClientError::Routing(RoutingError::UnknownProject)) => {
                BackendErrorKind::NotFound
            }
            Failure::Storage(ClientError::Http(error)) => match error.status() {
                StatusCode::BAD_REQUEST => BackendErrorKind::InvalidInput,
                StatusCode::NOT_FOUND => BackendErrorKind::NotFound,
                StatusCode::PAYLOAD_TOO_LARGE => BackendErrorKind::PayloadTooLarge,
                StatusCode::PRECONDITION_FAILED => {
                    error.etag().map_or(BackendErrorKind::Internal, |current| {
                        BackendErrorKind::PreconditionFailed {
                            current: RepositoryVersion::from_wire(current),
                        }
                    })
                }
                StatusCode::RANGE_NOT_SATISFIABLE => BackendErrorKind::RangeNotSatisfiable {
                    complete_length: match error.content_range() {
                        Some(ContentRange::Unsatisfied { complete_length }) => {
                            Some(complete_length)
                        }
                        _ => None,
                    },
                },
                StatusCode::SERVICE_UNAVAILABLE | StatusCode::INSUFFICIENT_STORAGE => {
                    BackendErrorKind::Unavailable
                }
                _ => BackendErrorKind::Internal,
            },
            Failure::Publication(PublishError::StaleGeneration)
            | Failure::Storage(ClientError::Misdirected | ClientError::Transport(_)) => {
                BackendErrorKind::Unavailable
            }
            Failure::BuildInfo(status) => match status.code() {
                Code::InvalidArgument => BackendErrorKind::InvalidInput,
                Code::NotFound => BackendErrorKind::NotFound,
                Code::Unavailable | Code::DeadlineExceeded | Code::ResourceExhausted => {
                    BackendErrorKind::Unavailable
                }
                _ => BackendErrorKind::Internal,
            },
            Failure::BuildInfoUploadTooLarge | Failure::BuildControlTooLarge => {
                BackendErrorKind::PayloadTooLarge
            }
            Failure::BuildControlFilter | Failure::BuildControlRunningScope => {
                BackendErrorKind::InvalidInput
            }
            _ => BackendErrorKind::Internal,
        }
    }

    /// Returns a public request error description when the service supplied one.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match &self.0 {
            Failure::BuildControlTooLarge => Some("select at most 5000 build control items"),
            Failure::BuildControlFilter => Some("code filter not supported for unpublish"),
            Failure::BuildControlRunningScope => Some(RUNNING_ABORT_SCOPE),
            Failure::Storage(ClientError::Http(error))
                if matches!(
                    error.status(),
                    StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND | StatusCode::PAYLOAD_TOO_LARGE
                ) =>
            {
                error.body().map(|body| body.message.as_str())
            }
            Failure::BuildInfo(status) if status.code() == Code::InvalidArgument => {
                Some(status.message())
            }
            _ => None,
        }
    }

    pub(crate) fn not_found() -> Self {
        Self(Failure::NotFound)
    }

    pub(crate) fn storage(error: ClientError) -> Self {
        Self(Failure::Storage(error))
    }

    pub(crate) fn invalid_header(name: HeaderName) -> Self {
        Self(Failure::InvalidHeader(name))
    }

    pub(crate) fn buildinfo(status: Status) -> Self {
        Self(Failure::BuildInfo(status))
    }

    pub(crate) fn buildinfo_endpoint(error: transport::Error) -> Self {
        Self(Failure::BuildInfoEndpoint(error))
    }

    pub(crate) fn buildinfo_xml(error: XmlError) -> Self {
        Self(Failure::BuildInfoXml(error))
    }

    pub(crate) fn buildinfo_upload_too_large() -> Self {
        Self(Failure::BuildInfoUploadTooLarge)
    }

    pub(crate) fn build_control_too_large() -> Self {
        Self(Failure::BuildControlTooLarge)
    }

    pub(crate) fn build_control_filter() -> Self {
        Self(Failure::BuildControlFilter)
    }

    pub(crate) fn build_control_running_scope() -> Self {
        Self(Failure::BuildControlRunningScope)
    }
}

impl From<BuildError> for BackendError {
    fn from(error: BuildError) -> Self {
        Self(Failure::Database(error))
    }
}

impl From<BuildConfigError> for BackendError {
    fn from(error: BuildConfigError) -> Self {
        Self(Failure::BuildConfig(error))
    }
}

impl From<ProjectError> for BackendError {
    fn from(error: ProjectError) -> Self {
        match error {
            ProjectError::NotFound | ProjectError::UnknownProject(_) => Self::not_found(),
            _ => Self(Failure::Project(error)),
        }
    }
}

impl From<PublishError> for BackendError {
    fn from(error: PublishError) -> Self {
        match error {
            PublishError::NotFound => Self::not_found(),
            _ => Self(Failure::Publication(error)),
        }
    }
}

impl From<TaskError> for BackendError {
    fn from(error: TaskError) -> Self {
        Self(Failure::Task(error))
    }
}

impl From<PlanError> for BackendError {
    fn from(error: PlanError) -> Self {
        Self(Failure::YoctoPublication(error))
    }
}

const RUNNING_ABORT_SCOPE: &str =
    "running abort requires exactly one package or flavor and no code or lastbuild filter";

#[derive(Debug, Error)]
enum Failure {
    #[error("build target not found")]
    NotFound,
    #[error("build database operation failed")]
    Database(#[source] BuildError),
    #[error("build configuration lookup failed")]
    BuildConfig(#[source] BuildConfigError),
    #[error("project metadata lookup failed")]
    Project(#[source] ProjectError),
    #[error("repository publication operation failed")]
    Publication(#[source] PublishError),
    #[error("repository publication plan references could not be updated")]
    YoctoPublication(#[source] PlanError),
    #[error("repository reconciliation enqueue failed")]
    Task(#[source] TaskError),
    #[error("repository storage client initialization failed")]
    Client(#[source] reqwest::Error),
    #[error("repository storage operation failed")]
    Storage(#[source] ClientError),
    #[error("invalid storage {0} header")]
    InvalidHeader(HeaderName),
    #[error("scheduler buildinfo request failed")]
    BuildInfo(#[source] Status),
    #[error("scheduler buildinfo endpoint initialization failed")]
    BuildInfoEndpoint(#[source] transport::Error),
    #[error("invalid scheduler buildinfo XML")]
    BuildInfoXml(#[source] XmlError),
    #[error("buildinfo upload exceeds the request size limit")]
    BuildInfoUploadTooLarge,
    #[error("build control selection exceeds the request size limit")]
    BuildControlTooLarge,
    #[error("code filter not supported for unpublish")]
    BuildControlFilter,
    #[error("{RUNNING_ABORT_SCOPE}")]
    BuildControlRunningScope,
}
