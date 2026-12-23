use std::fmt::Display;

use obsr_db::source::meta::MetaError;
use obsr_db::source::meta_revisions::MetaRevisionError;
use obsr_db::source::packages::PackageError;
use obsr_db::source::prjconf::ProjectConfigError;
use obsr_db::source::project_services::ProjectServiceError;
use obsr_db::source::projects::ProjectError;
use obsr_db::source::revisions::SourceError;
use obsr_db::source::services::ServiceError;
use obsr_model::types::{PackageName, ProjectName};
use obsr_storage_client::{ClientError, RoutingError};
use reqwest::StatusCode;
use thiserror::Error;

use super::ContentRange;

/// Category that a caller can translate to an HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceErrorKind {
    /// A project, package, revision, or file does not exist.
    NotFound,
    /// The request cannot be interpreted as a source operation.
    BadRequest,
    /// The requested source is not accessible.
    Forbidden,
    /// The change conflicts with stored state.
    Conflict,
    /// The request uses an unsupported operation or option.
    Unsupported,
    /// A required storage service or connection is unavailable.
    Unavailable,
    /// A persistent data, configuration, or backend error occurred.
    Internal,
}

/// OBS status information for a failed source operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {summary}")]
#[non_exhaustive]
pub struct SourceServiceError {
    /// Failure category.
    pub kind: SourceErrorKind,
    /// Machine-readable OBS status code.
    pub code: String,
    /// Public summary, suitable for the OBS status document.
    pub summary: String,
    content_range: Option<ContentRange>,
}

impl SourceServiceError {
    pub(super) fn layer_head(error: ClientError) -> Self {
        if let ClientError::Http(http) = &error
            && http.body().is_none()
        {
            // HEAD omits the storage error envelope, but still carries a status
            // and, for an unsatisfiable range, the representation size.
            match http.status() {
                StatusCode::NOT_FOUND => {
                    return Self::new(
                        SourceErrorKind::NotFound,
                        "unknown_file",
                        "file not found in layer snapshot",
                    );
                }
                StatusCode::RANGE_NOT_SATISFIABLE => {
                    let mut error = Self::new(
                        SourceErrorKind::BadRequest,
                        "range_not_satisfiable",
                        "requested byte range is not satisfiable",
                    );
                    error.content_range = http.content_range().map(ContentRange::from_wire);
                    return error;
                }
                _ => {}
            }
        }
        error.into()
    }

    /// Builds an OBS status without range metadata.
    #[must_use]
    pub fn new(kind: SourceErrorKind, code: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            kind,
            code: code.into(),
            summary: summary.into(),
            content_range: None,
        }
    }

    /// Returns the unsatisfied range header, if the download failed with HTTP 416.
    #[must_use]
    pub fn content_range(&self) -> Option<ContentRange> {
        self.content_range
    }

    pub(super) fn unsupported(option: &str) -> Self {
        Self::new(
            SourceErrorKind::Unsupported,
            "unsupported",
            format!("{option} is not supported"),
        )
    }

    pub(super) fn unknown_project(project: &ProjectName) -> Self {
        Self::new(
            SourceErrorKind::NotFound,
            "unknown_project",
            format!("project '{project}' does not exist"),
        )
    }

    pub(super) fn unknown_package(package: &PackageName) -> Self {
        Self::new(
            SourceErrorKind::NotFound,
            "unknown_package",
            format!("package '{package}' does not exist"),
        )
    }

    pub(super) fn unknown_revision() -> Self {
        Self::new(
            SourceErrorKind::NotFound,
            "unknown_revision",
            "no such revision",
        )
    }

    pub(super) fn unknown_file(name: &impl Display) -> Self {
        Self::new(
            SourceErrorKind::NotFound,
            "unknown_file",
            format!("{name}: no such file"),
        )
    }

    pub(super) fn devel_dependency() -> Self {
        Self::new(
            SourceErrorKind::BadRequest,
            "delete_error",
            "another package depends on this development source",
        )
    }

    pub(super) fn repo_dependency() -> Self {
        Self::new(
            SourceErrorKind::BadRequest,
            "repo_dependency",
            "a repository depends on this project",
        )
    }

    pub(super) fn bad_link(summary: impl Into<String>) -> Self {
        Self::new(SourceErrorKind::BadRequest, "broken_link", summary)
    }

    pub(super) fn unsatisfied_range(size: u64) -> Self {
        let mut error = Self::new(
            SourceErrorKind::BadRequest,
            "range_not_satisfiable",
            "requested byte range is not satisfiable",
        );
        error.content_range = Some(ContentRange::Unsatisfied {
            complete_length: size,
        });
        error
    }

    pub(super) fn internal(error: impl Display) -> Self {
        tracing::error!(%error, "source operation failed");
        Self::new(
            SourceErrorKind::Internal,
            "internal_error",
            "source operation failed",
        )
    }

    fn unavailable(error: impl Display) -> Self {
        tracing::warn!(%error, "source storage is unavailable");
        Self::new(
            SourceErrorKind::Unavailable,
            "service_unavailable",
            "source storage is unavailable",
        )
    }
}

impl From<sqlx::Error> for SourceServiceError {
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::PoolClosed | sqlx::Error::PoolTimedOut | sqlx::Error::Io(_) => {
                Self::unavailable(error)
            }
            _ => Self::internal(error),
        }
    }
}

impl From<ProjectServiceError> for SourceServiceError {
    fn from(error: ProjectServiceError) -> Self {
        match error {
            ProjectServiceError::InvalidDefinition => Self::new(
                SourceErrorKind::BadRequest,
                "invalid_service",
                "invalid project service definition",
            ),
            ProjectServiceError::NotFound => Self::new(
                SourceErrorKind::NotFound,
                "unknown_project",
                "project does not exist",
            ),
            ProjectServiceError::Database(error) => Self::from(error),
            error => Self::internal(error),
        }
    }
}

impl From<ServiceError> for SourceServiceError {
    fn from(error: ServiceError) -> Self {
        match error {
            ServiceError::Database(error) => Self::from(error),
            error => Self::internal(error),
        }
    }
}

impl From<MetaError> for SourceServiceError {
    fn from(error: MetaError) -> Self {
        use SourceErrorKind::{BadRequest, Conflict};
        match error {
            MetaError::UnknownUser(_)
            | MetaError::UnknownGroup(_)
            | MetaError::UnknownRepository(_)
            | MetaError::UnknownArch(_)
            | MetaError::RepositoryExists(_)
            | MetaError::DuplicatePath
            | MetaError::DuplicateArch
            | MetaError::DuplicateFlag
            | MetaError::DuplicateRoleAssignment
            | MetaError::TooManyEntries(_) => {
                Self::new(BadRequest, "invalid_meta", error.to_string())
            }
            MetaError::RepositoryInUse => {
                Self::new(Conflict, "repository_in_use", error.to_string())
            }
            MetaError::Database(error) => error.into(),
            _ => Self::internal(error),
        }
    }
}

impl From<MetaRevisionError> for SourceServiceError {
    fn from(error: MetaRevisionError) -> Self {
        match error {
            MetaRevisionError::NotFound => {
                Self::new(SourceErrorKind::NotFound, "unknown_meta", error.to_string())
            }
            MetaRevisionError::RevisionConflict | MetaRevisionError::RevisionExhausted => {
                Self::new(
                    SourceErrorKind::Conflict,
                    "revision_conflict",
                    error.to_string(),
                )
            }
            MetaRevisionError::NumberOutOfRange(_) => Self::new(
                SourceErrorKind::BadRequest,
                "invalid_revision",
                error.to_string(),
            ),
            MetaRevisionError::Database(error) => error.into(),
            _ => Self::internal(error),
        }
    }
}

impl From<ProjectError> for SourceServiceError {
    fn from(error: ProjectError) -> Self {
        use SourceErrorKind::{BadRequest, Conflict, NotFound};
        match error {
            ProjectError::ProjectExists => Self::new(Conflict, "project_exists", error.to_string()),
            ProjectError::NotFound => Self::new(NotFound, "unknown_project", error.to_string()),
            ProjectError::NotEmpty => Self::new(Conflict, "project_not_empty", error.to_string()),
            ProjectError::UnknownProject(project) => Self::unknown_project(&project),
            ProjectError::DuplicateLink | ProjectError::Immutable => {
                Self::new(BadRequest, "invalid_meta", error.to_string())
            }
            ProjectError::Shard(obsr_db::storage::ShardError::Database(error)) => error.into(),
            ProjectError::Shard(error) => Self::unavailable(error),
            ProjectError::Meta(error) => error.into(),
            ProjectError::Database(error) => error.into(),
            _ => Self::internal(error),
        }
    }
}

impl From<PackageError> for SourceServiceError {
    fn from(error: PackageError) -> Self {
        use SourceErrorKind::{BadRequest, Conflict, NotFound};
        match error {
            PackageError::PackageExists => Self::new(Conflict, "package_exists", error.to_string()),
            PackageError::NotFound | PackageError::UnknownDevelopmentPackage { .. } => {
                Self::new(NotFound, "unknown_package", error.to_string())
            }
            PackageError::ReservedProjectPackage | PackageError::Immutable => {
                Self::new(BadRequest, "invalid_package", error.to_string())
            }
            PackageError::Meta(error) => error.into(),
            PackageError::Database(error) => error.into(),
            _ => Self::internal(error),
        }
    }
}

impl From<ProjectConfigError> for SourceServiceError {
    fn from(error: ProjectConfigError) -> Self {
        match error {
            ProjectConfigError::NotFound => Self::new(
                SourceErrorKind::NotFound,
                "unknown_project",
                error.to_string(),
            ),
            ProjectConfigError::RevisionConflict | ProjectConfigError::RevisionExhausted => {
                Self::new(
                    SourceErrorKind::Conflict,
                    "revision_conflict",
                    error.to_string(),
                )
            }
            ProjectConfigError::NumberOutOfRange(_) => Self::new(
                SourceErrorKind::BadRequest,
                "invalid_revision",
                error.to_string(),
            ),
            ProjectConfigError::Database(error) => error.into(),
            _ => Self::internal(error),
        }
    }
}

impl From<SourceError> for SourceServiceError {
    fn from(error: SourceError) -> Self {
        match error {
            SourceError::NotFound => Self::new(
                SourceErrorKind::NotFound,
                "unknown_package",
                error.to_string(),
            ),
            SourceError::TreeNotFound => Self::unknown_revision(),
            SourceError::NumberOutOfRange(_) => Self::new(
                SourceErrorKind::BadRequest,
                "invalid_revision",
                error.to_string(),
            ),
            SourceError::Database(error) => error.into(),
            _ => Self::internal(error),
        }
    }
}

impl From<ClientError> for SourceServiceError {
    fn from(error: ClientError) -> Self {
        use SourceErrorKind::{BadRequest, Conflict, Forbidden, NotFound, Unsupported};
        match error {
            ClientError::Routing(RoutingError::UnknownProject) => {
                Self::new(NotFound, "unknown_project", "project does not exist")
            }
            ClientError::Http(http) => {
                let Some(body) = http.body() else {
                    return Self::unavailable(http);
                };
                let kind = match http.status() {
                    StatusCode::NOT_FOUND => NotFound,
                    StatusCode::CONFLICT => Conflict,
                    StatusCode::FORBIDDEN
                        if matches!(
                            body.error.as_str(),
                            "source_access_no_permission"
                                | "service_authorization_required"
                                | "create_project_no_permission"
                        ) =>
                    {
                        Forbidden
                    }
                    StatusCode::NOT_IMPLEMENTED => Unsupported,
                    StatusCode::BAD_REQUEST
                    | StatusCode::UNPROCESSABLE_ENTITY
                    | StatusCode::PAYLOAD_TOO_LARGE
                    | StatusCode::RANGE_NOT_SATISFIABLE => BadRequest,
                    StatusCode::UNAUTHORIZED
                    | StatusCode::FORBIDDEN
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::INSUFFICIENT_STORAGE => {
                        return Self::unavailable(http);
                    }
                    _ => return Self::internal(http),
                };
                let code = match body.error.as_str() {
                    "project_not_found" => "unknown_project",
                    "package_not_found" => "unknown_package",
                    "tree_not_found" | "snapshot_not_found" => "unknown_revision",
                    "file_not_found" | "blob_not_found" => "unknown_file",
                    code => code,
                };
                let mut error = Self::new(kind, code, &body.message);
                error.content_range = http.content_range().map(ContentRange::from_wire);
                error
            }
            ClientError::RequestTooLarge => {
                Self::new(BadRequest, "request_too_large", error.to_string())
            }
            ClientError::Routing(_)
            | ClientError::Transport(_)
            | ClientError::ServiceToken(_)
            | ClientError::Misdirected
            | ClientError::ShardIdentityMismatch => Self::unavailable(error),
            _ => Self::internal(error),
        }
    }
}
