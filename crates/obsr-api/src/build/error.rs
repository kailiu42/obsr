use axum::http::{StatusCode, header};
use obsr_backend::{BackendError, BackendErrorKind};
use thiserror::Error;

use crate::error::ApiError;

/// A build read failed, with the original backend error when available.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BuildReadError {
    /// Failure returned by the build facade.
    #[error(transparent)]
    Backend(#[from] BackendError),
    /// Equivalent failure reported by another read implementation.
    #[error("build read failed: {0:?}")]
    Kind(BackendErrorKind),
}

impl BuildReadError {
    /// Classification independent of the underlying storage service.
    #[must_use]
    pub fn kind(&self) -> BackendErrorKind {
        match self {
            Self::Backend(error) => error.kind(),
            Self::Kind(kind) => *kind,
        }
    }
}

impl From<BackendError> for ApiError {
    fn from(error: BackendError) -> Self {
        BuildReadError::from(error).into()
    }
}

impl From<BuildReadError> for ApiError {
    fn from(error: BuildReadError) -> Self {
        match error.kind() {
            BackendErrorKind::NotFound => Self::missing(),
            BackendErrorKind::RangeNotSatisfiable { complete_length } => {
                let mut response = Self::new(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "range_not_satisfiable",
                    "Requested byte range is not satisfiable",
                );
                if let Some(len) = complete_length {
                    response = response.header(
                        header::CONTENT_RANGE,
                        format!("bytes */{len}")
                            .parse()
                            .expect("numeric byte range"),
                    );
                }
                response
            }
            BackendErrorKind::Unavailable => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "build_service_unavailable",
                "Build service unavailable",
            ),
            _ => Self::internal(error),
        }
    }
}
