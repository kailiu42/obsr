use axum::http::StatusCode;
use futures_util::future::BoxFuture;
use obsr_backend::{
    BackendError, BackendErrorKind, RepositoryBinaries, RepositoryChange, RepositoryUploadOptions,
    UploadStream,
};
use obsr_model::types::{FileName, Prpa};
use thiserror::Error;

use super::BuildReadError;
use crate::{app::AppState, error::ApiError};

pub(crate) fn uploads(state: &AppState) -> Result<&dyn RepositoryUploads, ApiError> {
    state.repository_uploads.as_deref().ok_or_else(unavailable)
}

fn unavailable() -> ApiError {
    BuildReadError::Kind(BackendErrorKind::Unavailable).into()
}

/// Streaming writes to an already authorized repository target.
pub trait RepositoryUploads: Send + Sync {
    /// Import one binary or a cpio archive without replaying the input.
    fn put<'a>(
        &'a self,
        prpa: &'a Prpa,
        file: &'a FileName,
        body: UploadStream,
        options: RepositoryUploadOptions,
    ) -> BoxFuture<'a, Result<(), RepositoryUploadError>>;

    /// Delete an upload by its original filename.
    fn delete<'a>(
        &'a self,
        prpa: &'a Prpa,
        file: &'a FileName,
    ) -> BoxFuture<'a, Result<(), RepositoryUploadError>>;
}

impl<T: RepositoryBinaries> RepositoryUploads for T {
    fn put<'a>(
        &'a self,
        prpa: &'a Prpa,
        file: &'a FileName,
        body: UploadStream,
        options: RepositoryUploadOptions,
    ) -> BoxFuture<'a, Result<(), RepositoryUploadError>> {
        Box::pin(async move {
            let change = self
                .put_repository_binary(prpa, file, body, options)
                .await?;
            record(prpa, change);
            Ok(())
        })
    }

    fn delete<'a>(
        &'a self,
        prpa: &'a Prpa,
        file: &'a FileName,
    ) -> BoxFuture<'a, Result<(), RepositoryUploadError>> {
        Box::pin(async move {
            let change = self.delete_repository_binary(prpa, file).await?;
            record(prpa, change);
            Ok(())
        })
    }
}

fn record(prpa: &Prpa, change: RepositoryChange) {
    tracing::debug!(%prpa, generation = change.generation, changed = change.changed, "repository write");
}

/// Repository write failure, with public details for client errors only.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RepositoryUploadError {
    /// Original facade error.
    #[error(transparent)]
    Backend(#[from] BackendError),
    /// Equivalent failure from another upload implementation.
    #[error("repository write failed: {kind:?}")]
    Kind {
        /// Public classification.
        kind: BackendErrorKind,
        /// Safe to include in the XML status.
        detail: String,
    },
}

impl RepositoryUploadError {
    /// Classification independent of storage implementation.
    #[must_use]
    pub fn kind(&self) -> BackendErrorKind {
        match self {
            Self::Backend(error) => error.kind(),
            Self::Kind { kind, .. } => *kind,
        }
    }

    /// Public description supplied by storage, if any.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Backend(error) => error.detail(),
            Self::Kind { detail, .. } => Some(detail),
        }
    }
}

impl From<RepositoryUploadError> for ApiError {
    fn from(error: RepositoryUploadError) -> Self {
        let (status, code, summary) = match error.kind() {
            BackendErrorKind::InvalidInput => {
                (StatusCode::BAD_REQUEST, "400", "Invalid repository upload")
            }
            BackendErrorKind::NotFound => (StatusCode::NOT_FOUND, "not_found", "Not found"),
            BackendErrorKind::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request_too_large",
                "Request too large",
            ),
            BackendErrorKind::Unavailable => return unavailable(),
            _ => return Self::internal(error),
        };
        Self::new(status, code, error.detail().unwrap_or(summary).to_owned())
    }
}
