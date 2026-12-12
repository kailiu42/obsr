use std::future::Future;
use std::io;
use std::pin::Pin;

use bytes::Bytes;
use futures_util::Stream;
use obsr_model::types::{FileName, Prpa};
use obsr_storage_client::v1;

use crate::{Backend, BackendError};

/// An owned byte stream sent to repository storage.
pub type UploadStream = Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>;

/// Controls how uploaded files replace the existing uploads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepositoryUploadOptions {
    /// Clear existing uploads before importing the new files.
    pub wipe: bool,
    /// Skip RPMs that would replace a newer upload of the same name.
    pub ignore_older: bool,
}

impl RepositoryUploadOptions {
    /// Creates options that preserve unrelated uploads and allow replacing newer RPMs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// The target state after a repository upload or deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepositoryChange {
    /// Current `:full` index generation.
    pub generation: u64,
    /// Whether the upload set changed.
    pub changed: bool,
}

impl RepositoryChange {
    fn from_wire(change: v1::RepositoryChange) -> Self {
        Self {
            generation: change.generation,
            changed: change.changed,
        }
    }
}

/// Changes repository uploads after the caller has authorized the selected target.
pub trait RepositoryBinaries: Send + Sync {
    /// Uploads one package or a cpio archive to the repository.
    ///
    /// # Errors
    ///
    /// Returns an error if the upload is invalid or storage cannot complete the request.
    fn put_repository_binary(
        &self,
        prpa: &Prpa,
        file: &FileName,
        body: UploadStream,
        options: RepositoryUploadOptions,
    ) -> impl Future<Output = Result<RepositoryChange, BackendError>> + Send;

    /// Deletes an upload by its original filename, leaving build results untouched.
    ///
    /// # Errors
    ///
    /// Returns an error if the upload does not exist or storage cannot complete the request.
    fn delete_repository_binary(
        &self,
        prpa: &Prpa,
        file: &FileName,
    ) -> impl Future<Output = Result<RepositoryChange, BackendError>> + Send;
}

impl RepositoryBinaries for Backend {
    async fn put_repository_binary(
        &self,
        prpa: &Prpa,
        file: &FileName,
        body: UploadStream,
        options: RepositoryUploadOptions,
    ) -> Result<RepositoryChange, BackendError> {
        self.storage
            .put_repository_binary(
                prpa,
                file,
                body,
                v1::RepositoryUploadOptions {
                    wipe: options.wipe,
                    ignore_older: options.ignore_older,
                },
            )
            .await
            .map(RepositoryChange::from_wire)
            .map_err(BackendError::storage)
    }

    async fn delete_repository_binary(
        &self,
        prpa: &Prpa,
        file: &FileName,
    ) -> Result<RepositoryChange, BackendError> {
        self.storage
            .delete_repository_binary(prpa, file)
            .await
            .map(RepositoryChange::from_wire)
            .map_err(BackendError::storage)
    }
}
