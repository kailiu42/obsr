use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::str::FromStr;

use bytes::Bytes;
use futures_util::Stream;
use obsr_model::types::{FileName, Prpa, Sha256};
use obsr_storage_client::v1;
use serde::{Deserialize, Serialize};
use thiserror::Error;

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

    fn wire(self) -> v1::RepositoryUploadOptions {
        v1::RepositoryUploadOptions {
            wipe: self.wipe,
            ignore_older: self.ignore_older,
        }
    }
}

/// Strong validator for a repository's direct upload set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RepositoryVersion(v1::RepositoryVersion);

impl RepositoryVersion {
    /// Version of a repository with no direct uploads.
    pub const EMPTY: Self = Self(v1::RepositoryVersion::EMPTY);

    /// Constructs the version of a nonempty upload set from its fingerprint.
    #[must_use]
    pub const fn from_digest(digest: [u8; 32]) -> Self {
        Self(v1::RepositoryVersion::from_digest(digest))
    }

    pub(crate) fn from_wire(version: v1::RepositoryVersion) -> Self {
        Self(version)
    }
}

impl fmt::Display for RepositoryVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// A repository version was not a valid strong ETag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("expected a strong repository upload ETag (quoted 0 or lowercase SHA-256)")]
pub struct ParseRepositoryVersionError;

impl FromStr for RepositoryVersion {
    type Err = ParseRepositoryVersionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value
            .parse()
            .map(Self)
            .map_err(|_| ParseRepositoryVersionError)
    }
}

/// Metadata for one direct repository upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryUpload {
    /// Original filename of the upload.
    pub name: FileName,
    /// SHA-256 checksum of the uploaded file.
    pub sha256: Sha256,
    /// Uploaded file length in bytes.
    pub size: u64,
}

/// A consistent snapshot of a repository's direct uploads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryUploadSet {
    /// Strong validator of this snapshot.
    pub version: RepositoryVersion,
    /// Direct uploads in filename order.
    pub files: Vec<RepositoryUpload>,
}

impl RepositoryUploadSet {
    fn from_wire(snapshot: v1::RepositoryUploadSet) -> Self {
        Self {
            version: RepositoryVersion::from_wire(snapshot.version),
            files: snapshot
                .files
                .into_iter()
                .map(|file| RepositoryUpload {
                    name: file.name,
                    sha256: file.sha256,
                    size: file.size,
                })
                .collect(),
        }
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
    /// Resulting upload set version, if the shard supplied one.
    pub version: Option<RepositoryVersion>,
}

impl RepositoryChange {
    fn from_wire(change: v1::RepositoryChange, version: Option<v1::RepositoryVersion>) -> Self {
        Self {
            generation: change.generation,
            changed: change.changed,
            version: version.map(RepositoryVersion::from_wire),
        }
    }
}

/// Changes repository uploads after the caller has authorized the selected target.
pub trait RepositoryBinaries: Send + Sync {
    /// Lists direct uploads and their current version, excluding build results.
    ///
    /// # Errors
    ///
    /// Returns an error if storage cannot read the upload set.
    fn repository_uploads(
        &self,
        prpa: &Prpa,
    ) -> impl Future<Output = Result<RepositoryUploadSet, BackendError>> + Send;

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

    /// Uploads only if the current upload set matches `expected`.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale version, an invalid upload, or a storage failure.
    fn put_repository_binary_if(
        &self,
        prpa: &Prpa,
        file: &FileName,
        body: UploadStream,
        options: RepositoryUploadOptions,
        expected: RepositoryVersion,
    ) -> impl Future<Output = Result<RepositoryChange, BackendError>> + Send;

    /// Deletes an upload only if the current upload set matches `expected`.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale version, a missing upload, or a storage failure.
    fn delete_repository_binary_if(
        &self,
        prpa: &Prpa,
        file: &FileName,
        expected: RepositoryVersion,
    ) -> impl Future<Output = Result<RepositoryChange, BackendError>> + Send;
}

impl RepositoryBinaries for Backend {
    async fn repository_uploads(&self, prpa: &Prpa) -> Result<RepositoryUploadSet, BackendError> {
        self.storage
            .get_repository_uploads(prpa)
            .await
            .map(RepositoryUploadSet::from_wire)
            .map_err(BackendError::storage)
    }

    async fn put_repository_binary(
        &self,
        prpa: &Prpa,
        file: &FileName,
        body: UploadStream,
        options: RepositoryUploadOptions,
    ) -> Result<RepositoryChange, BackendError> {
        self.storage
            .put_repository_binary_with_version(prpa, file, body, options.wire())
            .await
            .map(|(change, version)| RepositoryChange::from_wire(change, version))
            .map_err(BackendError::storage)
    }

    async fn delete_repository_binary(
        &self,
        prpa: &Prpa,
        file: &FileName,
    ) -> Result<RepositoryChange, BackendError> {
        self.storage
            .delete_repository_binary_with_version(prpa, file)
            .await
            .map(|(change, version)| RepositoryChange::from_wire(change, version))
            .map_err(BackendError::storage)
    }

    async fn put_repository_binary_if(
        &self,
        prpa: &Prpa,
        file: &FileName,
        body: UploadStream,
        options: RepositoryUploadOptions,
        expected: RepositoryVersion,
    ) -> Result<RepositoryChange, BackendError> {
        self.storage
            .put_repository_binary_if(prpa, file, body, options.wire(), expected.0)
            .await
            .map(|(change, version)| RepositoryChange::from_wire(change, Some(version)))
            .map_err(BackendError::storage)
    }

    async fn delete_repository_binary_if(
        &self,
        prpa: &Prpa,
        file: &FileName,
        expected: RepositoryVersion,
    ) -> Result<RepositoryChange, BackendError> {
        self.storage
            .delete_repository_binary_if(prpa, file, expected.0)
            .await
            .map(|(change, version)| RepositoryChange::from_wire(change, Some(version)))
            .map_err(BackendError::storage)
    }
}
