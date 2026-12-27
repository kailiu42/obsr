use obsr_db::build::jobs::JobAttempt;
use obsr_model::types::{MultibuildName, Prpa, Sha256};
use obsr_model::yocto::LayerPath;
use obsr_storage_client::ClientError;
use obsr_storage_client::v1::{LogSelect as StorageLogSelect, YoctoDownloadKey as StorageKey};
use reqwest::{Response, StatusCode};

use crate::download::{content_length, last_modified};
use crate::{Backend, BackendError, ByteRange, Download, LogEntry, LogSelect};

/// Identifies the target, unit, and exact imported Yocto job attempt to read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct YoctoDownloadKey(StorageKey);

impl YoctoDownloadKey {
    /// Binds an archive read to an exact job attempt on the given target.
    #[must_use]
    pub fn new(prpa: Prpa, unit: MultibuildName, job: JobAttempt) -> Self {
        Self(StorageKey {
            prpa,
            unit,
            job: job.id,
            attempt: job.attempt,
        })
    }
}

impl Backend {
    /// Returns the attempt currently holding the Yocto unit's published success view.
    ///
    /// This lookup uses service credentials and does not authorize user access.
    /// `None` means the repository shard reported no published success.
    ///
    /// # Errors
    ///
    /// Returns an error if routing or storage fails.
    pub async fn yocto_success_attempt(
        &self,
        target: &Prpa,
        unit: &MultibuildName,
    ) -> Result<Option<JobAttempt>, BackendError> {
        match self.storage.get_yocto_success(target, unit).await {
            Ok(key) => Ok(Some(JobAttempt {
                id: key.job,
                attempt: key.attempt,
            })),
            Err(ClientError::Http(error)) if error.status() == StatusCode::NOT_FOUND => Ok(None),
            Err(error) => Err(BackendError::storage(error)),
        }
    }

    /// Opens the specified Yocto artifact after the caller authorizes the target.
    ///
    /// # Errors
    ///
    /// Returns an error if the matching artifact or byte range is missing or storage fails.
    pub async fn open_yocto_artifact(
        &self,
        key: &YoctoDownloadKey,
        path: &LayerPath,
        sha256: &Sha256,
        range: Option<ByteRange>,
    ) -> Result<Download, BackendError> {
        let response = self
            .storage
            .get_yocto_artifact(&key.0, path, sha256, range.map(ByteRange::into_storage))
            .await
            .map_err(BackendError::storage)?;
        Download::from_response(response)
    }

    /// Reads metadata for the specified Yocto artifact without opening its body.
    ///
    /// # Errors
    ///
    /// Returns an error if the matching artifact is missing or storage fails.
    pub async fn head_yocto_artifact(
        &self,
        key: &YoctoDownloadKey,
        path: &LayerPath,
        sha256: &Sha256,
    ) -> Result<LogEntry, BackendError> {
        let response = self
            .storage
            .head_yocto_artifact(&key.0, path, sha256)
            .await
            .map_err(BackendError::storage)?;
        archive_entry(&response)
    }

    /// Opens a Yocto log after the caller authorizes the target.
    ///
    /// The selected archive must match the exact attempt in `key`; there is no live-log fallback.
    ///
    /// # Errors
    ///
    /// Returns an error if the matching log or byte range is missing or storage fails.
    pub async fn open_yocto_log(
        &self,
        key: &YoctoDownloadKey,
        select: LogSelect,
        range: Option<ByteRange>,
    ) -> Result<Download, BackendError> {
        let response = self
            .storage
            .get_yocto_log(
                &key.0,
                storage_log_select(select),
                range.map(ByteRange::into_storage),
            )
            .await
            .map_err(BackendError::storage)?;
        Download::from_response(response)
    }

    /// Reads metadata for a Yocto log without opening its body.
    ///
    /// The selected archive must match the exact attempt in `key`.
    ///
    /// # Errors
    ///
    /// Returns an error if the matching log is missing or storage fails.
    pub async fn head_yocto_log(
        &self,
        key: &YoctoDownloadKey,
        select: LogSelect,
    ) -> Result<LogEntry, BackendError> {
        let response = self
            .storage
            .head_yocto_log(&key.0, storage_log_select(select))
            .await
            .map_err(BackendError::storage)?;
        archive_entry(&response)
    }
}

fn archive_entry(response: &Response) -> Result<LogEntry, BackendError> {
    Ok(LogEntry {
        len: content_length(response)?,
        last_modified: last_modified(response)?,
    })
}

fn storage_log_select(select: LogSelect) -> StorageLogSelect {
    match select {
        LogSelect::Last => StorageLogSelect::Last,
        LogSelect::LastSucceeded => StorageLogSelect::LastSucceeded,
    }
}
