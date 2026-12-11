use std::future::Future;
use std::time::SystemTime;

use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, JobAttempt, PgBuildJobs};
use obsr_db::build::{self, BuildError};
use obsr_model::types::{MultibuildName, Prpa};
use obsr_storage_client::v1::{ByteRange as StorageRange, LogSelect as StorageLogSelect};
use obsr_storage_client::{ClientError, ShardId};
use reqwest::{Response, StatusCode};

use crate::download::{content_length, last_modified};
use crate::{Backend, BackendError, ByteRange, Download};

/// Selects which build's logfile to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSelect {
    /// The latest committed job log, falling back to the latest archived log.
    Last,
    /// The most recent successful archive, even if a newer job has committed.
    LastSucceeded,
}

/// Metadata for a full build log, without opening its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogEntry {
    /// File size in bytes.
    pub len: u64,
    /// When the log was last modified, if reported.
    pub last_modified: Option<SystemTime>,
}

/// Reads completed build logs, including committed logs still waiting for import.
pub trait LogService: Send + Sync {
    /// Opens a completed log with an optional byte range.
    ///
    /// # Errors
    ///
    /// Returns an error if job lookup or storage fails, or the requested log or range is missing.
    fn archived_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        which: LogSelect,
        range: Option<ByteRange>,
    ) -> impl Future<Output = Result<Download, BackendError>> + Send;

    /// Reads completed log metadata without downloading the log.
    ///
    /// # Errors
    ///
    /// Returns an error if job lookup or storage fails, or the selected log is missing.
    fn archived_log_entry(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        which: LogSelect,
    ) -> impl Future<Output = Result<LogEntry, BackendError>> + Send;
}

impl LogService for Backend {
    async fn archived_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        which: LogSelect,
        range: Option<ByteRange>,
    ) -> Result<Download, BackendError> {
        let response = self
            .read_log(
                prpa,
                package,
                which,
                ReadLog::Get(range.map(ByteRange::into_storage)),
            )
            .await?;
        Download::from_response(response)
    }

    async fn archived_log_entry(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        which: LogSelect,
    ) -> Result<LogEntry, BackendError> {
        let response = self.read_log(prpa, package, which, ReadLog::Head).await?;
        Ok(LogEntry {
            len: content_length(&response)?,
            last_modified: last_modified(&response)?,
        })
    }
}

enum ReadLog {
    Get(Option<StorageRange>),
    Head,
}

impl Backend {
    async fn read_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        which: LogSelect,
        read: ReadLog,
    ) -> Result<Response, BackendError> {
        if which == LogSelect::Last
            && let Some((shard, job)) = self.committed_log(prpa, package).await?
        {
            let response = match read {
                ReadLog::Get(range) => {
                    self.storage
                        .get_job_log(shard, job.id, job.attempt, range)
                        .await
                }
                ReadLog::Head => self.storage.head_job_log(shard, job.id, job.attempt).await,
            };
            // Import can retire the staged path after PostgreSQL selected it.
            match response {
                Err(ClientError::Http(error)) if error.status() == StatusCode::NOT_FOUND => {}
                result => return result.map_err(BackendError::storage),
            }
        }

        let which = match which {
            LogSelect::Last => StorageLogSelect::Last,
            LogSelect::LastSucceeded => StorageLogSelect::LastSucceeded,
        };
        match read {
            ReadLog::Get(range) => {
                self.storage
                    .get_package_log(prpa, package, which, range)
                    .await
            }
            ReadLog::Head => self.storage.head_package_log(prpa, package, which).await,
        }
        .map_err(BackendError::storage)
    }

    async fn committed_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
    ) -> Result<Option<(ShardId, JobAttempt)>, BackendError> {
        let mut conn = self.db.pool().acquire().await.map_err(BuildError::from)?;
        let target = build::resolve_target(&mut conn, prpa)
            .await?
            .ok_or_else(BackendError::not_found)?;
        let Some(job) = PgBuildJobs
            .committed_for_package(&mut conn, &target, package)
            .await?
        else {
            return Ok(None);
        };
        // Resolve the captured attempt's shard, not the current project's placement.
        let current = PgBuildJobs.locate(&mut conn, job.id).await?;
        Ok(current
            .filter(|location| {
                location.job == job
                    && matches!(
                        location.state,
                        BuildJobState::Signing | BuildJobState::Finished
                    )
            })
            .map(|location| (ShardId(location.repo_shard_id), job)))
    }
}
