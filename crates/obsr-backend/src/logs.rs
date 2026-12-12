use std::future::Future;
use std::num::NonZeroUsize;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::time::SystemTime;

use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, JobAttempt, PgBuildJobs};
use obsr_db::build::{self, BuildError};
use obsr_db::redis::{Redis, RedisOp, best_effort};
use obsr_model::types::{MultibuildName, Prpa};
use obsr_storage_client::v1::{ByteRange as StorageRange, LogSelect as StorageLogSelect};
use obsr_storage_client::{ClientError, ShardId};
use reqwest::{Response, StatusCode};

use crate::download::{content_length, last_modified};
use crate::{Backend, BackendError, ByteRange, Download};

// StreamLog caps each chunk at 1 MiB. Look behind the requested byte so we can
// serve an offset inside a retained chunk without rereading the whole stream.
const MAX_LIVE_CHUNK_BYTES: u64 = 1024 * 1024;
const LIVE_READ_BATCH: NonZeroUsize = NonZeroUsize::new(16).expect("nonzero live log batch size");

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

/// A contiguous range of bytes from the current attempt's ephemeral log.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LiveLog {
    /// Active attempt; offsets restart on a new attempt.
    pub job: JobAttempt,
    /// Offset of the first returned byte, or the requested start if `data` is empty.
    pub offset: u64,
    /// Live bytes, at most the requested maximum.
    pub data: Vec<u8>,
}

/// Reads live and completed build logs, including committed logs waiting for import.
pub trait LogService: Send + Sync {
    /// Reads up to `max_bytes` from the active attempt at or after `start`.
    ///
    /// Only `Ok(None)` allows falling back to the archive: no attempt is
    /// dispatched or building. An active attempt returns `Ok(Some(log))` even
    /// if the caller is caught up, the log was trimmed or expired, Valkey is
    /// unconfigured or unavailable, or `max_bytes` is zero. If no bytes can be
    /// returned, `log.data` is empty and `log.offset` equals `start`.
    ///
    /// A gap before the first returned byte advances the offset. A later gap
    /// ends the read without joining non-contiguous data. Callers should track
    /// [`LiveLog::job`] and restart at offset zero when the attempt changes.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL cannot locate the active attempt.
    fn live_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        start: u64,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Option<LiveLog>, BackendError>> + Send;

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
    async fn live_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        start: u64,
        max_bytes: usize,
    ) -> Result<Option<LiveLog>, BackendError> {
        let Some(job) = self.active_log_attempt(prpa, package).await? else {
            return Ok(None);
        };
        let log = match &self.redis {
            Some(redis) if max_bytes > 0 => read_live_bytes(redis, job, start, max_bytes).await,
            _ => LiveLog {
                job,
                offset: start,
                data: Vec::new(),
            },
        };
        Ok(Some(log))
    }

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
    async fn active_log_attempt(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
    ) -> Result<Option<JobAttempt>, BuildError> {
        let mut conn = self.db.pool().acquire().await?;
        let Some(target) = build::resolve_target(&mut conn, prpa).await? else {
            return Ok(None);
        };
        PgBuildJobs
            .active_for_package(&mut conn, &target, package)
            .await
    }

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

async fn read_live_bytes(redis: &Redis, job: JobAttempt, start: u64, max_bytes: usize) -> LiveLog {
    let id = job.id.to_string();
    let mut lower = Included(start.saturating_sub(MAX_LIVE_CHUNK_BYTES - 1));
    let mut offset = start;
    let mut data = Vec::new();
    'pages: loop {
        let Some(chunks) = best_effort(
            RedisOp::ReadLog,
            redis
                .read_log(&id, job.attempt.get(), (lower, Unbounded), LIVE_READ_BATCH)
                .await,
        ) else {
            break;
        };
        let Some(last) = chunks.last() else { break };
        lower = Excluded(last.offset);
        let final_page = chunks.len() < LIVE_READ_BATCH.get();
        for mut chunk in chunks {
            let next = offset + data.len() as u64;
            let skip = next.saturating_sub(chunk.offset);
            if skip >= chunk.data.len() as u64 {
                continue;
            }
            let skip = skip as usize;
            let count = (max_bytes - data.len()).min(chunk.data.len() - skip);
            if data.is_empty() {
                offset = start.max(chunk.offset);
                chunk.data.truncate(skip + count);
                chunk.data.drain(..skip);
                data = chunk.data;
            } else {
                if chunk.offset > next {
                    break 'pages;
                }
                data.extend_from_slice(&chunk.data[skip..skip + count]);
            }
            if data.len() == max_bytes {
                break 'pages;
            }
        }
        if final_page {
            break;
        }
    }
    LiveLog { job, offset, data }
}
