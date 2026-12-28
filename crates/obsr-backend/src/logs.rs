use std::future::Future;
use std::num::NonZeroUsize;
use std::ops::Bound::{Excluded, Unbounded};
use std::ops::ControlFlow;
use std::time::SystemTime;

use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, JobAttempt, PgBuildJobs};
use obsr_db::build::{self, BuildError};
use obsr_db::redis::{LogChunk, Redis, RedisOp, best_effort};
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
    /// Exclusive end offset of the latest chunk observed for this attempt.
    /// Trimming older chunks does not change it. When data is returned, a
    /// known end is at least `offset + data.len()`. An end below the requested
    /// start means the cursor is ahead of the stream and should be reset.
    ///
    /// `None` means the end is unknown: Valkey is unconfigured or unavailable,
    /// or the stream is missing, empty or expired. Resume at zero or `start`.
    pub end: Option<u64>,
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
    /// Use `max_bytes = 0` to probe [`LiveLog::end`] without reading a range.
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

    /// Reads imported log metadata for exactly the requested attempt.
    ///
    /// # Errors
    ///
    /// Returns an error if the exact attempt's archived log is missing or storage fails.
    fn attempt_log_entry(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        job: JobAttempt,
    ) -> impl Future<Output = Result<LogEntry, BackendError>> + Send;

    /// Opens exactly the selected inclusive byte range of an imported attempt's log.
    ///
    /// # Errors
    ///
    /// Returns an error if the exact attempt or range is unavailable, or storage fails.
    fn attempt_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        job: JobAttempt,
        start: u64,
        end_inclusive: u64,
    ) -> impl Future<Output = Result<Download, BackendError>> + Send;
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
            Some(redis) => read_live_bytes(redis, job, start, max_bytes).await,
            None => LiveLog {
                job,
                offset: start,
                data: Vec::new(),
                end: None,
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
        log_entry(&response)
    }

    async fn attempt_log_entry(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        job: JobAttempt,
    ) -> Result<LogEntry, BackendError> {
        let response = self
            .storage
            .head_attempt_log(prpa, package, job.id, job.attempt)
            .await
            .map_err(BackendError::storage)?;
        log_entry(&response)
    }

    async fn attempt_log(
        &self,
        prpa: &Prpa,
        package: &MultibuildName,
        job: JobAttempt,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Download, BackendError> {
        let response = self
            .storage
            .get_attempt_log(prpa, package, job.id, job.attempt, start, end_inclusive)
            .await
            .map_err(BackendError::storage)?;
        Download::from_response(response)
    }
}

fn log_entry(response: &Response) -> Result<LogEntry, BackendError> {
    Ok(LogEntry {
        len: content_length(response)?,
        last_modified: last_modified(response)?,
    })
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
    let mut read = LiveRead::new(start, max_bytes);
    let log_end = async || {
        best_effort(RedisOp::LogEnd, redis.log_end(&id, job.attempt.get()).await).flatten()
    };
    if max_bytes == 0 {
        return read.finish(job, log_end().await);
    }
    let mut tail = match best_effort(
        RedisOp::SeekLog,
        redis.seek_log(&id, job.attempt.get(), start).await,
    ) {
        None => return read.finish(job, None),
        Some(Some(chunk)) => {
            // Resume after the actual chunk, not start: a concurrent append
            // may still straddle start if the stream was shorter at seek time.
            let position = (chunk.offset, chunk.data.len());
            if read.push(chunk).is_break() {
                return read.finish(job, log_end().await);
            }
            Some(position)
        }
        Some(None) => None,
    };
    loop {
        let lower = tail.map_or(Unbounded, |(offset, _)| Excluded(offset));
        let batch = read.next_batch();
        let Some(chunks) = best_effort(
            RedisOp::ReadLog,
            redis
                .read_log(&id, job.attempt.get(), (lower, Unbounded), batch)
                .await,
        ) else {
            return read.finish(job, None);
        };
        // A short page reaches the tail even if the byte limit or a gap
        // stops consumption earlier. An empty page keeps the previous tail.
        let Some(last) = chunks.last() else {
            break;
        };
        tail = Some((last.offset, last.data.len()));
        let final_page = chunks.len() < batch.get();
        let progress = chunks.into_iter().try_for_each(|chunk| read.push(chunk));
        if final_page {
            break;
        }
        if progress.is_break() {
            return read.finish(job, log_end().await);
        }
    }
    let end = match tail {
        None => None,
        Some((offset, len)) => match offset.checked_add(len as u64) {
            Some(end) => Some(end),
            None => log_end().await,
        },
    };
    read.finish(job, end)
}

struct LiveRead {
    offset: u64,
    data: Vec<u8>,
    max_bytes: usize,
    bytes_seen: usize,
    chunks_seen: usize,
}

impl LiveRead {
    fn new(start: u64, max_bytes: usize) -> Self {
        Self {
            offset: start,
            data: Vec::new(),
            max_bytes,
            bytes_seen: 0,
            chunks_seen: 0,
        }
    }

    fn next_batch(&self) -> NonZeroUsize {
        // Bound overfetch if small chunks are followed by much larger ones.
        let count = match self.bytes_seen.checked_div(self.chunks_seen) {
            None | Some(0) => 16,
            Some(mean) => (self.max_bytes - self.data.len())
                .div_ceil(mean)
                .clamp(1, 128),
        };
        NonZeroUsize::new(count).expect("live log batch is at least one chunk")
    }

    fn push(&mut self, mut chunk: LogChunk) -> ControlFlow<()> {
        self.bytes_seen += chunk.data.len();
        self.chunks_seen += 1;
        let next = self.offset + self.data.len() as u64;
        let skip = next.saturating_sub(chunk.offset);
        if skip >= chunk.data.len() as u64 {
            return ControlFlow::Continue(());
        }
        let skip = skip as usize;
        let count = (self.max_bytes - self.data.len()).min(chunk.data.len() - skip);
        if self.data.is_empty() {
            self.offset = next.max(chunk.offset);
            chunk.data.truncate(skip + count);
            chunk.data.drain(..skip);
            self.data = chunk.data;
        } else if chunk.offset > next {
            return ControlFlow::Break(());
        } else {
            self.data.extend_from_slice(&chunk.data[skip..skip + count]);
        }
        if self.data.len() == self.max_bytes {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }

    fn finish(self, job: JobAttempt, end: Option<u64>) -> LiveLog {
        LiveLog {
            job,
            offset: self.offset,
            data: self.data,
            end,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(offset: u64, data: &[u8]) -> LogChunk {
        LogChunk {
            offset,
            data: data.to_vec(),
        }
    }

    #[test]
    fn reads_from_inside_a_chunk_up_to_the_byte_limit() {
        let mut read = LiveRead::new(3, 4);
        assert!(read.push(chunk(1, b"abcd")).is_continue());
        assert!(read.push(chunk(5, b"efgh")).is_break());
        assert_eq!(read.offset, 3);
        assert_eq!(read.data, b"cdef");
    }

    #[test]
    fn skips_old_chunks_and_only_crosses_a_leading_gap() {
        let mut read = LiveRead::new(8, 100);
        assert!(read.push(chunk(1, b"abc")).is_continue());
        assert!(read.push(chunk(5, b"def")).is_continue());
        assert_eq!(read.offset, 8);
        assert!(read.data.is_empty());
        assert!(read.push(chunk(10, b"ghi")).is_continue());
        assert!(read.push(chunk(14, b"jkl")).is_break());
        assert_eq!(read.offset, 10);
        assert_eq!(read.data, b"ghi");
    }

    #[test]
    fn estimates_page_size_from_whole_chunks_and_remaining_bytes() {
        let mut read = LiveRead::new(3, 140);
        assert_eq!(read.next_batch().get(), 16);
        assert!(read.push(chunk(2, b"x")).is_continue());
        assert_eq!(read.next_batch().get(), 128);
        assert!(read.push(chunk(3, b"abc")).is_continue());
        assert_eq!(read.next_batch().get(), 69);
        assert!(read.push(chunk(6, &[0; 136])).is_continue());
        assert_eq!(read.next_batch().get(), 1);
    }
}
