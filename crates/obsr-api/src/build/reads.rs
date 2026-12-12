use std::fmt;

use futures_util::future::BoxFuture;
use obsr_backend::{
    BackendErrorKind, BuildResults, ByteRange, ContentRange, DownloadBody, LogEntry, LogSelect,
    LogService, ResultQuery,
};
use obsr_db::build::jobs::JobAttempt;
use obsr_model::{
    types::{MultibuildName, Prpa},
    xml::ResultList,
};

use super::BuildReadError;
use crate::{app::AppState, error::ApiError};

pub(crate) fn reads(state: &AppState) -> Result<&dyn BuildReads, ApiError> {
    state
        .builds
        .as_deref()
        .ok_or_else(|| BuildReadError::Kind(BackendErrorKind::Unavailable).into())
}

/// Contiguous bytes from an active attempt, which may outlive its live stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveChunk {
    /// Offsets restart when the job or attempt changes.
    pub job: JobAttempt,
    /// First returned byte, or the requested offset for an empty chunk.
    pub offset: u64,
    /// At most the requested number of bytes.
    pub data: Vec<u8>,
    /// Exclusive end of the entire live stream, if known.
    pub end: Option<u64>,
}

/// A completed log or byte range with a streaming response body.
pub struct LogBody {
    /// Length of the selected body in bytes.
    pub len: u64,
    /// Returned interval and total length for a partial response.
    pub content_range: Option<ContentRange>,
    /// Owned byte stream; no backend handle is needed to consume it.
    pub body: DownloadBody,
}

impl fmt::Debug for LogBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogBody")
            .field("len", &self.len)
            .field("content_range", &self.content_range)
            .finish_non_exhaustive()
    }
}

/// Object-safe subset of the build facade for authorized HTTP reads.
pub trait BuildReads: Send + Sync {
    /// Read a consistent snapshot for the selected project and filters.
    fn status<'a>(
        &'a self,
        query: &'a ResultQuery,
    ) -> BoxFuture<'a, Result<ResultList, BuildReadError>>;

    /// Only `None` permits archive fallback. Use `max_bytes = 0` to probe the end.
    fn live_log<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        start: u64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Option<LiveChunk>, BuildReadError>>;

    /// Open the selected archive, optionally restricting it to a range.
    fn archived_log<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        which: LogSelect,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<LogBody, BuildReadError>>;

    /// Inspect the selected archive without opening the body.
    fn archived_log_entry<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        which: LogSelect,
    ) -> BoxFuture<'a, Result<LogEntry, BuildReadError>>;
}

impl<T: BuildResults + LogService> BuildReads for T {
    fn status<'a>(
        &'a self,
        query: &'a ResultQuery,
    ) -> BoxFuture<'a, Result<ResultList, BuildReadError>> {
        Box::pin(async move { Ok(BuildResults::status(self, query).await?) })
    }

    fn live_log<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        start: u64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Option<LiveChunk>, BuildReadError>> {
        Box::pin(async move {
            let live = LogService::live_log(self, prpa, package, start, max_bytes).await?;
            Ok(live.map(|log| LiveChunk {
                job: log.job,
                offset: log.offset,
                data: log.data,
                end: log.end,
            }))
        })
    }

    fn archived_log<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        which: LogSelect,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<LogBody, BuildReadError>> {
        Box::pin(async move {
            let download = LogService::archived_log(self, prpa, package, which, range).await?;
            Ok(LogBody {
                len: download.len,
                content_range: download.content_range,
                body: download.body,
            })
        })
    }

    fn archived_log_entry<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        which: LogSelect,
    ) -> BoxFuture<'a, Result<LogEntry, BuildReadError>> {
        Box::pin(
            async move { Ok(LogService::archived_log_entry(self, prpa, package, which).await?) },
        )
    }
}
