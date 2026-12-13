use std::fmt;

use futures_util::future::BoxFuture;
use obsr_backend::{
    BackendErrorKind, BuildConfigs, BuildResults, ByteRange, ContentRange, Download, DownloadBody,
    LogEntry, LogSelect, LogService, RepositoryFile, ResultQuery,
};
use obsr_db::build::{
    binaries::{Binary, FullBinary},
    jobs::JobAttempt,
};
use obsr_model::{
    types::{FileName, MultibuildName, ProjectName, Prp, Prpa, RepoName},
    xml::{ResultList, result::BuildRepoStatus},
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

    /// Read scheduler state for a single repository and architecture.
    fn repository_status<'a>(
        &'a self,
        prpa: &'a Prpa,
    ) -> BoxFuture<'a, Result<BuildRepoStatus, BuildReadError>>;

    /// List the indexed files produced by a package or flavor.
    fn list_binaries<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
    ) -> BoxFuture<'a, Result<Vec<Binary>, BuildReadError>>;

    /// List selected `_repository` entries. Use [`FullBinary::listed_name`] for OBS filenames.
    fn list_repository<'a>(
        &'a self,
        prpa: &'a Prpa,
    ) -> BoxFuture<'a, Result<Vec<FullBinary>, BuildReadError>>;

    /// Open a package or flavor's file, optionally selecting a range.
    fn open_binary<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        name: &'a FileName,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<Download, BuildReadError>>;

    /// Open a repository file by filename or package name, retaining the resolved filename.
    fn open_repository_file<'a>(
        &'a self,
        prpa: &'a Prpa,
        name: &'a FileName,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<RepositoryFile, BuildReadError>>;

    /// Stream selected repository binaries in request order.
    fn open_repository_cpio<'a>(
        &'a self,
        prpa: &'a Prpa,
        binaries: &'a [String],
        modules: &'a [String],
    ) -> BoxFuture<'a, Result<DownloadBody, BuildReadError>>;

    /// Stream selected artifacts of a package or flavor.
    fn open_package_cpio<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        binaries: &'a [FileName],
    ) -> BoxFuture<'a, Result<DownloadBody, BuildReadError>>;

    /// Read the composed configuration, optionally overriding the repository path.
    fn build_config<'a>(
        &'a self,
        project: &'a ProjectName,
        repository: &'a RepoName,
        path: Option<&'a [Prp]>,
    ) -> BoxFuture<'a, Result<String, BuildReadError>>;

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

impl<T: BuildResults + BuildConfigs + LogService> BuildReads for T {
    fn status<'a>(
        &'a self,
        query: &'a ResultQuery,
    ) -> BoxFuture<'a, Result<ResultList, BuildReadError>> {
        Box::pin(async move { Ok(BuildResults::status(self, query).await?) })
    }

    fn repository_status<'a>(
        &'a self,
        prpa: &'a Prpa,
    ) -> BoxFuture<'a, Result<BuildRepoStatus, BuildReadError>> {
        Box::pin(async move { Ok(BuildResults::repository_status(self, prpa).await?) })
    }

    fn list_binaries<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
    ) -> BoxFuture<'a, Result<Vec<Binary>, BuildReadError>> {
        Box::pin(async move { Ok(BuildResults::list_binaries(self, prpa, package).await?) })
    }

    fn list_repository<'a>(
        &'a self,
        prpa: &'a Prpa,
    ) -> BoxFuture<'a, Result<Vec<FullBinary>, BuildReadError>> {
        Box::pin(async move { Ok(BuildResults::list_repository(self, prpa).await?) })
    }

    fn open_binary<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        name: &'a FileName,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<Download, BuildReadError>> {
        Box::pin(
            async move { Ok(BuildResults::open_binary(self, prpa, package, name, range).await?) },
        )
    }

    fn open_repository_file<'a>(
        &'a self,
        prpa: &'a Prpa,
        name: &'a FileName,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<RepositoryFile, BuildReadError>> {
        Box::pin(
            async move { Ok(BuildResults::open_repository_file(self, prpa, name, range).await?) },
        )
    }

    fn open_repository_cpio<'a>(
        &'a self,
        prpa: &'a Prpa,
        binaries: &'a [String],
        modules: &'a [String],
    ) -> BoxFuture<'a, Result<DownloadBody, BuildReadError>> {
        Box::pin(async move {
            Ok(BuildResults::open_repository_cpio(self, prpa, binaries, modules).await?)
        })
    }

    fn open_package_cpio<'a>(
        &'a self,
        prpa: &'a Prpa,
        package: &'a MultibuildName,
        binaries: &'a [FileName],
    ) -> BoxFuture<'a, Result<DownloadBody, BuildReadError>> {
        Box::pin(async move {
            Ok(BuildResults::open_package_cpio(self, prpa, package, binaries).await?)
        })
    }

    fn build_config<'a>(
        &'a self,
        project: &'a ProjectName,
        repository: &'a RepoName,
        path: Option<&'a [Prp]>,
    ) -> BoxFuture<'a, Result<String, BuildReadError>> {
        Box::pin(
            async move { Ok(BuildConfigs::build_config(self, project, repository, path).await?) },
        )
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
