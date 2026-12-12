//! Mutable project snapshots and a single log timeline shared across API replicas.

use std::sync::Mutex;

use bytes::Bytes;
use futures_util::{future::BoxFuture, stream};
use obsr_api::build::{BuildReadError, BuildReads, LiveChunk, LogBody};
use obsr_backend::{BackendErrorKind, ByteRange, ContentRange, LogEntry, LogSelect, ResultQuery};
use obsr_db::build::jobs::JobAttempt;
use obsr_model::{
    types::{Attempt, JobId, MultibuildName, Prpa},
    xml::{ResultList, result::ResultEntry},
};

#[derive(Default)]
pub struct FakeBuildReads {
    current: Mutex<ResultList>,
    lastbuild: Mutex<ResultList>,
    live: Mutex<Option<LiveChunk>>,
    last: Mutex<Option<Bytes>>,
    succeeded: Mutex<Option<Bytes>>,
}

impl FakeBuildReads {
    pub fn set_results(&self, results: ResultList) {
        *self.current.lock().expect("current results lock") = results;
    }

    pub fn set_lastbuild(&self, results: ResultList) {
        *self.lastbuild.lock().expect("last build lock") = results;
    }

    pub fn set_live(&self, attempt: u32, offset: u64, bytes: &[u8]) {
        *self.live.lock().expect("live log lock") = Some(LiveChunk {
            job: JobAttempt {
                id: JobId::new(1),
                attempt: Attempt::new(attempt),
            },
            offset,
            data: bytes.to_vec(),
            end: Some(offset + bytes.len() as u64),
        });
    }

    pub fn end_live(&self) {
        *self.live.lock().expect("live log lock") = None;
    }

    pub fn set_archive(&self, which: LogSelect, bytes: &[u8]) {
        *self.archive(which).lock().expect("archive lock") = Some(Bytes::copy_from_slice(bytes));
    }

    fn archive(&self, which: LogSelect) -> &Mutex<Option<Bytes>> {
        match which {
            LogSelect::Last => &self.last,
            LogSelect::LastSucceeded => &self.succeeded,
        }
    }

    fn archived_bytes(&self, which: LogSelect) -> Result<Bytes, BuildReadError> {
        self.archive(which)
            .lock()
            .expect("archive lock")
            .clone()
            .ok_or(BuildReadError::Kind(BackendErrorKind::NotFound))
    }
}

impl BuildReads for FakeBuildReads {
    fn status<'a>(
        &'a self,
        query: &'a ResultQuery,
    ) -> BoxFuture<'a, Result<ResultList, BuildReadError>> {
        Box::pin(async move {
            let selected = if query.lastbuild {
                &self.lastbuild
            } else {
                &self.current
            };
            let mut snapshot = selected.lock().expect("results lock").clone();
            snapshot.results.retain(|target| {
                target.project == query.project
                    && query
                        .repository
                        .as_ref()
                        .is_none_or(|r| r == &target.repository)
                    && query.arch.as_ref().is_none_or(|a| a == &target.arch)
            });
            if !query.packages.is_empty() || !query.codes.is_empty() {
                for target in &mut snapshot.results {
                    target.entries.retain(|entry| {
                        let ResultEntry::Status(status) = entry else {
                            return false;
                        };
                        (query.packages.is_empty()
                            || status
                                .package
                                .as_ref()
                                .is_some_and(|p| query.packages.contains(p)))
                            && (query.codes.is_empty()
                                || status
                                    .code
                                    .as_ref()
                                    .is_some_and(|c| query.codes.contains(c)))
                    });
                }
            }
            Ok(snapshot)
        })
    }

    fn live_log<'a>(
        &'a self,
        _prpa: &'a Prpa,
        _package: &'a MultibuildName,
        start: u64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Option<LiveChunk>, BuildReadError>> {
        Box::pin(async move {
            let live = self.live.lock().expect("live log lock");
            Ok(live.as_ref().map(|chunk| {
                let skip = start
                    .saturating_sub(chunk.offset)
                    .min(chunk.data.len() as u64) as usize;
                let remaining = &chunk.data[skip..];
                let data = remaining[..max_bytes.min(remaining.len())].to_vec();
                LiveChunk {
                    job: chunk.job,
                    offset: if data.is_empty() {
                        start
                    } else {
                        start.max(chunk.offset)
                    },
                    end: chunk.end,
                    data,
                }
            }))
        })
    }

    fn archived_log<'a>(
        &'a self,
        _prpa: &'a Prpa,
        _package: &'a MultibuildName,
        which: LogSelect,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<LogBody, BuildReadError>> {
        Box::pin(async move {
            let mut bytes = self.archived_bytes(which)?;
            let content_range = if let Some(range) = range {
                let len = bytes.len() as u64;
                let (start, stop) = match range {
                    ByteRange::Inclusive { start, end } => (start, end.saturating_add(1).min(len)),
                    ByteRange::From(start) => (start, len),
                    ByteRange::Suffix(count) => (len.saturating_sub(count), len),
                };
                if start >= stop {
                    return Err(BuildReadError::Kind(
                        BackendErrorKind::RangeNotSatisfiable {
                            complete_length: Some(len),
                        },
                    ));
                }
                bytes = bytes.slice(start as usize..stop as usize);
                Some(ContentRange {
                    start,
                    end: stop - 1,
                    complete_length: len,
                })
            } else {
                None
            };
            Ok(LogBody {
                len: bytes.len() as u64,
                content_range,
                body: Box::pin(stream::once(async move { Ok(bytes) })),
            })
        })
    }

    fn archived_log_entry<'a>(
        &'a self,
        _prpa: &'a Prpa,
        _package: &'a MultibuildName,
        which: LogSelect,
    ) -> BoxFuture<'a, Result<LogEntry, BuildReadError>> {
        Box::pin(async move {
            Ok(LogEntry {
                len: self.archived_bytes(which)?.len() as u64,
                last_modified: None,
            })
        })
    }
}
