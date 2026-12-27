//! Byte-contiguous streaming across the live and completed build log.

use std::{io, sync::Arc, time::Duration};

use axum::{body::Body, http::StatusCode};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use obsr_backend::{BackendErrorKind, ByteRange, DownloadBody, LogSelect};
use obsr_db::build::jobs::JobAttempt;
use obsr_model::types::{MultibuildName, Prpa};
use tokio::{
    sync::OwnedSemaphorePermit,
    time::{Instant, sleep_until, timeout_at},
};
use tokio_util::sync::CancellationToken;

use super::{BuildReadError, BuildReads, LiveChunk};
use crate::{app::AppState, error::ApiError};

const PAGE_BYTES: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const SNAPSHOT_WAIT: Duration = Duration::from_secs(55);

#[derive(Clone, Copy)]
pub(crate) struct Offsets {
    pub(crate) start: i64,
    pub(crate) end: Option<i64>,
}

impl Offsets {
    pub(crate) fn probe(self) -> (u64, usize) {
        if self.start < 0 {
            // The offset is relative to the first observed tail.
            return (0, 0);
        }
        let len = self.end.map_or(PAGE_BYTES, |end| {
            end.saturating_sub(self.start).clamp(0, PAGE_BYTES as i64) as usize
        });
        (self.start.unsigned_abs(), len)
    }

    fn live(self, size: Option<u64>) -> Result<(u64, Option<u64>), ApiError> {
        if let Some(end) = self.end {
            if self.start < 0 {
                return Err(bad_offset(
                    "start cannot be negative if an end position is specified",
                ));
            }
            if end < self.start {
                return Err(bad_offset("end is smaller than start"));
            }
        }
        let magnitude = self.start.unsigned_abs();
        if size.is_some_and(|size| magnitude > size) {
            return Err(bad_offset("Logfile is not that big"));
        }
        let start = if self.start < 0 {
            size.ok_or_else(unavailable)? - magnitude
        } else {
            magnitude
        };
        Ok((start, self.end.map(i64::unsigned_abs)))
    }
}

pub(crate) enum Mode {
    Snapshot,
    Follow,
}

pub(crate) fn unavailable() -> ApiError {
    BuildReadError::Kind(BackendErrorKind::Unavailable).into()
}

fn bad_offset(summary: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_parameter", summary)
}

pub(crate) fn log_permit(state: &AppState) -> Result<OwnedSemaphorePermit, ApiError> {
    state.log_slots.clone().try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "build_log_busy",
            "Too many live log requests",
        )
    })
}

pub(crate) fn body(
    state: &AppState,
    reads: Arc<dyn BuildReads>,
    target: Prpa,
    package: MultibuildName,
    offsets: Offsets,
    first: LiveChunk,
    mode: Mode,
) -> Result<Body, ApiError> {
    let (cursor, end) = offsets.live(first.end)?;
    if end == Some(cursor) {
        return Ok(Body::empty());
    }
    let permit = log_permit(state)?;
    let snapshot = match mode {
        Mode::Snapshot => Some(Snapshot {
            deadline: Instant::now() + SNAPSHOT_WAIT,
            bound: first.end.filter(|size| *size > cursor),
        }),
        Mode::Follow => None,
    };
    let active = Active {
        reads,
        target,
        package,
        job: first.job,
        cursor,
        end,
        first: (offsets.start >= 0).then_some(first),
        snapshot,
        wake: None,
        gap: false,
    };
    Ok(Body::from_stream(stream::try_unfold(
        LogStream {
            sequence: LogSequence {
                active: Some(active),
                archive: None,
            },
            shutdown: state.build_shutdown.clone(),
            _permit: permit,
        },
        LogStream::step,
    )))
}

struct LogStream {
    sequence: LogSequence,
    shutdown: CancellationToken,
    _permit: OwnedSemaphorePermit,
}

impl LogStream {
    async fn step(mut self) -> io::Result<Option<(Bytes, Self)>> {
        let next = tokio::select! {
            biased;
            () = self.shutdown.cancelled() => None,
            next = self.sequence.next() => next?,
        };
        Ok(next.map(|bytes| (bytes, self)))
    }
}

struct LogSequence {
    active: Option<Active>,
    archive: Option<DownloadBody>,
}

impl LogSequence {
    async fn next(&mut self) -> io::Result<Option<Bytes>> {
        if let Some(active) = &mut self.active {
            match active.page().await? {
                Page::Bytes(bytes) => return Ok(Some(bytes)),
                Page::End => return Ok(None),
                Page::Archive => {
                    self.archive = active.archive().await?;
                    self.active = None;
                }
            }
        }
        match &mut self.archive {
            Some(body) => body.next().await.transpose(),
            None => Ok(None),
        }
    }
}

enum Page {
    Bytes(Bytes),
    Archive,
    End,
}

struct Snapshot {
    deadline: Instant,
    // Freeze at the first observed tail beyond the cursor. If the request
    // starts caught up, the first poll with new data defines the snapshot.
    bound: Option<u64>,
}

struct Active {
    reads: Arc<dyn BuildReads>,
    target: Prpa,
    package: MultibuildName,
    job: JobAttempt,
    cursor: u64,
    end: Option<u64>,
    first: Option<LiveChunk>,
    snapshot: Option<Snapshot>,
    wake: Option<Instant>,
    gap: bool,
}

impl Active {
    fn end(&self) -> Option<u64> {
        match self.snapshot.as_ref().and_then(|snapshot| snapshot.bound) {
            Some(bound) => Some(self.end.map_or(bound, |end| end.min(bound))),
            None => self.end,
        }
    }

    async fn page(&mut self) -> io::Result<Page> {
        loop {
            if self.end().is_some_and(|end| self.cursor >= end) {
                return Ok(Page::End);
            }
            let next = if let Some(first) = self.first.take() {
                Some(first)
            } else if let (Some(wake), Some(snapshot)) = (self.wake, &self.snapshot) {
                match timeout_at(snapshot.deadline, self.poll(wake)).await {
                    Ok(result) => result?,
                    Err(_) => return Ok(Page::End),
                }
            } else if let Some(wake) = self.wake {
                self.poll(wake).await?
            } else {
                self.read_page().await?
            };
            self.wake = None;
            let Some(mut chunk) = next else {
                // Even a caught-up nostream reader may be missing the final
                // bytes: the attempt can settle before the next live poll.
                return Ok(Page::Archive);
            };
            if chunk.job != self.job {
                return Ok(Page::End);
            }
            if let Some(snapshot) = &mut self.snapshot
                && snapshot.bound.is_none()
            {
                // A partial Valkey read may have found bytes but lost its tail
                // probe. Use only the end we actually observed in that case.
                let observed = chunk.end.or_else(|| {
                    (!chunk.data.is_empty()).then(|| chunk.offset + chunk.data.len() as u64)
                });
                snapshot.bound = observed.filter(|size| *size > self.cursor);
            }
            if chunk.data.is_empty() || chunk.offset != self.cursor {
                // A trimmed prefix cannot grow back. Wait for the contiguous
                // archive without fetching pages we cannot send to the caller.
                self.gap |= !chunk.data.is_empty() && chunk.offset > self.cursor;
                self.wake = Some(Instant::now() + POLL_INTERVAL);
                continue;
            }
            if let Some(end) = self.end() {
                chunk
                    .data
                    .truncate((end - self.cursor).min(PAGE_BYTES as u64) as usize);
            }
            self.cursor += chunk.data.len() as u64;
            if chunk.end.is_none_or(|tail| self.cursor >= tail) {
                self.wake = Some(Instant::now() + POLL_INTERVAL);
            }
            return Ok(Page::Bytes(Bytes::from(chunk.data)));
        }
    }

    async fn poll(&self, wake: Instant) -> io::Result<Option<LiveChunk>> {
        sleep_until(wake).await;
        self.read_page().await
    }

    async fn read_page(&self) -> io::Result<Option<LiveChunk>> {
        let len = if self.gap {
            0
        } else {
            self.end().map_or(PAGE_BYTES, |end| {
                (end - self.cursor).min(PAGE_BYTES as u64) as usize
            })
        };
        self.reads
            .live_log(&self.target, &self.package, self.cursor, len)
            .await
            .map_err(io::Error::other)
    }

    async fn archive(&self) -> io::Result<Option<DownloadBody>> {
        let range = match self.end() {
            Some(end) => Some(ByteRange::Inclusive {
                start: self.cursor,
                end: end - 1,
            }),
            None if self.cursor > 0 => Some(ByteRange::From(self.cursor)),
            None => None,
        };
        match self
            .reads
            .archived_log(&self.target, &self.package, LogSelect::Last, range)
            .await
        {
            Ok(log) => Ok(Some(log.body)),
            // No archive (e.g. an aborted attempt), or already at its end.
            Err(error)
                if matches!(
                    error.kind(),
                    BackendErrorKind::NotFound | BackendErrorKind::RangeNotSatisfiable { .. }
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(io::Error::other(error)),
        }
    }
}
