use std::num::NonZeroUsize;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::time::Duration;

use futures_util::StreamExt as _;
use obsr_db::build::diagnostic_queue::AttemptSource;
use obsr_db::build::jobs::{BuildJobState, JobAttempt, PgBuildJobQueue};
use obsr_db::redis::{LogChunk, Redis};
use obsr_model::types::BuildOutcome;
use obsr_storage_client::v1::{ByteRange, ContentRange};
use obsr_storage_client::{ClientError, ShardId};
use reqwest::StatusCode;
use serde::Serialize;
use tokio::time::timeout;

use super::{DiagnosticError, Diagnostics, Snapshot, Source, SourceState};
use crate::{Backend, Download};

const PAGE_BYTES: usize = 64 * 1024;
const PAGE_MARKERS: usize = 64;
const SEARCH_BYTES: usize = 128;
const REDIS_BATCH: NonZeroUsize = NonZeroUsize::new(4).expect("nonzero log batch");
const REDIS_BATCHES: usize = 4;
const SOURCE_TIMEOUT: Duration = Duration::from_secs(5);
const LIVE_SOURCE: &str = "valkey";
const SEALED_SOURCE: &str = "repostore";

/// A bounded page of safe findings for the requested exact attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Failures {
    /// Known PostgreSQL outcome. Unknown database codes are not exposed.
    pub outcome: Option<&'static str>,
    /// Requested byte offset.
    pub offset: u64,
    /// Exclusive byte boundary consumed on this page.
    pub scanned_to: u64,
    /// Latest known end, authoritative only for sealed storage.
    pub log_end: Option<u64>,
    /// Source selected for this page, if any.
    pub log_source: Option<&'static str>,
    /// Why scanning stopped or why no bytes were available.
    pub state: FailureLogState,
    /// Recognized diagnostic markers, in byte order, without original log text.
    pub markers: Vec<FailureMarker>,
}

/// The boundary or availability of the attempt's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FailureLogState {
    /// A scan limit was reached before the source did.
    More,
    /// Caught up to the observed live tail; the sealed end is not proven.
    LiveTail,
    /// Reached the confirmed end of the sealed attempt log.
    Eof,
    /// A missing interval or an offset ahead of the observed live tail.
    Gap,
    /// No live stream remains for a completed attempt; it may have expired, been evicted,
    /// or never been streamed. No exact sealed bytes were found.
    Expired,
    /// No log could be observed; absence and source failure are not EOF.
    Unavailable,
}

/// The fixed vocabulary for recognized lines. No source text is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FailureKind {
    /// An RPM build script exited unsuccessfully.
    RpmScriptExit,
    /// A compiler reported a source-location error.
    CompilerError,
    /// A linker reported an unresolved symbol.
    LinkerError,
    /// A build tool reported a failed command.
    CommandFailed,
    /// The kernel or a tool reported an out-of-memory condition.
    OutOfMemory,
    /// A write failed with a no-space diagnostic.
    NoSpace,
    /// An explicit error or fatal error without a more precise safe category.
    Error,
}

impl FailureKind {
    fn label(self) -> &'static str {
        match self {
            Self::RpmScriptExit => "rpm_script_exit",
            Self::CompilerError => "compiler_error",
            Self::LinkerError => "linker_error",
            Self::CommandFailed => "command_failed",
            Self::OutOfMemory => "out_of_memory",
            Self::NoSpace => "no_space",
            Self::Error => "error",
        }
    }
}

/// RPM build script stages that can be identified without returning the script path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum ExitStage {
    /// `%prep` failed.
    #[serde(rename = "%prep")]
    Prep,
    /// `%generate_buildrequires` failed.
    #[serde(rename = "%generate_buildrequires")]
    GenerateBuildRequires,
    /// `%build` failed.
    #[serde(rename = "%build")]
    Build,
    /// `%install` failed.
    #[serde(rename = "%install")]
    Install,
    /// `%check` failed.
    #[serde(rename = "%check")]
    Check,
    /// `%clean` failed.
    #[serde(rename = "%clean")]
    Clean,
}

impl ExitStage {
    fn parse(stage: &str) -> Option<Self> {
        match stage {
            "%prep" => Some(Self::Prep),
            "%generate_buildrequires" => Some(Self::GenerateBuildRequires),
            "%build" => Some(Self::Build),
            "%install" => Some(Self::Install),
            "%check" => Some(Self::Check),
            "%clean" => Some(Self::Clean),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Prep => "%prep",
            Self::GenerateBuildRequires => "%generate_buildrequires",
            Self::Build => "%build",
            Self::Install => "%install",
            Self::Check => "%check",
            Self::Clean => "%clean",
        }
    }
}

/// A recognized failure and its location in the attempt log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct FailureMarker {
    /// Fixed diagnostic category.
    pub kind: FailureKind,
    /// Recognized RPM stage, if the log identified one.
    pub stage: Option<ExitStage>,
    /// One-based log line number, when the preceding log was scanned from byte zero.
    pub line_number: Option<u64>,
    /// First byte of the original line, including any timestamp prefix.
    pub offset: u64,
    /// Exclusive end of the original line, including any terminator.
    pub end_offset: u64,
}

impl Diagnostics<'_> {
    /// Reads failure markers for exactly one attempt, never a retry or the package's last log.
    ///
    /// Search is a case-sensitive literal on the projected category or stage labels,
    /// not the original text. Nonzero offsets may begin inside a line; the partial
    /// line is omitted. Use the returned cursor for bounded continuation.
    ///
    /// # Errors
    ///
    /// Returns a safe error for invalid input, missing exact PostgreSQL attempt
    /// evidence, or failure to read that evidence.
    pub async fn failures(
        &self,
        job: JobAttempt,
        offset: u64,
        search: Option<&str>,
    ) -> Result<Snapshot<Failures, u64>, DiagnosticError> {
        if job.attempt.get() == 0
            || search.is_some_and(|q| {
                q.is_empty() || q.len() > SEARCH_BYTES || q.chars().any(char::is_control)
            })
        {
            return Err(DiagnosticError::InvalidInput);
        }
        let queue = PgBuildJobQueue::new(&self.backend.db);
        let evidence = timeout(SOURCE_TIMEOUT, queue.diagnostic_attempt(job))
            .await
            .map_err(|_| DiagnosticError::Unavailable)?
            .map_err(|_| DiagnosticError::Unavailable)?
            .ok_or(DiagnosticError::NotFound)?;
        let mut sources = vec![Source::new(
            "postgresql",
            Some(evidence.observed_at),
            SourceState::Fresh,
        )];
        let outcome = match evidence.outcome {
            Some(BuildOutcome::Succeeded) => Some("succeeded"),
            Some(BuildOutcome::Failed) => Some("failed"),
            Some(BuildOutcome::Unchanged) => Some("unchanged"),
            Some(BuildOutcome::BadHost) => Some("badhost"),
            Some(BuildOutcome::GenBuildReqs) => Some("genbuildreqs"),
            _ => None,
        };
        let shard = match &evidence.source {
            AttemptSource::Current {
                state: BuildJobState::Signing | BuildJobState::Finished,
                repo_shard_id,
                ..
            } => Some(ShardId(*repo_shard_id)),
            _ => None,
        };
        let completed = evidence.finished_at.is_some()
            || shard.is_some()
            || matches!(evidence.source, AttemptSource::History);
        let live = match &self.backend.redis {
            Some(redis) => timeout(SOURCE_TIMEOUT, read_live(redis, job, offset))
                .await
                .unwrap_or(Err(())),
            None => Err(()),
        };
        let live_state = match &live {
            Ok(Some(window)) if !matches!(window.stop, Stop::Gap(_)) => SourceState::Fresh,
            Ok(Some(_)) => SourceState::Stale,
            Ok(None) if completed => SourceState::Stale,
            Ok(None) | Err(()) => SourceState::Unavailable,
        };
        sources.push(Source::new(LIVE_SOURCE, None, live_state));
        let live_missing = matches!(live, Ok(None));
        let window = live.ok().flatten();

        // Do not use project placement or the package's Last archive. History has
        // no assigned shard, and even a captured shard might have retired the file.
        let archive_needed = window.as_ref().is_none_or(|window| {
            matches!(window.stop, Stop::Gap(_))
                || window.end == Some(offset)
                // Best-effort live streaming can stop even at a complete line.
                || (completed && matches!(window.stop, Stop::Tail))
        });
        let archive = if let Some(shard) = shard.filter(|_| archive_needed) {
            let archive = timeout(
                SOURCE_TIMEOUT,
                read_sealed(self.backend, shard, job, offset),
            )
            .await
            .unwrap_or(Err(()));
            sources.push(Source::new(
                SEALED_SOURCE,
                None,
                match &archive {
                    Ok(Some(_)) => SourceState::Fresh,
                    Ok(None) => SourceState::Stale,
                    Err(()) => SourceState::Unavailable,
                },
            ));
            archive
        } else {
            if window.is_none() {
                sources.push(Source::new(SEALED_SOURCE, None, SourceState::Unavailable));
            }
            Ok(None)
        };
        let unavailable = if live_missing && completed && matches!(archive, Ok(None)) {
            FailureLogState::Expired
        } else {
            FailureLogState::Unavailable
        };
        let selected = archive
            .ok()
            .flatten()
            .map(|window| (window, SEALED_SOURCE))
            .or_else(|| window.map(|window| (window, LIVE_SOURCE)));
        let (data, cursor) = if let Some((window, source)) = selected {
            let (mut data, cursor) = window.project(offset, outcome, search);
            data.log_source = Some(source);
            (data, cursor)
        } else {
            (
                Failures {
                    outcome,
                    offset,
                    scanned_to: offset,
                    log_end: None,
                    log_source: None,
                    state: unavailable,
                    markers: Vec::new(),
                },
                None,
            )
        };
        Ok(self.snapshot(data, sources, cursor))
    }
}

enum Stop {
    Limit,
    Tail,
    Eof,
    Gap(Option<u64>),
}

struct Window {
    offset: u64,
    bytes: Vec<u8>,
    end: Option<u64>,
    stop: Stop,
}

impl Window {
    fn new(offset: u64) -> Self {
        Self {
            offset,
            bytes: Vec::new(),
            end: None,
            stop: Stop::Limit,
        }
    }

    fn push(&mut self, mut chunk: LogChunk, requested: u64) -> Result<(), ()> {
        let next = self.offset + self.bytes.len() as u64;
        let chunk_end = chunk
            .offset
            .checked_add(chunk.data.len() as u64)
            .ok_or(())?;
        if chunk_end <= next {
            return Ok(());
        }
        if chunk.offset > next {
            if self.bytes.is_empty() && chunk.offset == requested {
                // Only the optional boundary byte is missing. The first line
                // still cannot be trusted, but subsequent lines can.
                self.offset = requested;
            } else {
                self.stop = Stop::Gap(Some(chunk.offset));
                return Ok(());
            }
        }
        let skip = next.saturating_sub(chunk.offset) as usize;
        let count = (PAGE_BYTES - self.bytes.len()).min(chunk.data.len() - skip);
        if self.bytes.is_empty() {
            chunk.data.truncate(skip + count);
            chunk.data.drain(..skip);
            self.bytes = chunk.data;
        } else {
            self.bytes
                .extend_from_slice(&chunk.data[skip..skip + count]);
        }
        Ok(())
    }

    fn project(
        self,
        requested: u64,
        outcome: Option<&'static str>,
        search: Option<&str>,
    ) -> (Failures, Option<u64>) {
        let (state, mut cursor) = match self.stop {
            Stop::Limit => (FailureLogState::More, None),
            Stop::Tail => (FailureLogState::LiveTail, None),
            Stop::Eof => (FailureLogState::Eof, None),
            Stop::Gap(next) => (FailureLogState::Gap, next),
        };
        let mut page = Failures {
            outcome,
            offset: requested,
            scanned_to: requested,
            log_end: self.end,
            log_source: None,
            state,
            markers: Vec::new(),
        };
        let mut index = usize::from(self.offset < requested && !self.bytes.is_empty());
        let mut at_line_start = requested == 0 || (index != 0 && self.bytes[0] == b'\n');
        let mut number = (requested == 0).then_some(1);
        for raw in self.bytes[index..].split_inclusive(|byte| *byte == b'\n') {
            let line_offset = self.offset + index as u64;
            let terminated = raw.ends_with(b"\n");
            if !terminated && !matches!(self.stop, Stop::Eof) {
                // Retry a partial trailing line from its start when the next
                // page can make progress, rather than emitting a fragment.
                if at_line_start && line_offset > requested && matches!(self.stop, Stop::Limit) {
                    page.scanned_to = line_offset;
                    return (page, Some(line_offset));
                }
                if at_line_start && matches!(self.stop, Stop::Tail) {
                    // This line may still be written. scanned_to is the resume
                    // offset, but a cursor would promise a new page exists now.
                    return (page, None);
                }
            } else if at_line_start
                && let Some((kind, stage)) = classify(raw)
                && search.is_none_or(|q| {
                    kind.label().contains(q) || stage.is_some_and(|stage| stage.label().contains(q))
                })
            {
                page.markers.push(FailureMarker {
                    kind,
                    stage,
                    line_number: number,
                    offset: line_offset,
                    end_offset: line_offset + raw.len() as u64,
                });
            }
            index += raw.len();
            page.scanned_to = self.offset + index as u64;
            if page.markers.len() == PAGE_MARKERS && index < self.bytes.len() {
                page.state = FailureLogState::More;
                return (page, Some(self.offset + index as u64));
            }
            number = number.map(|n| n + 1);
            at_line_start = true;
        }
        if matches!(self.stop, Stop::Limit) {
            cursor = Some(page.scanned_to);
        }
        (page, cursor)
    }
}

async fn read_live(redis: &Redis, job: JobAttempt, offset: u64) -> Result<Option<Window>, ()> {
    let start = offset.saturating_sub(1);
    let mut window = Window::new(start);
    let id = job.id.to_string();
    let attempt = job.attempt.get();
    let mut tail = None;
    if let Some(chunk) = redis.seek_log(&id, attempt, start).await.map_err(|_| ())? {
        tail = Some((chunk.offset, chunk.data.len()));
        window.push(chunk, offset)?;
        if window.bytes.len() == PAGE_BYTES {
            return Ok(Some(window));
        }
    }
    for _ in 0..REDIS_BATCHES {
        let lower = tail.map_or(Included(start), |(offset, _)| Excluded(offset));
        let chunks = redis
            .read_log(&id, attempt, (lower, Unbounded), REDIS_BATCH)
            .await
            .map_err(|_| ())?;
        let at_tail = chunks.len() < REDIS_BATCH.get();
        if let Some(last) = chunks.last() {
            tail = Some((last.offset, last.data.len()));
        }
        if at_tail {
            let Some((last, len)) = tail else {
                return Ok(None);
            };
            window.end = Some(last.checked_add(len as u64).ok_or(())?);
        }
        for chunk in chunks {
            window.push(chunk, offset)?;
            if matches!(window.stop, Stop::Gap(_)) || window.bytes.len() == PAGE_BYTES {
                return Ok(Some(window));
            }
        }
        if at_tail {
            window.stop = if window.end.is_some_and(|end| end < offset) {
                Stop::Gap(None)
            } else {
                Stop::Tail
            };
            break;
        }
    }
    Ok(Some(window))
}

async fn read_sealed(
    backend: &Backend,
    shard: ShardId,
    job: JobAttempt,
    offset: u64,
) -> Result<Option<Window>, ()> {
    let start = offset.saturating_sub(1);
    let end = start.saturating_add(PAGE_BYTES as u64 - 1);
    let response = backend
        .storage
        .get_job_log(
            shard,
            job.id,
            job.attempt,
            Some(ByteRange::Inclusive { start, end }),
        )
        .await;
    let response = match response {
        Ok(response) if response.status() == StatusCode::PARTIAL_CONTENT => response,
        Err(ClientError::Http(error)) if error.status() == StatusCode::NOT_FOUND => {
            return Ok(None);
        }
        Err(ClientError::Http(error)) if error.status() == StatusCode::RANGE_NOT_SATISFIABLE => {
            let Some(ContentRange::Unsatisfied { complete_length }) = error.content_range() else {
                return Err(());
            };
            if start < complete_length {
                return Err(());
            }
            return Ok(Some(Window {
                offset,
                bytes: Vec::new(),
                end: Some(complete_length),
                stop: Stop::Eof,
            }));
        }
        _ => return Err(()),
    };
    let mut download = Download::from_response(response).map_err(|_| ())?;
    let range = download.content_range.ok_or(())?;
    if range.start != start || range.end != end.min(range.complete_length - 1) {
        return Err(());
    }
    let len = usize::try_from(download.len).map_err(|_| ())?;
    let mut bytes = Vec::with_capacity(len);
    while let Some(chunk) = download.body.next().await {
        let chunk = chunk.map_err(|_| ())?;
        if chunk.len() > len - bytes.len() {
            return Err(());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != len {
        return Err(());
    }
    Ok(Some(Window {
        offset: start,
        bytes,
        end: Some(range.complete_length),
        stop: if range.end + 1 == range.complete_length {
            Stop::Eof
        } else {
            Stop::Limit
        },
    }))
}

fn classify(raw: &[u8]) -> Option<(FailureKind, Option<ExitStage>)> {
    let line = std::str::from_utf8(raw).ok()?.trim_ascii();
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    let line = if let Some((time, rest)) = line.strip_prefix('[').and_then(|s| s.split_once("s] "))
        && decimal(time.trim_ascii())
    {
        rest
    } else {
        line
    };
    let diagnostic = line.strip_prefix("error: ").unwrap_or(line);
    if let Some(exit) = diagnostic.strip_prefix("Bad exit status from ") {
        let stage = exit
            .rsplit_once(" (")
            .and_then(|(_, stage)| stage.strip_suffix(')'))
            .and_then(ExitStage::parse);
        return Some((FailureKind::RpmScriptExit, stage));
    }
    let kind = if diagnostic.starts_with("Out of memory: Killed process ")
        || diagnostic.starts_with("Memory cgroup out of memory: Killed process ")
        || diagnostic == "Cannot allocate memory"
    {
        FailureKind::OutOfMemory
    } else if diagnostic == "No space left on device"
        || diagnostic.ends_with(": No space left on device")
    {
        FailureKind::NoSpace
    } else if line.split_once(": ").is_some_and(|(tool, message)| {
        matches!(tool.rsplit('/').next(), Some("ld" | "ld.lld"))
            && message.contains("undefined reference to ")
    }) {
        FailureKind::LinkerError
    } else if line.split_once(": *** ").is_some_and(|(tool, _)| {
        tool == "make"
            || tool
                .strip_prefix("make[")
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(decimal)
    }) || line
        .strip_prefix("dpkg-buildpackage: error: ")
        .is_some_and(|rest| rest.contains("subprocess returned exit status"))
    {
        FailureKind::CommandFailed
    } else if line
        .split_once(": error: ")
        .or_else(|| line.split_once(": fatal error: "))
        .and_then(|(location, _)| location.rsplit_once(':'))
        .is_some_and(|(_, line_or_column)| decimal(line_or_column))
    {
        FailureKind::CompilerError
    } else if line.starts_with("error: ") || line.starts_with("fatal error: ") {
        FailureKind::Error
    } else {
        return None;
    };
    Some((kind, None))
}

fn decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|byte| byte.is_ascii_digit())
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
    fn projects_only_allowlisted_pieces_after_assembling_chunks() {
        let first = b"Authorization: Bearer top-";
        let second = b"secret\n[   18s] error: Bad exit status from /private/rpm-";
        let third = b"token (%install)\r\n/private/demo.c:2:3: error: alice@example.test\n";
        let rpm_offset = first.len() as u64 + b"secret\n".len() as u64;
        let compiler_offset = (first.len() + second.len() + b"token (%install)\r\n".len()) as u64;
        let mut window = Window::new(0);
        for (offset, data) in [
            (0, first.as_slice()),
            (first.len() as u64, second),
            ((first.len() + second.len()) as u64, third),
        ] {
            window.push(chunk(offset, data), 0).expect("valid chunk");
        }
        window.stop = Stop::Eof;
        let (page, next) = window.project(0, Some("failed"), None);
        assert_eq!(next, None);
        assert_eq!(
            page.markers,
            [
                FailureMarker {
                    kind: FailureKind::RpmScriptExit,
                    stage: Some(ExitStage::Install),
                    line_number: Some(2),
                    offset: rpm_offset,
                    end_offset: compiler_offset,
                },
                FailureMarker {
                    kind: FailureKind::CompilerError,
                    stage: None,
                    line_number: Some(3),
                    offset: compiler_offset,
                    end_offset: page.scanned_to,
                },
            ]
        );
        let json = serde_json::to_string(&page).expect("serialize safe projection");
        for value in [
            "top-",
            "secret",
            "/private",
            "rpm-token",
            "alice@example.test",
        ] {
            assert!(!json.contains(value), "{value} leaked in {json}");
        }
    }

    #[test]
    fn never_classifies_an_unframed_line_or_searches_redacted_text() {
        let data = b" error: a fragment\nerror: split-private-value\n";
        for (query, expected) in [(Some("private-value"), 0), (Some("error"), 1), (None, 1)] {
            let (page, _) = Window {
                offset: 7,
                bytes: data.to_vec(),
                end: None,
                stop: Stop::Tail,
            }
            .project(8, None, query);
            assert_eq!(page.markers.len(), expected, "{query:?}");
            if let Some(marker) = page.markers.first() {
                assert_eq!(marker.offset, 7 + b" error: a fragment\n".len() as u64);
                assert_eq!(marker.line_number, None);
            }
        }
    }

    #[test]
    fn only_retries_partial_lines_when_a_fresh_page_can_advance() {
        let data = b"header\nerror: half";
        for (stop, next) in [(Stop::Limit, Some(7)), (Stop::Tail, None)] {
            let (page, cursor) = Window {
                offset: 0,
                bytes: data.to_vec(),
                end: None,
                stop,
            }
            .project(0, None, None);
            assert!(page.markers.is_empty());
            assert_eq!(page.scanned_to, 7);
            assert_eq!(cursor, next);
        }
        let (page, cursor) = Window {
            offset: 0,
            bytes: vec![b'x'; PAGE_BYTES],
            end: None,
            stop: Stop::Limit,
        }
        .project(0, None, None);
        assert!(page.markers.is_empty());
        assert_eq!(
            cursor,
            Some(PAGE_BYTES as u64),
            "oversized line must not loop"
        );
    }

    #[test]
    fn gap_does_not_join_chunks_into_a_false_marker() {
        let mut window = Window::new(0);
        window
            .push(chunk(0, b"error: Bad exit"), 0)
            .expect("first chunk");
        window
            .push(chunk(19, b" status from /private (%build)\n"), 0)
            .expect("chunk after gap");
        let (page, cursor) = window.project(0, None, None);
        assert_eq!(page.state, FailureLogState::Gap);
        assert!(page.markers.is_empty());
        assert_eq!(cursor, Some(19));
    }
}
