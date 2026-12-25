use std::time::{Duration, UNIX_EPOCH};

use axum::{
    Extension,
    body::Body,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::{HeaderValue, StatusCode, header},
    response::Response,
};
use obsr_backend::{BackendErrorKind, ByteRange, LogSelect};
use obsr_model::{
    types::{Arch, MultibuildName, ProjectName, Prpa, RepoName},
    xml::directory::{Directory, DirectoryEntry, DirectoryItem},
};
use serde::Deserialize;

use super::query::{Query, unsupported};
use crate::{
    app::AppState,
    authz::{Denial, Subject},
    build::{
        BuildReadError, BuildReads, access,
        live::{self, Mode, Offsets},
    },
    error::ApiError,
    mcp::{PIN_HEADER, PureRead},
    source::{invalid, services::Access},
    xml::{BACKEND_XML_CONTENT_TYPE, backend_response},
};

const PLAIN_TEXT_CONTENT_TYPE: &str = "text/plain";
const MCP_LIVE_BYTES: u64 = 64 * 1024;
const MCP_LIVE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
pub(crate) struct LogPath {
    project: ProjectName,
    repository: RepoName,
    arch: Arch,
    package: MultibuildName,
}

pub(crate) async fn get(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    pure: Option<Extension<PureRead>>,
    path: Result<Path<LogPath>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path(path) = path.map_err(|_| invalid("path"))?;
    let target = Prpa::new(path.project, path.repository, path.arch);
    let package = path.package;
    let source = access::source_package(&package)?;
    access::log(&state, &subject, &target, &source)
        .await
        .map_err(|denial| match denial {
            Denial::BinaryDownload => ApiError::new(
                StatusCode::FORBIDDEN,
                "download_binary_no_permission",
                format!(
                    "No permission to download binaries from package {package}, project {}",
                    target.project()
                ),
            ),
            other => other.into(),
        })?;

    let query = Query::parse(
        raw.as_deref(),
        &["start", "end", "view"],
        &[],
        &["nostream", "last", "lastsucceeded"],
    )?;
    let entry = match query.one("view") {
        Some("entry") => true,
        Some(_) => return Err(unsupported("log view")),
        None => false,
    };
    let offsets = Offsets {
        start: offset(&query, "start")?.unwrap_or(0),
        end: offset(&query, "end")?,
    };
    // Source diagnostics apply only when start is omitted or literally zero.
    if matches!(query.one("start"), None | Some("0")) {
        let message = if pure.is_some() {
            state
                .sources
                .build_source_error_pure(target.project(), &source, &Access::new(&state, &subject))
                .await?
        } else {
            state
                .sources
                .build_source_error(target.project(), &source)
                .await?
        };
        if let Some(message) = message {
            let len = message.len() as u64;
            return if entry {
                log_entry(len, None)
            } else {
                // Upstream stdreply defaults to text/xml even for raw diagnostics.
                Ok(text(
                    Body::from(message),
                    BACKEND_XML_CONTENT_TYPE,
                    Some(len),
                ))
            };
        }
    }

    let reads = state.builds.as_ref().ok_or_else(live::unavailable)?;
    let which = if query.flag("lastsucceeded") {
        LogSelect::LastSucceeded
    } else {
        LogSelect::Last
    };
    if !query.flag("last") && which == LogSelect::Last && pure.is_some() {
        let snapshot = live_snapshot(reads.as_ref(), &target, &package, offsets, entry);
        let response = tokio::select! {
            biased;
            () = state.build_shutdown.cancelled() => return Err(live::unavailable()),
            result = tokio::time::timeout(MCP_LIVE_TIMEOUT, snapshot) => {
                result.map_err(|_| live::unavailable())??
            }
        };
        if let Some(response) = response {
            return Ok(response);
        }
    } else if !query.flag("last") && which == LogSelect::Last {
        let (start, max_bytes) = if entry { (0, 0) } else { offsets.probe() };
        let first = tokio::select! {
            biased;
            () = state.build_shutdown.cancelled() => {
                return Ok(text(Body::empty(), PLAIN_TEXT_CONTENT_TYPE, Some(0)));
            }
            first = reads.live_log(&target, &package, start, max_bytes) => first?,
        };
        if let Some(first) = first {
            if entry {
                // The live facade reports only bytes; zero denotes an unknown timestamp.
                return log_entry(first.end.ok_or_else(live::unavailable)?, Some(0));
            }
            let mode = if query.flag("nostream") {
                Mode::Snapshot
            } else {
                Mode::Follow
            };
            let body = live::body(&state, reads.clone(), target, package, offsets, first, mode)?;
            return Ok(text(body, PLAIN_TEXT_CONTENT_TYPE, None));
        }
    }

    if entry {
        let info = reads
            .archived_log_entry(&target, &package, which)
            .await
            .map_err(|error| archive_error(&package, error, entry))?;
        let mtime = info
            .last_modified
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |elapsed| elapsed.as_secs());
        return log_entry(info.len, Some(mtime));
    }
    archived(reads.as_ref(), &target, &package, which, offsets).await
}

/// Capture only bytes already present in one active attempt. The MCP download
/// envelope fingerprints this finite representation, not a follow stream.
async fn live_snapshot(
    reads: &dyn BuildReads,
    target: &Prpa,
    package: &MultibuildName,
    offsets: Offsets,
    entry: bool,
) -> Result<Option<Response>, ApiError> {
    let Some(probe) = reads.live_log(target, package, 0, 0).await? else {
        return Ok(None);
    };
    let tail = probe.end.ok_or_else(live::unavailable)?;
    if entry {
        // The live facade reports only bytes; zero denotes an unknown timestamp.
        return log_entry(tail, Some(0)).map(Some);
    }
    let start = if offsets.start < 0 {
        if offsets.end.is_some() {
            return Err(invalid("end"));
        }
        tail.checked_sub(offsets.start.unsigned_abs())
            .ok_or_else(|| invalid("start"))?
    } else {
        u64::try_from(offsets.start)
            .ok()
            .filter(|&start| start <= tail)
            .ok_or_else(|| invalid("start"))?
    };
    let end = match offsets.end {
        Some(end) => u64::try_from(end)
            .ok()
            .filter(|&end| end >= start)
            .ok_or_else(|| invalid("end"))?
            .min(tail),
        None => tail,
    };
    let len = end - start;
    if len > MCP_LIVE_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "log_snapshot_too_large",
            "Choose a live log interval of at most 65536 bytes",
        ));
    }
    let body = if len == 0 {
        Body::empty()
    } else {
        let chunk = reads
            .live_log(target, package, start, len as usize)
            .await?
            .filter(|chunk| {
                chunk.job == probe.job && chunk.offset == start && chunk.data.len() as u64 == len
            })
            .ok_or_else(live::unavailable)?;
        Body::from(chunk.data)
    };
    let mut response = text(body, PLAIN_TEXT_CONTENT_TYPE, Some(len));
    response.headers_mut().insert(
        PIN_HEADER,
        HeaderValue::from_str(&format!(
            "{}:{}",
            probe.job.id.get(),
            probe.job.attempt.get()
        ))
        .map_err(ApiError::internal)?,
    );
    Ok(Some(response))
}

fn offset(query: &Query, name: &str) -> Result<Option<i64>, ApiError> {
    query
        .one(name)
        .map(|value| value.parse().map_err(|_| invalid(name)))
        .transpose()
}

async fn archived(
    reads: &dyn BuildReads,
    target: &Prpa,
    package: &MultibuildName,
    which: LogSelect,
    offsets: Offsets,
) -> Result<Response, ApiError> {
    let range = if offsets.start == 0 && offsets.end.is_none() {
        None
    } else {
        let size = reads
            .archived_log_entry(target, package, which)
            .await
            .map_err(|error| archive_error(package, error, false))?
            .len;
        let start = if offsets.start < 0 {
            size.saturating_sub(offsets.start.unsigned_abs())
        } else {
            offsets.start.unsigned_abs()
        };
        if start > size {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_parameter",
                format!("start out of range: {start}"),
            ));
        }
        let end = offsets
            .end
            .map_or(size, |end| u64::try_from(end).unwrap_or_default().min(size));
        if end <= start {
            return Ok(text(Body::empty(), PLAIN_TEXT_CONTENT_TYPE, Some(0)));
        }
        Some(ByteRange::Inclusive {
            start,
            end: end - 1,
        })
    };
    let log = reads
        .archived_log(target, package, which, range)
        .await
        .map_err(|error| archive_error(package, error, false))?;
    Ok(text(
        Body::from_stream(log.body),
        PLAIN_TEXT_CONTENT_TYPE,
        Some(log.len),
    ))
}

fn archive_error(package: &MultibuildName, error: BuildReadError, entry: bool) -> ApiError {
    if error.kind() == BackendErrorKind::NotFound {
        // Only the log stream goes through the upstream watcher handoff.
        let prefix = if entry { "" } else { "remote error: " };
        ApiError::backend(
            StatusCode::NOT_FOUND,
            format!("{prefix}package '{package}' has no logfile"),
        )
    } else {
        error.into()
    }
}

fn log_entry(len: u64, mtime: Option<u64>) -> Result<Response, ApiError> {
    backend_response(&Directory {
        items: vec![DirectoryItem::Entry(DirectoryEntry {
            name: Some("_log".into()),
            size: Some(len),
            mtime,
            ..DirectoryEntry::default()
        })],
        ..Directory::default()
    })
}

fn text(body: Body, content_type: &'static str, len: Option<u64>) -> Response {
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    if let Some(len) = len {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    }
    response
}
