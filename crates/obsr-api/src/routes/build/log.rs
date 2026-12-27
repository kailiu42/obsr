use std::{
    io,
    time::{Duration, UNIX_EPOCH},
};

use axum::{
    Extension,
    body::Body,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::{HeaderValue, StatusCode, header},
    response::Response,
};
use futures_util::{TryStreamExt, stream};
use obsr_backend::{BackendErrorKind, ByteRange, LogSelect};
use obsr_db::build::jobs::JobAttempt;
use obsr_model::{
    types::{Arch, MultibuildName, ProjectName, Prpa, RepoName},
    xml::directory::{Directory, DirectoryEntry, DirectoryItem},
};
use serde::Deserialize;

use super::query::{Query, unsupported};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, Subject},
    build::{
        BuildReadError, BuildReads, access,
        live::{self, Mode, Offsets},
        logs::{Archive, wait_for_archive},
        yocto,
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
    Extension(principal): Extension<Principal>,
    pure: Option<Extension<PureRead>>,
    path: Result<Path<LogPath>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path(path) = path.map_err(|_| invalid("path"))?;
    let target = Prpa::new(path.project, path.repository, path.arch);
    let package = path.package;
    let query = Query::parse(
        raw.as_deref(),
        &["start", "end", "view"],
        &[],
        &["nostream", "last", "lastsucceeded"],
    );
    let which = if query
        .as_ref()
        .is_ok_and(|query| query.flag("lastsucceeded"))
    {
        LogSelect::LastSucceeded
    } else {
        LogSelect::Last
    };
    let composition = yocto::log_selection(&state, &principal, &target, &package, which).await?;
    let source = if composition.is_none() {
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
        Some(source)
    } else {
        None
    };
    let query = query?;
    let entry = match query.one("view") {
        Some("entry") => true,
        Some(_) => return Err(unsupported("log view")),
        None => false,
    };
    let offsets = Offsets {
        start: offset(&query, "start")?.unwrap_or(0),
        end: offset(&query, "end")?,
    };
    if let Some(selection) = composition {
        if !entry
            && pure.is_none()
            && !query.flag("last")
            && !query.flag("nostream")
            && which == LogSelect::Last
            && let Some(job) = selection.pending
        {
            return follow_yocto(state, principal, target, package, offsets, job);
        }
        let archive = Archive::yocto(&state, &target, &package, which, selection.archived);
        let mut response = archived(&archive, &package, offsets, entry).await?;
        if pure.is_some()
            && let Some(job) = selection.archived
        {
            pin_attempt(&mut response, job)?;
        }
        return Ok(response);
    }

    // Source diagnostics apply only when start is omitted or literally zero.
    if let Some(source) = source
        && matches!(query.one("start"), None | Some("0"))
    {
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

    let archive = Archive::distribution(&state, &target, &package, which);
    archived(&archive, &package, offsets, entry).await
}

fn follow_yocto(
    state: AppState,
    principal: Principal,
    target: Prpa,
    package: MultibuildName,
    offsets: Offsets,
    job: JobAttempt,
) -> Result<Response, ApiError> {
    let permit = live::log_permit(&state)?;
    let stream = stream::once(async move {
        let _permit = permit;
        let body = if wait_for_archive(&state, &principal, &target, &package, job)
            .await
            .map_err(stream_error)?
        {
            let archive = Archive::yocto(&state, &target, &package, LogSelect::Last, Some(job));
            archived(&archive, &package, offsets, false)
                .await
                .map_err(stream_error)?
                .into_body()
        } else {
            Body::empty()
        };
        Ok::<_, axum::Error>(body.into_data_stream())
    });
    Ok(text(
        Body::from_stream(stream.try_flatten()),
        PLAIN_TEXT_CONTENT_TYPE,
        None,
    ))
}

fn stream_error(error: ApiError) -> axum::Error {
    axum::Error::new(io::Error::other(format!(
        "Yocto build log: {} ({})",
        error.code(),
        error.status(),
    )))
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
    pin_attempt(&mut response, probe.job)?;
    Ok(Some(response))
}

fn pin_attempt(response: &mut Response, job: JobAttempt) -> Result<(), ApiError> {
    response.headers_mut().insert(
        PIN_HEADER,
        HeaderValue::from_str(&format!("{}:{}", job.id, job.attempt))
            .map_err(ApiError::internal)?,
    );
    Ok(())
}

fn offset(query: &Query, name: &str) -> Result<Option<i64>, ApiError> {
    query
        .one(name)
        .map(|value| value.parse().map_err(|_| invalid(name)))
        .transpose()
}

async fn archived(
    archive: &Archive<'_>,
    package: &MultibuildName,
    offsets: Offsets,
    entry: bool,
) -> Result<Response, ApiError> {
    if entry {
        let info = archive
            .entry()
            .await
            .map_err(|error| archive_error(package, error, true))?;
        let mtime = info
            .last_modified
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |elapsed| elapsed.as_secs());
        return log_entry(info.len, Some(mtime));
    }
    let range = if offsets.start == 0 && offsets.end.is_none() {
        None
    } else {
        let size = archive
            .entry()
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
    let log = archive
        .open(range)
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
