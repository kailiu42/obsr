//! Build log snapshots, resumable live output, and raw log downloads.

use std::{collections::VecDeque, convert::Infallible, time::Duration};

use axum::{
    Extension, Json,
    body::{Body, Bytes, to_bytes},
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Response, sse::Event},
};
use futures_util::{StreamExt, stream};
use obsr_backend::{BackendErrorKind, ByteRange, LogSelect, LogService, ResultQuery};
use obsr_db::build::{history::history_attempt, jobs::JobAttempt};
use obsr_model::types::{Arch, Attempt, JobId, MultibuildName, ProjectName, Prpa, RepoName};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep_until, timeout};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    build::{
        self, LiveChunk,
        logs::{Archive as LogArchive, wait_for_archive},
        yocto,
    },
    error::ApiError,
    source::{invalid, yocto_plan},
    ui::{
        UiError,
        problem::Problem,
        sse::{
            Client,
            delta::{PackageCode, Snapshot},
            hub::Subscription,
            utf8,
        },
    },
};

const PAGE_BYTES: usize = 64 * 1024;
// Leave room for the event name, retry, ID, JSON envelope and decimal offsets.
const EVENT_TEXT_BYTES: usize = PAGE_BYTES - 256;
const MAX_TAIL_BYTES: u64 = 1024 * 1024;
const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(log))
        .routes(routes!(attempt_log))
        .routes(routes!(events))
        .routes(routes!(download))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Path)]
struct LogPath {
    #[param(value_type = String)]
    project: ProjectName,
    #[param(value_type = String)]
    package: MultibuildName,
    #[param(value_type = String)]
    repository: RepoName,
    #[param(value_type = String)]
    arch: Arch,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Path)]
struct AttemptLogPath {
    #[param(value_type = String)]
    project: ProjectName,
    #[param(value_type = String)]
    package: MultibuildName,
    #[param(value_type = String)]
    repository: RepoName,
    #[param(value_type = String)]
    arch: Arch,
    #[param(minimum = 1)]
    job_id: i64,
    #[param(maximum = 2147483647)]
    attempt: u32,
}

struct Target {
    prpa: Prpa,
    package: MultibuildName,
}

impl Target {
    fn new(path: LogPath) -> Self {
        Self {
            prpa: Prpa::new(path.project, path.repository, path.arch),
            package: path.package,
        }
    }

    async fn yocto_log(
        &self,
        state: &AppState,
        principal: &Principal,
        which: LogSelect,
    ) -> Result<Option<yocto::LogSelection>, ApiError> {
        yocto::log_selection(state, principal, &self.prpa, &self.package, which).await
    }

    async fn check(&self, state: &AppState, principal: &Principal) -> Result<(), ApiError> {
        let subject = state.authz.subject(principal).await?;
        let source = build::access::source_package(&self.package)?;
        build::access::log(state, &subject, &self.prpa, &source).await?;
        Ok(())
    }

    fn status(&self, snapshot: &Snapshot) -> Option<LogStatus> {
        let cell = snapshot.cell(
            self.prpa.repository().as_str(),
            self.prpa.arch().as_str(),
            self.package.as_str(),
        )?;
        Some(LogStatus {
            code: Some(cell.code),
            details: cell.details,
            worker: cell.worker,
            started_at: cell.started_at,
        })
    }

    async fn live(
        &self,
        state: &AppState,
        offset: u64,
        limit: usize,
    ) -> Result<Option<LiveChunk>, ApiError> {
        let _permit = state.sse.log_permit().await;
        Ok(build::reads(state)?
            .live_log(&self.prpa, &self.package, offset, limit)
            .await?)
    }
}

#[derive(Default, Eq, PartialEq, Serialize, ToSchema)]
pub(crate) struct LogStatus {
    #[schema(required)]
    code: Option<PackageCode>,
    #[schema(required)]
    details: Option<String>,
    #[schema(required)]
    worker: Option<String>,
    /// Unix time in seconds, when the worker reported a start.
    #[schema(required)]
    started_at: Option<u64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum LogState {
    Live,
    Archived,
    None,
}

#[derive(Serialize, ToSchema)]
struct BuildLog {
    state: LogState,
    /// The active live attempt or the explicitly requested historical attempt.
    #[schema(required)]
    attempt: Option<u32>,
    start_offset: u64,
    /// Exclusive byte cursor to use for the next poll, before lossy decoding.
    end_offset: u64,
    text: String,
    truncated_before: bool,
    job: LogStatus,
}

impl BuildLog {
    fn page(
        state: LogState,
        attempt: Option<u32>,
        start: u64,
        bytes: &[u8],
        job: LogStatus,
    ) -> Self {
        Self {
            state,
            attempt,
            start_offset: start,
            end_offset: start + bytes.len() as u64,
            text: String::from_utf8_lossy(bytes).into_owned(),
            truncated_before: start != 0,
            job,
        }
    }
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct LogQuery {
    /// First byte to return. Defaults to zero. Mutually exclusive with tail_bytes.
    offset: Option<u64>,
    /// Read this many bytes from the end instead of the next 64 KiB page.
    #[param(maximum = 1048576)]
    tail_bytes: Option<u64>,
}

impl LogQuery {
    fn limit(&self) -> Result<usize, ApiError> {
        if self.offset.is_some() && self.tail_bytes.is_some() {
            return Err(invalid("offset and tail_bytes are mutually exclusive"));
        }
        if self.tail_bytes.is_some_and(|tail| tail > MAX_TAIL_BYTES) {
            return Err(invalid("tail_bytes must not exceed 1048576"));
        }
        Ok(self.tail_bytes.map_or(PAGE_BYTES, |tail| tail as usize))
    }

    fn start(&self, end: u64) -> u64 {
        match self.tail_bytes {
            Some(tail) => end.saturating_sub(tail),
            None => self.offset.filter(|offset| *offset <= end).unwrap_or(0),
        }
    }
}

/// Read live output while an attempt is active, otherwise read the last archive.
#[utoipa::path(
    get, operation_id = "getBuildLog",
    path = "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/log",
    params(LogPath, LogQuery),
    responses((status = 200, body = BuildLog)),
    security((), ("sessionCookie" = []))
)]
async fn log(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(path): Path<LogPath>,
    Query(query): Query<LogQuery>,
) -> Result<Json<BuildLog>, UiError> {
    let target = Target::new(path);
    let composition = target
        .yocto_log(&state, &principal, LogSelect::Last)
        .await?;
    if composition.is_none() {
        target.check(&state, &principal).await?;
    }
    let limit = query.limit()?;
    if let Some(selection) = composition {
        if let Some(job) = selection.pending {
            return Ok(Json(BuildLog::page(
                LogState::Live,
                Some(job.attempt.get()),
                0,
                &[],
                LogStatus::default(),
            )));
        }
        let log = LogArchive::yocto(
            &state,
            &target.prpa,
            &target.package,
            LogSelect::Last,
            selection.archived,
        );
        return Ok(Json(
            archive(&log, query, limit, LogStatus::default()).await?,
        ));
    }
    let mut scope = ResultQuery::new(target.prpa.project().clone());
    scope.repository = Some(target.prpa.repository().clone());
    scope.arch = Some(target.prpa.arch().clone());
    scope.packages.push(target.package.clone());
    let results = build::reads(&state)?.status(&scope).await?;
    let job = target.status(&Snapshot::new(results)).unwrap_or_default();
    let mut live = if query.tail_bytes.is_some() {
        // Probe without downloading the head. A new attempt may replace this
        // one between the probe and the actual read, invalidating the offset.
        match target.live(&state, 0, 0).await? {
            Some(probe) if limit != 0 => {
                let start = query.start(probe.end.unwrap_or(0));
                let page = target.live(&state, start, limit).await?;
                if start != 0 && page.as_ref().is_some_and(|log| log.job != probe.job) {
                    target.live(&state, 0, limit).await?
                } else {
                    page
                }
            }
            Some(mut probe) => {
                probe.offset = probe.end.unwrap_or(0);
                Some(probe)
            }
            None => None,
        }
    } else {
        target
            .live(&state, query.offset.unwrap_or(0), limit)
            .await?
    };
    if live
        .as_ref()
        .is_some_and(|log| log.end.is_some_and(|end| end < log.offset))
    {
        live = target.live(&state, 0, limit).await?;
    }
    if let Some(log) = live {
        // A short contiguous read with more bytes beyond it ends at a gap.
        // An incomplete scalar there cannot be completed; do not stall polling.
        let before_gap = log.data.len() < limit
            && log
                .end
                .is_some_and(|end| end > log.offset + log.data.len() as u64);
        let bytes = if before_gap {
            &log.data[..]
        } else {
            utf8::complete(&log.data)
        };
        return Ok(Json(BuildLog::page(
            LogState::Live,
            Some(log.job.attempt.get()),
            log.offset,
            bytes,
            job,
        )));
    }
    let log = LogArchive::distribution(&state, &target.prpa, &target.package, LogSelect::Last);
    Ok(Json(archive(&log, query, limit, job).await?))
}

/// Authorize distribution log policy or the exact historical Yocto unit.
/// Returns true if Yocto history itself proved ownership of the attempt.
async fn authorize_attempt_log(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    package: &MultibuildName,
    job: JobAttempt,
) -> Result<bool, ApiError> {
    if yocto_plan::authorize_unit_attempt_log(state, principal, prpa, package, job).await? {
        return Ok(true);
    }
    let subject = state.authz.subject(principal).await?;
    let source = build::access::source_package(package)?;
    let scope = state
        .authz
        .package(&subject, prpa.project(), &source)
        .await?;
    scope.source_access()?;
    scope.download_binaries(Some(prpa.repository()), Some(prpa.arch()))?;
    Ok(false)
}

/// Read one archived attempt. Never substitutes staged, live or latest output.
#[utoipa::path(
    get, operation_id = "getBuildAttemptLog",
    path = "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/jobs/{job_id}/attempts/{attempt}/log",
    params(AttemptLogPath, LogQuery),
    responses(
        (status = 200, body = BuildLog),
        (status = 400, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 401, description = "Session required when anonymous reads are disabled", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Attempt or exact archive unavailable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 416, body = Problem<'_>, content_type = "application/problem+json", headers(("Content-Range" = String))),
        (status = 503, body = Problem<'_>, content_type = "application/problem+json")
    ),
    security((), ("sessionCookie" = []))
)]
async fn attempt_log(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(path): Path<AttemptLogPath>,
    Query(query): Query<LogQuery>,
) -> Result<Json<BuildLog>, UiError> {
    let prpa = Prpa::new(path.project, path.repository, path.arch);
    let package = path.package;
    let job = JobAttempt {
        id: JobId::new(path.job_id),
        attempt: Attempt::new(path.attempt),
    };
    if path.job_id <= 0 || path.attempt > i32::MAX as u32 {
        return Err(invalid("job_id or attempt").into());
    }
    if !authorize_attempt_log(&state, &principal, &prpa, &package, job).await? {
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        if obsr_db::build::resolve_target(&mut conn, &prpa)
            .await
            .map_err(ApiError::internal)?
            .is_none()
            || !history_attempt(&mut conn, &[(&prpa, &package)], &prpa, &package, job)
                .await
                .map_err(ApiError::internal)?
        {
            return Err(ApiError::missing().into());
        }
    }
    let limit = query.limit()?;
    let backend = build::access::yocto_backend(&state)?;
    let _permit = state.sse.log_permit().await;
    let entry = backend.attempt_log_entry(&prpa, &package, job).await?;
    let start = query.start(entry.len);
    let len = (entry.len - start).min(limit as u64);
    let bytes = if len == 0 {
        Bytes::new()
    } else {
        let log = backend
            .attempt_log(&prpa, &package, job, start, start + len - 1)
            .await?;
        to_bytes(Body::from_stream(log.body), len as usize)
            .await
            .map_err(ApiError::internal)?
    };
    Ok(Json(archived_page(
        Some(path.attempt),
        start,
        entry.len,
        &bytes,
        LogStatus::default(),
    )))
}

async fn archive(
    archive: &LogArchive<'_>,
    query: LogQuery,
    limit: usize,
    job: LogStatus,
) -> Result<BuildLog, ApiError> {
    let entry = match archive.entry().await {
        Ok(entry) => entry,
        Err(error) if matches!(error.kind(), BackendErrorKind::NotFound) => {
            return Ok(BuildLog::page(LogState::None, None, 0, &[], job));
        }
        Err(error) => return Err(error.into()),
    };
    let start = query.start(entry.len);
    let len = (entry.len - start).min(limit as u64);
    if len == 0 {
        return Ok(BuildLog::page(LogState::Archived, None, start, &[], job));
    }
    let range = ByteRange::Inclusive {
        start,
        end: start + len - 1,
    };
    let log = archive.open(Some(range)).await?;
    let source_len = log
        .content_range
        .map_or(log.len, |range| range.complete_length);
    let bytes = to_bytes(Body::from_stream(log.body), len as usize)
        .await
        .map_err(ApiError::internal)?;
    Ok(archived_page(None, start, source_len, &bytes, job))
}

fn archived_page(
    attempt: Option<u32>,
    start: u64,
    source_len: u64,
    bytes: &[u8],
    job: LogStatus,
) -> BuildLog {
    // A partial trailing sequence at EOF cannot be completed by a later page.
    let text = if start + (bytes.len() as u64) < source_len {
        utf8::complete(bytes)
    } else {
        bytes
    };
    BuildLog::page(LogState::Archived, attempt, start, text, job)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum DownloadSelection {
    Last,
    LastSucceeded,
    Current,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct DownloadQuery {
    /// Defaults to `last`. `current` captures an active build from byte zero,
    /// or selects `last` if there is no active build.
    #[param(inline)]
    which: Option<DownloadSelection>,
}

/// Download original log bytes, without UTF-8 replacement.
#[utoipa::path(
    get, operation_id = "downloadBuildLog",
    path = "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/log/download",
    params(LogPath, DownloadQuery),
    responses(
        (status = 200, body = String, content_type = "text/plain; charset=utf-8"),
        (status = 404, description = "Log or build target not found", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 413, description = "Live snapshot exceeds 64 MiB", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 503, description = "Build service unavailable or complete live snapshot could not be captured", body = Problem<'_>, content_type = "application/problem+json")
    ),
    security((), ("sessionCookie" = []))
)]
async fn download(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(path): Path<LogPath>,
    Query(query): Query<DownloadQuery>,
) -> Result<Response, UiError> {
    let target = Target::new(path);
    let download = query.which.unwrap_or(DownloadSelection::Last);
    let which = match download {
        DownloadSelection::Last | DownloadSelection::Current => LogSelect::Last,
        DownloadSelection::LastSucceeded => LogSelect::LastSucceeded,
    };
    let archive = if let Some(selection) = target.yocto_log(&state, &principal, which).await? {
        if matches!(download, DownloadSelection::Current) && selection.pending.is_some() {
            // No unit bytes are available until the batch log has been imported.
            return Ok(raw_download(Body::empty(), 0));
        }
        LogArchive::yocto(
            &state,
            &target.prpa,
            &target.package,
            which,
            selection.archived,
        )
    } else {
        target.check(&state, &principal).await?;
        if matches!(download, DownloadSelection::Current) {
            let snapshot = tokio::select! {
                biased;
                () = state.build_shutdown.cancelled() => return Err(build::live::unavailable().into()),
                snapshot = timeout(SNAPSHOT_TIMEOUT, live_download(&state, &target)) => {
                    snapshot.map_err(|_| build::live::unavailable())??
                }
            };
            if let Some((body, len)) = snapshot {
                return Ok(raw_download(body, len));
            }
        }
        LogArchive::distribution(&state, &target.prpa, &target.package, which)
    };
    let log = archive.open(None).await?;
    Ok(raw_download(Body::from_stream(log.body), log.len))
}

async fn live_download(state: &AppState, target: &Target) -> Result<Option<(Body, u64)>, ApiError> {
    let Some(probe) = target.live(state, 0, 0).await? else {
        return Ok(None);
    };
    let end = probe.end.ok_or_else(build::live::unavailable)?;
    if end == 0 {
        return Ok(Some((Body::empty(), 0)));
    }
    if end > MAX_SNAPSHOT_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "log_snapshot_too_large",
            "Live log snapshot exceeds 64 MiB",
        ));
    }
    let page_count = end.div_ceil(PAGE_BYTES as u64) as u32;
    let permit = state
        .log_snapshot_pages
        .clone()
        .try_acquire_many_owned(page_count)
        .map_err(|_| build::live::unavailable())?;

    // Validate every page before setting the response status. The original end
    // stays fixed even if the same attempt appends more bytes during collection.
    let mut pages = Vec::with_capacity(page_count as usize);
    let mut offset = 0;
    while offset < end {
        let len = (end - offset).min(PAGE_BYTES as u64) as usize;
        let page = target
            .live(state, offset, len)
            .await?
            .filter(|page| {
                page.job == probe.job
                    && page.offset == offset
                    && page.data.len() == len
                    && page.end.is_some_and(|current_end| current_end >= end)
            })
            .ok_or_else(build::live::unavailable)?;
        // The backend may retain unused capacity from assembling this page.
        let bytes = if page.data.capacity() > PAGE_BYTES {
            Bytes::from(page.data.into_boxed_slice())
        } else {
            Bytes::from(page.data)
        };
        pages.push(bytes);
        offset += len as u64;
    }
    let body = Body::from_stream(stream::iter(pages.into_iter().map(move |page| {
        // Keep the reservation until the response body is dropped.
        let _permit = &permit;
        Ok::<_, Infallible>(page)
    })));
    Ok(Some((body, end)))
}

fn raw_download(body: Body, len: u64) -> Response {
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    response
}

#[derive(Serialize, ToSchema)]
pub(crate) struct LogChunk<'a> {
    attempt: u32,
    /// First source byte. A forward jump means earlier output was trimmed.
    offset: u64,
    text: &'a str,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct LogRestart {
    attempt: u32,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct LogEnd {
    #[schema(required)]
    attempt: Option<u32>,
    /// Fetch the remainder from the archive starting at this byte.
    offset: u64,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct EventsQuery {
    /// First byte to follow when there is no Last-Event-ID.
    offset: Option<u64>,
}

/// The attempt counter is local to a job. Keep both in the opaque SSE ID so
/// two consecutive builds at attempt 1 cannot share a cursor.
#[derive(Debug, Eq, PartialEq)]
struct Cursor {
    job: Option<JobAttempt>,
    offset: u64,
}

impl Cursor {
    fn resume(headers: &HeaderMap, query: EventsQuery) -> Result<Self, ApiError> {
        let Some(value) = headers.get("last-event-id") else {
            return Ok(Self {
                job: None,
                offset: query.offset.unwrap_or(0),
            });
        };
        let bad_id = || invalid("Last-Event-ID");
        let id = value.to_str().map_err(|_| bad_id())?;
        let (job, rest) = id.split_once(':').ok_or_else(bad_id)?;
        let (attempt, offset) = rest.split_once(':').ok_or_else(bad_id)?;
        Ok(Self {
            job: Some(JobAttempt {
                id: job.parse::<i64>().map_err(|_| bad_id())?.into(),
                attempt: attempt.parse::<u32>().map_err(|_| bad_id())?.into(),
            }),
            offset: offset.parse().map_err(|_| bad_id())?,
        })
    }

    fn event(&self, name: &str, data: impl Serialize) -> Result<Event, ApiError> {
        let mut event = Event::default().event(name);
        if let Some(job) = self.job {
            event = event.id(format!("{}:{}:{}", job.id, job.attempt, self.offset));
        }
        event.json_data(data).map_err(ApiError::internal)
    }

    fn archive_end(self, job: Option<JobAttempt>) -> Result<Event, ApiError> {
        // Only a cursor for this exact archive can safely resume it.
        let cursor = Self {
            job,
            offset: if job.is_some() && job == self.job {
                self.offset
            } else {
                0
            },
        };
        cursor.event(
            "end",
            LogEnd {
                attempt: job.map(|job| job.attempt.get()),
                offset: cursor.offset,
            },
        )
    }
}

/// Follow a build. Events are status (LogStatus), chunk (LogChunk), restart
/// (LogRestart, discard prior output), and end (LogEnd, switch to the archive).
#[utoipa::path(
    get, operation_id = "streamBuildLog",
    path = "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/log/events",
    params(LogPath, EventsQuery, ("Last-Event-ID" = Option<String>, Header, description = "Resume from the last received event; overrides offset")),
    responses((status = 200, body = String, content_type = "text/event-stream")),
    security((), ("sessionCookie" = []))
)]
async fn events(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(client): Extension<Client>,
    Path(path): Path<LogPath>,
    Query(query): Query<EventsQuery>,
    headers: HeaderMap,
) -> Result<Response, UiError> {
    let target = Target::new(path);
    let cursor = Cursor::resume(&headers, query)?;
    if let Some(selection) = target
        .yocto_log(&state, &principal, LogSelect::Last)
        .await?
    {
        let permit = state.sse.acquire(client)?;
        let event = stream::once(async move {
            let job = match selection.pending {
                Some(job) => {
                    wait_for_archive(&state, &principal, &target.prpa, &target.package, job)
                        .await
                        .ok()?
                        .then_some(job)
                }
                None => selection.archived,
            };
            cursor.archive_end(job).ok()
        });
        return Ok(permit.response(event.filter_map(std::future::ready)));
    }
    target.check(&state, &principal).await?;
    let permit = state.sse.acquire(client)?;
    let results = state
        .hub
        .subscribe(&state, target.prpa.project().as_str())
        .await?;
    let feed = Feed {
        delay: state.sse.options().log_poll_interval,
        due: Instant::now(),
        state,
        principal,
        target,
        results,
        cursor,
        status: None,
        pending: VecDeque::new(),
        suffix: Vec::new(),
        ended: false,
    };
    Ok(permit.response(stream::unfold(feed, |mut feed| async move {
        let event = feed.next().await.ok()??;
        Some((event, feed))
    })))
}

struct Feed {
    state: AppState,
    principal: Principal,
    target: Target,
    results: Subscription,
    cursor: Cursor,
    status: Option<LogStatus>,
    pending: VecDeque<Event>,
    // A partial UTF-8 scalar is read but not yet acknowledged by an event ID.
    suffix: Vec<u8>,
    due: Instant,
    delay: Duration,
    ended: bool,
}

impl Feed {
    async fn next(&mut self) -> Result<Option<Event>, ApiError> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                self.target.check(&self.state, &self.principal).await?;
                return Ok(Some(event));
            }
            if self.ended {
                return Ok(None);
            }
            if self.due > Instant::now() {
                tokio::select! {
                    snapshot = self.results.changed() => {
                        let Some(snapshot) = snapshot else { return Ok(None) };
                        self.update_status(&snapshot)?;
                        continue;
                    }
                    () = sleep_until(self.due) => {}
                }
            }
            let offset = self.cursor.offset + self.suffix.len() as u64;
            match self
                .target
                .live(&self.state, offset, EVENT_TEXT_BYTES)
                .await?
            {
                None => {
                    self.ended = true;
                    self.pending.push_back(self.cursor.event(
                        "end",
                        LogEnd {
                            attempt: self.cursor.job.map(|job| job.attempt.get()),
                            offset: self.cursor.offset,
                        },
                    )?);
                }
                Some(log) => self.consume(log, offset)?,
            }
        }
    }

    fn update_status(&mut self, snapshot: &Snapshot) -> Result<(), ApiError> {
        let status = self.target.status(snapshot);
        if status != self.status {
            self.pending.push_back(
                self.cursor
                    .event("status", status.as_ref().unwrap_or(&LogStatus::default()))?,
            );
            self.status = status;
        }
        Ok(())
    }

    fn consume(&mut self, mut log: LiveChunk, requested: u64) -> Result<(), ApiError> {
        let attempt = log.job.attempt.get();
        let previous = self.cursor.job.replace(log.job);
        let base = self.state.sse.options().log_poll_interval;
        if previous.is_some_and(|job| job != log.job) || log.end.is_some_and(|end| end < requested)
        {
            self.cursor.offset = 0;
            self.suffix.clear();
            self.delay = base;
            self.pending
                .push_back(self.cursor.event("restart", LogRestart { attempt })?);
            // This read was positioned in a different attempt.
            return Ok(());
        }
        if self.status.is_none() {
            self.update_status(&self.results.current())?;
        }
        self.delay = if log.data.is_empty() {
            (self.delay * 2).min(Duration::from_secs(2))
        } else {
            base
        };
        self.due = Instant::now() + self.delay;
        if log.data.is_empty() {
            return Ok(());
        }
        if log.offset != requested {
            // Never join bytes across a gap in the retained Valkey stream.
            self.suffix.clear();
            self.cursor.offset = log.offset;
        }
        if !self.suffix.is_empty() {
            log.data.splice(..0, self.suffix.drain(..));
        }
        let bytes = utf8::event_prefix(&log.data, EVENT_TEXT_BYTES);
        let remainder = &log.data[bytes.len()..];
        if remainder.len() <= 3 && utf8::complete(remainder).is_empty() {
            self.suffix.extend_from_slice(remainder);
        }
        if !bytes.is_empty() {
            let offset = self.cursor.offset;
            self.cursor.offset += bytes.len() as u64;
            self.pending.push_back(self.cursor.event(
                "chunk",
                LogChunk {
                    attempt,
                    offset,
                    text: &String::from_utf8_lossy(bytes),
                },
            )?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;

    #[test]
    fn resume_distinguishes_jobs_even_when_attempt_numbers_repeat() {
        let mut headers = HeaderMap::new();
        let mut resume = |id| {
            headers.insert("last-event-id", HeaderValue::from_static(id));
            Cursor::resume(&headers, EventsQuery { offset: Some(0) }).expect("valid cursor")
        };
        let first = resume("12:1:123");
        assert_eq!(first.offset, 123);
        assert_ne!(first, resume("13:1:123"));
    }

    #[test]
    fn invalid_resume_never_silently_replays_from_the_query_offset() {
        let mut headers = HeaderMap::new();
        for id in [
            "bad",
            "1:2:",
            "1:2:3:4",
            "1:4294967296:0",
            "1:1:18446744073709551616",
        ] {
            headers.insert("last-event-id", HeaderValue::from_static(id));
            let error = Cursor::resume(&headers, EventsQuery { offset: Some(42) })
                .expect_err("invalid cursor");
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        }
    }
}
