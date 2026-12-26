//! Internal GET adapters for reads that cannot use the public route directly.

use std::{collections::BTreeMap, str::FromStr, time::Duration};

use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_backend::ResultQuery;
use obsr_db::{
    build::{
        jobs::{
            BuildJobRepository, JobAttempt, PgBuildJobs, SavedBuildInfo, SavedBuildInfoSelector,
        },
        resolve_target,
    },
    source::services::RunState,
    transitions::StateMachine,
};
use obsr_model::{
    types::{Arch, Attempt, FileName, JobId, MultibuildName, ProjectName, Prpa, Rev, SrcMd5},
    xml,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::{Instant, sleep_until, timeout_at};

use super::ops::BackendAdapter;
use crate::{
    app::AppState,
    auth::Principal,
    authz::Subject,
    build::{self, LiveChunk},
    error::ApiError,
    source::services::{self, ServiceObservation},
    ui::sse::{delta::Snapshot, utf8},
};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const POLL_DEADLINE: Duration = Duration::from_secs(10);
// Fits the default MCP page, even if every byte needs a six-byte JSON escape.
const LOG_BYTES: usize = 2_560;
const BUILDINFO_XML_BYTES: usize = 4 * 1024 * 1024;

type Params = BTreeMap<String, String>;

pub(super) async fn execute(
    state: &AppState,
    adapter: BackendAdapter,
    principal: Principal,
    subject: Subject,
    params: &BTreeMap<String, String>,
) -> Result<Response, StatusCode> {
    let subject = subject.uncached();
    match adapter {
        BackendAdapter::ProjectServices => {
            let definition = services::project_services(
                state,
                &subject,
                &required(params, "project")?,
                &required(params, "package")?,
            )
            .await
            .map_err(status)?;
            Ok((
                [(header::CONTENT_TYPE, crate::xml::BACKEND_XML_CONTENT_TYPE)],
                definition,
            )
                .into_response())
        }
        BackendAdapter::Wait | BackendAdapter::SourceServiceEvents => {
            poll_services(
                state,
                &principal,
                &subject,
                params,
                adapter == BackendAdapter::Wait,
            )
            .await
        }
        BackendAdapter::ProjectResultEvents => {
            poll_results(state, &principal, &subject, params).await
        }
        BackendAdapter::StreamBuildLog => poll_log(state, &principal, &subject, params).await,
        BackendAdapter::BuildInfoGet => saved_buildinfo(state, &subject, params).await,
        BackendAdapter::RepositoryUploads => {
            let target = Prpa::new(
                required(params, "project")?,
                required(params, "repository")?,
                required(params, "arch")?,
            );
            let etag = crate::routes::build::repository::upload_version(state, &subject, &target)
                .await
                .map_err(status)?
                .to_string();
            let revision = etag
                .parse::<axum::http::HeaderValue>()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            Ok((
                [(header::ETAG, revision)],
                Json(serde_json::json!({ "etag": etag })),
            )
                .into_response())
        }
    }
}

fn status(error: impl Into<ApiError>) -> StatusCode {
    error.into().status()
}

fn required<T: FromStr>(params: &Params, key: &str) -> Result<T, StatusCode> {
    optional(params, key)?.ok_or(StatusCode::BAD_REQUEST)
}

fn optional<T: FromStr>(params: &Params, key: &str) -> Result<Option<T>, StatusCode> {
    params
        .get(key)
        .map(|raw| raw.parse().map_err(|_| StatusCode::BAD_REQUEST))
        .transpose()
}

fn target(params: &Params) -> Result<(Prpa, MultibuildName), StatusCode> {
    Ok((
        Prpa::new(
            required(params, "project")?,
            required(params, "repository")?,
            required(params, "arch")?,
        ),
        required(params, "package")?,
    ))
}

fn fingerprint(data: impl AsRef<[u8]>) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(data))
}

fn token<'a>(params: &'a Params, key: &str) -> Result<Option<&'a str>, StatusCode> {
    params
        .get(key)
        .map(|value| {
            // An If-None-Match value copied from the results endpoint may be quoted.
            let value = value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(value);
            if value.len() == 43
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                Ok(value)
            } else {
                Err(StatusCode::BAD_REQUEST)
            }
        })
        .transpose()
}

/// Fit both waiting and observation I/O into one deadline. After a successful
/// empty observation an expired final sample still yields that empty page.
async fn poll<T, P, F>(
    input: impl Fn(Option<&T>) -> P,
    mut read: impl FnMut(P) -> F,
    mut ready: impl FnMut(&T) -> bool,
) -> Result<T, StatusCode>
where
    F: Future<Output = Result<T, StatusCode>>,
{
    let deadline = Instant::now() + POLL_DEADLINE;
    let mut latest = None;
    loop {
        let next = Instant::now() + POLL_INTERVAL;
        match timeout_at(deadline, read(input(latest.as_ref()))).await {
            Ok(Ok(sample)) if ready(&sample) => return Ok(sample),
            Ok(result) => latest = Some(result?),
            Err(_) => return latest.ok_or(StatusCode::GATEWAY_TIMEOUT),
        }
        sleep_until(next.min(deadline)).await;
        if Instant::now() >= deadline {
            return latest.ok_or(StatusCode::GATEWAY_TIMEOUT);
        }
    }
}

async fn subject_for_sample(
    state: &AppState,
    principal: &Principal,
    first_subject: &Subject,
    resampling: bool,
) -> Result<Subject, StatusCode> {
    if resampling {
        state
            .authz
            .subject_uncached(principal)
            .await
            .map_err(status)
    } else {
        Ok(first_subject.clone())
    }
}

#[derive(Serialize)]
struct ResultPoll {
    changed: bool,
    etag: String,
    // Future builds can change the same results again, even when all current
    // builds are terminal. No changes during this poll does not mean EOF.
    finished: bool,
}

async fn poll_results(
    state: &AppState,
    principal: &Principal,
    subject: &Subject,
    params: &Params,
) -> Result<Response, StatusCode> {
    let project: ProjectName = required(params, "project")?;
    let since = token(params, "since")?;
    let mut query = ResultQuery::new(project);
    if let Some(package) = optional(params, "package")? {
        query.packages.push(package);
    }
    let result = poll(
        |previous| previous.is_some(),
        async |resampling| {
            let subject = subject_for_sample(state, principal, subject, resampling).await?;
            build::access::results(state, &subject, &query.project)
                .await
                .map_err(status)?;
            let list = build::reads(state)
                .map_err(status)?
                .status(&query)
                .await
                .map_err(status)?;
            let etag = tokio::task::spawn_blocking(move || Snapshot::new(list).cursor().to_owned())
                .await
                .map_err(|error| status(ApiError::internal(error)))?;
            Ok(ResultPoll {
                changed: since != Some(etag.as_str()),
                etag,
                finished: false,
            })
        },
        |sample| sample.changed,
    )
    .await?;
    Ok(Json(result).into_response())
}

#[derive(Serialize)]
struct ServicePoll {
    changed: bool,
    etag: String,
    finished: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    done: Option<bool>,
    state: &'static str,
    revision: Option<u64>,
}

struct ServiceSample {
    observation: ServiceObservation,
    result: ServicePoll,
}

async fn poll_services(
    state: &AppState,
    principal: &Principal,
    subject: &Subject,
    params: &Params,
    wait: bool,
) -> Result<Response, StatusCode> {
    let project = required(params, "project")?;
    let package = required(params, "package")?;
    let since = token(params, "since")?;
    let sample = poll(
        |previous: Option<&ServiceSample>| {
            (
                previous.is_some(),
                previous
                    .filter(|_| wait)
                    .map(|sample| sample.observation.clone()),
            )
        },
        async |(resampling, pinned): (bool, Option<ServiceObservation>)| {
            let subject = subject_for_sample(state, principal, subject, resampling).await?;
            let observation = services::observe_status(
                state,
                &subject,
                &project,
                &package,
                wait,
                pinned.as_ref(),
            )
            .await
            .map_err(status)?;
            let result = service_result(&observation, since, wait);
            Ok(ServiceSample {
                observation,
                result,
            })
        },
        |sample| sample.result.finished || (!wait && sample.result.changed),
    )
    .await?;
    Ok(Json(sample.result).into_response())
}

fn service_result(
    observation: &ServiceObservation,
    since: Option<&str>,
    wait: bool,
) -> ServicePoll {
    let state = match observation.state {
        None => "idle",
        Some(RunState::Pending) => "queued",
        Some(state) => state.as_str(),
    };
    let finished = !matches!(
        observation.state,
        Some(RunState::Pending | RunState::Running)
    );
    let (kind, operation_id) = observation.operation.key();
    let revision = observation.revision.map(|rev| rev.get());
    let etag = fingerprint(format!(
        "{}:{kind}:{operation_id:?}:{revision:?}:{state}",
        observation.package_id
    ));
    ServicePoll {
        changed: since != Some(etag.as_str()),
        etag,
        finished,
        done: wait.then_some(finished),
        state,
        revision,
    }
}

#[derive(Serialize)]
struct LogPage {
    attempt: Option<String>,
    offset: u64,
    next_offset: u64,
    restarted: bool,
    finished: bool,
    text: String,
}

impl LogPage {
    fn empty(attempt: Option<String>, offset: u64, restarted: bool, finished: bool) -> Self {
        Self {
            attempt,
            offset,
            next_offset: offset,
            restarted,
            finished,
            text: String::new(),
        }
    }
}

fn attempt_token(job: JobAttempt) -> String {
    // The counter alone is not an identity: unrelated jobs both start at one.
    let mut hash = Sha256::new();
    hash.update(job.id.get().to_be_bytes());
    hash.update(job.attempt.get().to_be_bytes());
    BASE64_URL_SAFE_NO_PAD.encode(hash.finalize())
}

fn log_page(log: Option<LiveChunk>, attempt: Option<&str>, offset: u64) -> LogPage {
    let Some(log) = log else {
        return LogPage::empty(attempt.map(str::to_owned), offset, false, true);
    };
    let actual = attempt_token(log.job);
    if attempt.is_some_and(|attempt| attempt != actual) || log.end.is_some_and(|end| end < offset) {
        // Discard the read at the stale offset. The next call starts at zero
        // and must present this attempt again before its bytes can be returned.
        return LogPage::empty(Some(actual), 0, true, false);
    }
    let raw_end = log.offset + log.data.len() as u64;
    let before_gap = log.data.len() < LOG_BYTES && log.end.is_some_and(|end| end > raw_end);
    let bytes = if before_gap {
        // A scalar before a gap can never be completed by a subsequent poll.
        &log.data
    } else {
        utf8::complete(&log.data)
    };
    LogPage {
        attempt: Some(actual),
        offset: log.offset,
        next_offset: log.offset + bytes.len() as u64,
        restarted: false,
        finished: false,
        text: String::from_utf8_lossy(bytes).into_owned(),
    }
}

async fn poll_log(
    state: &AppState,
    principal: &Principal,
    subject: &Subject,
    params: &Params,
) -> Result<Response, StatusCode> {
    let (target, package) = target(params)?;
    let source = build::access::source_package(&package).map_err(status)?;
    let offset = optional(params, "offset")?.unwrap_or(0);
    let attempt = token(params, "attempt")?;
    let page = poll(
        |previous: Option<&LogPage>| {
            (
                previous.is_some(),
                previous.and_then(|page| page.attempt.clone()),
            )
        },
        async |(resampling, pinned): (bool, Option<String>)| {
            let subject = subject_for_sample(state, principal, subject, resampling).await?;
            build::access::log(state, &subject, &target, &source)
                .await
                .map_err(status)?;
            // An initial empty read still pins the attempt for subsequent
            // samples, so a retry cannot advance this call's byte cursor.
            let attempt = pinned.as_deref().or(attempt);
            let _permit = state.sse.log_permit().await;
            let log = build::reads(state)
                .map_err(status)?
                .live_log(&target, &package, offset, LOG_BYTES)
                .await
                .map_err(status)?;
            Ok(log_page(log, attempt, offset))
        },
        |page| page.restarted || page.finished || page.next_offset > offset,
    )
    .await?;
    Ok(Json(page).into_response())
}

#[derive(Serialize)]
struct SavedProjection<'a> {
    job_id: i64,
    attempt: u32,
    state: &'static str,
    srcmd5: Option<&'a str>,
    verifymd5: Option<&'a str>,
    rev: Option<&'a str>,
    versrel: Option<&'a str>,
    bcnt: i32,
    buildinfo: Option<BuildInputProjection>,
}

impl<'a> SavedProjection<'a> {
    fn new(saved: &'a SavedBuildInfo, source_visible: bool) -> Result<Self, StatusCode> {
        let buildinfo = source_visible
            .then(|| BuildInputProjection::read(&saved.buildinfo))
            .transpose()?;
        Ok(Self {
            job_id: saved.job.id.get(),
            attempt: saved.job.attempt.get(),
            state: saved.state.as_str(),
            srcmd5: source_visible.then(|| saved.srcmd5.as_str()),
            verifymd5: saved
                .verifymd5
                .as_ref()
                .filter(|_| source_visible)
                .map(|v| v.as_str()),
            rev: saved
                .rev
                .as_ref()
                .filter(|_| source_visible)
                .map(|v| v.as_str()),
            versrel: safe_version(&saved.versrel),
            bcnt: saved.bcnt,
            buildinfo,
        })
    }
}

/// Deserializes only scalar, explicitly allowed BuildInfo fields. Paths,
/// dependencies, private endpoint attributes, and errors are not modeled.
#[derive(Deserialize)]
#[serde(rename = "buildinfo")]
struct SavedBuildInput {
    #[serde(rename = "@arch")]
    legacy_arch: Option<Arch>,
    arch: Option<Arch>,
    hostarch: Option<Arch>,
    crossarch: Option<Arch>,
    file: Option<String>,
    specfile: Option<String>,
    buildtime: Option<u64>,
    #[serde(default, with = "xml::serde_helpers::bool01")]
    debuginfo: Option<bool>,
}

#[derive(Serialize)]
struct BuildInputProjection {
    arch: Option<Arch>,
    hostarch: Option<Arch>,
    crossarch: Option<Arch>,
    recipe: Option<FileName>,
    buildtime: Option<u64>,
    debuginfo: Option<bool>,
}

impl BuildInputProjection {
    fn read(document: &str) -> Result<Self, StatusCode> {
        if document.len() > BUILDINFO_XML_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        // The decoder's error can quote input. Never log or return it.
        let info: SavedBuildInput = xml::from_str(document).map_err(|_| StatusCode::BAD_GATEWAY)?;
        let recipe = info
            .file
            .into_iter()
            .chain(info.specfile)
            .filter(|name| name.len() <= 256)
            .find_map(|name| name.try_into().ok());
        Ok(Self {
            arch: info.arch.or(info.legacy_arch),
            hostarch: info.hostarch,
            crossarch: info.crossarch,
            recipe,
            buildtime: info.buildtime,
            debuginfo: info.debuginfo,
        })
    }
}

fn safe_version(value: &str) -> Option<&str> {
    (!value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'~' | b'^' | b':')
        }))
    .then_some(value)
}

async fn saved_buildinfo(
    state: &AppState,
    subject: &Subject,
    params: &Params,
) -> Result<Response, StatusCode> {
    let (prpa, package) = target(params)?;
    let source = build::access::source_package(&package).map_err(status)?;
    let scope = state
        .authz
        .package(subject, prpa.project(), &source)
        .await
        .map_err(status)?;
    let source_visible = build::access::package_source_access(&scope).map_err(status)?;
    let job = optional::<i64>(params, "job_id")?;
    let attempt = optional::<u32>(params, "attempt")?;
    let rev = params.get("rev");
    let checksum;
    let selector = match (job, attempt, rev) {
        (None, None, None) => SavedBuildInfoSelector::Latest,
        (Some(id), Some(attempt), None) if id > 0 => SavedBuildInfoSelector::Attempt(JobAttempt {
            id: JobId::new(id),
            attempt: Attempt::new(attempt),
        }),
        (None, None, Some(rev)) if source_visible => {
            if let Ok(parsed) = rev.parse::<SrcMd5>() {
                checksum = parsed;
                SavedBuildInfoSelector::SrcMd5(&checksum)
            } else {
                let revision = rev.parse::<u64>().map_err(|_| StatusCode::BAD_REQUEST)?;
                SavedBuildInfoSelector::Revision(Rev::new(revision))
            }
        }
        (None, None, Some(_)) => return Err(StatusCode::NOT_FOUND),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(|error| status(ApiError::internal(error)))?;
    let target = resolve_target(&mut tx, &prpa)
        .await
        .map_err(|error| status(ApiError::internal(error)))?
        .ok_or(StatusCode::NOT_FOUND)?;
    let saved = PgBuildJobs
        .saved_buildinfo(&mut tx, &target, scope.id(), &package, selector)
        .await
        .map_err(|error| status(ApiError::internal(error)))?
        .ok_or(StatusCode::NOT_FOUND)?;
    tx.commit()
        .await
        .map_err(|error| status(ApiError::internal(error)))?;
    Ok(Json(SavedProjection::new(&saved, source_visible)?).into_response())
}

#[cfg(test)]
mod tests;
