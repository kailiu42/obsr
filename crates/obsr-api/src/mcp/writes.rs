mod archive;
mod build;
pub(crate) mod conditional;
mod source;
mod upload;

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use axum::{
    Json,
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter, clock::Clock};
use obsr_db::mcp::{self, ConfirmationState, ConsumeOutcome, Sha256Digest};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;
use url::form_urlencoded;
use uuid::Uuid;

use super::{
    ConditionalWrite, Dispatch, Identity, Mode, StateInner, authenticate, ops, pages, trace_id,
};
use crate::{
    app::REQUEST_ID,
    auth::AuthPolicy,
    authz::Authz,
    error::{ApiError, CurrentValidator, ERROR_CODE, ErrorCode},
    middleware::audit::ClientIp,
};

const MANIFEST: &str = include_str!("../../../obsr-mcp/contracts/v1/writes.tsv");
const REQUEST_MAX: usize = 96 * 1024;
const BODY_MAX: usize = 64 * 1024;
const CONFIRM_TTL: Duration = Duration::from_secs(300);
const API_BUDGET: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct Outcome(&'static str);

pub(super) struct Catalog(Vec<WriteOp>);

#[derive(Clone, Copy)]
pub(super) struct WriteOp {
    tool: &'static str,
    action: &'static str,
    kind: &'static str,
    condition: &'static str,
    confirm: bool,
    body: &'static str,
    target: &'static str,
    query: &'static str,
}

impl Catalog {
    pub(super) fn load() -> anyhow::Result<Self> {
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        for line in MANIFEST
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let [tool, action, kind, condition, confirm, body, target, query] = line
                .split('\t')
                .collect::<Vec<_>>()
                .try_into()
                .ok()
                .context("MCP write columns")?;
            ensure!(
                seen.insert((tool, action))
                    && target.starts_with('/')
                    && matches!(confirm, "yes" | "no")
                    && matches!(
                        kind,
                        "create" | "replace" | "delete" | "command" | "upload" | "evaluate"
                    )
                    && matches!(
                        condition,
                        "if_match" | "if_match_or_absent" | "base_rev" | "none"
                    )
                    && matches!(body, "none" | "xml" | "json" | "text"),
                "invalid MCP write {tool}/{action}"
            );
            entries.push(WriteOp {
                tool,
                action,
                kind,
                condition,
                confirm: confirm == "yes",
                body,
                target,
                query,
            });
        }
        Ok(Self(entries))
    }

    pub(super) fn get(&self, tool: &str, action: &str) -> Option<WriteOp> {
        self.0
            .iter()
            .find(|op| op.tool == tool && op.action == action)
            .copied()
    }
}

impl WriteOp {
    fn paths(&self) -> impl Iterator<Item = &str> {
        self.path().split('/').filter_map(placeholder)
    }

    fn queries(&self) -> impl Iterator<Item = &str> {
        self.query.split(',').filter(|value| *value != "-")
    }

    fn path(&self) -> &str {
        self.target
            .split_once('?')
            .map_or(self.target, |(path, _)| path)
    }
}

fn placeholder(part: &str) -> Option<&str> {
    part.strip_prefix('{')?.strip_suffix('}')
}

fn field(value: &str) -> &str {
    value.strip_suffix("[]").unwrap_or(value)
}

pub(super) struct WriteCall<'a> {
    op: &'a WriteOp,
    params: BTreeMap<String, String>,
    if_match: Option<String>,
    confirmation_id: Option<Uuid>,
    body: Option<String>,
    upload: Option<Value>,
}

impl<'a> WriteCall<'a> {
    fn parse(op: &'a WriteOp, args: Map<String, Value>) -> Result<Self, ApiError> {
        let mut call = Self {
            op,
            params: BTreeMap::new(),
            if_match: None,
            confirmation_id: None,
            body: None,
            upload: None,
        };
        for (name, value) in args {
            match name.as_str() {
                "action" if value.as_str() == Some(op.action) => {}
                "if_match" if op.condition != "none" => call.if_match = Some(string(value, 256)?),
                "confirmation_id" if op.confirm => {
                    call.confirmation_id = Some(string(value, 36)?.parse().map_err(|_| invalid())?)
                }
                "body" if op.body != "none" => call.body = Some(string(value, BODY_MAX)?),
                "upload" if op.kind == "upload" && value.is_object() => call.upload = Some(value),
                name if op.paths().any(|key| key == name) => {
                    let value = selector(value)?;
                    ops::push_segment(&mut String::new(), name, &value).map_err(|_| invalid())?;
                    call.params.insert(name.into(), value);
                }
                name if op.queries().any(|key| field(key) == name) => {
                    let value = if op
                        .queries()
                        .any(|key| key.ends_with("[]") && field(key) == name)
                    {
                        let Value::Array(values) = value else {
                            return Err(invalid());
                        };
                        if values.len() > 100 {
                            return Err(invalid());
                        }
                        let values = values
                            .into_iter()
                            .map(selector)
                            .collect::<Result<Vec<_>, _>>()?;
                        serde_json::to_string(&values).map_err(ApiError::internal)?
                    } else {
                        selector(value)?
                    };
                    call.params.insert(name.into(), value);
                }
                _ => return Err(invalid()),
            }
        }
        if op.paths().any(|key| !call.params.contains_key(key))
            || call.body.is_some() && call.upload.is_some()
            || op.kind != "upload" && op.body != "none" && call.body.is_none()
        {
            return Err(invalid());
        }
        if op.condition != "none" {
            call.condition()?;
        }
        Ok(call)
    }

    fn param(&self, key: &str) -> Result<&str, ApiError> {
        self.params.get(key).map(String::as_str).ok_or_else(invalid)
    }

    fn condition(&self) -> Result<&str, ApiError> {
        self.if_match.as_deref().ok_or_else(|| {
            ApiError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "precondition_required",
                "if_match is required",
            )
        })
    }

    fn uri(&self) -> Result<Uri, ApiError> {
        let mut path = String::new();
        for part in self.op.path()[1..].split('/') {
            path.push('/');
            if let Some(name) = placeholder(part) {
                ops::push_segment(&mut path, name, self.param(name)?).map_err(|_| invalid())?;
            } else {
                path.push_str(part);
            }
        }
        let mut query = form_urlencoded::Serializer::new(String::new());
        if let Some((name, value)) = self
            .op
            .target
            .split_once('?')
            .and_then(|(_, fixed)| fixed.split_once('='))
        {
            query.append_pair(name, value);
        }
        for key in self.op.queries() {
            let name = field(key);
            if self.op.paths().any(|key| key == name) {
                continue;
            }
            if let Some(value) = self.params.get(name) {
                if key.ends_with("[]") {
                    for value in
                        serde_json::from_str::<Vec<String>>(value).map_err(|_| invalid())?
                    {
                        query.append_pair(name, &value);
                    }
                } else {
                    query.append_pair(name, value);
                }
            }
        }
        let query = query.finish();
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query);
        }
        path.parse().map_err(|_| invalid())
    }
}

fn invalid() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_params",
        "Invalid write arguments",
    )
}

fn string(value: Value, max: usize) -> Result<String, ApiError> {
    match value {
        Value::String(text) if text.len() <= max && !text.contains('\0') => Ok(text),
        _ => Err(invalid()),
    }
}

fn selector(value: Value) -> Result<String, ApiError> {
    let value = string(value, 4096)?;
    if value.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(value)
}

pub(super) fn rate_limits() -> DefaultKeyedRateLimiter<i64> {
    RateLimiter::keyed(Quota::per_minute(
        NonZeroU32::new(20).expect("nonzero quota"),
    ))
}

/// Admitted writes continue even if the caller disconnects or stops waiting.
/// The task records the definitive result; the budget only limits the wait.
pub(super) async fn dispatch(state: &Dispatch, op: WriteOp, request: Request) -> Response {
    let started = Instant::now();
    let trace = match trace_id(request.headers()) {
        Ok(id) => id.unwrap_or_else(Uuid::new_v4),
        Err(()) => {
            let trace = Uuid::new_v4();
            let response = write_error(invalid(), trace);
            record(&response, trace, op, None, started);
            return response;
        }
    };
    let (identity, body) = match admit(&state.auth, request).await {
        Ok(admitted) => admitted,
        Err(error) => {
            let response = write_error(error, trace);
            record(&response, trace, op, None, started);
            return response;
        }
    };
    let subject_id = identity.body.subject_id;
    let Ok(args) = serde_json::from_slice(&body) else {
        let response = write_error(invalid(), trace);
        record(&response, trace, op, Some(subject_id), started);
        return response;
    };
    let state = state.clone();
    let work = tokio::spawn(async move {
        let response = Authz::uncached_read(async {
            let result = async {
                let call = WriteCall::parse(&op, args)?;
                check_quota(&state.auth, subject_id, &call)?;
                execute(&state, &identity, call, trace).await
            }
            .await;
            match result {
                Ok(response) => bounded_response(response, trace).await,
                Err(error) => write_error(error, trace),
            }
        })
        .await;
        record(&response, trace, op, Some(subject_id), started);
        response
    });
    match tokio::time::timeout(API_BUDGET, work).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => write_error(ApiError::internal(error), trace),
        Err(_) => {
            tracing::warn!(trace_id = %trace, "MCP internal write detached");
            envelope(
                StatusCode::GATEWAY_TIMEOUT,
                json!({"code":"timeout","outcome":"unknown"}),
                None,
                false,
                trace,
            )
        }
    }
}

fn record(
    response: &Response,
    trace: Uuid,
    op: WriteOp,
    subject_id: Option<i64>,
    started: Instant,
) {
    let outcome = response.extensions().get::<Outcome>().map_or_else(
        || {
            if response.status().is_success() {
                "succeeded"
            } else {
                "failed"
            }
        },
        |outcome| outcome.0,
    );
    tracing::info!(trace_id = %trace, tool = op.tool, action = op.action, subject_id, status = response.status().as_u16(), outcome, elapsed_ms = started.elapsed().as_millis(), "MCP internal write");
}

async fn admit(
    state: &StateInner,
    request: Request,
) -> Result<(Identity, axum::body::Bytes), ApiError> {
    let (parts, body) = request.into_parts();
    if parts.uri.scheme().is_some()
        || parts.uri.authority().is_some()
        || parts.uri.query().is_some()
        || !parts.headers.keys().all(|name| {
            matches!(
                name.as_str(),
                "authorization"
                    | "x-request-id"
                    | "host"
                    | "accept"
                    | "accept-encoding"
                    | "user-agent"
                    | "connection"
                    | "content-type"
                    | "content-length"
            )
        })
        || parts
            .headers
            .get(header::CONTENT_TYPE)
            .is_none_or(|value| value != "application/json")
    {
        return Err(invalid());
    }
    let identity = authenticate(state, Mode::Rw, &parts.headers)
        .await
        .map_err(|status| ApiError::new(status, "not_authorized", "Write authorization failed"))?;
    let body = tokio::time::timeout(Duration::from_secs(2), to_bytes(body, REQUEST_MAX))
        .await
        .map_err(|_| invalid())?
        .map_err(|_| ApiError::body_too_large())?;
    Ok((identity, body))
}

fn check_quota(state: &StateInner, subject: i64, call: &WriteCall<'_>) -> Result<(), ApiError> {
    let limits = if call.upload.as_ref().is_some_and(|value| {
        value.as_object().is_some_and(|fields| fields.len() == 4)
            && value.get("offset").and_then(Value::as_u64).is_some()
            && ["id", "data", "chunk_sha256"]
                .iter()
                .all(|key| value.get(key).and_then(Value::as_str).is_some())
    }) {
        &state.chunk_limits
    } else {
        &state.write_limits
    };
    if let Err(wait) = limits.check_key(&subject) {
        let wait = wait.wait_time_from(limits.clock().now());
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "Write quota exceeded",
        )
        .header(header::RETRY_AFTER, HeaderValue::from(wait.as_secs() + 1)));
    }
    Ok(())
}

async fn execute(
    state: &Dispatch,
    identity: &Identity,
    call: WriteCall<'_>,
    trace: Uuid,
) -> Result<Response, ApiError> {
    match (call.op.tool, call.op.action) {
        ("obsr_project_write", "delete_project" | "delete_package" | "delete_empty_project") => {
            archive::execute(state, identity, call, trace).await
        }
        ("obsr_build_write" | "obsr_build_evaluate", _) => {
            build::execute(state, identity, call, trace).await
        }
        (_, _) if call.op.kind == "upload" || call.op.tool == "obsr_artifact_write" => {
            upload::execute(state, identity, call, trace).await
        }
        ("obsr_source_write" | "obsr_service_write", _) => {
            source::execute(state, identity, call, trace).await
        }
        (_, _) if conditional::handles(call.op.action) => {
            conditional::execute(state, identity, call, trace).await
        }
        _ => {
            let method = match call.op.kind {
                "create" | "command" => Method::POST,
                "replace" => Method::PUT,
                "delete" => Method::DELETE,
                _ => return Err(invalid()),
            };
            let uri = call.uri()?;
            let (body, mime) = if matches!(
                call.op.action,
                "put_project_meta" | "put_package_meta" | "put_prjconf"
            ) {
                let edit = json!({"content":call.body, "comment":call.params.get("comment")});
                (
                    Body::from(serde_json::to_vec(&edit).map_err(ApiError::internal)?),
                    Some("application/json"),
                )
            } else {
                let mime = match call.op.body {
                    "json" => Some("application/json"),
                    "xml" => Some("application/xml"),
                    "text" => Some("text/plain"),
                    _ => None,
                };
                (call.body.map_or_else(Body::empty, Body::from), mime)
            };
            proxy(
                state,
                identity,
                method,
                uri,
                body,
                mime,
                call.if_match.as_deref(),
                trace,
            )
            .await
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "explicit trusted proxy inputs")]
async fn proxy(
    state: &Dispatch,
    identity: &Identity,
    method: Method,
    uri: Uri,
    body: Body,
    mime: Option<&str>,
    condition: Option<&str>,
    trace: Uuid,
) -> Result<Response, ApiError> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(REQUEST_ID, trace.to_string());
    if let Some(mime) = mime {
        request = request.header(header::CONTENT_TYPE, mime);
    }
    if let Some(condition) = condition {
        request = request.header(header::IF_MATCH, condition);
    }
    let mut request = request.body(body).map_err(|_| invalid())?;
    request.extensions_mut().insert(identity.principal.clone());
    request.extensions_mut().insert(identity.subject.uncached());
    request.extensions_mut().insert(ClientIp(None));
    request.extensions_mut().insert(AuthPolicy::Authenticated);
    if condition.is_some() {
        request.extensions_mut().insert(ConditionalWrite);
    }
    match state.business.clone().oneshot(request).await {
        Ok(response) => Ok(response),
        Err(never) => match never {},
    }
}

async fn missing_target(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
    error: ApiError,
) -> ApiError {
    let Some(id) = call.confirmation_id else {
        return error;
    };
    if error.status() != StatusCode::NOT_FOUND
        || !matches!(
            error.code(),
            "not_found"
                | "unknown_project"
                | "unknown_package"
                | "unknown_repository"
                | "unknown_arch"
        )
    {
        return error;
    }

    let availability = async {
        let mut conn = state.auth.pool.acquire().await?;
        mcp::confirmation_state(&mut conn, id, identity.body.subject_id).await
    }
    .await;
    match availability {
        Ok(ConfirmationState::Available) => ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "confirmation_stale",
            "A confirmed target is no longer available",
        ),
        Ok(ConfirmationState::Expired | ConfirmationState::Used | ConfirmationState::NotFound) => {
            confirmation_invalid()
        }
        Err(error) => ApiError::internal(error),
    }
}

fn confirmation_invalid() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "confirmation_invalid",
        "Confirmation is invalid or no longer available",
    )
}

async fn confirm(
    state: &Dispatch,
    identity: &Identity,
    call: &WriteCall<'_>,
    targets: &Value,
    version: &Value,
    effect: &'static str,
    refresh_condition: Option<&str>,
) -> Result<Option<Response>, ApiError> {
    let op = call.op;
    let subject = identity.body.subject_id;
    let fingerprint = |condition: Option<&str>| {
        serde_json::to_vec(&(
            subject,
            op.tool,
            op.action,
            &call.params,
            condition,
            &call.body,
            targets,
            version,
            effect,
        ))
        .map(|canonical| Sha256Digest(Sha256::digest(canonical).into()))
        .map_err(ApiError::internal)
    };
    let digest = fingerprint(call.if_match.as_deref())?;
    let mut conn = state
        .auth
        .pool
        .acquire()
        .await
        .map_err(ApiError::internal)?;
    let stale = if let Some(id) = call.confirmation_id {
        match mcp::consume_confirmation(&mut conn, id, subject, op.tool, op.action, digest)
            .await
            .map_err(ApiError::internal)?
        {
            ConsumeOutcome::Consumed => return Ok(None),
            ConsumeOutcome::Mismatch => true,
            _ => return Err(confirmation_invalid()),
        }
    } else {
        false
    };
    let digest = match refresh_condition {
        Some(tag) if call.if_match.as_deref() != Some(tag) => fingerprint(Some(tag))?,
        _ => digest,
    };
    mcp::purge_expired(&mut conn, 32)
        .await
        .map_err(ApiError::internal)?;
    let expires = time::OffsetDateTime::now_utc() + CONFIRM_TTL;
    let id = mcp::issue_confirmation(&mut conn, subject, op.tool, op.action, digest, CONFIRM_TTL)
        .await
        .map_err(ApiError::internal)?;
    let expires_at = expires
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(ApiError::internal)?;
    let mut preview = json!({"outcome":"confirmation_required","confirmation":{"id":id.to_string(),"expires_at":expires_at,"targets":targets,"version":version,"effect":effect}});
    let status = if stale {
        preview["code"] = Value::String("confirmation_stale".into());
        StatusCode::PRECONDITION_FAILED
    } else {
        StatusCode::OK
    };
    Ok(Some((status, Json(preview)).into_response()))
}

async fn bounded_response(response: Response, trace: Uuid) -> Response {
    let (parts, body) = response.into_parts();
    if parts.status == StatusCode::NO_CONTENT {
        return envelope(
            StatusCode::OK,
            json!({"outcome":"committed"}),
            None,
            false,
            trace,
        );
    }
    let validator = parts.headers.get(header::ETAG).or_else(|| {
        parts
            .extensions
            .get::<CurrentValidator>()
            .map(|etag| &etag.0)
    });
    let revision = validator.and_then(|value| value.to_str().ok());
    let mime = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let mut truncated = false;
    let mut data = json!({});
    if mime.contains("json") {
        match to_bytes(body, BODY_MAX)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        {
            Some(mut value) => {
                if parts.status.is_success()
                    && let Some(object) = value.as_object_mut()
                {
                    object.remove("content");
                }
                data = value;
            }
            None => truncated = true,
        }
    } else if parts.status.is_success() && mime.contains("xml") {
        if let Ok(bytes) = to_bytes(body, BODY_MAX).await
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            if let Ok(end) = pages::text_prefix(text, 16 * 1024) {
                data = json!({"text":&text[..end]});
                truncated = end != text.len();
            }
        } else {
            truncated = true;
        }
    }
    if !parts.status.is_success() && data.get("code").is_none() {
        let code = parts
            .extensions
            .get::<ErrorCode>()
            .map(|code| code.0.as_ref())
            .or_else(|| {
                parts
                    .headers
                    .get(ERROR_CODE)
                    .and_then(|code| code.to_str().ok())
            })
            .unwrap_or("write_failed");
        data = json!({"code":code});
    }
    let mut result = envelope(parts.status, data, revision, truncated, trace);
    if let Some(value) = parts.headers.get(header::RETRY_AFTER) {
        result
            .headers_mut()
            .insert(header::RETRY_AFTER, value.clone());
    }
    if parts.status == StatusCode::PRECONDITION_FAILED
        && let Some(value) = validator
    {
        result.headers_mut().insert(header::ETAG, value.clone());
    }
    result
}

fn write_error(error: ApiError, trace: Uuid) -> Response {
    let status = error.status();
    let data = json!({"code":error.code()});
    let problem = error.into_problem();
    let revision = problem
        .headers()
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok());
    let mut response = envelope(status, data, revision, false, trace);
    for name in [header::RETRY_AFTER, header::ETAG] {
        if let Some(value) = problem.headers().get(&name) {
            response.headers_mut().insert(name, value.clone());
        }
    }
    response
}

fn envelope(
    status: StatusCode,
    mut data: Value,
    revision: Option<&str>,
    truncated: bool,
    trace: Uuid,
) -> Response {
    if status == StatusCode::PRECONDITION_FAILED
        && matches!(
            data.get("code").and_then(Value::as_str),
            Some("precondition_failed" | "confirmation_stale")
        )
        && let Some(revision) = revision
    {
        data["current_revision"] = json!(revision);
    }
    let outcome = match data.get("outcome").and_then(Value::as_str) {
        Some("confirmation_required") => Some("confirmation_required"),
        Some("committed") => Some("committed"),
        Some("unknown") => Some("unknown"),
        _ => None,
    };
    let mut response = match pages::envelope(data, revision, None, truncated, trace) {
        Ok(mut response) => {
            *response.status_mut() = status;
            response
        }
        Err(_) => (
            status,
            Json(json!({"data":{},"truncated":true,"trace_id":trace.to_string()})),
        )
            .into_response(),
    };
    if let Some(outcome) = outcome {
        response.extensions_mut().insert(Outcome(outcome));
    }
    response
}
