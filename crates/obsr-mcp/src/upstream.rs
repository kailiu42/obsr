use std::{fs, time::Duration};

use anyhow::{Context as _, Result, ensure};
use axum::http::{HeaderValue, Method, StatusCode, header};
use reqwest::{Certificate, Client, Identity, Url, redirect, retry};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    catalog::{DEV_DIAG, DIAG, Operation, Read, Write},
    config::{Config, origin},
    protocol,
};

#[cfg(test)]
pub(crate) mod tests;

pub(crate) const CALL_BUDGET: Duration = Duration::from_secs(15);
const LEGACY_RESPONSE_LIMIT: usize = 64 * 1024;
const BRIDGE_RESPONSE_LIMIT: usize = 68 * 1024;
// JSON can double the size of a 64 KiB log by escaping quotes and backslashes.
const DEV_RESPONSE_LIMIT: usize = 132 * 1024;

#[derive(Clone, Copy)]
enum ResponseFormat {
    Legacy,
    Bridge { chunk: bool },
    Diagnostic,
    DevDiagnostic,
    Write,
}

impl ResponseFormat {
    fn byte_limit(self) -> usize {
        match self {
            Self::Legacy => LEGACY_RESPONSE_LIMIT,
            Self::Bridge { .. } | Self::Diagnostic | Self::Write => BRIDGE_RESPONSE_LIMIT,
            Self::DevDiagnostic => DEV_RESPONSE_LIMIT,
        }
    }

    fn malformed(self) -> Failure {
        match self {
            Self::Diagnostic | Self::DevDiagnostic | Self::Write => Failure::bad_gateway(),
            _ => Failure::dependency(),
        }
    }

    const fn diagnostic(self) -> bool {
        matches!(self, Self::Diagnostic | Self::DevDiagnostic)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Mode {
    Rw,
    Ro,
}

impl Mode {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Rw => "rw",
            Self::Ro => "ro",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ReadOp {
    Principal,
    About,
}

impl ReadOp {
    fn path(self, mode: Mode) -> &'static str {
        match (mode, self) {
            (Mode::Rw, Self::Principal) => "/internal/mcp/v1/rw/principal",
            (Mode::Ro, Self::Principal) => "/internal/mcp/v1/ro/principal",
            (Mode::Rw, Self::About) => "/internal/mcp/v1/rw/instance/about",
            (Mode::Ro, Self::About) => "/internal/mcp/v1/ro/instance/about",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Principal {
    pub(crate) subject_id: i64,
    pub(crate) admin: bool,
    pub(crate) dev_allowed: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct About {
    pub(crate) title: String,
    pub(crate) description: String,
    pub(crate) revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) commit: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadResult {
    data: Value,
    revision: Option<String>,
    next_cursor: Option<String>,
    truncated: bool,
    trace_id: Option<String>,
}

pub(crate) struct WriteReply {
    pub(crate) envelope: ReadResult,
    pub(crate) status: StatusCode,
    pub(crate) bytes: usize,
    pub(crate) outcome_unknown: bool,
}

impl WriteReply {
    pub(crate) fn outcome_unknown(status: StatusCode) -> Self {
        let code = if status == StatusCode::GATEWAY_TIMEOUT {
            "timeout"
        } else {
            "outcome_unknown"
        };
        Self {
            envelope: ReadResult::local(
                serde_json::json!({"code": code, "outcome": "unknown"}),
                false,
            ),
            status,
            bytes: 0,
            outcome_unknown: true,
        }
    }

    fn rejected(failure: Failure) -> Self {
        Self {
            envelope: ReadResult::local(serde_json::json!({"code": failure.code()}), false),
            status: failure.status,
            bytes: 0,
            outcome_unknown: false,
        }
    }
}

impl ReadResult {
    pub(crate) fn local(data: Value, truncated: bool) -> Self {
        Self {
            data,
            revision: None,
            next_cursor: None,
            truncated,
            trace_id: None,
        }
    }

    pub(crate) fn data(&self) -> &Value {
        &self.data
    }

    pub(crate) const fn truncated(&self) -> bool {
        self.truncated
    }

    pub(crate) fn into_content(self, trace: Uuid) -> Value {
        let mut fields = Map::from_iter([
            ("data".into(), self.data),
            ("truncated".into(), self.truncated.into()),
            ("trace_id".into(), trace.to_string().into()),
        ]);
        if let Some(revision) = self.revision {
            fields.insert("revision".into(), revision.into());
        }
        if let Some(cursor) = self.next_cursor {
            fields.insert("next_cursor".into(), cursor.into());
        }
        Value::Object(fields)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Failure {
    pub(crate) status: StatusCode,
    pub(crate) retry_after: Option<u64>,
}

impl Failure {
    fn new(status: StatusCode) -> Self {
        Self {
            status,
            retry_after: None,
        }
    }

    fn dependency() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE)
    }

    pub(crate) fn bad_gateway() -> Self {
        Self::new(StatusCode::BAD_GATEWAY)
    }

    fn network(error: reqwest::Error) -> Self {
        // A connect timeout (including TLS setup) can also be a timeout.
        if !error.is_connect() && error.is_timeout() {
            Self::new(StatusCode::GATEWAY_TIMEOUT)
        } else {
            Self::dependency()
        }
    }

    pub(crate) fn code(self) -> &'static str {
        match self.status {
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => "invalid_arguments",
            StatusCode::UNAUTHORIZED => "invalid_token",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::NOT_FOUND => "not_found",
            StatusCode::CONFLICT => "snapshot_changed",
            StatusCode::PRECONDITION_FAILED => "precondition_failed",
            StatusCode::PRECONDITION_REQUIRED => "precondition_required",
            StatusCode::PAYLOAD_TOO_LARGE => "too_large",
            StatusCode::NOT_ACCEPTABLE => "encoding_required",
            StatusCode::RANGE_NOT_SATISFIABLE => "range_not_satisfiable",
            StatusCode::TOO_MANY_REQUESTS => "rate_limited",
            StatusCode::GATEWAY_TIMEOUT => "timeout",
            _ => "unavailable",
        }
    }
}

/// The only business egress. Methods, origin, headers and route templates are fixed.
pub(crate) struct Api {
    client: Client,
    origin: Url,
}

struct Timeouts {
    connect: Duration,
    io: Duration,
    call: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(2),
            io: Duration::from_secs(30),
            call: CALL_BUDGET,
        }
    }
}

impl Api {
    pub(crate) fn new(config: &Config) -> Result<Self> {
        Self::with_timeouts(config, Timeouts::default())
    }

    fn with_timeouts(config: &Config, timeouts: Timeouts) -> Result<Self> {
        let origin = origin(&config.api_origin)?;
        let roots = fs::read(&config.api_ca_file).context("read API CA bundle")?;
        let roots = Certificate::from_pem_bundle(&roots).context("parse API CA bundle")?;
        ensure!(!roots.is_empty(), "API CA bundle is empty");
        let cert = fs::read(&config.api_cert_file).context("read MCP workload certificate")?;
        let key = Zeroizing::new(fs::read(&config.api_key_file).context("read MCP workload key")?);
        let mut identity = Zeroizing::new(Vec::with_capacity(cert.len() + 1 + key.len()));
        identity.extend(cert);
        identity.push(b'\n');
        identity.extend_from_slice(&key);
        let identity = Identity::from_pem(&identity).context("parse MCP workload identity")?;
        let client = Client::builder()
            .https_only(true)
            .tls_certs_only(roots)
            .identity(identity)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .connect_timeout(timeouts.connect)
            .read_timeout(timeouts.io)
            .timeout(timeouts.call)
            .build()
            .context("configure the private API client")?;
        Ok(Self { client, origin })
    }

    pub(crate) async fn principal(
        &self,
        mode: Mode,
        authorization: HeaderValue,
        trace: Uuid,
    ) -> Result<(Principal, usize), Failure> {
        self.get_fixed(ReadOp::Principal, mode, authorization, trace)
            .await
    }

    pub(crate) async fn about(
        &self,
        mode: Mode,
        authorization: HeaderValue,
        trace: Uuid,
    ) -> Result<(About, usize), Failure> {
        self.get_fixed(ReadOp::About, mode, authorization, trace)
            .await
    }

    pub(crate) async fn read(
        &self,
        mode: Mode,
        read: &Read,
        authorization: HeaderValue,
        trace: Uuid,
    ) -> Result<(ReadResult, usize), Failure> {
        let action = read.action();
        if action.operation != Operation::Bridge {
            return Err(Failure::dependency());
        }
        let path = format!(
            "/internal/mcp/v1/{}/read/{}/{}",
            mode.name(),
            action.tool,
            action.name
        );
        let mut url = self.origin.clone();
        url.set_path(&path);
        let mut query = read.query().peekable();
        let format = match action.tool {
            DIAG => ResponseFormat::Diagnostic,
            DEV_DIAG => ResponseFormat::DevDiagnostic,
            _ => ResponseFormat::Bridge {
                chunk: read.query().any(|(key, _)| key == "handle"),
            },
        };
        if query.peek().is_some() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let (result, bytes) = self
            .get::<ReadResult>(url, &path, authorization, trace, format)
            .await?;
        if result.revision.as_deref() == Some("")
            || result.next_cursor.as_deref() == Some("")
            || (format.diagnostic()
                && result
                    .trace_id
                    .as_deref()
                    .is_none_or(|id| Uuid::try_parse(id).is_err()))
            || (action.tool == DEV_DIAG
                && (result.revision.is_some()
                    || (result.next_cursor.is_some() && !matches!(action.name, "pods" | "events"))))
        {
            return Err(format.malformed());
        }
        Ok((result, bytes))
    }

    pub(crate) async fn write(
        &self,
        write: &Write,
        authorization: HeaderValue,
        trace: Uuid,
    ) -> WriteReply {
        let action = write.action();
        let path = format!("/internal/mcp/v1/rw/write/{}/{}", action.tool, action.name);
        let mut url = self.origin.clone();
        url.set_path(&path);
        let Ok(payload) = serde_json::to_vec(write.arguments()) else {
            return WriteReply::rejected(Failure::dependency());
        };
        if payload.len() > protocol::MAX_WRITE_BODY {
            return WriteReply::rejected(Failure::new(StatusCode::PAYLOAD_TOO_LARGE));
        }
        let request = self
            .client
            .post(url)
            .header(header::AUTHORIZATION, authorization)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-request-id", trace.to_string())
            .timeout(write.budget())
            .body(payload)
            .build();
        let Ok(request) = request else {
            return WriteReply::rejected(Failure::dependency());
        };
        if !self.fixed_request(&request, Method::POST, &path) || request.url().query().is_some() {
            return WriteReply::rejected(Failure::dependency());
        }
        let response = match self.client.execute(request).await {
            Ok(response) => response,
            Err(error) if error.is_connect() => return WriteReply::rejected(Failure::dependency()),
            Err(error) => return WriteReply::outcome_unknown(Failure::network(error).status),
        };
        let status = response.status();
        if status == StatusCode::GATEWAY_TIMEOUT {
            return WriteReply::outcome_unknown(status);
        }
        if !status.is_success() && !status.is_client_error() && !status.is_server_error() {
            return WriteReply::outcome_unknown(StatusCode::BAD_GATEWAY);
        }
        match Self::decode::<ReadResult>(response, ResponseFormat::Write).await {
            Ok((envelope, bytes))
                if envelope.revision.as_deref() != Some("")
                    && envelope.next_cursor.as_deref() != Some("")
                    && envelope
                        .trace_id
                        .as_deref()
                        .and_then(|id| Uuid::try_parse(id).ok())
                        == Some(trace) =>
            {
                let outcome_unknown =
                    envelope.data().get("outcome").and_then(Value::as_str) == Some("unknown");
                WriteReply {
                    envelope,
                    status,
                    bytes,
                    outcome_unknown,
                }
            }
            Err(failure) if failure.status == StatusCode::GATEWAY_TIMEOUT => {
                WriteReply::outcome_unknown(failure.status)
            }
            _ if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
                WriteReply::rejected(Failure::new(status))
            }
            _ => WriteReply::outcome_unknown(StatusCode::BAD_GATEWAY),
        }
    }

    fn fixed_request(&self, request: &reqwest::Request, method: Method, path: &str) -> bool {
        request.method() == method
            && request.url().origin() == self.origin.origin()
            && request.url().path() == path
            && request.url().fragment().is_none()
    }

    async fn get_fixed<T: DeserializeOwned>(
        &self,
        op: ReadOp,
        mode: Mode,
        authorization: HeaderValue,
        trace: Uuid,
    ) -> Result<(T, usize), Failure> {
        let path = op.path(mode);
        let mut url = self.origin.clone();
        url.set_path(path);
        self.get(url, path, authorization, trace, ResponseFormat::Legacy)
            .await
    }

    async fn get<T: DeserializeOwned>(
        &self,
        url: Url,
        path: &str,
        authorization: HeaderValue,
        trace: Uuid,
        format: ResponseFormat,
    ) -> Result<(T, usize), Failure> {
        let request = self
            .client
            .get(url)
            .header(header::AUTHORIZATION, authorization)
            .header(header::ACCEPT, "application/json")
            .header("x-request-id", trace.to_string())
            .build()
            .map_err(Failure::network)?;
        if !self.fixed_request(&request, Method::GET, path) {
            return Err(Failure::dependency());
        }
        let response = self
            .client
            .execute(request)
            .await
            .map_err(Failure::network)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::PARTIAL_CONTENT
                if matches!(format, ResponseFormat::Bridge { chunk: true }) => {}
            status @ (StatusCode::BAD_REQUEST
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::RANGE_NOT_SATISFIABLE
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::NOT_ACCEPTABLE
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::GATEWAY_TIMEOUT) => {
                let mut failure = Failure::new(status);
                if status == StatusCode::TOO_MANY_REQUESTS {
                    failure.retry_after = response
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u32>().ok())
                        .map(u64::from);
                }
                return Err(failure);
            }
            status if status.is_success() => return Err(format.malformed()),
            _ => return Err(Failure::dependency()),
        }
        Self::decode(response, format).await
    }

    async fn decode<T: DeserializeOwned>(
        mut response: reqwest::Response,
        format: ResponseFormat,
    ) -> Result<(T, usize), Failure> {
        let response_limit = format.byte_limit();
        if !response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(protocol::is_json)
            || response
                .content_length()
                .is_some_and(|n| n > response_limit as u64)
        {
            return Err(format.malformed());
        }
        let mut payload = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(Failure::network)? {
            if chunk.len() > response_limit - payload.len() {
                return Err(format.malformed());
            }
            payload.extend_from_slice(&chunk);
        }
        let decoded = if format.diagnostic() || matches!(format, ResponseFormat::Write) {
            protocol::strict_json(&payload)
        } else {
            serde_json::from_slice(&payload)
        };
        decoded
            .map(|data| (data, payload.len()))
            .map_err(|_| format.malformed())
    }
}
