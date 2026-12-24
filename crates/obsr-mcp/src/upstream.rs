use std::{fs, time::Duration};

use anyhow::{Context as _, Result, ensure};
use axum::http::{HeaderValue, Method, StatusCode, header};
use reqwest::{Certificate, Client, Identity, Url, redirect, retry};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{Config, origin};

#[cfg(test)]
pub(crate) mod tests;

const CONNECT: Duration = Duration::from_secs(2);
const CALL: Duration = Duration::from_secs(15);
const IO: Duration = Duration::from_secs(30);
const RESPONSE_LIMIT: usize = 64 * 1024;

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
pub(crate) enum ReadOp {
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

    fn network(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::new(StatusCode::GATEWAY_TIMEOUT)
        } else {
            Self::dependency()
        }
    }

    pub(crate) fn code(self) -> &'static str {
        match self.status {
            StatusCode::UNAUTHORIZED => "invalid_token",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::NOT_FOUND => "not_found",
            StatusCode::CONFLICT => "conflict",
            StatusCode::TOO_MANY_REQUESTS => "rate_limited",
            StatusCode::GATEWAY_TIMEOUT => "timeout",
            _ => "unavailable",
        }
    }
}

/// The only business egress: every operation has a typed response and a fixed GET.
pub(crate) struct Api {
    client: Client,
    origin: Url,
}

impl Api {
    pub(crate) fn new(config: &Config) -> Result<Self> {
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
            .connect_timeout(CONNECT)
            .read_timeout(IO)
            .timeout(CALL)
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
        self.get(ReadOp::Principal, mode, authorization, trace)
            .await
    }

    pub(crate) async fn about(
        &self,
        mode: Mode,
        authorization: HeaderValue,
        trace: Uuid,
    ) -> Result<(About, usize), Failure> {
        self.get(ReadOp::About, mode, authorization, trace).await
    }

    async fn get<T: DeserializeOwned>(
        &self,
        op: ReadOp,
        mode: Mode,
        authorization: HeaderValue,
        trace: Uuid,
    ) -> Result<(T, usize), Failure> {
        let path = op.path(mode);
        let mut url = self.origin.clone();
        url.set_path(path);
        let request = self
            .client
            .get(url)
            .header(header::AUTHORIZATION, authorization)
            .header(header::ACCEPT, "application/json")
            .header("x-request-id", trace.to_string())
            .build()
            .map_err(Failure::network)?;
        if request.method() != Method::GET
            || request.url().origin() != self.origin.origin()
            || request.url().path() != path
            || request.url().query().is_some()
            || request.url().fragment().is_some()
        {
            return Err(Failure::dependency());
        }
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(Failure::network)?;
        match response.status() {
            StatusCode::OK => {}
            status @ (StatusCode::UNAUTHORIZED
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
            _ => return Err(Failure::dependency()),
        }
        if !response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(crate::protocol::is_json)
            || response
                .content_length()
                .is_some_and(|n| n > RESPONSE_LIMIT as u64)
        {
            return Err(Failure::dependency());
        }
        let mut payload = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(Failure::network)? {
            if chunk.len() > RESPONSE_LIMIT - payload.len() {
                return Err(Failure::dependency());
            }
            payload.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&payload)
            .map(|data| (data, payload.len()))
            .map_err(|_| Failure::dependency())
    }
}
