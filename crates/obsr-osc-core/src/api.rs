//! Async OBS HTTP transport, streaming bodies, and origin-scoped authentication.

mod retry;
mod url;

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ::url::Url;
use bytes::Bytes;
use obsr_model::xml::status::StatusItem;
use obsr_model::xml::{self, ApiStatus};
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue, LOCATION,
    PROXY_AUTHORIZATION, TRANSFER_ENCODING,
};
use reqwest::{Certificate, Client, ClientBuilder, Method, RequestBuilder, Response, StatusCode};
use thiserror::Error;

pub use self::retry::RetryPolicy;
pub use self::url::{ApiUrl, QueryValue};
use crate::auth::{AuthError, Authenticator, DeviceFlowUi};
use crate::config::Host;

const ERROR_BODY_LIMIT: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 10;

/// A failure while preparing or sending an OBS request.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ApiError {
    /// A URL is invalid, unsupported, or contains embedded credentials.
    #[error("invalid HTTP(S) URL")]
    Url,
    /// HTTP must be explicitly enabled in the configuration for that origin.
    #[error("plain HTTP is disabled for {0}; set allow_http=1 for that host")]
    PlainHttp(String),
    /// A redirect could not be followed safely.
    #[error("unsafe or excessive HTTP redirects")]
    Redirect,
    /// OBS returned a non-success status.
    #[error("HTTP Error {}: {}", code.as_u16(), code.canonical_reason().unwrap_or("Unknown status"))]
    Http {
        /// Status of the HTTP response.
        code: StatusCode,
        /// Origin of the server, with no credentials or query.
        origin: String,
        /// Parsed OBS error document, if present.
        status: Option<Box<ApiStatus>>,
        /// Complete response bytes, if available within the error body limit.
        body: Option<HttpErrorBody>,
        /// OBS-specific error code reported in the response headers.
        error_code: Option<String>,
    },
    /// TLS setup or HTTP transport failed.
    #[error(transparent)]
    Transport(reqwest::Error),
    /// Reading a file, certificate, or response stream failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Authentication could not obtain a usable token.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// OBS returned a document that could not be read as the requested DTO.
    #[error(transparent)]
    Xml(#[from] xml::XmlError),
}

/// A bounded HTTP error body whose debug representation does not expose its contents.
pub struct HttpErrorBody(Vec<u8>);

impl std::fmt::Debug for HttpErrorBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpErrorBody([redacted])")
    }
}

impl From<reqwest::Error> for ApiError {
    fn from(error: reqwest::Error) -> Self {
        Self::Transport(error.without_url())
    }
}

impl ApiError {
    /// Return the complete HTTP error body when it did not exceed the size limit.
    #[must_use]
    pub fn http_body(&self) -> Option<&[u8]> {
        match self {
            Self::Http {
                body: Some(body), ..
            } => Some(&body.0),
            _ => None,
        }
    }

    /// Return the `X-Opensuse-Errorcode` value if it is valid text.
    #[must_use]
    pub fn error_code(&self) -> Option<&str> {
        match self {
            Self::Http { error_code, .. } => error_code.as_deref(),
            _ => None,
        }
    }

    /// Return the short summary from an OBS error document.
    pub fn summary(&self) -> Option<&str> {
        let Self::Http {
            status: Some(status),
            ..
        } = self
        else {
            return None;
        };
        status.items.iter().find_map(|item| {
            if let StatusItem::Summary(summary) = item {
                Some(summary.as_str())
            } else {
                None
            }
        })
    }
}

/// Body that can be recreated for an authentication replay.
pub enum RequestBody {
    /// Request without a body.
    Empty,
    /// In-memory bytes, reference counted when replayed.
    Bytes(Bytes),
    /// A file reopened for retries and streamed without buffering in memory.
    File(PathBuf),
}

impl std::fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Empty => "Empty",
            Self::Bytes(_) => "Bytes([redacted])",
            Self::File(_) => "File([redacted])",
        })
    }
}

impl RequestBody {
    /// Build a replayable byte body without copying the input.
    pub fn bytes(value: Vec<u8>) -> Self {
        Self::Bytes(value.into())
    }

    async fn attach(&self, request: RequestBuilder) -> Result<RequestBuilder, ApiError> {
        Ok(match self {
            Self::Empty => request,
            Self::Bytes(bytes) => request.body(bytes.clone()),
            Self::File(path) => {
                let file = tokio::fs::File::open(path).await?;
                let metadata = file.metadata().await?;
                if !metadata.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "upload requires a regular file",
                    )
                    .into());
                }
                request.header(CONTENT_LENGTH, metadata.len()).body(file)
            }
        })
    }
}

/// A client for one configured API origin, or for anonymous HTTPS requests.
pub struct ApiClient {
    host: Option<Host>,
    http: Client,
    verified: Client,
    auth: Option<Authenticator>,
    retry: RetryPolicy,
}

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field(
                "origin",
                &self.host.as_ref().map(|host| host.apiurl.origin()),
            )
            .finish_non_exhaustive()
    }
}

impl ApiClient {
    /// Build a client using host-specific TLS and token settings.
    ///
    /// # Errors
    ///
    /// Returns an error if the server URL or TLS roots are invalid.
    pub fn new(host: Host, token_dir: PathBuf) -> Result<Self, ApiError> {
        Self::for_host(host, token_dir, CiEnvironment::ActiveHost)
    }

    /// Build a client for a secondary configured host without using global CI secrets.
    ///
    /// # Errors
    ///
    /// Returns an error if the server URL or TLS roots are invalid.
    pub fn secondary(host: Host, token_dir: PathBuf) -> Result<Self, ApiError> {
        Self::for_host(host, token_dir, CiEnvironment::Ignore)
    }

    fn for_host(host: Host, token_dir: PathBuf, ci: CiEnvironment) -> Result<Self, ApiError> {
        validate_url(&host.apiurl)?;
        check_http(&host.apiurl, host.allow_http)?;
        let roots = ca_roots(&host)?;
        let verified = builder(&roots).build()?;
        let http = if host.sslcertck {
            verified.clone()
        } else {
            builder(&roots)
                .tls_danger_accept_invalid_certs(true)
                .build()?
        };
        // The API's optional certificate-check override never applies to OAuth credentials.
        let oauth = builder(&roots).timeout(Duration::from_secs(30)).build()?;
        let auth = Authenticator::new(oauth, host.clone(), token_dir);
        let auth = match ci {
            CiEnvironment::ActiveHost => auth,
            CiEnvironment::Ignore => auth.without_ci_env(),
        };
        tracing::info!(origin = %host.apiurl.origin().ascii_serialization(), "using configured OBS API");
        Ok(Self {
            host: Some(host),
            http,
            verified,
            auth: Some(auth),
            retry: RetryPolicy::default(),
        })
    }

    /// Build a client that cannot send configured credentials.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP transport cannot initialize.
    pub fn anonymous() -> Result<Self, ApiError> {
        let http = builder(&[]).build()?;
        Ok(Self {
            host: None,
            verified: http.clone(),
            http,
            auth: None,
            retry: RetryPolicy::default(),
        })
    }

    /// Override retry delays without changing the host's `http_retries` budget.
    #[must_use]
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry = policy;
        self
    }

    pub(crate) fn retry_policy(&self) -> RetryPolicy {
        self.retry
    }

    /// Access the authenticator for explicit login, logout, or identity display.
    pub fn authenticator(&self) -> Option<&Authenticator> {
        self.auth.as_ref()
    }

    /// Probe the configured API for authentication discovery without sending credentials.
    ///
    /// # Errors
    ///
    /// Returns an error if the environment access token is invalid or the API cannot be reached.
    pub async fn login_challenge(&self) -> Result<HeaderMap, ApiError> {
        if let Some(auth) = &self.auth {
            let _ = auth.env_token()?;
        }
        let Some(host) = self.host.as_ref() else {
            return Ok(HeaderMap::new());
        };
        if host.issuer.is_some() {
            return Ok(HeaderMap::new());
        }
        let response = self
            .verified
            .get(host.apiurl.clone())
            .timeout(Duration::from_secs(30))
            .send()
            .await?;
        Ok(if response.status() == StatusCode::UNAUTHORIZED {
            response.headers().clone()
        } else {
            HeaderMap::new()
        })
    }

    /// Send a request; replay at most once after a same-origin authentication challenge.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe URLs/redirects, non-success responses, I/O or authentication failures.
    pub async fn send(
        &self,
        method: Method,
        url: Url,
        headers: &HeaderMap,
        body: &RequestBody,
        ui: Option<&(dyn DeviceFlowUi + Sync)>,
    ) -> Result<Response, ApiError> {
        self.send_with_replay(method, url, headers, body, ui, true)
            .await
    }

    /// Send a conditional mutation without following redirects or replaying authentication.
    pub(crate) async fn send_once(
        &self,
        method: Method,
        url: Url,
        headers: &HeaderMap,
        body: &RequestBody,
    ) -> Result<Response, ApiError> {
        self.send_with_replay(method, url, headers, body, None, false)
            .await
    }

    async fn send_with_replay(
        &self,
        method: Method,
        url: Url,
        headers: &HeaderMap,
        body: &RequestBody,
        ui: Option<&(dyn DeviceFlowUi + Sync)>,
        replay: bool,
    ) -> Result<Response, ApiError> {
        validate_url(&url)?;
        let host = self
            .host
            .as_ref()
            .filter(|host| host.apiurl.origin() == url.origin());
        check_http(&url, host.is_some_and(|host| host.allow_http))?;
        let mut request_headers = host.map_or_else(HeaderMap::new, |host| host.headers.clone());
        for (name, value) in headers {
            if host.is_some() || ![AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION].contains(name) {
                request_headers.insert(name.clone(), value.clone());
            }
        }
        request_headers
            .entry(ACCEPT)
            .or_insert(HeaderValue::from_static("application/xml"));
        if method == Method::PUT || method == Method::POST {
            let content_type = if method == Method::POST && matches!(body, RequestBody::Empty) {
                "application/x-www-form-urlencoded"
            } else {
                "application/xml; charset=utf-8"
            };
            request_headers
                .entry(CONTENT_TYPE)
                .or_insert(HeaderValue::from_static(content_type));
        }
        if let Some(value) = request_headers.get_mut(AUTHORIZATION) {
            value.set_sensitive(true);
        }
        // The replayable body owns framing, including after a redirect changes the method.
        request_headers.remove(CONTENT_LENGTH);
        request_headers.remove(TRANSFER_ENCODING);
        let auth = host
            .and(self.auth.as_ref())
            .filter(|_| !request_headers.contains_key(AUTHORIZATION));
        let token = if let Some(auth) = auth {
            auth.token().await?
        } else {
            None
        };
        let request = Request {
            method,
            url,
            headers: &request_headers,
            body,
            retries: if replay {
                host.map_or(0, |host| host.http_retries)
            } else {
                0
            },
            allow_http: host.is_some_and(|host| host.allow_http),
            follow_redirects: replay,
        };
        let (mut response, same_origin) = self.execute(&request, token.as_deref()).await?;
        if replay
            && let Some(auth) = auth
            && same_origin
            && response.status() == StatusCode::UNAUTHORIZED
        {
            // Do not let an unverified TLS peer nominate the recipient of OAuth secrets.
            let fallback = HeaderMap::new();
            let challenge =
                if host.is_some_and(|host| !host.sslcertck && host.apiurl.scheme() == "https") {
                    &fallback
                } else {
                    response.headers()
                };
            if let Some(token) = auth
                .after_unauthorized(challenge, token.as_deref(), ui)
                .await?
            {
                (response, _) = self.execute(&request, Some(&token)).await?;
            }
        }
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(http_error(response).await)
        }
    }

    // This credential must not share the management transport's custom headers,
    // redirect handling, authentication refresh, or retry loop.
    pub(crate) async fn send_operation_trigger(
        &self,
        url: Url,
        mut authorization: HeaderValue,
    ) -> Result<Response, ApiError> {
        validate_url(&url)?;
        let host = self
            .host
            .as_ref()
            .filter(|host| host.apiurl.origin() == url.origin())
            .ok_or(ApiError::Url)?;
        check_http(&url, host.allow_http)?;
        authorization.set_sensitive(true);
        let response = self
            .http
            .request(Method::POST, url)
            .header(AUTHORIZATION, authorization)
            .header(CONTENT_TYPE, "application/octet-stream")
            .send()
            .await?;
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(http_error(response).await)
        }
    }

    /// Decode a successful XML response using shared OBS DTOs.
    ///
    /// # Errors
    ///
    /// Returns an error on response I/O, non-UTF-8, or invalid XML.
    pub async fn decode_xml<T: serde::de::DeserializeOwned>(
        response: Response,
    ) -> Result<T, ApiError> {
        let bytes = response.bytes().await?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(xml::from_str(text)?)
    }

    async fn execute(
        &self,
        request: &Request<'_>,
        token: Option<&str>,
    ) -> Result<(Response, bool), ApiError> {
        let mut url = request.url.clone();
        let mut method = &request.method;
        let mut body = request.body;
        let mut same_origin = true;
        let mut remaining = if retryable(method) {
            request.retries
        } else {
            0
        };
        for redirects in 0..=MAX_REDIRECTS {
            let client = if same_origin {
                &self.http
            } else {
                &self.verified
            };
            let response = loop {
                let mut outgoing = client.request(method.clone(), url.clone());
                if same_origin {
                    outgoing = outgoing.headers(request.headers.clone());
                    if let Some(token) = token {
                        outgoing = outgoing.bearer_auth(token);
                    }
                }
                let outgoing = body.attach(outgoing).await?.build()?;
                tracing::debug!(%method, origin = %url.origin().ascii_serialization(), "sending OBS request");
                tracing::trace!(
                    header_count = outgoing.headers().len(),
                    "OBS request metadata (values omitted)"
                );
                match client.execute(outgoing).await {
                    Ok(response) if remaining > 0 && transient(response.status()) => {
                        let status = response.status();
                        let retry_after = retry::retry_after(response.headers());
                        drop(response);
                        remaining -= 1;
                        self.retry
                            .backoff(request.retries - remaining, retry_after, Some(status))
                            .await;
                    }
                    Err(error) if remaining > 0 && error.is_connect() => {
                        remaining -= 1;
                        self.retry
                            .backoff(request.retries - remaining, None, None)
                            .await;
                    }
                    result => break result?,
                }
            };
            tracing::debug!(status = %response.status(), "received OBS response");
            tracing::trace!(
                header_count = response.headers().len(),
                "OBS response metadata (values omitted)"
            );
            if !request.follow_redirects {
                return Ok((response, same_origin));
            }
            let Some(location) = response.headers().get(LOCATION) else {
                return Ok((response, same_origin));
            };
            match response.status() {
                StatusCode::SEE_OTHER | StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND => {
                    if *method != Method::HEAD && *method != Method::GET {
                        method = &Method::GET;
                        body = &RequestBody::Empty;
                    }
                }
                StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => {}
                _ => return Ok((response, same_origin)),
            }
            let next = url
                .join(location.to_str().map_err(|_| ApiError::Redirect)?)
                .map_err(|_| ApiError::Redirect)?;
            validate_url(&next)?;
            same_origin &= next.origin() == url.origin();
            check_http(&next, request.allow_http && url.scheme() == "http")?;
            if redirects == MAX_REDIRECTS || (!same_origin && !matches!(body, RequestBody::Empty)) {
                return Err(ApiError::Redirect);
            }
            url = next;
        }
        Err(ApiError::Redirect)
    }
}

enum CiEnvironment {
    ActiveHost,
    Ignore,
}

struct Request<'a> {
    method: Method,
    url: Url,
    headers: &'a HeaderMap,
    body: &'a RequestBody,
    retries: u32,
    allow_http: bool,
    follow_redirects: bool,
}

fn retryable(method: &Method) -> bool {
    method == Method::GET || method == Method::HEAD
}

fn transient(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    )
}

fn builder(roots: &[Certificate]) -> ClientBuilder {
    Client::builder()
        .user_agent(concat!("obsr-osc/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .tls_backend_rustls()
        .tls_certs_merge(roots.iter().cloned())
}

fn certificates(path: &Path) -> Result<Vec<Certificate>, ApiError> {
    let data = std::fs::read(path)?;
    let certificates = Certificate::from_pem_bundle(&data)?;
    if certificates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CA file contains no PEM certificates",
        )
        .into());
    }
    Ok(certificates)
}

fn ca_roots(host: &Host) -> Result<Vec<Certificate>, ApiError> {
    let mut roots = Vec::new();
    if let Some(path) = &host.cafile {
        roots.extend(certificates(path)?);
    }
    if let Some(path) = &host.capath {
        for entry in std::fs::read_dir(path)? {
            let path = entry?.path();
            if path.is_file()
                && let Ok(certs) = certificates(&path)
            {
                roots.extend(certs);
            }
        }
    }
    Ok(roots)
}

fn check_http(url: &Url, allow_http: bool) -> Result<(), ApiError> {
    if url.scheme() == "http" && !allow_http {
        Err(ApiError::PlainHttp(url.origin().ascii_serialization()))
    } else {
        Ok(())
    }
}

fn validate_url(url: &Url) -> Result<(), ApiError> {
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ApiError::Url);
    }
    Ok(())
}

async fn http_error(mut response: Response) -> ApiError {
    let code = response.status();
    let origin = response.url().origin().ascii_serialization();
    let error_code = response
        .headers()
        .get("x-opensuse-errorcode")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut bytes = Vec::new();
    let body = loop {
        match response.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= ERROR_BODY_LIMIT - bytes.len() => {
                bytes.extend_from_slice(&chunk)
            }
            Ok(None) => break Some(HttpErrorBody(bytes)),
            _ => break None,
        }
    };
    let status = body.as_ref().and_then(|body| {
        std::str::from_utf8(&body.0)
            .ok()
            .and_then(|text| xml::from_str(text).ok())
            .map(Box::new)
    });
    ApiError::Http {
        code,
        origin,
        status,
        body,
        error_code,
    }
}
