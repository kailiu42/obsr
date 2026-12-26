//! Trusted setup and data-transfer stages of an isolated planner Job.

use std::{io, time::Duration};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_yocto::context::ContextInputs;
use reqwest::{Client, ClientBuilder, Response, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep_until, timeout_at};

pub(crate) mod prepare;
pub(crate) mod proxy;
pub(crate) mod send;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrepareSpec {
    pub(crate) inputs: ContextInputs,
    pub(crate) request: serde_json::Value,
    pub(crate) parse_cache_max_bytes: u64,
    pub(crate) previous_context_id: Option<i64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) fetch_manifest: bool,
}

const RETRY_DELAY: Duration = Duration::from_secs(1);
const SMALL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

enum TransferMode {
    Bounded(Duration),
    DownloadSender,
}

impl TransferMode {
    fn client_builder(self) -> ClientBuilder {
        let client = Client::builder()
            .https_only(true)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5));
        match self {
            Self::Bounded(timeout) => client.read_timeout(timeout),
            // Reqwest also applies the read timeout while sending the request
            // body, before the controller can acknowledge it.
            Self::DownloadSender => client,
        }
    }
}

struct TransferClient {
    client: Client,
    origin: Url,
    authorization: header::HeaderValue,
    retry: Duration,
}

impl TransferClient {
    async fn load() -> Result<Self> {
        Self::load_for(TransferMode::Bounded(SMALL_REQUEST_TIMEOUT)).await
    }

    async fn load_for(mode: TransferMode) -> Result<Self> {
        let origin = Url::parse(&std::env::var("OBSR_PLANNER_TRANSFER_URL")?)?;
        ensure!(
            origin.scheme() == "https"
                && origin.host().is_some()
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none(),
            "invalid planner transfer origin"
        );
        let ticket = tokio::fs::read_to_string("/obsr/ticket/token")
            .await
            .context("read planner transfer ticket")?;
        ensure!(
            ticket.len() == 64 && ticket.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid planner transfer ticket"
        );
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {ticket}"))?;
        authorization.set_sensitive(true);
        let certs = tokio::fs::read("/obsr/tls/ca.crt")
            .await
            .context("read planner transfer CA")?;
        let roots = reqwest::Certificate::from_pem_bundle(&certs)?;
        ensure!(!roots.is_empty(), "missing planner transfer CA");
        let retry_seconds: u64 = std::env::var("OBSR_PLANNER_RETRY_SECONDS")?.parse()?;
        let client = mode.client_builder().tls_certs_only(roots).build()?;
        Ok(Self {
            client,
            origin,
            authorization,
            retry: Duration::from_secs(retry_seconds),
        })
    }

    fn url(&self, segments: &[&str]) -> Result<Url> {
        let mut url = self.origin.clone();
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("invalid planner transfer origin"))?
            .clear()
            .extend(segments.iter().copied());
        Ok(url)
    }

    async fn request(&self, request: reqwest::RequestBuilder) -> Result<Response> {
        self.request_replaying(|| {
            request
                .try_clone()
                .context("planner transfer request must be replayable")
        })
        .await
    }

    async fn request_replaying(
        &self,
        mut request: impl FnMut() -> Result<reqwest::RequestBuilder>,
    ) -> Result<Response> {
        let start = Instant::now();
        let deadline = start
            .checked_add(self.retry.max(Duration::from_secs(1)))
            .context("invalid planner transfer retry window")?;
        loop {
            let attempt = request()?
                .header(header::AUTHORIZATION, self.authorization.clone())
                .header(header::ACCEPT_ENCODING, "identity")
                .build()?;
            let outcome = timeout_at(deadline, self.client.execute(attempt)).await;
            let now = Instant::now();
            match outcome {
                Ok(Ok(response)) if now >= deadline || !retry_status(response.status()) => {
                    return Ok(response);
                }
                Ok(Err(error)) if now >= deadline => {
                    return Err(error.without_url()).context("planner transfer request failed");
                }
                Err(_) if now >= deadline => bail!("planner transfer request timed out"),
                _ => sleep_until(deadline.min(now + RETRY_DELAY)).await,
            }
        }
    }

    async fn get(&self, segments: &[&str]) -> Result<Response> {
        self.request(self.client.get(self.url(segments)?)).await
    }
}

fn retry_status(status: StatusCode) -> bool {
    // A restarted controller may accept connections before restoring tickets.
    status.is_server_error()
        || matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS
        )
}

async fn bounded_body(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response
            .content_length()
            .is_none_or(|len| len <= limit as u64),
        "planner transfer response exceeds its limit"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= limit - body.len(),
            "planner transfer response exceeds its limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn stream_error(error: reqwest::Error) -> io::Error {
    io::Error::other(error.without_url())
}
