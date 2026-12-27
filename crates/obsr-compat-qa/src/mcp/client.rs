use std::{
    net::SocketAddr,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Certificate, ClientBuilder, StatusCode, Url, header::HeaderMap};
use serde_json::{Value, json};

pub(super) const VERSION: &str = "2026-07-28";
const MAX_REPLY: usize = 2 * 1024 * 1024;

pub(super) struct Client {
    origin: Url,
    http: reqwest::Client,
    transport: Transport,
    next_id: AtomicU64,
}

struct Transport {
    certs: Vec<Certificate>,
    resolve: Option<(SocketAddr, Vec<String>)>,
}

impl Transport {
    fn load(origin: &Url, ca: Option<&Path>) -> Result<Self> {
        let certs = if let Some(ca) = ca {
            let bytes = std::fs::read(ca).context("read disposable cluster CA")?;
            let certs = Certificate::from_pem_bundle(&bytes)?;
            ensure!(
                !certs.is_empty(),
                "disposable cluster CA contains no certificates"
            );
            certs
        } else {
            Vec::new()
        };
        let resolve = if let Ok(address) = std::env::var("OBSR_MCP_RESOLVE") {
            let ip = address.parse().context("invalid OBSR_MCP_RESOLVE IP")?;
            let mut hosts = vec![origin.host_str().context("MCP host")?.to_owned()];
            for name in ["OBSR_MCP_API_URL", "OBSR_MCP_BFF_URL", "OBSR_MCP_ISSUER"] {
                if let Ok(url) = std::env::var(name) {
                    let url = Url::parse(&url).with_context(|| format!("invalid {name}"))?;
                    let host = url.host_str().context("fixture URL has no host")?;
                    hosts.push(host.to_owned());
                }
            }
            Some((SocketAddr::new(ip, 0), hosts))
        } else {
            None
        };
        Ok(Self { certs, resolve })
    }

    fn builder(&self) -> ClientBuilder {
        let mut builder = reqwest::Client::builder()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .tls_certs_merge(self.certs.iter().cloned());
        if let Some((address, hosts)) = &self.resolve {
            builder = builder.no_proxy();
            for host in hosts {
                builder = builder.resolve(host, *address);
            }
        }
        builder
    }
}

pub(super) struct Reply {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    pub(super) body: Value,
}

impl Client {
    pub(super) fn new(origin: &str, ca: Option<&Path>) -> Result<Self> {
        let origin = Url::parse(origin).context("invalid MCP origin")?;
        ensure!(
            matches!(origin.scheme(), "https" | "http")
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none(),
            "MCP URL must be a bare HTTP origin"
        );
        let transport = Transport::load(&origin, ca)?;
        Ok(Self {
            origin,
            http: transport.builder().build()?,
            transport,
            next_id: AtomicU64::new(1),
        })
    }

    pub(super) fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub(super) fn http1(&self) -> Result<reqwest::Client> {
        Ok(self.transport.builder().http1_only().build()?)
    }

    pub(super) fn url(&self, path: &str) -> Result<Url> {
        ensure!(
            path.starts_with('/') && !path.starts_with("//"),
            "expected an absolute path"
        );
        let url = self.origin.join(path)?;
        ensure!(
            url.origin() == self.origin.origin(),
            "request changed origin"
        );
        Ok(url)
    }

    pub(super) async fn rpc(
        &self,
        path: &str,
        token: Option<&str>,
        method: &str,
        mut params: Value,
    ) -> Result<Reply> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let url = self.url(path)?;
        let mut request = self
            .http
            .post(url)
            .header("Origin", self.origin.origin().ascii_serialization())
            .header("Accept", "application/json, text/event-stream")
            .header("Mcp-Protocol-Version", VERSION)
            .header("Mcp-Method", method);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if method == "tools/call" {
            request = request.header("Mcp-Name", params["name"].as_str().context("tool name")?);
        }
        params
            .as_object_mut()
            .context("JSON-RPC params must be an object")?
            .entry("_meta")
            .or_insert_with(|| json!({
                "io.modelcontextprotocol/protocolVersion": VERSION,
                "io.modelcontextprotocol/clientInfo": {"name": "obsr-compat-qa", "version": env!("CARGO_PKG_VERSION")},
                "io.modelcontextprotocol/clientCapabilities": {}
            }));
        let msg = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let mut response = request
            .json(&msg)
            .send()
            .await
            .map_err(|err| err.without_url())
            .with_context(|| format!("MCP {method} {path}"))?;
        let status = response.status();
        let headers = response.headers().clone();
        let media_type = headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .map(|h| h.split(';').next().unwrap_or_default());
        let mut bytes = Vec::new();
        let body = if media_type == Some("text/event-stream") {
            read_sse(&mut response, id).await?
        } else {
            while let Some(chunk) = response.chunk().await.map_err(|err| err.without_url())? {
                ensure!(
                    chunk.len() <= MAX_REPLY - bytes.len(),
                    "MCP response exceeds evidence limit"
                );
                bytes.extend_from_slice(&chunk);
            }
            if media_type == Some("application/json") {
                let body: Value = serde_json::from_slice(&bytes)
                    .map_err(|_| anyhow::anyhow!("invalid MCP JSON with HTTP {status}"))?;
                check_envelope(&body, id)?;
                body
            } else {
                ensure!(!status.is_success(), "unexpected MCP success media type");
                Value::Null
            }
        };
        Ok(Reply {
            status,
            headers,
            body,
        })
    }
}

impl Reply {
    pub(super) fn data(&self) -> Result<&Value> {
        ensure!(
            self.status.is_success() && self.body["result"]["isError"] != true,
            "MCP tool failed (HTTP {}, RPC code {:?}, upstream status {:?})",
            self.status,
            self.body["error"]["code"].as_i64(),
            self.body["result"]["structuredContent"]["upstream_status"].as_u64(),
        );
        self.body["result"]["structuredContent"]
            .get("data")
            .context("missing MCP data")
    }

    pub(super) fn trace(&self) -> Result<uuid::Uuid> {
        self.headers
            .get("x-request-id")
            .context("missing MCP trace header")?
            .to_str()?
            .parse()
            .context("invalid MCP trace header")
    }
}

fn check_envelope(body: &Value, id: u64) -> Result<()> {
    // Transport errors may reject a request before its ID can be parsed.
    ensure!(
        body["jsonrpc"] == "2.0"
            && (body["id"] == id || body["id"].is_null() && body.get("error").is_some())
            && (body.get("result").is_some() ^ body.get("error").is_some()),
        "invalid MCP response envelope"
    );
    Ok(())
}

async fn read_sse(response: &mut reqwest::Response, id: u64) -> Result<Value> {
    let mut events = Events::default();
    while let Some(event) = events.next(response).await? {
        if event.get("method").is_none() {
            check_envelope(&event, id)?;
            return Ok(event);
        }
        ensure!(
            event["jsonrpc"] == "2.0" && event.get("id").is_none(),
            "invalid MCP progress event"
        );
    }
    bail!("MCP event stream closed without an RPC result")
}

#[derive(Default)]
pub(super) struct Events {
    pending: Vec<u8>,
    data: Vec<u8>,
    consumed: usize,
    total: usize,
}

impl Events {
    pub(super) async fn next(&mut self, response: &mut reqwest::Response) -> Result<Option<Value>> {
        loop {
            for line in self.pending[self.consumed..].split_inclusive(|b| *b == b'\n') {
                let Some(line) = line.strip_suffix(b"\n") else {
                    break;
                };
                self.consumed += line.len() + 1;
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if let Some(value) = line.strip_prefix(b"data:") {
                    if !self.data.is_empty() {
                        self.data.push(b'\n');
                    }
                    self.data
                        .extend_from_slice(value.strip_prefix(b" ").unwrap_or(value));
                } else if line.is_empty() && !self.data.is_empty() {
                    let event = serde_json::from_slice(&self.data)
                        .map_err(|_| anyhow::anyhow!("invalid MCP event JSON"))?;
                    self.data.clear();
                    return Ok(Some(event));
                }
            }
            self.pending.drain(..self.consumed);
            self.consumed = 0;
            let Some(chunk) = response.chunk().await.map_err(|err| err.without_url())? else {
                return Ok(None);
            };
            ensure!(
                chunk.len() <= MAX_REPLY - self.total,
                "MCP event stream exceeds evidence limit"
            );
            self.total += chunk.len();
            self.pending.extend_from_slice(&chunk);
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, http::header, response::IntoResponse, routing::post};

    use super::*;

    #[tokio::test]
    async fn ignores_progress_but_requires_matching_sse_result() -> Result<()> {
        let router = Router::new()
            .route("/", post(|| async {
                ([(header::CONTENT_TYPE, "text/event-stream")], concat!(
                    ": progress\r\n\r\n",
                    "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\r\n\r\n",
                    "data: {\"jsonrpc\":\"2.0\",\n",
                    "data: \"id\":1,\"result\":{\"tools\":[]}}\n\n"
                )).into_response()
            }))
            .route("/wrong", post(|| async {
                ([(header::CONTENT_TYPE, "text/event-stream")],
                    "data: {\"jsonrpc\":\"2.0\",\"id\":999,\"result\":{}}\n\n")
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let client = Client::new(&origin, None)?;
        let reply = client.rpc("/", None, "tools/list", json!({})).await?;
        assert_eq!(reply.body["result"]["tools"], json!([]));
        assert!(
            client
                .rpc("/wrong", None, "tools/list", json!({}))
                .await
                .is_err()
        );
        server.abort();
        Ok(())
    }
}
