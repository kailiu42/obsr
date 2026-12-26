//! In-cluster Kubernetes JSON requests and pod logs using projected service-account credentials.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::{Certificate, Method, RequestBuilder, Response, StatusCode, header};
use serde_json::Value;
use url::{Position, Url};

const SA_ROOT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const API_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_API_BYTES: usize = 4 * 1024 * 1024;
const MERGE_PATCH: &str = "application/merge-patch+json";

mod workload;

pub use workload::{STRICT_CREATE, job_owner_reference};

/// Accept header for a single partial object.
pub const METADATA: &str = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";
/// Accept header for a list of partial objects.
pub const METADATA_LIST: &str = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";

/// Kubernetes client failure without request URLs, response bodies, or underlying errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// An environment variable or projected file needed at startup was unavailable.
    Environment,
    /// The service address or trust bundle was invalid.
    InvalidConfig,
    /// A request could not be constructed or sent.
    Transport,
    /// The server returned a non-success HTTP status.
    Status(StatusCode),
    /// The response was malformed, unreadable, or exceeded a client limit.
    Response,
    /// A partial metadata list did not have the required kind.
    UnexpectedKind,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Environment => "Kubernetes API environment is unavailable",
            Self::InvalidConfig => "invalid Kubernetes API configuration",
            Self::Transport => "Kubernetes API transport failed",
            Self::Status(status) => return write!(f, "Kubernetes API returned HTTP {status}"),
            Self::Response => "invalid Kubernetes API response",
            Self::UnexpectedKind => "unexpected Kubernetes API response kind",
        })
    }
}

impl std::error::Error for Error {}

/// HTTPS client for the cluster service address, authenticated with a rotating projected token.
pub struct Client {
    http: reqwest::Client,
    server: Url,
    namespace: String,
    token_path: PathBuf,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Load the in-cluster service address, projected namespace, and exclusive trust roots.
    ///
    /// `accept_namespace` checks the trimmed projected namespace before the client
    /// loads its trust roots. Use `|_| true` when no namespace policy applies.
    ///
    /// # Errors
    ///
    /// Returns an error if the in-cluster configuration cannot be read, validated, or used.
    pub async fn in_cluster(accept_namespace: impl FnOnce(&str) -> bool) -> Result<Self, Error> {
        let host = cluster_env("KUBERNETES_SERVICE_HOST")?;
        let port = cluster_env("KUBERNETES_SERVICE_PORT_HTTPS")?;
        let address = SocketAddr::new(
            host.parse().map_err(|_| Error::InvalidConfig)?,
            port.parse().map_err(|_| Error::InvalidConfig)?,
        );
        Self::from_projected_account(address, Path::new(SA_ROOT), accept_namespace).await
    }

    /// Load projected service-account credentials for an explicitly configured API address.
    ///
    /// The caller must supply the trusted cluster service address and projection root. The
    /// supplied address is used as the HTTPS origin, and only the projected CA bundle is trusted.
    ///
    /// # Errors
    ///
    /// Returns an error if the address, namespace, or trust bundle is rejected or the projection
    /// cannot be read.
    pub async fn from_projected_account(
        address: SocketAddr,
        root: &Path,
        accept_namespace: impl FnOnce(&str) -> bool,
    ) -> Result<Self, Error> {
        if address.port() == 0 || !usable_ip(address.ip()) {
            return Err(Error::InvalidConfig);
        }
        let namespace = tokio::fs::read_to_string(root.join("namespace"))
            .await
            .map_err(|_| Error::Environment)?;
        if !accept_namespace(namespace.trim()) {
            return Err(Error::InvalidConfig);
        }
        let ca = tokio::fs::read(root.join("ca.crt"))
            .await
            .map_err(|_| Error::Environment)?;
        Self::new(address, namespace, root.join("token"), &ca)
    }

    fn new(
        address: SocketAddr,
        namespace: String,
        token_path: PathBuf,
        ca: &[u8],
    ) -> Result<Self, Error> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .tls_certs_only(ca_certificates(ca)?)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(API_TIMEOUT)
            .build()
            .map_err(|_| Error::Environment)?;
        Ok(Self {
            http,
            server: Url::parse(&format!("https://{address}")).map_err(|_| Error::InvalidConfig)?,
            namespace,
            token_path,
        })
    }

    /// Namespace from the projected service-account file, without surrounding whitespace.
    #[must_use]
    pub fn namespace(&self) -> &str {
        self.namespace.trim()
    }

    /// Send a request to an absolute API path, reading the current token for that request.
    ///
    /// # Errors
    ///
    /// Returns an error if the request cannot be sent or the server returns a non-success status.
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
        accept: Option<&str>,
    ) -> Result<Response, Error> {
        let mut url = self.api_url(path)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        let mut request = self
            .request_builder(method, url)
            .await?
            .timeout(API_TIMEOUT);
        if let Some(accept) = accept {
            request = request.header(header::ACCEPT, accept);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        send(request).await
    }

    /// Apply a JSON merge patch and decode the updated Kubernetes object.
    ///
    /// # Errors
    ///
    /// Returns a request or JSON response error.
    pub async fn merge_patch(&self, path: &str, body: &Value) -> Result<Value, Error> {
        let request = self
            .request_builder(Method::PATCH, self.api_url(path)?)
            .await?
            .timeout(API_TIMEOUT)
            .header(header::CONTENT_TYPE, MERGE_PATCH)
            .json(body);
        decode(send(request).await?).await
    }

    /// Follow a pod container's available logs, yielding bytes incrementally.
    ///
    /// Opening the stream is subject to the API deadline. Once open, the stream has no total
    /// timeout. Drop the returned handle to stop following the logs.
    ///
    /// # Errors
    ///
    /// Returns a request error if the stream cannot be opened or the API rejects the request.
    pub async fn follow_pod_logs(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
    ) -> Result<PodLogs, Error> {
        self.pod_logs(namespace, pod, container, "true").await
    }

    /// Read the available pod container logs without waiting for new output.
    ///
    /// As with [`Self::follow_pod_logs`], only opening the stream has an API deadline.
    ///
    /// # Errors
    ///
    /// Returns a request error if the stream cannot be opened or the API rejects the request.
    pub async fn snapshot_pod_logs(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
    ) -> Result<PodLogs, Error> {
        self.pod_logs(namespace, pod, container, "false").await
    }

    async fn pod_logs(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
        follow: &str,
    ) -> Result<PodLogs, Error> {
        let mut url = self.server.clone();
        url.path_segments_mut()
            .map_err(|()| Error::Transport)?
            .clear()
            .extend(["api", "v1", "namespaces", namespace, "pods", pod, "log"]);
        url.query_pairs_mut()
            .append_pair("container", container)
            .append_pair("follow", follow);
        let request = self.request_builder(Method::GET, url).await?;
        let response = tokio::time::timeout(API_TIMEOUT, send(request))
            .await
            .map_err(|_| Error::Transport)??;
        Ok(PodLogs { response })
    }

    fn api_url(&self, path: &str) -> Result<Url, Error> {
        if !path.starts_with('/') {
            return Err(Error::Transport);
        }
        Url::parse(&format!("{}{path}", &self.server[..Position::BeforePath]))
            .map_err(|_| Error::Transport)
    }

    async fn request_builder(&self, method: Method, url: Url) -> Result<RequestBuilder, Error> {
        let token = tokio::fs::read_to_string(&self.token_path)
            .await
            .map_err(|_| Error::Transport)?;
        Ok(self.http.request(method, url).bearer_auth(token.trim()))
    }

    /// Fetch and decode a single Kubernetes object as JSON.
    ///
    /// # Errors
    ///
    /// Returns a request or JSON response error.
    pub async fn get(&self, path: &str) -> Result<Value, Error> {
        decode(self.request(Method::GET, path, &[], None, None).await?).await
    }

    /// Fetch list items in page order, following Kubernetes continuation tokens.
    ///
    /// # Errors
    ///
    /// Returns an error if a page cannot be read, has the wrong metadata kind, or violates
    /// the pagination contract.
    pub async fn list(
        &self,
        path: &str,
        query: &[(&str, &str)],
        accept: Option<&str>,
    ) -> Result<Vec<Value>, Error> {
        let mut items = Vec::new();
        let mut cursor = String::new();
        loop {
            let mut query = query.to_vec();
            query.push(("limit", "100"));
            if !cursor.is_empty() {
                query.push(("continue", cursor.as_str()));
            }
            let mut page = decode(
                self.request(Method::GET, path, &query, None, accept)
                    .await?,
            )
            .await?;
            if accept == Some(METADATA_LIST) && page["kind"] != "PartialObjectMetadataList" {
                return Err(Error::UnexpectedKind);
            }
            let next = page["metadata"]["continue"].as_str().unwrap_or("");
            if !next.is_empty() && (next == cursor || items.len() >= 1000) {
                return Err(Error::Response);
            }
            cursor = next.to_owned();
            let Some(Value::Array(mut page_items)) = page.get_mut("items").map(Value::take) else {
                return Err(Error::Response);
            };
            items.append(&mut page_items);
            if cursor.is_empty() {
                return Ok(items);
            }
        }
    }
}

/// An open pod log response that can be read incrementally without buffering the full stream.
pub struct PodLogs {
    response: Response,
}

impl fmt::Debug for PodLogs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PodLogs").finish_non_exhaustive()
    }
}

impl PodLogs {
    /// Read the next chunk, or return `None` at end of stream.
    ///
    /// Chunk boundaries do not correspond to lines or UTF-8 characters.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Response`] if the body cannot be read.
    pub async fn chunk(&mut self) -> Result<Option<impl AsRef<[u8]> + Send + use<>>, Error> {
        self.response.chunk().await.map_err(|_| Error::Response)
    }
}

async fn send(request: RequestBuilder) -> Result<Response, Error> {
    let response = request.send().await.map_err(|_| Error::Transport)?;
    let status = response.status();
    if !status.is_success() {
        return Err(Error::Status(status));
    }
    Ok(response)
}

fn cluster_env(key: &str) -> Result<String, Error> {
    std::env::var(key).map_err(|_| Error::Environment)
}

/// Parse a nonempty PEM certificate bundle.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] if the bundle is malformed or empty.
pub fn ca_certificates(pem: &[u8]) -> Result<Vec<Certificate>, Error> {
    let certs = Certificate::from_pem_bundle(pem).map_err(|_| Error::InvalidConfig)?;
    if certs.is_empty() {
        return Err(Error::InvalidConfig);
    }
    Ok(certs)
}

/// Whether an address is suitable as the explicit IP pin for a cluster service.
#[must_use]
pub fn usable_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
        }
}

/// Read a response as JSON, allowing up to 4 MiB of body data.
///
/// # Errors
///
/// Returns [`Error::Response`] if the body cannot be read, is too large, or is not valid JSON.
pub async fn decode(mut response: Response) -> Result<Value, Error> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Response)? {
        if bytes.len() + chunk.len() > MAX_API_BYTES {
            return Err(Error::Response);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Response)
}

#[cfg(test)]
mod tests;
