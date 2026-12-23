use std::fs;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header, request};
use axum::response::{IntoResponse as _, Response};
use axum::serve::Listener;
use obsr_egress::{
    BridgeSessionSpec, InterceptRule, PrivateOrigin, Proxy, SessionGrant, SessionSpec, Sessions,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use url::Url;

use super::{OTHER_REPO, REDIRECT_REPO, REPO, UPSTREAM_SECRET, bounded_command, run_client};

const PUBLIC_HOST: &str = "public.example.test";
const PRIVATE_HOST: &str = "private.example.test";
pub(super) const SECONDARY_HOST: &str = "redirect.example.test";
const PORT: u16 = 443;
const LOOPBACK: ([u8; 4], u16) = ([127, 0, 0, 1], 0);

pub(super) enum Route {
    Public,
    Authenticated,
    AdvertisesUpgrade,
    Bridge {
        authorization: Option<String>,
        lfs: bool,
        extra_response: ExtraResponse,
    },
}

pub(super) type ExtraResponse = fn(&request::Parts, &[u8]) -> Option<Response>;

pub(super) struct GitHttps {
    route: Route,
    state: Arc<Backend>,
    redirects: Arc<AtomicUsize>,
    sessions: Sessions,
    grant: SessionGrant,
    proxy_url: Url,
    proxy_ca: String,
    upstream_ca: String,
    proxy_task: JoinHandle<()>,
    origin_task: JoinHandle<()>,
}

impl GitHttps {
    pub(super) async fn start(root: &Path, route: Route) -> Self {
        let address = SocketAddr::from(LOOPBACK);
        let tcp = TcpListener::bind(address).await.expect("bind Git origin");
        let upstream = tcp.local_addr().expect("Git origin address");
        let (acceptor, upstream_ca) = tls([PUBLIC_HOST, PRIVATE_HOST, SECONDARY_HOST]);
        let listener = TlsListener { tcp, acceptor };
        let state = Arc::new(Backend {
            root: root.to_owned(),
            requests: Mutex::default(),
            advertises_upgrade: matches!(route, Route::AdvertisesUpgrade),
            authorization: HeaderValue::from_str(&format!("Bearer {UPSTREAM_SECRET}"))
                .expect("valid fixture authorization"),
            extra_response: match &route {
                Route::Bridge { extra_response, .. } => Some(*extra_response),
                _ => None,
            },
        });
        let app = Router::new()
            .fallback(serve_git)
            .with_state(Arc::clone(&state));
        let origin_task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve Git fixture");
        });

        let private_ip = SocketAddr::from(([10, 20, 30, 1], PORT));
        let public_ip = SocketAddr::from(([8, 8, 8, 8], PORT));
        let sessions = Sessions::default();
        let private_origin = || PrivateOrigin {
            origin: origin(PRIVATE_HOST),
            cidrs: vec!["10.20.30.1/32".parse().expect("valid fixture CIDR")],
            ca_bundle: upstream_ca.clone(),
        };
        let lifetime = Duration::from_secs(120);
        let grant = match &route {
            Route::Public => sessions.create(SessionSpec {
                tunnels: vec![origin(PUBLIC_HOST)],
                intercepts: vec![],
                private_origins: vec![],
                lifetime,
            }),
            Route::Authenticated | Route::AdvertisesUpgrade => sessions.create(SessionSpec {
                tunnels: vec![origin(SECONDARY_HOST)],
                intercepts: [REPO, REDIRECT_REPO]
                    .into_iter()
                    .map(|repo| InterceptRule {
                        origin: origin(PRIVATE_HOST),
                        path_prefix: repo.to_owned(),
                        authorization: format!("Bearer {UPSTREAM_SECRET}"),
                    })
                    .collect(),
                private_origins: vec![private_origin()],
                lifetime,
            }),
            Route::Bridge {
                authorization, lfs, ..
            } => sessions.create_bridge(BridgeSessionSpec {
                repository: origin(PRIVATE_HOST).join(REPO).expect("valid fixture URL"),
                authorization: authorization.clone(),
                lfs: *lfs,
                asset_origins: vec![origin(SECONDARY_HOST)],
                private_origins: vec![
                    private_origin(),
                    PrivateOrigin {
                        origin: origin(SECONDARY_HOST),
                        cidrs: vec!["8.8.8.8/32".parse().expect("valid fixture CIDR")],
                        ca_bundle: upstream_ca.clone(),
                    },
                ],
                lifetime,
            }),
        }
        .expect("create Git proxy session");

        let (proxy_tls, proxy_ca) = tls(["127.0.0.1"]);
        let redirects = Arc::new(AtomicUsize::new(0));
        let count_redirect = Arc::clone(&redirects);
        // Validate logical public/private addresses through the production IP
        // policy, but only dial our loopback fixture. Nothing uses external DNS.
        let proxy = Proxy::bind_with_sessions(address, proxy_tls, [], sessions.clone())
            .await
            .expect("bind Git proxy")
            .with_test_resolver(
                move |host, port| {
                    let logical = match (host, port) {
                        (PUBLIC_HOST, PORT) => public_ip,
                        (PRIVATE_HOST, PORT) => private_ip,
                        (SECONDARY_HOST, PORT) => {
                            count_redirect.fetch_add(1, Ordering::Relaxed);
                            public_ip
                        }
                        _ => return Err(io::ErrorKind::NotFound.into()),
                    };
                    Ok(vec![logical])
                },
                vec![(public_ip, upstream), (private_ip, upstream)],
            );
        let proxy_url = format!("https://{}", proxy.local_addr().expect("Git proxy address"))
            .parse()
            .expect("valid Git proxy URL");
        let proxy_task = tokio::spawn(async move {
            proxy.serve().await.expect("serve Git proxy");
        });
        Self {
            route,
            state,
            redirects,
            sessions,
            grant,
            proxy_url,
            proxy_ca,
            upstream_ca,
            proxy_task,
            origin_task,
        }
    }

    pub(super) fn repository(&self, path: &str) -> Url {
        let host = match self.route {
            Route::Public => PUBLIC_HOST,
            Route::Authenticated | Route::AdvertisesUpgrade | Route::Bridge { .. } => PRIVATE_HOST,
        };
        origin(host).join(path).expect("valid repository URL")
    }

    pub(super) fn proxy_url(&self) -> &str {
        self.proxy_url.as_str()
    }

    pub(super) fn proxy_ca(&self) -> &str {
        &self.proxy_ca
    }

    pub(super) fn session_token(&self) -> &str {
        &self.grant.token
    }

    pub(super) fn client_origin_ca(&self) -> &str {
        self.grant.ca_pem.as_deref().unwrap_or(&self.upstream_ca)
    }

    pub(super) fn requests(&self) -> Vec<Seen> {
        self.state
            .requests
            .lock()
            .expect("Git fixture requests")
            .clone()
    }

    pub(super) fn redirect_lookups(&self) -> usize {
        self.redirects.load(Ordering::Relaxed)
    }

    pub(super) async fn push(&self, source: &Path, repo: &str, refspec: &str) -> Output {
        let mut proxy = self.proxy_url.clone();
        proxy.set_username("obsr").expect("valid proxy username");
        proxy
            .set_password(Some(self.session_token()))
            .expect("valid proxy password");
        let ca = self.state.root.join("push-origin.pem");
        let proxy_ca = self.state.root.join("push-proxy.pem");
        fs::write(&ca, self.client_origin_ca()).expect("write push origin CA");
        fs::write(&proxy_ca, self.proxy_ca()).expect("write push proxy CA");
        let mut command = git(source);
        command
            .args([
                "-c",
                "http.version=HTTP/1.1",
                "-c",
                "http.proxyAuthMethod=basic",
            ])
            .arg("-c")
            .arg(format!("http.proxy={proxy}"))
            .arg("-c")
            .arg(format!("http.proxySSLCAInfo={}", proxy_ca.display()))
            .arg("-c")
            .arg(format!("http.sslCAInfo={}", ca.display()))
            .args(["push", "--", self.repository(repo).as_str(), refspec]);
        run_client(command).await
    }
}

impl Drop for GitHttps {
    fn drop(&mut self) {
        self.sessions.revoke(&self.grant.id);
        self.proxy_task.abort();
        self.origin_task.abort();
    }
}

pub(super) fn git(cwd: &Path) -> Command {
    let mut command = bounded_command("/usr/bin/git");
    command
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Fixture Author")
        .env("GIT_AUTHOR_EMAIL", "author@example.test")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00+00:00")
        .env("GIT_COMMITTER_NAME", "Fixture Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@example.test")
        .env("GIT_COMMITTER_DATE", "2026-01-02T00:00:00+00:00")
        .env("LC_ALL", "C");
    command
}

fn origin(host: &str) -> Url {
    format!("https://{host}")
        .parse()
        .expect("valid fixture origin")
}

struct Backend {
    root: PathBuf,
    requests: Mutex<Vec<Seen>>,
    advertises_upgrade: bool,
    authorization: HeaderValue,
    extra_response: Option<ExtraResponse>,
}

#[derive(Clone, Debug)]
pub(super) struct Seen {
    pub(super) method: Method,
    pub(super) path: String,
    query: Option<String>,
    pub(super) has_auth: bool,
    pub(super) expected_auth: bool,
    pub(super) proxy_auth: bool,
    pub(super) gzip: bool,
}

impl Seen {
    pub(super) fn advertises(&self, repo: &str) -> bool {
        self.method == Method::GET
            && self.path.strip_prefix(repo) == Some("/info/refs")
            && self.query.as_deref() == Some("service=git-upload-pack")
    }

    pub(super) fn uploads(&self, repo: &str) -> bool {
        self.method == Method::POST && self.path.strip_prefix(repo) == Some("/git-upload-pack")
    }
}

async fn serve_git(State(backend): State<Arc<Backend>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let auth = parts.headers.get(header::AUTHORIZATION);
    let expected_auth = auth == Some(&backend.authorization);
    backend
        .requests
        .lock()
        .expect("Git fixture requests")
        .push(Seen {
            method: parts.method.clone(),
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().map(str::to_owned),
            has_auth: auth.is_some(),
            expected_auth,
            proxy_auth: parts.headers.contains_key(header::PROXY_AUTHORIZATION),
            gzip: parts
                .headers
                .get(header::CONTENT_ENCODING)
                .is_some_and(|value| value == "gzip"),
        });

    let host = parts
        .headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok());
    if host == Some(PRIVATE_HOST) && !expected_auth {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let belongs_to = |repo: &str| {
        parts
            .uri
            .path()
            .strip_prefix(repo)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    if belongs_to(REDIRECT_REPO) {
        let suffix = parts
            .uri
            .path()
            .strip_prefix(REDIRECT_REPO)
            .expect("redirect repository path");
        let mut target = origin(SECONDARY_HOST);
        target.set_path(&format!("{REPO}{suffix}"));
        target.set_query(parts.uri.query());
        return (StatusCode::FOUND, [(header::LOCATION, target.as_str())]).into_response();
    }
    let Ok(data) = to_bytes(body, 1 << 20).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    if let Some(response) = backend
        .extra_response
        .and_then(|serve| serve(&parts, &data))
    {
        return response;
    }
    if !belongs_to(REPO) && !belongs_to(OTHER_REPO) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let advertise = backend.advertises_upgrade && parts.method == Method::GET;
    match tokio::task::spawn_blocking(move || cgi(&backend.root, &parts, &data)).await {
        Ok(Ok(mut response)) => {
            if advertise {
                response
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
                response
                    .headers_mut()
                    .insert(header::UPGRADE, HeaderValue::from_static("h2c"));
            }
            response
        }
        Ok(Err(error)) => (StatusCode::BAD_GATEWAY, error.to_string()).into_response(),
        Err(error) => panic!("Git backend fixture task failed: {error}"),
    }
}

fn cgi(root: &Path, parts: &request::Parts, data: &[u8]) -> io::Result<Response> {
    let mut command = git(root);
    command
        .arg("http-backend")
        .env("GIT_PROJECT_ROOT", root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("REQUEST_METHOD", parts.method.as_str())
        .env("PATH_INFO", parts.uri.path())
        .env("QUERY_STRING", parts.uri.query().unwrap_or_default())
        .env("SERVER_PROTOCOL", "HTTP/1.1")
        .env("CONTENT_LENGTH", data.len().to_string());
    if let Some(content_type) = parts.headers.get(header::CONTENT_TYPE) {
        command.env(
            "CONTENT_TYPE",
            content_type.to_str().map_err(io::Error::other)?,
        );
    }
    if let Some(protocol) = parts.headers.get("git-protocol") {
        command.env(
            "HTTP_GIT_PROTOCOL",
            protocol.to_str().map_err(io::Error::other)?,
        );
    }
    if let Some(encoding) = parts.headers.get(header::CONTENT_ENCODING) {
        command.env(
            "HTTP_CONTENT_ENCODING",
            encoding.to_str().map_err(io::Error::other)?,
        );
    }
    let input = if data.is_empty() {
        Stdio::null()
    } else {
        // Avoid a pipe write blocking before Git's stdout can be drained.
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(data)?;
        Stdio::from(file.reopen()?)
    };
    let output = command.stdin(input).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "git http-backend failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    cgi_response(output.stdout.into())
}

fn cgi_response(output: Bytes) -> io::Result<Response> {
    let end = output
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| io::Error::other("missing CGI response headers"))?;
    let headers = std::str::from_utf8(&output[..end]).map_err(io::Error::other)?;
    let mut response = Response::builder();
    for line in headers.split("\r\n") {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::other("invalid CGI response header"))?;
        let value = value.trim_start();
        if name.eq_ignore_ascii_case("Status") {
            let code = value.split_once(' ').map_or(value, |(code, _)| code);
            response =
                response.status(StatusCode::from_bytes(code.as_bytes()).map_err(io::Error::other)?);
        } else {
            response = response.header(
                HeaderName::from_bytes(name.as_bytes()).map_err(io::Error::other)?,
                value,
            );
        }
    }
    response
        .body(Body::from(output.slice(end + 4..)))
        .map_err(io::Error::other)
}

struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, address) = self.tcp.accept().await.expect("accept Git TLS connection");
            if let Ok(Ok(stream)) =
                timeout(Duration::from_secs(3), self.acceptor.accept(stream)).await
            {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

fn tls<const N: usize>(names: [&str; N]) -> (TlsAcceptor, String) {
    let mut ca = CertificateParams::default();
    // A leaf with the same subject as its issuer can look self-signed to Git's TLS backend.
    ca.distinguished_name
        .push(DnType::CommonName, "OBSR Git Fixture CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate().expect("generate Git fixture root key");
    let root = ca.self_signed(&ca_key).expect("sign Git fixture TLS root");
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().expect("generate Git fixture leaf key");
    let mut leaf =
        CertificateParams::new(names.map(str::to_owned).to_vec()).expect("valid Git fixture SANs");
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf
        .signed_by(&key, &issuer)
        .expect("sign Git fixture TLS leaf");
    #[expect(
        deprecated,
        reason = "Use the same rustls crypto provider as the production proxy"
    )]
    let provider = ring::default_provider();
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("valid Git fixture TLS protocols")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .expect("valid Git fixture TLS leaf");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    (TlsAcceptor::from(Arc::new(config)), root.pem())
}
