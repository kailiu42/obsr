use std::{
    convert::Infallible,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
    time::{advance, pause, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};
use url::Url;

use crate::{
    BridgeSessionSpec, InterceptRule, ObservedOrigin, PrivateOrigin, Proxy, SessionGrant,
    SessionSpec, Sessions,
    address::{AddressPolicy, destinations},
    bridge::BATCH_REQUEST_BYTES,
    intercept::allows_path,
    session::provider,
};

const GIT_HOST: &str = "git.example";
const PROXY_HOST: &str = "proxy.example";
const AUTHORIZATION: &str = "Basic dXBzdHJlYW06Zml4dHVyZQ==";
const ASSET_HOST: &str = "assets.example";
const LFS_OID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const LIFETIME: Duration = Duration::from_secs(90);
const DEADLINE: Duration = Duration::from_secs(2);

fn listen_addr() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn tls_server(name: &str) -> (String, TlsAcceptor) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec![name.into()]).expect("fixture certificate");
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .expect("fixture server key");
    (cert.pem(), TlsAcceptor::from(Arc::new(config)))
}

async fn tls_client<T: AsyncRead + AsyncWrite + Unpin>(
    stream: T,
    host: &str,
    ca_pem: &str,
) -> io::Result<TlsStream<T>> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).expect("test trust root PEM"))
        .expect("test trust root DER");
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    timeout(
        DEADLINE,
        TlsConnector::from(Arc::new(config))
            .connect(host.to_owned().try_into().expect("test SNI"), stream),
    )
    .await?
}

async fn connect(
    proxy: SocketAddr,
    ca: &str,
    authority: &str,
    credentials: Option<(&str, &str)>,
) -> (String, TlsStream<TcpStream>) {
    let socket = TcpStream::connect(proxy).await.expect("TCP proxy");
    let mut stream = tls_client(socket, PROXY_HOST, ca).await.expect("TLS proxy");
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((user, token)) = credentials {
        let credentials = STANDARD.encode(format!("{user}:{token}"));
        request.push_str(&format!("Proxy-Authorization: Basic {credentials}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("CONNECT request");
    let header = timeout(DEADLINE, async {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.expect("CONNECT response"));
        }
        String::from_utf8(header).expect("ASCII CONNECT response")
    })
    .await
    .expect("CONNECT deadline");
    (header, stream)
}

fn intercept_grant(sessions: &Sessions, ca: Option<&str>) -> SessionGrant {
    let origin = Url::parse("https://git.example").expect("test origin");
    sessions
        .create(SessionSpec {
            tunnels: Vec::new(),
            private_origins: ca
                .map(|ca| PrivateOrigin {
                    origin: origin.clone(),
                    cidrs: vec!["10.42.0.0/16".parse().expect("CIDR")],
                    ca_bundle: ca.into(),
                })
                .into_iter()
                .collect(),
            intercepts: vec![InterceptRule {
                origin,
                path_prefix: "/repo.git".into(),
                authorization: AUTHORIZATION.into(),
            }],
            lifetime: LIFETIME,
        })
        .expect("test session grant")
}

struct Observed {
    path: String,
    query: Option<String>,
    headers: HeaderMap,
    body: Bytes,
}

async fn upstream(
    tasks: &mut JoinSet<()>,
    name: &str,
) -> (SocketAddr, String, mpsc::UnboundedReceiver<Observed>) {
    let (ca, tls) = tls_server(name);
    let listener = TcpListener::bind(listen_addr())
        .await
        .expect("fixture bind");
    let addr = listener.local_addr().expect("fixture address");
    let (tx, rx) = mpsc::unbounded_channel();
    tasks.spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accept = listener.accept() => {
                    let (socket, _) = accept.expect("fixture TCP accept");
                    let tx = tx.clone();
                    let tls = tls.clone();
                    connections.spawn(async move {
                        let Ok(stream) = tls.accept(socket).await else {
                            return;
                        };
                        let _ = http1::Builder::new()
                            .keep_alive(false)
                            .serve_connection(TokioIo::new(stream), service_fn(|req| observe(req, &tx)))
                            .await;
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });
    (addr, ca, rx)
}

async fn observe(
    request: Request<Incoming>,
    tx: &mpsc::UnboundedSender<Observed>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().to_owned();
    let response = match path.as_str() {
        "/repo.git/same-host-redirect" => Response::builder()
            .status(302)
            .header("Location", "/outside.git/info/refs"),
        "/repo.git/other-host-redirect" => Response::builder()
            .status(302)
            .header("Location", "https://other.example/repo.git/info/refs"),
        "/release/redirect" => Response::builder()
            .status(302)
            .header("Location", "/other.git/info/refs?service=git-upload-pack"),
        "/protected-sibling/file" if !parts.headers.contains_key("authorization") => {
            Response::builder().status(401)
        }
        _ => Response::builder().status(200),
    };
    let payload = if path == "/repo.git/info/lfs/objects/batch" {
        Bytes::from(
            serde_json::json!({
                "objects": [{
                    "oid": LFS_OID,
                    "size": 7,
                    "actions": {
                        "download": {
                            "href": "https://assets.example/lfs/content.tar?signature=fixture",
                            "header": { "Authorization": AUTHORIZATION }
                        }
                    }
                }]
            })
            .to_string(),
        )
    } else {
        Bytes::from_static(b"fixture")
    };
    tx.send(Observed {
        path,
        query: parts.uri.query().map(str::to_owned),
        headers: parts.headers,
        body: body
            .collect()
            .await
            .expect("fixture request body")
            .to_bytes(),
    })
    .expect("observe fixture request");
    Ok(response
        .header("Set-Cookie", "sid=opaque")
        .header("WWW-Authenticate", "Basic realm=\"private\"")
        .header("Connection", "X-Private")
        .header("X-Private", "not forwarded")
        .body(Full::new(payload))
        .expect("fixture response"))
}

async fn proxy(
    tasks: &mut JoinSet<()>,
    sessions: Sessions,
    resolver: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    overrides: Vec<(SocketAddr, SocketAddr)>,
) -> (SocketAddr, String) {
    let (ca, acceptor) = tls_server(PROXY_HOST);
    let proxy = Proxy::bind_with_sessions(listen_addr(), acceptor, [], sessions)
        .await
        .expect("proxy bind")
        .with_test_resolver(resolver, overrides);
    let addr = proxy.local_addr().expect("proxy address");
    tasks.spawn(async move {
        proxy.serve().await.expect("serve proxy");
    });
    (addr, ca)
}

async fn request(proxy: SocketAddr, ca: &str, grant: &SessionGrant, request: &str) -> String {
    request_to(proxy, ca, grant, GIT_HOST, request).await
}

async fn request_to(
    proxy: SocketAddr,
    ca: &str,
    grant: &SessionGrant,
    host: &str,
    request: &str,
) -> String {
    let (status, stream) = connect(
        proxy,
        ca,
        &format!("{host}:443"),
        Some(("obsr", &grant.token)),
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 200 "));
    let mut stream = tls_client(stream, host, grant.ca_pem.as_deref().expect("session CA"))
        .await
        .expect("session TLS");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("HTTP request");
    let mut response = String::new();
    timeout(DEADLINE, stream.read_to_string(&mut response))
        .await
        .expect("HTTP response deadline")
        .expect("HTTP response");
    response
}

fn bridge_private(host: &str, root: String) -> PrivateOrigin {
    PrivateOrigin {
        origin: Url::parse(&format!("https://{host}")).expect("test origin"),
        cidrs: vec!["10.42.0.0/16".parse().expect("fixture CIDR")],
        ca_bundle: root,
    }
}

#[tokio::test]
async fn fetch_enforces_read_only_scopes_and_reports_authorized_origins() {
    let mut tasks = JoinSet::new();
    let (upstream, root, mut observed) = upstream(&mut tasks, GIT_HOST).await;
    let sessions = Sessions::default();
    let git = Url::parse("https://git.example").unwrap();
    let grant = sessions
        .create_fetch(
            SessionSpec {
                tunnels: vec![git.clone(), Url::parse("https://assets.example").unwrap()],
                intercepts: vec![InterceptRule {
                    origin: git,
                    path_prefix: "/repo.git".into(),
                    authorization: AUTHORIZATION.into(),
                }],
                private_origins: vec![bridge_private(GIT_HOST, root)],
                lifetime: LIFETIME,
            },
            Vec::new(),
        )
        .unwrap();
    let logical = SocketAddr::from(([10, 42, 0, 2], 443));
    let (proxy, ca) = proxy(
        &mut tasks,
        sessions.clone(),
        move |host, _| match host {
            GIT_HOST => Ok(vec![logical]),
            ASSET_HOST => Err(io::ErrorKind::NotFound.into()),
            _ => panic!("unapproved destination reached DNS"),
        },
        vec![(logical, upstream)],
    )
    .await;

    for (authority, expected) in [("assets.example:443", "502"), ("other.example:443", "403")] {
        let (status, _) = connect(proxy, &ca, authority, Some(("obsr", &grant.token))).await;
        assert!(
            status.starts_with(&format!("HTTP/1.1 {expected} ")),
            "{status}"
        );
    }
    for (method, path, status, authorization) in [
        ("GET", "/repo.git-extra/dist.tar", "200", None),
        ("GET", "/protected-sibling/file", "401", None),
        ("HEAD", "/repo.git/dist.tar", "200", Some(AUTHORIZATION)),
        (
            "GET",
            "/repo.git/info/refs?service=git-upload-pack",
            "200",
            Some(AUTHORIZATION),
        ),
        ("GET", "/repo.git-extra/index", "200", None),
    ] {
        let response = request(
            proxy,
            &ca,
            &grant,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: git.example\r\n\
                 Authorization: caller-credential\r\nCookie: caller-session\r\n\r\n"
            ),
        )
        .await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
        let sent = observed.try_recv().expect("observed fetch request");
        assert_eq!(
            sent.headers
                .get("authorization")
                .map(|h| h.to_str().unwrap()),
            authorization
        );
        assert!(!sent.headers.contains_key("cookie"));
    }
    let response = request(
        proxy,
        &ca,
        &grant,
        "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: git.example\r\n\
         Content-Length: 4\r\n\r\n0000",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let sent = observed.try_recv().expect("observed upload-pack");
    assert_eq!(sent.headers["authorization"], AUTHORIZATION);
    assert_eq!(
        sent.headers["content-type"],
        "application/x-git-upload-pack-request"
    );
    assert_eq!(sent.body.as_ref(), b"0000");

    for (method, path, status) in [
        ("GET", "/repo.git/%2e%2e/other.git", "403"),
        ("GET", "/repo.git/sub%2Fdirectory", "403"),
        ("GET", "//git.example/repo.git", "403"),
        ("GET", "/repo.git/refs;params", "403"),
        ("GET", "/repo.git/info/refs?service=git-receive-pack", "403"),
        (
            "GET",
            "/other.git/info/refs?service=git-receive-pack",
            "403",
        ),
        ("POST", "/repo.git/git-receive-pack", "403"),
        ("POST", "/repo.git/other", "403"),
        ("PUT", "/repo.git/dist.tar", "405"),
    ] {
        let response = request(
            proxy,
            &ca,
            &grant,
            &format!("{method} {path} HTTP/1.1\r\nHost: git.example\r\n\r\n"),
        )
        .await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{path}: {response}"
        );
    }
    assert!(
        observed.try_recv().is_err(),
        "denials did not reach upstream"
    );

    assert_eq!(
        sessions.revoke(&grant.id),
        [
            ObservedOrigin {
                host: ASSET_HOST.into(),
                port: 443,
                credentialed: false,
            },
            ObservedOrigin {
                host: GIT_HOST.into(),
                port: 443,
                credentialed: true,
            },
        ]
    );
    assert!(sessions.revoke(&grant.id).is_empty());
}

#[tokio::test]
async fn bridge_limits_git_to_one_repository_and_reauthorizes_asset_redirects() {
    let mut tasks = JoinSet::new();
    let (origin, root, mut observed) = upstream(&mut tasks, GIT_HOST).await;
    let sessions = Sessions::default();
    let grants = [None, Some(AUTHORIZATION)].map(|authorization| {
        sessions
            .create_bridge(BridgeSessionSpec {
                repository: Url::parse("https://git.example/repo.git").unwrap(),
                authorization: authorization.map(str::to_owned),
                lfs: false,
                asset_origins: vec![Url::parse("https://git.example").unwrap()],
                private_origins: vec![bridge_private(GIT_HOST, root.clone())],
                lifetime: LIFETIME,
            })
            .expect("bridge session")
    });
    let logical = SocketAddr::from(([10, 42, 0, 2], 443));
    let (proxy, ca) = proxy(
        &mut tasks,
        sessions,
        move |_, _| Ok(vec![logical]),
        vec![(logical, origin)],
    )
    .await;

    for (grant, authorization) in grants.iter().zip([None, Some(AUTHORIZATION)]) {
        let response = request(
            proxy,
            &ca,
            grant,
            "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
             Host: git.example\r\nAuthorization: ignored\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let git = observed.try_recv().expect("observed discovery");
        assert_eq!(
            git.headers
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            authorization
        );
    }

    let grant = &grants[1];
    let response = request(
        proxy,
        &ca,
        grant,
        "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: git.example\r\n\
         Content-Type: application/x-git-upload-pack-request\r\nContent-Length: 4\r\n\r\n0000",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let upload_pack = observed.try_recv().expect("observed upload-pack");
    assert_eq!(upload_pack.body.as_ref(), b"0000");
    assert_eq!(upload_pack.headers["authorization"], AUTHORIZATION);

    let response = request(
        proxy,
        &ca,
        grant,
        "GET /release/redirect HTTP/1.1\r\nHost: git.example\r\n\
         Authorization: not-an-asset-credential\r\nCookie: secret=hidden\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 302 "), "{response}");
    assert!(response.contains("location: /other.git/info/refs?service=git-upload-pack\r\n"));
    let asset = observed.try_recv().expect("observed asset redirect");
    assert!(!asset.headers.contains_key("authorization"));
    assert!(!asset.headers.contains_key("cookie"));

    for (method, path) in [
        ("GET", "/other.git/info/refs?service=git-upload-pack"),
        ("GET", "/repo.git/info/refs?service=git-receive-pack"),
        ("POST", "/repo.git/git-receive-pack"),
        ("POST", "/repo.git/info/lfs/objects/batch"),
        ("POST", "/release/redirect"),
    ] {
        let response = request(
            proxy,
            &ca,
            grant,
            &format!("{method} {path} HTTP/1.1\r\nHost: git.example\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 403 "), "{path}: {response}");
    }
    assert!(
        observed.try_recv().is_err(),
        "denials did not reach upstream"
    );
}

#[tokio::test]
async fn bridge_rebuilds_lfs_batches_and_limits_credentials_to_the_repository() {
    let mut tasks = JoinSet::new();
    let (git, root, mut observed) = upstream(&mut tasks, GIT_HOST).await;
    let (asset, asset_root, mut assets_seen) = upstream(&mut tasks, ASSET_HOST).await;
    let sessions = Sessions::default();
    let grant = sessions
        .create_bridge(BridgeSessionSpec {
            repository: Url::parse("https://git.example/repo").unwrap(),
            authorization: Some(AUTHORIZATION.into()),
            lfs: true,
            asset_origins: vec![Url::parse("https://assets.example").unwrap()],
            private_origins: vec![
                bridge_private(GIT_HOST, root),
                bridge_private(ASSET_HOST, asset_root),
            ],
            lifetime: LIFETIME,
        })
        .expect("bridge LFS session");
    let git_ip = SocketAddr::from(([10, 42, 0, 2], 443));
    let asset_ip = SocketAddr::from(([10, 42, 0, 3], 443));
    let (proxy, ca) = proxy(
        &mut tasks,
        sessions,
        move |host, _| Ok(vec![if host == GIT_HOST { git_ip } else { asset_ip }]),
        vec![(git_ip, git), (asset_ip, asset)],
    )
    .await;

    let batch = |body: &str| {
        format!(
            "POST /repo.git/info/lfs/objects/batch HTTP/1.1\r\nHost: git.example\r\n\
             Content-Type: application/vnd.git-lfs+json; charset=utf-8\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let object = serde_json::json!([{ "oid": LFS_OID, "size": 7 }]);
    let body = serde_json::json!({
        "operation": "download",
        "transfers": ["basic", "lfs-standalone-file"],
        "ref": { "name": "refs/heads/main" },
        "objects": object,
    });
    let response = request(proxy, &ca, &grant, &batch(&body.to_string())).await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let rebuilt = observed.try_recv().expect("observed LFS batch");
    assert_eq!(rebuilt.headers["authorization"], AUTHORIZATION);
    assert_eq!(
        rebuilt.headers["content-type"],
        "application/vnd.git-lfs+json"
    );
    let rebuilt_body: serde_json::Value = serde_json::from_slice(&rebuilt.body).unwrap();
    assert_eq!(
        rebuilt_body,
        serde_json::json!({
            "operation": "download",
            "transfers": ["basic"],
            "ref": { "name": "refs/heads/main" },
            "hash_algo": "sha256",
            "objects": object,
        })
    );
    let json: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let download = &json["objects"][0]["actions"]["download"];
    assert!(download.get("header").is_none(), "{response}");
    assert_eq!(
        download["href"],
        "https://assets.example/lfs/content.tar?signature=fixture"
    );

    let response = request_to(
        proxy,
        &ca,
        &grant,
        ASSET_HOST,
        "GET /lfs/content.tar?signature=fixture HTTP/1.1\r\nHost: assets.example\r\n\
         Authorization: do-not-forward\r\nRange: bytes=0-6\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let asset = assets_seen.try_recv().expect("observed LFS asset");
    assert!(!asset.headers.contains_key("authorization"));
    assert_eq!(asset.headers["range"], "bytes=0-6");
    assert_eq!(asset.query.as_deref(), Some("signature=fixture"));

    let response = request(
        proxy,
        &ca,
        &grant,
        &format!(
            "GET /repo.git/gitlab-lfs/objects/{LFS_OID} HTTP/1.1\r\nHost: git.example\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert_eq!(
        observed.try_recv().expect("observed LFS object").headers["authorization"],
        AUTHORIZATION
    );

    for body in [
        format!(r#"{{"operation":"upload","objects":{object}}}"#),
        format!(r#"{{"operation":"download","operation":"download","objects":{object}}}"#),
        format!(r#"{{"operation":"download","custom":true,"objects":{object}}}"#),
        format!(r#"{{"operation":"download","objects":[["{LFS_OID}",7]]}}"#),
    ] {
        let response = request(proxy, &ca, &grant, &batch(&body)).await;
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
    }
    let oversized = format!(
        "POST /repo.git/info/lfs/objects/batch HTTP/1.1\r\nHost: git.example\r\n\
         Content-Type: application/vnd.git-lfs+json\r\nContent-Length: {}\r\n\r\n",
        BATCH_REQUEST_BYTES + 1
    );
    let response = request(proxy, &ca, &grant, &oversized).await;
    assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
    assert!(
        observed.try_recv().is_err(),
        "invalid batches did not reach upstream"
    );
    let (status, _) = connect(
        proxy,
        &ca,
        "other.example:443",
        Some(("obsr", &grant.token)),
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 403 "), "{status}");
}

#[tokio::test]
async fn intercepts_git_requests_only_inside_the_session_and_strips_private_headers() {
    let mut tasks = JoinSet::new();
    let logical = SocketAddr::from(([10, 42, 0, 2], 443));
    let (origin, root, mut observed) = upstream(&mut tasks, GIT_HOST).await;
    let sessions = Sessions::default();
    let grant = intercept_grant(&sessions, Some(&root));
    let lookups = Arc::new(AtomicUsize::new(0));
    let (proxy, ca) = proxy(
        &mut tasks,
        sessions,
        {
            let lookups = Arc::clone(&lookups);
            move |name, port| {
                assert_eq!((name, port), (GIT_HOST, 443));
                lookups.fetch_add(1, Ordering::Relaxed);
                Ok(vec![logical])
            }
        },
        vec![(logical, origin)],
    )
    .await;

    let response = request(
        proxy,
        &ca,
        &grant,
        "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
         Host: git.example\r\nAuthorization: Basic client\r\nCookie: sid=client\r\n\
         Proxy-Authorization: Basic client\r\nGit-Protocol: version=2\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.ends_with("fixture"));
    assert!(!response.contains(AUTHORIZATION));
    for blocked in ["set-cookie", "www-authenticate", "x-private"] {
        assert!(!response.contains(blocked), "proxy leaked {blocked}");
    }
    let req = observed.try_recv().expect("request reached origin");
    assert_eq!(req.path, "/repo.git/info/refs");
    assert_eq!(req.headers["host"], GIT_HOST);
    assert_eq!(req.headers["authorization"], AUTHORIZATION);
    assert_eq!(req.headers["git-protocol"], "version=2");
    assert!(!req.headers.contains_key("cookie"));
    assert!(!req.headers.contains_key("proxy-authorization"));
    assert_eq!(lookups.load(Ordering::Relaxed), 1);

    let response = request(
        proxy,
        &ca,
        &grant,
        "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: git.example:443\r\n\
         Content-Type: application/x-git-upload-pack-request\r\nTransfer-Encoding: chunked\r\n\
         \r\n4\r\n0000\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let req = observed.try_recv().expect("upload-pack reached origin");
    assert_eq!(req.body.as_ref(), b"0000");
    assert_eq!(req.headers["content-length"], "4");
    assert!(!req.headers.contains_key("transfer-encoding"));

    for (method, path, headers, code) in [
        ("POST", "/repo.git/git-receive-pack", "", 403),
        ("POST", "/repo.git/info/lfs/objects/batch", "", 403),
        (
            "GET",
            "/repo.git/info/refs?service=git-receive-pack",
            "",
            403,
        ),
        ("GET", "/repo.git/other%2Finfo/refs", "", 403),
        ("GET", "/repo.git/../outside.git/info/refs", "", 403),
        ("GET", "/repo.git-other/info/refs", "", 403),
        ("GET", "/outside.git/info/refs", "", 403),
        ("GET", "/repo.git/info/refs", "Host: other.example\r\n", 403),
        ("GET", "/repo.git/info/refs", "Upgrade: websocket\r\n", 400),
        ("PUT", "/repo.git/info/refs", "", 405),
        (
            "POST",
            "/repo.git/git-upload-pack",
            "Content-Length: 16777217\r\n",
            413,
        ),
    ] {
        let response = request(
            proxy,
            &ca,
            &grant,
            &format!("{method} {path} HTTP/1.1\r\nHost: git.example\r\n{headers}\r\n"),
        )
        .await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {code} ")),
            "{path}: {response}"
        );
    }
    assert_eq!(
        lookups.load(Ordering::Relaxed),
        2,
        "refusals did not dial upstream"
    );
    assert!(observed.try_recv().is_err());

    for (path, destination) in [
        ("/repo.git/same-host-redirect", "/outside.git/info/refs"),
        (
            "/repo.git/other-host-redirect",
            "https://other.example/repo.git/info/refs",
        ),
    ] {
        let response = request(
            proxy,
            &ca,
            &grant,
            &format!("GET {path} HTTP/1.1\r\nHost: git.example\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 302 "));
        assert!(response.contains(&format!("location: {destination}\r\n")));
        assert_eq!(observed.try_recv().expect("redirect response").path, path);
    }
    let (outside, _) = connect(
        proxy,
        &ca,
        "other.example:443",
        Some(("obsr", &grant.token)),
    )
    .await;
    assert!(outside.starts_with("HTTP/1.1 403 "));
    assert_eq!(
        lookups.load(Ordering::Relaxed),
        4,
        "proxy did not follow redirects"
    );
}

#[tokio::test]
async fn requires_upstream_tls_name_verification_before_forwarding_credentials() {
    let mut tasks = JoinSet::new();
    let logical = SocketAddr::from(([10, 42, 0, 3], 443));
    let (origin, root, mut observed) = upstream(&mut tasks, "different.example").await;
    let sessions = Sessions::default();
    let grant = intercept_grant(&sessions, Some(&root));
    let (proxy, ca) = proxy(
        &mut tasks,
        sessions,
        move |_, _| Ok(vec![logical]),
        vec![(logical, origin)],
    )
    .await;
    let response = request(
        proxy,
        &ca,
        &grant,
        "GET /repo.git/info/refs HTTP/1.1\r\nHost: git.example\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
    assert!(observed.try_recv().is_err());
}

#[tokio::test]
async fn legacy_and_session_tunnels_keep_origin_tls_opaque() {
    let mut tasks = JoinSet::new();
    let logical = SocketAddr::from(([8, 8, 8, 8], 443));
    let (origin, root, mut observed) = upstream(&mut tasks, GIT_HOST).await;
    let url = Url::parse("https://git.example").expect("origin");
    let sessions = Sessions::default();
    let grant = sessions
        .create(SessionSpec {
            tunnels: vec![url.clone()],
            intercepts: Vec::new(),
            private_origins: Vec::new(),
            lifetime: LIFETIME,
        })
        .expect("tunnel grant");
    assert!(
        grant.ca_pem.is_none(),
        "opaque tunnel requires no temporary CA"
    );
    let (ca, acceptor) = tls_server(PROXY_HOST);
    let proxy = Proxy::bind_with_sessions(listen_addr(), acceptor, [&url], sessions)
        .await
        .expect("proxy bind")
        .with_test_resolver(move |_, _| Ok(vec![logical]), vec![(logical, origin)]);
    let addr = proxy.local_addr().expect("proxy address");
    tasks.spawn(async move {
        proxy.serve().await.expect("serve proxy");
    });
    for credential in [None, Some(("obsr", grant.token.as_str()))] {
        let (status, stream) = connect(addr, &ca, "git.example:443", credential).await;
        assert!(status.starts_with("HTTP/1.1 200 "));
        let mut stream = tls_client(stream, GIT_HOST, &root)
            .await
            .expect("opaque origin TLS");
        stream
            .write_all(b"GET /any.git/info/refs HTTP/1.1\r\nHost: git.example\r\n\r\n")
            .await
            .expect("origin request");
        let mut response = String::new();
        timeout(DEADLINE, stream.read_to_string(&mut response))
            .await
            .expect("opaque origin response deadline")
            .expect("opaque origin response");
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(response.contains("set-cookie: sid=opaque"));
        let req = observed.try_recv().expect("opaque origin request");
        assert_eq!(req.path, "/any.git/info/refs");
        assert!(!req.headers.contains_key("authorization"));
        assert!(!req.headers.contains_key("proxy-authorization"));
    }
}

#[tokio::test]
async fn rejects_wrong_tokens_and_cross_session_cas_and_cancels_live_connections() {
    let mut tasks = JoinSet::new();
    let sessions = Sessions::default();
    let first = intercept_grant(&sessions, None);
    let second = intercept_grant(&sessions, None);
    let first_ca = first.ca_pem.as_deref().expect("first session CA");
    let second_ca = second.ca_pem.as_deref().expect("second session CA");
    let (proxy, ca) = proxy(
        &mut tasks,
        sessions.clone(),
        |_, _| panic!("no request should reach DNS"),
        Vec::new(),
    )
    .await;
    for (authority, credential) in [
        ("git.example:443", None),
        ("git.example:443", Some(("wrong", first.token.as_str()))),
        ("git.example:443", Some(("obsr", "invalid"))),
        ("git.example:8443", Some(("obsr", second.token.as_str()))),
    ] {
        let (status, _) = connect(proxy, &ca, authority, credential).await;
        assert!(status.starts_with("HTTP/1.1 403 "));
    }
    let (status, stream) =
        connect(proxy, &ca, "git.example:443", Some(("obsr", &first.token))).await;
    assert!(status.starts_with("HTTP/1.1 200 "));
    assert!(tls_client(stream, GIT_HOST, second_ca).await.is_err());
    let (_, stream) = connect(proxy, &ca, "git.example:443", Some(("obsr", &first.token))).await;
    assert!(
        tls_client(stream, "different.example", first_ca)
            .await
            .is_err()
    );

    let (_, stream) = connect(proxy, &ca, "git.example:443", Some(("obsr", &first.token))).await;
    let mut revoked = tls_client(stream, GIT_HOST, first_ca)
        .await
        .expect("first live TLS");
    sessions.revoke(&first.id);
    assert_closed(&mut revoked).await;
    let (status, _) = connect(proxy, &ca, "git.example:443", Some(("obsr", &first.token))).await;
    assert!(status.starts_with("HTTP/1.1 403 "));

    // The separate phase timer for receiving HTTP headers must not be what
    // closes the expiring connection. Test expiry at a shorter lease instead.
    let near_expiry = sessions
        .create(SessionSpec {
            tunnels: Vec::new(),
            intercepts: vec![InterceptRule {
                origin: Url::parse("https://git.example").expect("origin"),
                path_prefix: "/repo.git".into(),
                authorization: AUTHORIZATION.into(),
            }],
            private_origins: Vec::new(),
            lifetime: Duration::from_secs(3),
        })
        .expect("short lease");
    let (_, stream) = connect(
        proxy,
        &ca,
        "git.example:443",
        Some(("obsr", &near_expiry.token)),
    )
    .await;
    let mut short = tls_client(
        stream,
        GIT_HOST,
        near_expiry.ca_pem.as_deref().expect("short lease CA"),
    )
    .await
    .expect("short lease TLS");
    pause();
    advance(Duration::from_secs(3)).await;
    assert_closed(&mut short).await;
    let (status, _) = connect(
        proxy,
        &ca,
        "git.example:443",
        Some(("obsr", &near_expiry.token)),
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 403 "));
    // Closing the first two grants must not revoke a sibling session.
    let (status, _) = connect(proxy, &ca, "git.example:443", Some(("obsr", &second.token))).await;
    assert!(status.starts_with("HTTP/1.1 200 "));
}

async fn assert_closed(stream: &mut (impl AsyncRead + Unpin)) {
    let result = timeout(Duration::from_millis(500), stream.read_u8()).await;
    assert!(
        matches!(
            result,
            Ok(Err(error)) if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            )
        ),
        "session connection did not close promptly"
    );
}

#[test]
fn private_cidrs_never_override_address_denials_or_enlarge_other_origins() {
    let logical = SocketAddr::from(([10, 42, 0, 2], 443));
    let ranges = ["10.42.0.0/16".parse().expect("CIDR")];
    let policy = AddressPolicy::Private(&ranges);
    assert_eq!(destinations([logical], policy), Some(vec![logical]));
    assert!(destinations([logical], AddressPolicy::Public).is_none());
    for outside in ["10.43.0.2:443", "8.8.8.8:443", "[2606:4700::1111]:443"] {
        assert!(destinations([logical, outside.parse().expect("address")], policy).is_none());
    }
    let broad = [
        "0.0.0.0/0".parse().expect("CIDR"),
        "::/0".parse().expect("CIDR"),
    ];
    let policy = AddressPolicy::Private(&broad);
    for forbidden in [
        "0.0.0.0:443",
        "127.0.0.1:443",
        "169.254.169.254:443",
        "100.100.100.200:443",
        "168.63.129.16:443",
        "224.0.0.1:443",
        "[::1]:443",
        "[::ffff:10.42.0.2]:443",
        "[fe80::1]:443",
        "[fd00:ec2::254]:443",
        "[fd20:ce::254]:443",
    ] {
        assert!(
            destinations([logical, forbidden.parse().expect("address")], policy).is_none(),
            "{forbidden}"
        );
    }
}

#[test]
fn matches_only_unambiguous_scope_boundaries() {
    for matching in [
        "/repo.git",
        "/repo.git/",
        "/repo.git/info/refs",
        "/r%65po.git/info/refs",
    ] {
        assert!(allows_path("/repo.git/", matching), "{matching}");
    }
    for outside in [
        "/repo.git-other",
        "/repo.git/%2E/refs",
        "/repo.git/%2Frefs",
        "/repo.git/%25refs",
        "/repo.git/%5Crefs",
        "/repo.git/..",
        "/repo.git///info",
        "/repo.git//",
        "/repo.git?scope=other",
        "/repo.git/info#refs",
    ] {
        assert!(!allows_path("/repo.git", outside), "{outside}");
    }
}
