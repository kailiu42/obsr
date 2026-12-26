use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{
    Json, Router,
    extract::Request,
    response::{IntoResponse, Redirect},
    serve::Listener,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier,
};
use serde_json::json;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use super::*;

struct Https {
    tcp: TcpListener,
    tls: TlsAcceptor,
    stall_tls: Arc<AtomicBool>,
}

impl Listener for Https {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (mut stream, peer) = Listener::accept(&mut self.tcp).await;
            if self.stall_tls.load(Ordering::Relaxed) {
                // Accept TCP but never send a TLS reply on this connection.
                tokio::spawn(async move {
                    let _ = timeout(
                        Duration::from_secs(1),
                        tokio::io::copy(&mut stream, &mut tokio::io::sink()),
                    )
                    .await;
                });
                continue;
            }
            if let Ok(Ok(stream)) = timeout(Duration::from_secs(1), self.tls.accept(stream)).await {
                return (stream, peer);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

pub(crate) struct Fixture {
    dir: tempfile::TempDir,
    address: SocketAddr,
    server: JoinHandle<()>,
}

impl Fixture {
    pub(crate) fn config(&self) -> Config {
        Config {
            listen: ([127, 0, 0, 1], 0).into(),
            admin_listen: ([127, 0, 0, 1], 0).into(),
            read_only: false,
            public_origin: "https://mcp.example.test".into(),
            issuer: "https://issuer.example.test".into(),
            api_origin: format!("https://{}", self.address),
            api_ca_file: self.dir.path().join("ca.pem"),
            api_cert_file: self.dir.path().join("client.pem"),
            api_key_file: self.dir.path().join("client.key"),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

pub(crate) async fn serve(router: Router) -> Fixture {
    serve_with_tls_gate(router, Arc::default()).await
}

pub(crate) async fn serve_with_tls_gate(router: Router, stall_tls: Arc<AtomicBool>) -> Fixture {
    let dir = tempfile::tempdir().expect("TLS fixture directory");
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate().expect("CA key");
    let ca_cert = ca.self_signed(&ca_key).expect("CA cert");
    let issuer = Issuer::new(ca, ca_key);

    let server_key = KeyPair::generate().expect("server key");
    let mut server_params =
        CertificateParams::new(vec!["127.0.0.1".into()]).expect("server certificate parameters");
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params
        .signed_by(&server_key, &issuer)
        .expect("server cert");
    let client_key = KeyPair::generate().expect("workload key");
    let mut client_params = CertificateParams::default();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = client_params
        .signed_by(&client_key, &issuer)
        .expect("workload cert");

    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client.key");
    fs::write(&ca_path, ca_cert.pem()).expect("write CA");
    fs::write(&cert_path, client_cert.pem()).expect("write workload cert");
    fs::write(&key_path, client_key.serialize_pem()).expect("write workload key");

    #[expect(
        deprecated,
        reason = "match the runtime's ring provider for the loopback TLS fixture"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("trust workload CA");
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .expect("require client authentication");
    let tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .expect("server TLS identity");
    let tcp = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("loopback listener");
    let address = tcp.local_addr().expect("loopback address");
    let listener = Https {
        tcp,
        tls: TlsAcceptor::from(Arc::new(tls)),
        stall_tls,
    };
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("HTTPS fixture");
    });
    Fixture {
        dir,
        address,
        server,
    }
}

pub(crate) fn api_with_timeouts(config: &Config) -> Api {
    Api::with_timeouts(
        config,
        Timeouts {
            connect: Duration::from_millis(250),
            call: Duration::from_millis(500),
            ..Timeouts::default()
        },
    )
    .expect("configure private upstream API")
}

#[tokio::test]
async fn principal_classifies_refused_connections_and_untrusted_tls_as_unavailable() {
    let fixture = serve(Router::new()).await;
    let unrelated = serve(Router::new()).await;
    let mut config = fixture.config();
    config.api_ca_file = unrelated.config().api_ca_file;
    let untrusted_api = api_with_timeouts(&config);

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("reserve loopback port");
    config.api_origin = format!(
        "https://{}",
        listener.local_addr().expect("loopback address")
    );
    let refused_api = api_with_timeouts(&config);
    drop(listener);

    for api in [untrusted_api, refused_api] {
        for mode in [Mode::Rw, Mode::Ro] {
            let failure = api
                .principal(
                    mode,
                    HeaderValue::from_static("Bearer fixture-token"),
                    Uuid::new_v4(),
                )
                .await
                .err()
                .expect("principal unavailable");
            assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }
}

#[tokio::test]
async fn only_fixed_gets_and_never_follows_redirects() {
    let (hits, mut observed) = mpsc::unbounded_channel();
    let router = Router::new().fallback(move |request: Request| {
        let hits = hits.clone();
        async move {
            let (parts, _) = request.into_parts();
            let response = match parts.uri.path() {
                "/internal/mcp/v1/rw/principal" | "/internal/mcp/v1/ro/principal" => {
                    Json(json!({"subject_id": 1, "admin": false, "dev_allowed": false}))
                        .into_response()
                }
                "/internal/mcp/v1/rw/instance/about" => Json(json!({
                    "title": "test", "description": "test", "revision": "1"
                }))
                .into_response(),
                "/internal/mcp/v1/ro/instance/about" => {
                    Redirect::temporary("/unexpected").into_response()
                }
                _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            hits.send(parts).expect("request observer");
            response
        }
    });
    let fixture = serve(router).await;
    let api = Api::new(&fixture.config()).expect("configure private upstream API");
    let trace = Uuid::new_v4();
    let token = HeaderValue::from_static("Bearer fixture-token");
    for mode in [Mode::Rw, Mode::Ro] {
        let (principal, _) = api
            .principal(mode, token.clone(), trace)
            .await
            .unwrap_or_else(|failure| panic!("principal failed with {}", failure.status));
        assert_eq!(principal.subject_id, 1);
        let about = api.about(mode, token.clone(), trace).await;
        match (mode, about) {
            (Mode::Rw, Ok((about, _))) => assert_eq!(about.revision, "1"),
            (Mode::Ro, Err(failure)) => assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE),
            _ => panic!("unexpected about response for {mode:?}"),
        }
    }
    for path in [
        "/internal/mcp/v1/rw/principal",
        "/internal/mcp/v1/rw/instance/about",
        "/internal/mcp/v1/ro/principal",
        "/internal/mcp/v1/ro/instance/about",
    ] {
        let hit = observed.try_recv().expect("captured business request");
        assert_eq!(hit.method, Method::GET);
        assert_eq!(
            hit.uri.path_and_query().expect("request target").as_str(),
            path
        );
        assert_eq!(hit.headers[header::AUTHORIZATION], token);
        assert_eq!(hit.headers["x-request-id"], trace.to_string());
        assert!(!hit.headers.contains_key(header::COOKIE));
    }
    assert!(matches!(
        observed.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}
