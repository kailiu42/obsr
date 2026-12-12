use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use axum::serve::Listener;
use axum::{Json, Router};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::{fs, time};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::sync::CancellationToken;

pub(super) const ADMIN_ACCOUNT: &str = "system:serviceaccount:obsr:obsr-api";
pub(super) const SIGNING_ACCOUNT: &str = "system:serviceaccount:obsr:obsr-repostore";
const ADMIN_TOKEN: &str = "test-admin-token";
const SIGNING_TOKEN: &str = "test-signing-token";
const REVIEW_TOKEN: &str = "test-reviewer-token";
const STOP_TIMEOUT: Duration = Duration::from_secs(20);

// Use real HTTPS TokenReviews with two different service-account identities.
pub(super) struct TokenReview {
    pub(super) endpoint: String,
    pub(super) ca_file: PathBuf,
    pub(super) review_token: PathBuf,
    pub(super) signing_token: PathBuf,
    pub(super) admin_token: PathBuf,
    pub(super) server: Server,
}

impl TokenReview {
    pub(super) async fn start(root: &Path, audience: &'static str) -> Result<Self> {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca.distinguished_name
            .push(DnType::CommonName, "OBSR TokenReview test CA");
        let ca_key = KeyPair::generate()?;
        let ca_cert = ca.self_signed(&ca_key)?;
        let ca_file = root.join("review-ca.pem");
        fs::write(&ca_file, ca_cert.pem()).await?;

        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec!["127.0.0.1".into()])?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &Issuer::new(ca, ca_key))?;
        #[expect(
            deprecated,
            reason = "Select the ring provider explicitly for this loopback fixture"
        )]
        let provider = rustls::crypto::ring::default_provider();
        let config = ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;

        let tcp = TcpListener::bind(("127.0.0.1", 0)).await?;
        let endpoint = format!("https://{}/", tcp.local_addr()?);
        let listener = TlsListener {
            tcp,
            acceptor: Arc::new(config).into(),
        };
        let review_token = root.join("review.token");
        let signing_token = root.join("signing.token");
        let admin_token = root.join("admin.token");
        fs::write(&review_token, REVIEW_TOKEN).await?;
        fs::write(&signing_token, SIGNING_TOKEN).await?;
        fs::write(&admin_token, ADMIN_TOKEN).await?;
        let router = Router::new().route(
            "/apis/authentication.k8s.io/v1/tokenreviews",
            post(move |headers, request| review(audience, headers, request)),
        );
        let server = Server::spawn(|shutdown| async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown.cancelled_owned())
                .await?;
            Ok(())
        });
        Ok(Self {
            endpoint,
            ca_file,
            review_token,
            signing_token,
            admin_token,
            server,
        })
    }
}

async fn review(
    audience: &str,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        != Some(REVIEW_TOKEN)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if request["apiVersion"] != "authentication.k8s.io/v1"
        || request["kind"] != "TokenReview"
        || request["spec"]["audiences"] != json!([audience])
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let username = match request["spec"]["token"].as_str() {
        Some(SIGNING_TOKEN) => SIGNING_ACCOUNT,
        Some(ADMIN_TOKEN) => ADMIN_ACCOUNT,
        _ => return Ok(Json(json!({"status": {"authenticated": false}}))),
    };
    Ok(Json(json!({
        "status": {
            "authenticated": true,
            "user": {"username": username},
            "audiences": [audience]
        }
    })))
}

pub(super) struct Server {
    shutdown: CancellationToken,
    task: JoinHandle<Result<()>>,
}

impl Server {
    pub(super) fn spawn<Fut>(serve: impl FnOnce(CancellationToken) -> Fut) -> Self
    where
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve(shutdown.clone()));
        Self { shutdown, task }
    }

    pub(super) async fn stop(mut self) -> Result<()> {
        self.shutdown.cancel();
        time::timeout(STOP_TIMEOUT, &mut self.task)
            .await
            .context("stop fixture server")??
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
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
            let (stream, peer) = Listener::accept(&mut self.tcp).await;
            if let Ok(Ok(stream)) =
                time::timeout(Duration::from_secs(1), self.acceptor.accept(stream)).await
            {
                return (stream, peer);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}
