use std::{fs::File, io::BufReader, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{Extension, Router};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use obsr_scratch::protocol::Error;
use reqwest::{Certificate, Client, Identity, redirect};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::{io::AsyncBufReadExt, net::TcpListener, sync::Semaphore, time};
use tokio_rustls::TlsAcceptor;
use url::Url;
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Tls {
    listen: SocketAddr,
    cert: PathBuf,
    key: PathBuf,
    client_ca: PathBuf,
}

#[derive(Clone)]
pub(super) struct Peer(pub Option<Arc<str>>);

fn peer_uri(der: &[u8]) -> Option<Arc<str>> {
    let (remaining, cert) = parse_x509_certificate(der).ok()?;
    if !remaining.is_empty() {
        return None;
    }
    let san = cert.subject_alternative_name().ok()??;
    let mut uri = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        });
    let only = uri.next()?;
    uri.next().is_none().then(|| Arc::from(only))
}

pub(super) async fn serve(tls: Tls, router: Router) -> Result<()> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&tls.client_ca)? {
        roots.add(cert?)?;
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let certificates = CertificateDer::pem_file_iter(&tls.cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&tls.key)?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(tls.listen).await?;
    let slots = Arc::new(Semaphore::new(64));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let Ok(Ok(stream)) =
                time::timeout(Duration::from_secs(5), acceptor.accept(stream)).await
            else {
                return;
            };
            let peer = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|cert| peer_uri(cert.as_ref()));
            let router = router.layer(Extension(Peer(peer)));
            let builder = auto::Builder::new(TokioExecutor::new());
            let _ = time::timeout(
                Duration::from_secs(25),
                builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(router)),
            )
            .await;
        });
    }
}

pub(super) fn client(ca: &PathBuf, identity: Option<(&PathBuf, &PathBuf)>) -> Result<Client> {
    let roots = Certificate::from_pem_bundle(&std::fs::read(ca)?)?;
    anyhow::ensure!(!roots.is_empty(), "missing trust roots");
    let mut builder = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .tls_certs_only(roots);
    if let Some((cert, key)) = identity {
        let mut pem = std::fs::read(cert)?;
        pem.push(b'\n');
        pem.extend(std::fs::read(key)?);
        builder = builder.identity(Identity::from_pem(&pem)?);
    }
    Ok(builder.build()?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KubeConfig {
    url: Url,
    ca: PathBuf,
    token: PathBuf,
}

#[derive(Clone, Debug)]
pub(super) struct Kube {
    client: Client,
    url: Url,
    token: PathBuf,
}

impl Kube {
    pub(super) fn new(config: KubeConfig) -> Result<Self> {
        validate_url(&config.url)?;
        Ok(Self {
            client: client(&config.ca, None)?,
            url: config.url,
            token: config.token,
        })
    }

    pub(super) async fn read(&self, segments: &[&str]) -> Result<Option<Value>, Error> {
        let mut url = self.url.clone();
        url.path_segments_mut()
            .map_err(|_| Error::Unavailable)?
            .pop_if_empty()
            .extend(segments);
        let mut reader = tokio::io::BufReader::new(
            tokio::fs::File::open(&self.token)
                .await
                .map_err(|_| Error::Unavailable)?,
        );
        let mut token = String::new();
        reader
            .read_line(&mut token)
            .await
            .map_err(|_| Error::Unavailable)?;
        if token.trim().is_empty() {
            return Err(Error::Unavailable);
        }
        let response = self
            .client
            .get(url)
            .bearer_auth(token.trim())
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        response
            .error_for_status()
            .map_err(|_| Error::Unavailable)?
            .json()
            .await
            .map(Some)
            .map_err(|_| Error::Unavailable)
    }

    pub(super) async fn node(&self, name: &str) -> Result<Value, Error> {
        self.read(&["api", "v1", "nodes", name])
            .await?
            .ok_or(Error::Unavailable)
    }

    pub(super) async fn job(&self, ns: &str, name: &str) -> Result<Value, Error> {
        self.read(&["apis", "batch", "v1", "namespaces", ns, "jobs", name])
            .await?
            .ok_or(Error::Conflict)
    }

    pub(super) async fn pod(&self, ns: &str, name: &str) -> Result<Option<Value>, Error> {
        self.read(&["api", "v1", "namespaces", ns, "pods", name])
            .await
    }
}

pub(super) fn validate_url(url: &Url) -> Result<()> {
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "endpoint must be a credential-free HTTPS URL",
    );
    Ok(())
}

pub(super) fn read_config<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<T> {
    serde_json::from_reader(BufReader::new(File::open(path)?))
        .context("parse scratch configuration")
}
