use std::{fmt, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::Context;
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use obsr_config::components::McpConfig;
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const MAX_CONNECTIONS: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct ListenerSettings {
    listen: SocketAddr,
    cert_file: PathBuf,
    key_file: PathBuf,
    client_ca_file: PathBuf,
}

impl From<&McpConfig> for ListenerSettings {
    fn from(config: &McpConfig) -> Self {
        Self {
            listen: config.listen,
            cert_file: config.cert_file.clone(),
            key_file: config.key_file.clone(),
            client_ca_file: config.client_ca_file.clone(),
        }
    }
}

/// Bound internal HTTP listener that accepts only authenticated workload TLS.
pub struct McpListener {
    tcp: TcpListener,
    tls: TlsAcceptor,
    router: Router,
}

impl fmt::Debug for McpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpListener").finish_non_exhaustive()
    }
}

impl McpListener {
    pub(super) async fn bind(settings: &ListenerSettings, router: Router) -> anyhow::Result<Self> {
        #[expect(
            deprecated,
            reason = "use the workspace's ring provider for the internal TLS listener"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&settings.client_ca_file)
            .context("open MCP workload client CA")?
        {
            roots
                .add(cert.context("read MCP workload client CA")?)
                .context("configure MCP workload client CA")?;
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .context("configure required MCP client authentication")?;
        let certs = CertificateDer::pem_file_iter(&settings.cert_file)
            .context("open MCP server certificate chain")?
            .collect::<Result<Vec<_>, _>>()
            .context("read MCP server certificate chain")?;
        let key =
            PrivateKeyDer::from_pem_file(&settings.key_file).context("read MCP server key")?;
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .context("configure MCP server certificate and key")?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpListener::bind(settings.listen)
            .await
            .context("bind internal MCP listener")?;
        Ok(Self {
            tcp,
            tls: TlsAcceptor::from(Arc::new(tls)),
            router,
        })
    }

    /// Returns this listener's bound address.
    ///
    /// # Errors
    ///
    /// Returns a socket error if the address cannot be retrieved.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    /// Serves only MCP routes, then drains requests on cancellation before closing.
    ///
    /// # Errors
    ///
    /// Returns an error if the listener cannot accept a connection or a worker panics.
    pub async fn serve(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    result.context("join MCP connection")?;
                }
                accepted = self.tcp.accept(), if tasks.len() < MAX_CONNECTIONS => {
                    let (stream, _) = accepted.context("accept MCP connection")?;
                    tasks.spawn(serve_connection(
                        stream,
                        self.tls.clone(),
                        self.router.clone(),
                        shutdown.clone(),
                    ));
                }
            }
        }
        drop(self.tcp);
        let drained = time::timeout(SHUTDOWN_TIMEOUT, async {
            while let Some(result) = tasks.join_next().await {
                result.context("join MCP connection on shutdown")?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await;
        match drained {
            Ok(result) => result,
            Err(_) => {
                tasks.shutdown().await;
                Ok(())
            }
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    tls: TlsAcceptor,
    router: Router,
    shutdown: CancellationToken,
) {
    let stream = tokio::select! {
        () = shutdown.cancelled() => return,
        accepted = time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)) => {
            let Ok(Ok(stream)) = accepted else { return };
            stream
        }
    };
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router));
    tokio::pin!(connection);
    tokio::select! {
        () = shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
        _ = &mut connection => {}
    }
}
