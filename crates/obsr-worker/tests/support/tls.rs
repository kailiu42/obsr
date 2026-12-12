use std::io;
use std::net::{Shutdown, SocketAddr, TcpStream as StdTcpStream};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::connect_info::Connected;
use axum::serve::{IncomingStream, Listener};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tonic::transport::{Certificate, Identity, ServerTlsConfig};

pub(super) struct Pki {
    pub(super) ca: String,
    pub(super) client_cert: String,
    pub(super) client_key: String,
    server: Identity,
    acceptor: TlsAcceptor,
}

impl Pki {
    pub(super) fn new() -> Self {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate().expect("generate test CA key");
        let ca_cert = ca.self_signed(&ca_key).expect("sign test CA certificate");
        let issuer = Issuer::new(ca, ca_key);

        let mut server_params =
            CertificateParams::new(vec!["127.0.0.1".into()]).expect("encode loopback SAN");
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = KeyPair::generate().expect("generate server key");
        let server_cert = server_params
            .signed_by(&server_key, &issuer)
            .expect("sign server certificate");

        let mut client_params = CertificateParams::default();
        client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_key = KeyPair::generate().expect("generate client key");
        let client_cert = client_params
            .signed_by(&client_key, &issuer)
            .expect("sign client certificate");

        #[expect(
            deprecated,
            reason = "The loopback fixture explicitly selects the workspace's ring provider"
        )]
        let provider = ring::default_provider();
        // The tonic server and the HTTP fixtures share a process-wide provider.
        let _ = provider.clone().install_default();
        let mut tls = ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("select TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![server_cert.der().clone()],
                PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )
            .expect("configure HTTP server certificate");
        // A failed PATCH can close just this HTTP connection without impacting gRPC.
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];

        Self {
            ca: ca_cert.pem(),
            client_cert: client_cert.pem(),
            client_key: client_key.serialize_pem(),
            server: Identity::from_pem(server_cert.pem(), server_key.serialize_pem()),
            acceptor: TlsAcceptor::from(Arc::new(tls)),
        }
    }

    pub(super) fn grpc(&self) -> ServerTlsConfig {
        ServerTlsConfig::new()
            .identity(self.server.clone())
            .client_ca_root(Certificate::from_pem(&self.ca))
    }

    pub(super) fn http(&self, tcp: TcpListener, app: Router) -> JoinHandle<()> {
        let listener = TlsListener {
            tcp,
            acceptor: self.acceptor.clone(),
        };
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<Peer>())
                .await
                .expect("serve loopback HTTPS");
        })
    }
}

pub(super) async fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind available loopback port");
    let address = listener.local_addr().expect("loopback address");
    (listener, address)
}

struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

#[derive(Clone, Debug)]
pub(super) struct Peer(Arc<StdTcpStream>);

impl Peer {
    pub(super) fn disconnect(&self) {
        self.0
            .shutdown(Shutdown::Both)
            .expect("disconnect HTTP peer before sending a response");
    }
}

impl Connected<IncomingStream<'_, TlsListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        stream.remote_addr().clone()
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = Peer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, _) = Listener::accept(&mut self.tcp).await;
            stream.set_nodelay(true).expect("disable Nagle for tests");
            let stream = stream.into_std().expect("access accepted socket");
            let peer = Peer(Arc::new(
                stream.try_clone().expect("retain disconnect handle"),
            ));
            let stream = TcpStream::from_std(stream).expect("retain async socket");
            if let Ok(Ok(tls)) = timeout(Duration::from_secs(1), self.acceptor.accept(stream)).await
            {
                return (tls, peer);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        // No address is used through Axum's listener interface. The inherited TCP
        // listener's address is read before spawning the HTTPS server.
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}
