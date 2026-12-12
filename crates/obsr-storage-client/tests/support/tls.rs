use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::Version;
use axum::serve::Listener;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Protocol {
    Http1,
    H2,
}

impl Protocol {
    pub(crate) const ALL: [Self; 2] = [Self::Http1, Self::H2];

    pub(crate) const fn version(self) -> Version {
        match self {
            Self::Http1 => Version::HTTP_11,
            Self::H2 => Version::HTTP_2,
        }
    }
}

pub(super) struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl TlsListener {
    pub(super) async fn bind(protocol: Protocol) -> (Self, String) {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca.distinguished_name
            .push(DnType::CommonName, "OBSR worker data plane test CA");
        let ca_key = KeyPair::generate().expect("generate fixture CA key");
        let ca_cert = ca.self_signed(&ca_key).expect("issue fixture CA cert");
        let issuer = Issuer::new(ca, ca_key);

        let key = KeyPair::generate().expect("generate fixture TLS key");
        let mut params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
            .expect("encode loopback SANs");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).expect("issue TLS cert");

        #[expect(
            deprecated,
            reason = "The loopback fixture explicitly selects OBSR's ring provider; it does not require post-quantum algorithms"
        )]
        let provider = ring::default_provider();
        let mut config = ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("select TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .expect("configure TLS certificate");
        config.alpn_protocols = match protocol {
            Protocol::Http1 => vec![b"http/1.1".to_vec()],
            Protocol::H2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };

        let tcp = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind fixture TLS server");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        (Self { tcp, acceptor }, ca_cert.pem())
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, peer) = Listener::accept(&mut self.tcp).await;
            stream.set_nodelay(true).expect("disable Nagle for fixture");
            if let Ok(Ok(tls)) = timeout(Duration::from_secs(1), self.acceptor.accept(stream)).await
            {
                return (tls, peer);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}
