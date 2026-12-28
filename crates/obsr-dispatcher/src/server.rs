//! HTTP/2 transport for the authenticated worker gateway.

use std::{path::Path, time::Duration};

use anyhow::{Context, Result};
use obsr_config::components::{DispatcherSettings, DispatcherTlsConfig};
use obsr_proto::{
    MAX_MESSAGE_BYTES, MAX_PROJECT_CERTIFICATE_PEM_BYTES, MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES,
    worker::v1::{
        project_certificate_server::ProjectCertificateServer,
        project_public_key_server::ProjectPublicKeyServer,
        worker_gateway_server::WorkerGatewayServer,
    },
};
use rustls::crypto::{CryptoProvider, ring};
use tokio::{net::TcpListener, time};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

use crate::Gateway;

const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);
const MAX_SIGNING_MATERIAL_REQUEST_BYTES: usize = 1024;
// Each response has one length-delimited field: one tag byte plus up to three length bytes.
const MAX_CERTIFICATE_RESPONSE_BYTES: usize = MAX_PROJECT_CERTIFICATE_PEM_BYTES + 4;
const MAX_PUBLIC_KEY_RESPONSE_BYTES: usize = MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES + 4;

/// A configured worker transport, ready to serve once the listener is bound.
#[derive(Debug)]
pub struct WorkerServer(Server);

impl WorkerServer {
    /// Set up HTTP/2 and validate any configured TLS identity and client CA.
    ///
    /// # Errors
    /// Returns an error if the TLS files cannot be read or used.
    pub async fn new(settings: &DispatcherSettings) -> Result<Self> {
        let age = settings.max_connection_age.as_std();
        // Allow sessions with up to 10% positive age jitter to finish gracefully.
        let grace = (age / 10).saturating_add(settings.heartbeat_interval());
        let keepalive = settings.keepalive_interval.as_std();
        let server = Server::builder()
            .http2_keepalive_interval((!keepalive.is_zero()).then_some(keepalive))
            .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
            .max_connection_age(age)
            .max_connection_age_grace(grace);
        match &settings.tls {
            None => Ok(Self(server)),
            Some(files) => Ok(Self(
                server
                    .tls_config(tls_config(files).await?)
                    .context("configure worker gateway TLS")?,
            )),
        }
    }

    /// Serve the worker protocol until the gateway's shutdown token is cancelled.
    ///
    /// # Errors
    /// Returns an error if the gRPC listener fails.
    pub async fn serve(mut self, gateway: Gateway, listener: TcpListener) -> Result<()> {
        let shutdown = gateway.0.shutdown.clone();
        let service = WorkerGatewayServer::new(gateway.clone())
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let certificates = ProjectCertificateServer::new(gateway.clone())
            .max_decoding_message_size(MAX_SIGNING_MATERIAL_REQUEST_BYTES)
            .max_encoding_message_size(MAX_CERTIFICATE_RESPONSE_BYTES);
        let public_keys = ProjectPublicKeyServer::new(gateway)
            .max_decoding_message_size(MAX_SIGNING_MATERIAL_REQUEST_BYTES)
            .max_encoding_message_size(MAX_PUBLIC_KEY_RESPONSE_BYTES);
        let server = self
            .0
            .add_service(service)
            .add_service(certificates)
            .add_service(public_keys)
            .serve_with_incoming_shutdown(
                TcpListenerStream::new(listener),
                shutdown.clone().cancelled_owned(),
            );
        tokio::pin!(server);
        tokio::select! {
            result = &mut server => result.context("serve worker gateway"),
            () = shutdown.cancelled() => {
                match time::timeout(SHUTDOWN_GRACE, server).await {
                    Ok(result) => result.context("drain worker gateway"),
                    Err(_) => {
                        tracing::warn!("worker gateway shutdown grace expired");
                        Ok(())
                    }
                }
            }
        }
    }
}

/// Configure and serve a worker gateway on an existing TCP listener.
///
/// # Errors
/// Returns an error if configured TLS material is invalid or the listener fails.
pub async fn serve(gateway: Gateway, listener: TcpListener) -> Result<()> {
    WorkerServer::new(&gateway.0.settings)
        .await?
        .serve(gateway, listener)
        .await
}

async fn tls_config(files: &DispatcherTlsConfig) -> Result<ServerTlsConfig> {
    let (cert, key) = tokio::try_join!(
        read_tls_file("server certificate", &files.cert_file),
        read_tls_file("server private key", &files.key_file),
    )?;
    let mut tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(cert, key))
        .timeout(TLS_HANDSHAKE_TIMEOUT);
    if let Some(path) = &files.client_ca_file {
        let ca = read_tls_file("client CA bundle", path).await?;
        tls = tls.client_ca_root(Certificate::from_pem(ca));
    }
    // Tonic uses the process default, which is ambiguous with unified provider features.
    if CryptoProvider::get_default().is_none() {
        #[expect(
            deprecated,
            reason = "OBSR uses ring for TLS; post-quantum algorithms are not required"
        )]
        let _ = ring::default_provider().install_default();
    }
    Ok(tls)
}

async fn read_tls_file(kind: &str, path: &Path) -> Result<Vec<u8>> {
    tokio::fs::read(path)
        .await
        .with_context(|| format!("read worker gateway {kind} {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::{fs, net::Ipv4Addr};

    use obsr_config::{EnvSource, FileSource, LoadOptions, components::DispatcherConfig, load};
    use obsr_proto::worker::v1::{
        ResolveInputsRequest, worker_gateway_client::WorkerGatewayClient,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use tonic::{
        Code,
        transport::{ClientTlsConfig, Endpoint},
    };

    use super::*;

    #[derive(Clone, Copy)]
    enum Transport {
        H2c,
        Tls,
        Mtls,
    }

    fn authority() -> (String, Issuer<'static, KeyPair>) {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate().expect("generate CA key");
        let cert = params.self_signed(&key).expect("sign CA certificate");
        (cert.pem(), Issuer::new(params, key))
    }

    fn leaf(issuer: &Issuer<'_, KeyPair>, usage: ExtendedKeyUsagePurpose) -> (String, String) {
        let mut params =
            CertificateParams::new(vec!["127.0.0.1".into()]).expect("encode loopback SAN");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        let key = KeyPair::generate().expect("generate leaf key");
        let cert = params
            .signed_by(&key, issuer)
            .expect("sign leaf certificate");
        (cert.pem(), key.serialize_pem())
    }

    fn settings(dir: &Path, mode: Transport) -> DispatcherSettings {
        const BASE: &str = "\
database:
  url: postgres://obsr@database/obsr
redis:
  url: redis://valkey
oidc:
  issuer: https://idp.example.test/realms/obsr
  audiences: [obsr]
  clock_skew: 30s
  jwks_cache_ttl: 10m
  roles_claim: roles
dispatcher:
  listen: 127.0.0.1:0
  capability:
    signing_key_file: /unused/signing.pem
    signing_kid: test
    verification_keys:
      - kid: test
        public_key_file: /unused/verify.pem
";
        let files = dir.display();
        let yaml = match mode {
            Transport::H2c => BASE.to_owned(),
            Transport::Tls => format!(
                "{BASE}  tls:\n    cert_file: '{files}/cert.pem'\n    key_file: '{files}/key.pem'\n"
            ),
            Transport::Mtls => format!(
                "{BASE}  tls:\n    cert_file: '{files}/cert.pem'\n    key_file: '{files}/key.pem'\n    client_ca_file: '{files}/ca.pem'\n"
            ),
        };
        let file = dir.join("dispatcher.yaml");
        fs::write(&file, yaml).expect("write test dispatcher configuration");
        load::<DispatcherConfig>(&LoadOptions {
            file: FileSource::Path(file),
            env: EnvSource::Vars(vec![(
                "OBSR__DISPATCHER__CAPABILITY__SIGNING_KEY".into(),
                "unused-test-signing-key".into(),
            )]),
            ..LoadOptions::default()
        })
        .expect("load test dispatcher configuration")
        .dispatcher
    }

    async fn probe(endpoint: Endpoint) -> Code {
        // An empty tonic router sends UNIMPLEMENTED only after HTTP/2 was established.
        WorkerGatewayClient::new(endpoint.connect_lazy())
            .resolve_inputs(ResolveInputsRequest::default())
            .await
            .expect_err("an empty gRPC router cannot resolve inputs")
            .code()
    }

    async fn exercise(mode: Transport) {
        let dir = tempfile::tempdir().expect("create TLS fixture directory");
        let pki = (!matches!(mode, Transport::H2c)).then(|| {
            let (ca, issuer) = authority();
            let (cert, key) = leaf(&issuer, ExtendedKeyUsagePurpose::ServerAuth);
            fs::write(dir.path().join("cert.pem"), cert).expect("write server certificate");
            fs::write(dir.path().join("key.pem"), key).expect("write server private key");
            if matches!(mode, Transport::Mtls) {
                fs::write(dir.path().join("ca.pem"), &ca).expect("write client CA certificate");
            }
            (ca, issuer)
        });
        let WorkerServer(mut server) = WorkerServer::new(&settings(dir.path(), mode))
            .await
            .expect("configure worker transport");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test gateway");
        let address = listener
            .local_addr()
            .expect("retrieve test gateway address");
        let server = server
            .add_routes(Default::default())
            .serve_with_incoming(TcpListenerStream::new(listener));
        let check = async {
            let h2c = Endpoint::from_shared(format!("http://{address}")).expect("build h2c URL");
            let Some((ca, issuer)) = pki else {
                assert_eq!(probe(h2c).await, Code::Unimplemented);
                return;
            };
            let https = Endpoint::from_shared(format!("https://{address}")).expect("build TLS URL");
            let client_tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca));
            let no_cert = https
                .clone()
                .tls_config(client_tls.clone())
                .expect("configure TLS client without an identity");
            if matches!(mode, Transport::Tls) {
                assert_eq!(probe(no_cert).await, Code::Unimplemented);
                assert_ne!(probe(h2c).await, Code::Unimplemented, "TLS must reject h2c");
            } else {
                assert_ne!(
                    probe(no_cert).await,
                    Code::Unimplemented,
                    "mTLS must reject clients with no certificate"
                );
                let (_, foreign_ca) = authority();
                let (cert, key) = leaf(&foreign_ca, ExtendedKeyUsagePurpose::ClientAuth);
                let untrusted = https
                    .clone()
                    .tls_config(client_tls.clone().identity(Identity::from_pem(cert, key)))
                    .expect("configure TLS client with an untrusted identity");
                assert_ne!(
                    probe(untrusted).await,
                    Code::Unimplemented,
                    "mTLS must reject clients outside the configured CA"
                );
                let (cert, key) = leaf(&issuer, ExtendedKeyUsagePurpose::ClientAuth);
                let trusted = https
                    .tls_config(client_tls.identity(Identity::from_pem(cert, key)))
                    .expect("configure TLS client with a trusted identity");
                assert_eq!(probe(trusted).await, Code::Unimplemented);
            }
        };
        time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = server => panic!("test gateway terminated early: {result:?}"),
                () = check => {}
            }
        })
        .await
        .expect("complete worker transport handshakes");
    }

    #[tokio::test]
    async fn worker_gateway_supports_h2c_without_tls_configuration() {
        exercise(Transport::H2c).await;
    }

    #[tokio::test]
    async fn worker_gateway_tls_does_not_require_a_client_certificate() {
        exercise(Transport::Tls).await;
    }

    #[tokio::test]
    async fn worker_gateway_mtls_requires_a_trusted_client_certificate() {
        exercise(Transport::Mtls).await;
    }
}
