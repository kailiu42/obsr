use std::{path::Path, sync::Arc};

use anyhow::{Context, Result};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio_rustls::TlsAcceptor;

pub(crate) fn acceptor(cert: &Path, key: &Path) -> Result<TlsAcceptor> {
    let chain = CertificateDer::pem_file_iter(cert)
        .context("opening TLS certificate chain")?
        .collect::<Result<Vec<_>, _>>()
        .context("reading TLS certificate chain")?;
    let key = PrivateKeyDer::from_pem_file(key).context("reading TLS private key")?;

    #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("configuring TLS server identity")?;
    Ok(Arc::new(config).into())
}
