use std::{net::SocketAddr, path::PathBuf};

use anyhow::{Result, ensure};
use clap::Parser;
use url::Url;

/// Configuration for the gateway-facing listener and private API connection.
#[derive(Parser)]
#[command(name = "obsr-mcp", version, about)]
pub struct Config {
    /// Listen address for HTTP behind the trusted TLS gateway.
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub listen: SocketAddr,

    /// Private listener for liveness and readiness probes.
    #[arg(long, default_value = "0.0.0.0:9464")]
    pub admin_listen: SocketAddr,

    /// Serve only the read-only MCP resource and its OAuth metadata.
    #[arg(long)]
    pub read_only: bool,

    /// Gateway's canonical HTTPS origin, with no path.
    #[arg(long)]
    pub public_origin: String,

    /// Exact HTTPS OAuth issuer to advertise.
    #[arg(long)]
    pub issuer: String,

    /// Fixed HTTPS origin of the API's private MCP listener, not the public API.
    #[arg(long)]
    pub api_origin: String,

    /// Dedicated PEM CA bundle for validating the API listener.
    #[arg(long, value_name = "PEM")]
    pub api_ca_file: PathBuf,

    /// PEM certificate chain for this MCP workload's TLS client identity.
    #[arg(long, value_name = "PEM")]
    pub api_cert_file: PathBuf,

    /// PEM private key for this MCP workload's TLS client identity.
    #[arg(long, value_name = "PEM")]
    pub api_key_file: PathBuf,
}

pub(crate) fn origin(input: &str) -> Result<Url> {
    let url = https_url(input, "invalid HTTPS origin")?;
    let canonical = url.origin().ascii_serialization();
    ensure!(
        input == canonical || input.strip_suffix('/') == Some(canonical.as_str()),
        "expected a canonical HTTPS origin without a path"
    );
    Ok(url)
}

pub(crate) fn issuer(input: &str) -> Result<Url> {
    let url = https_url(input, "invalid HTTPS issuer")?;
    ensure!(
        url.as_str() == input
            || (url.path() == "/" && url.as_str().strip_suffix('/') == Some(input)),
        "expected an exact HTTPS issuer"
    );
    Ok(url)
}

fn https_url(input: &str, error: &'static str) -> Result<Url> {
    let url = Url::parse(input).map_err(|_| anyhow::anyhow!(error))?;
    ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && !input.contains('@')
            && url.query().is_none()
            && url.fragment().is_none(),
        "{error}"
    );
    Ok(url)
}
