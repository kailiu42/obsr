use std::{env, ffi::OsStr, net::SocketAddr, path::PathBuf};

use anyhow::{Context as _, Result, ensure};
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

impl Config {
    pub(crate) fn dev_debug() -> Result<bool> {
        dev_debug(
            env::var_os("OBSR_MCP_DEV_DEBUG").as_deref(),
            env::var_os("OBSR_DEPLOY_ENVIRONMENT").as_deref(),
        )
    }
}

fn dev_debug(flag: Option<&OsStr>, environment: Option<&OsStr>) -> Result<bool> {
    let enabled = match flag {
        None => false,
        Some(value) if value == "false" => false,
        Some(value) if value == "true" => true,
        Some(_) => anyhow::bail!("OBSR_MCP_DEV_DEBUG must be true or false"),
    };
    let environment = environment
        .map(|value| value.to_str().context("invalid OBSR_DEPLOY_ENVIRONMENT"))
        .transpose()?
        .unwrap_or_default();
    ensure!(
        matches!(environment, "" | "dev" | "test" | "staging" | "production"),
        "invalid OBSR_DEPLOY_ENVIRONMENT"
    );
    ensure!(
        !enabled || matches!(environment, "dev" | "test"),
        "OBSR_MCP_DEV_DEBUG requires OBSR_DEPLOY_ENVIRONMENT=dev or test"
    );
    Ok(enabled)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_debug_is_opt_in_only_in_dev_or_test() {
        let config = |flag: Option<&str>, environment: Option<&str>| {
            dev_debug(flag.map(OsStr::new), environment.map(OsStr::new))
        };
        for environment in [None, Some(""), Some("production"), Some("staging")] {
            assert!(!config(None, environment).expect("disabled by default"));
            assert!(!config(Some("false"), environment).expect("explicitly disabled"));
            assert!(config(Some("true"), environment).is_err());
        }
        for environment in [Some("dev"), Some("test")] {
            assert!(config(Some("true"), environment).expect("dev deployment"));
            for invalid in ["", "TRUE", "1", "true "] {
                assert!(config(Some(invalid), environment).is_err(), "{invalid:?}");
            }
        }
        assert!(config(None, Some("local")).is_err());
    }
}
