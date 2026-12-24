//! Dedicated node and read-only webhook entrypoints for OBSR scratch.

mod node;
mod transport;
mod webhook;

use std::{ffi::OsStr, path::PathBuf};

use anyhow::{Context, Result};

#[tokio::main]
async fn main() -> Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let mode = arguments
        .next()
        .context("usage: obsr-scratch {node|webhook} CONFIG")?;
    let path = PathBuf::from(arguments.next().context("missing configuration path")?);
    anyhow::ensure!(arguments.next().is_none(), "unexpected argument");
    #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
    let provider = rustls::crypto::ring::default_provider();
    provider
        .install_default()
        .map_err(|_| anyhow::anyhow!("unable to install Rustls crypto provider"))?;
    if mode == OsStr::new("node") {
        node::run(transport::read_config(&path)?).await
    } else if mode == OsStr::new("webhook") {
        webhook::run(transport::read_config(&path)?).await
    } else {
        anyhow::bail!("expected node or webhook mode");
    }
}
