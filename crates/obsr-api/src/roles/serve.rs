//! HTTP API process entry point (RFC-0001 §12; OBSR-11).

#[derive(clap::Args)]
pub struct Args {}

pub async fn run(_args: Args) -> anyhow::Result<()> {
    anyhow::bail!("obsr-api serve: not implemented yet")
}
