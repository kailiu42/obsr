//! Build scheduling entry point (RFC-0001 §7; OBSR-19).

#[derive(clap::Args)]
pub struct Args {}

pub async fn run(_args: Args) -> anyhow::Result<()> {
    anyhow::bail!("obsr-backend scheduler: not implemented yet")
}
