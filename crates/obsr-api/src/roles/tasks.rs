//! API background task process entry point (RFC-0001 §§3, 12; OBSR-2).

#[derive(clap::Args)]
pub struct Args {}

pub async fn run(_args: Args) -> anyhow::Result<()> {
    anyhow::bail!("obsr-api tasks: not implemented yet")
}
