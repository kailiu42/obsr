//! Database migration entry point (RFC-0001 §5; OBSR-5).

#[derive(clap::Args)]
pub struct Args {}

pub async fn run(_args: Args) -> anyhow::Result<()> {
    anyhow::bail!("obsr-admin migrate: not implemented yet")
}
