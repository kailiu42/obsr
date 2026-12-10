//! Storage consistency check entry point (RFC-0001 §§4–5; OBSR-2).

#[derive(clap::Args)]
pub struct Args {}

pub async fn run(_args: Args) -> anyhow::Result<()> {
    anyhow::bail!("obsr-admin fsck: not implemented yet")
}
