//! Repository publication entry point (RFC-0001 §11; OBSR-22).

#[derive(clap::Args)]
pub struct Args {}

pub async fn run(_args: Args) -> anyhow::Result<()> {
    anyhow::bail!("obsr-backend publisher: not implemented yet")
}
