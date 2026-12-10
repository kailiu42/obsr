//! Source storage entry point (RFC-0001 §6; OBSR-10 and OBSR-17).

#[derive(clap::Args)]
pub struct Args {}

pub async fn run(_args: Args) -> anyhow::Result<()> {
    anyhow::bail!("obsr-backend srcstore: not implemented yet")
}
