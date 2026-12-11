use anyhow::{Context as _, Result};

use crate::context::Context;

pub(super) async fn run(context: &Context) -> Result<()> {
    let client = context.client(Some(context.active()))?;
    client
        .authenticator()
        .context("logout requires a configured API URL")?
        .logout()
        .await?;
    Ok(())
}
