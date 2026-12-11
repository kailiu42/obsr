use anyhow::{Context as _, Result};

use crate::context::Context;
use crate::output::Terminal;

pub(super) async fn run(context: &Context, qr: bool, force: bool, quiet: bool) -> Result<()> {
    let host = context.active();
    let client = context.client(Some(host))?;
    let auth = client
        .authenticator()
        .context("login requires a configured API URL")?;
    let challenge = client.login_challenge().await?;
    let session = auth
        .login(
            &challenge,
            &Terminal {
                qr: qr || host.device_qr,
            },
            force,
        )
        .await?;
    if !quiet {
        println!("Logged in to {}", host.apiurl);
        println!("Issuer: {}", session.issuer);
        if let Some(expiry) = session.expires_at {
            println!("Expires at: {expiry} (Unix time)");
        }
    }
    Ok(())
}
