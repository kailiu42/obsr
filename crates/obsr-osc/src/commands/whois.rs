use std::collections::HashSet;

use anyhow::{Result, anyhow};
use obsr_osc_core::api::ApiError;
use obsr_osc_core::remote::Remote;
use reqwest::StatusCode;

use crate::context::Context;
use crate::errors::wrong_args;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Login names (defaults to the current OIDC identity).
    #[arg(value_name = "LOGIN")]
    logins: Vec<String>,
}

pub(crate) async fn run(context: &Context, mut args: Args) -> Result<()> {
    let host = context.active();
    let client = context.client(Some(host))?;
    if args.logins.is_empty() {
        let login = match client.authenticator() {
            Some(auth) => auth.current_login().await?,
            None => None,
        };
        args.logins.push(login.ok_or_else(|| {
            anyhow!("cannot determine the current user; run 'osc login' or pass a login")
        })?);
    }
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let mut seen = HashSet::with_capacity(args.logins.len());
    for login in &args.logins {
        if !seen.insert(login.as_str()) {
            continue;
        }
        if login.is_empty() || login.contains('/') || matches!(login.as_str(), "." | "..") {
            return Err(wrong_args(format!("Invalid login '{login}'")));
        }
        match remote.person(login).await {
            Ok(person) => {
                let name = person
                    .realname
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .unwrap_or("None");
                let email = person
                    .email
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .unwrap_or("None");
                println!("{}: \"{name}\" <{email}>", person.login);
            }
            Err(ApiError::Http {
                code: StatusCode::NOT_FOUND,
                ..
            }) => {
                eprintln!("WARNING: User '{login}' does not exist");
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
