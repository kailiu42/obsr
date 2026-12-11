mod api;
mod login;
mod logout;

use anyhow::Result;

use crate::cli::{Cli, Command};
use crate::context::Context;

pub(crate) async fn run(cli: Cli) -> Result<()> {
    let context = Context::load(&cli)?;
    match cli.command {
        Command::Login { qr, force } => login::run(&context, qr, force, cli.quiet).await,
        Command::Logout => logout::run(&context).await,
        Command::Api(args) => api::run(&context, args).await,
    }
}
