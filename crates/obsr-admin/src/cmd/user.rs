//! Operator provisioning of accounts before their first OIDC login.

use std::path::PathBuf;

use anyhow::ensure;
use clap::builder::NonEmptyStringValueParser;
use obsr_config::components::AdminConfig;
use obsr_config::{FileSource, LoadOptions, load};
use obsr_db::auth::users::{OidcIdentity, PgUsers, UserProfile, UserRepository};
use obsr_db::pool::{Db, DbOptions};

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Create an OIDC-bound account if its login is unused, without assigning any roles.
    Ensure {
        /// Load this YAML file instead of /etc/obsr/admin.yaml.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Exact local OBS login.
        #[arg(long)]
        login: String,
        /// Exact OIDC issuer (`iss`) claim.
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        issuer: String,
        /// Exact OIDC subject (`sub`) claim.
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        subject: String,
    },
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let Command::Ensure {
        config,
        login,
        issuer,
        subject,
    } = args.command;
    let login = login.parse()?;
    let config = load::<AdminConfig>(&LoadOptions {
        file: config.map_or(FileSource::Default, FileSource::Path),
        ..LoadOptions::default()
    })?;
    let options = DbOptions::from(&config.database).application_name("obsr-admin user ensure");
    let db = Db::connect(&options).await?;
    // Prevent a concurrent first login from turning provisioning into a profile update.
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await?;
    if PgUsers.get_by_login(&mut tx, &login).await?.is_none() {
        let identity = OidcIdentity {
            issuer: &issuer,
            subject: &subject,
        };
        let user = PgUsers
            .login_upsert(&mut tx, identity, &login, UserProfile::default())
            .await?;
        ensure!(
            user.login == login,
            "OIDC identity is already bound to another login"
        );
    }
    tx.commit().await?;
    Ok(())
}
