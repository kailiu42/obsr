use std::io::{self, IsTerminal, Read};

use anyhow::Result;
use obsr_model::types::{Login, TriggerOperation, TriggerTokenId};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::token::{TriggerCredential, TriggerSelection};

use crate::context::Context;
use crate::errors::{wrong_args, wrong_options};

#[derive(clap::Args)]
pub(crate) struct TokenArgs {
    /// Create an operation token for the current OIDC identity.
    #[arg(short, long, conflicts_with_all = ["delete", "trigger"])]
    create: bool,
    /// Delete a token by its numeric ID.
    #[arg(short, long, value_name = "ID", conflicts_with = "trigger")]
    delete: Option<String>,
    /// Invoke the operation selected by this token, without using OIDC.
    #[arg(short, long, value_name = "TOKEN", allow_hyphen_values = true)]
    trigger: Option<String>,
    /// Trigger without OIDC using a token from non-interactive stdin.
    ///
    /// Write one token (1–4096 visible ASCII bytes), optionally followed by LF
    /// or CRLF, then close stdin. Invalid input exits 2; read or request
    /// failures exit 1; server acceptance exits 0.
    #[arg(long, conflicts_with_all = ["create", "delete", "trigger"])]
    trigger_stdin: bool,
    /// Operation to authorize when creating a token. On trigger, the token selects the operation.
    #[arg(short, long, value_name = "OPERATION")]
    operation: Option<Operation>,
    /// Source repository filter for rebuild or release.
    #[arg(short = 'r', long = "repo", value_name = "REPO")]
    repository: Option<String>,
    /// Source architecture filter for rebuild or release.
    #[arg(short = 'a', long, value_name = "ARCH")]
    arch: Option<String>,
    /// Release only to the specified target project.
    #[arg(long, value_name = "PROJECT")]
    target_project: Option<String>,
    /// Release only to the specified target repository.
    #[arg(long = "target-repo", value_name = "REPO")]
    target_repository: Option<String>,
    /// Pass a release-tag selector to servers that support it.
    #[arg(long, value_name = "TAG")]
    set_release: Option<String>,
    /// Project and package for binding or triggering, as PROJECT PACKAGE or PROJECT/PACKAGE.
    #[arg(value_name = "PROJECT[/PACKAGE]")]
    project: Option<String>,
    /// Package when passing the project and package as separate arguments.
    #[arg(value_name = "PACKAGE")]
    package: Option<String>,
}

pub(crate) async fn run(context: &Context, args: TokenArgs) -> Result<()> {
    let target = args.target()?;
    let mut selection = TriggerSelection::default();
    if let Some((project, package)) = target {
        selection.project = Some(project);
        selection.package = Some(package);
    }
    selection.repository = args.repository.as_deref();
    selection.architecture = args.arch.as_deref();
    selection.target_project = args.target_project.as_deref();
    selection.target_repository = args.target_repository.as_deref();
    selection.set_release = args.set_release.as_deref();

    let host = context.active();
    if args.trigger_stdin || args.trigger.is_some() {
        let credential = match &args.trigger {
            Some(secret) => trigger_credential(secret)?,
            // Keep the current-thread runtime responsive to Ctrl-C while waiting for EOF.
            None => tokio::task::spawn_blocking(read_trigger_stdin)
                .await
                .map_err(|_| anyhow::anyhow!("could not read the operation token from stdin"))??,
        };
        let client = context.client(Some(host))?;
        let remote = Remote::new(&client, &host.apiurl)?;
        remote.trigger_token(credential, selection).await?;
        println!("Trigger accepted by the server; this does not confirm publication.");
        return Ok(());
    }

    if [
        selection.repository,
        selection.architecture,
        selection.target_project,
        selection.target_repository,
        selection.set_release,
    ]
    .iter()
    .any(Option::is_some)
    {
        return Err(wrong_options(
            "trigger filters require --trigger or --trigger-stdin",
        ));
    }
    let management = if args.create {
        let operation = args
            .operation
            .ok_or_else(|| wrong_options("--create requires --operation"))?;
        Management::Create {
            operation: operation.into(),
            binding: target,
        }
    } else {
        if args.operation.is_some() {
            return Err(wrong_options(
                "--operation requires --create, --trigger or --trigger-stdin",
            ));
        }
        if target.is_some() {
            return Err(wrong_args(
                "PROJECT and PACKAGE require --create, --trigger or --trigger-stdin",
            ));
        }
        match args.delete.as_deref() {
            Some(value) => Management::Delete(
                value
                    .parse::<i64>()
                    .ok()
                    .and_then(|id| TriggerTokenId::try_from(id).ok())
                    .ok_or_else(|| wrong_args("--delete requires a positive numeric token ID"))?,
            ),
            None => Management::List,
        }
    };

    let client = context.client(Some(host))?;
    let login = match client.authenticator() {
        Some(auth) => auth.current_login().await?,
        None => None,
    }
    .and_then(|login| login.parse::<Login>().ok())
    .ok_or_else(|| anyhow::anyhow!("cannot determine the current OIDC user; run 'osc login'"))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    match management {
        Management::Create { operation, binding } => {
            let token = remote.create_token(&login, operation, binding).await?;
            println!("ID: {}\nToken: {}", token.id, token.secret());
        }
        Management::Delete(id) => {
            remote.delete_token(&login, id).await?;
            println!("Deleted token {id}");
        }
        Management::List => {
            for token in remote.tokens(&login).await? {
                println!(
                    "ID: {}\nString: ********\nOperation: {}",
                    token.id, token.operation
                );
                if let Some(description) = &token.description {
                    println!("Description: {description}");
                }
                println!("Enabled: {}", token.enabled);
                if let Some(project) = &token.project {
                    println!("Project: {project}");
                }
                if let Some(package) = &token.package {
                    println!("Package: {package}");
                }
                if let Some(triggered_at) = &token.triggered_at {
                    println!("Triggered at: {triggered_at}");
                }
                println!();
            }
        }
    }
    Ok(())
}

fn trigger_credential(secret: &str) -> Result<TriggerCredential> {
    TriggerCredential::new(secret).map_err(|err| wrong_args(err.to_string()))
}

fn read_trigger_stdin() -> Result<TriggerCredential> {
    const MAX_TOKEN_BYTES: usize = 4096;
    let mut stdin = io::stdin().lock();
    if stdin.is_terminal() {
        return Err(wrong_args("--trigger-stdin requires non-interactive stdin"));
    }

    // Allow a CRLF terminator plus one sentinel byte to detect oversized input.
    let mut bytes = [0; MAX_TOKEN_BYTES + 3];
    let mut len = 0;
    while len < bytes.len() {
        match stdin.read(&mut bytes[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => anyhow::bail!("could not read the operation token from stdin"),
        }
    }
    let input = &bytes[..len];
    let token = if let Some(line) = input.strip_suffix(b"\n") {
        line.strip_suffix(b"\r").unwrap_or(line)
    } else {
        input
    };
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES || !token.iter().all(u8::is_ascii_graphic)
    {
        return Err(wrong_args(
            "stdin must contain one operation token of 1–4096 visible ASCII bytes",
        ));
    }
    trigger_credential(std::str::from_utf8(token)?)
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Operation {
    Rebuild,
    Runservice,
    Release,
}

impl From<Operation> for TriggerOperation {
    fn from(operation: Operation) -> Self {
        match operation {
            Operation::Rebuild => Self::Rebuild,
            Operation::Runservice => Self::Runservice,
            Operation::Release => Self::Release,
        }
    }
}

enum Management<'a> {
    Create {
        operation: TriggerOperation,
        binding: Option<(&'a str, &'a str)>,
    },
    Delete(TriggerTokenId),
    List,
}

impl TokenArgs {
    fn target(&self) -> Result<Option<(&str, &str)>> {
        let target = match (self.project.as_deref(), self.package.as_deref()) {
            (None, None) => return Ok(None),
            (Some(project), Some(package)) => Some((project, package)),
            (Some(target), None) => target.split_once('/'),
            (None, Some(_)) => None,
        };
        target
            .filter(|&(project, package)| {
                [project, package].into_iter().all(|part| {
                    !part.is_empty() && !part.contains('/') && !matches!(part, "." | "..")
                })
            })
            .map(Some)
            .ok_or_else(|| wrong_args("expected both PROJECT and PACKAGE"))
    }
}
