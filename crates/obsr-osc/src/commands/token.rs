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
    #[arg(short, long, value_name = "TOKEN")]
    trigger: Option<String>,
    /// Operation to authorize: rebuild, runservice, or release.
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
    /// Project for a trigger, or PROJECT/PACKAGE for a bound token or scoped trigger.
    #[arg(value_name = "PROJECT")]
    project: Option<String>,
    /// Package when passing the project and package as separate arguments.
    #[arg(value_name = "PACKAGE")]
    package: Option<String>,
}

pub(crate) async fn run(context: &Context, args: TokenArgs) -> Result<()> {
    let (project, package) = args.target()?;
    let mut selection = TriggerSelection::default();
    selection.project = project;
    selection.package = package;
    selection.repository = args.repository.as_deref();
    selection.architecture = args.arch.as_deref();
    selection.target_project = args.target_project.as_deref();
    selection.target_repository = args.target_repository.as_deref();
    selection.set_release = args.set_release.as_deref();

    let host = context.active();
    if let Some(secret) = &args.trigger {
        let credential =
            TriggerCredential::new(secret).map_err(|err| wrong_args(err.to_string()))?;
        if args.operation.is_some() {
            return Err(wrong_options("--operation is only accepted with --create"));
        }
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
        return Err(wrong_options("trigger filters require --trigger"));
    }
    let management = if args.create {
        let operation = args
            .operation
            .ok_or_else(|| wrong_options("--create requires --operation"))?;
        if project.is_some() && package.is_none() {
            return Err(wrong_args(
                "token binding requires both PROJECT and PACKAGE",
            ));
        }
        Management::Create {
            operation: operation.into(),
            binding: project.zip(package),
        }
    } else {
        if args.operation.is_some() {
            return Err(wrong_options("--operation is only accepted with --create"));
        }
        if project.is_some() {
            return Err(wrong_args(
                "PROJECT and PACKAGE require --create or --trigger",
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
    fn target(&self) -> Result<(Option<&str>, Option<&str>)> {
        let (project, package) = match (self.project.as_deref(), self.package.as_deref()) {
            (Some(project), None) => match project.split_once('/') {
                Some((project, package)) => (Some(project), Some(package)),
                None => (Some(project), None),
            },
            target => target,
        };
        if [project, package]
            .into_iter()
            .flatten()
            .any(|part| part.is_empty() || part.contains('/') || matches!(part, "." | ".."))
        {
            return Err(wrong_args("expected PROJECT and an optional PACKAGE"));
        }
        Ok((project, package))
    }
}
