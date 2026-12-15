use std::env;
use std::io::{self, Write};

use anyhow::Result;
use clap::ValueEnum;
use obsr_model::service::ServiceSelection;
use obsr_model::types::{PackageName, ProjectName};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::service::{ServiceCommand, ServiceError};
use obsr_osc_core::store::StoreKind;
use obsr_osc_core::wc::{PackageWc, service};

use crate::args::{
    ProjectPackage, ProjectPackageOptions, ValueError, ensure_no_remaining_args,
    pop_project_package_from_args,
};
use crate::context::Context;
use crate::errors::wrong_args;
use crate::output::visible;

#[derive(Debug, clap::Args)]
#[command(after_help = "\
Use a package working copy for local commands. An optional SOURCE_SERVICE\n\
selects a single service. For remoterun, wait, and merge, use PROJECT PACKAGE\n\
or PROJECT/PACKAGE, or omit both to use the current working copy.\n\n\
Local services require rootless Podman on Linux. Set OBSR_OSC_SOURCE_SERVICES_IMAGE\n\
to an already-local obsr-source-services image pinned by SHA-256. An optional\n\
OBSR_OSC_DISABLED_SERVICES comma-separated list disables selected programs.\n\
Downloads require a root-owned /etc/obsr/osc-source-services.json with\n\
network_id, proxy_url, proxy_ip, and proxy_only: true. Use a dedicated internal\n\
IPv4 bridge with DNS disabled and a firewall allowing only the HTTPS proxy.\n\
Install the proxy CA at /etc/obsr/osc-source-services-proxy-ca.crt.")]
pub(crate) struct Args {
    #[arg(value_enum, value_name = "COMMAND")]
    command: Action,
    #[arg(value_name = "TARGET")]
    target: Vec<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Action {
    /// Run local services (alias: r).
    #[value(alias = "r")]
    Run,
    /// Run the services normally selected before a commit.
    Precommit,
    /// Run services marked manual (alias: mr).
    #[value(alias = "mr")]
    Manualrun,
    /// Run services marked disabled (obsolete; alias: dr).
    Disabledrun,
    #[value(hide = true)]
    Dr,
    /// Run local and server-only services (obsolete; alias: lr).
    Localrun,
    #[value(hide = true)]
    Lr,
    /// Run all services regardless of mode (alias: ra).
    #[value(alias = "ra")]
    Runall,
    /// Start a server-side run (alias: rr).
    #[value(alias = "rr")]
    Remoterun,
    /// Wait for the server-side run to finish.
    Wait,
    /// Wait, then commit the server-generated files.
    Merge,
}

impl Action {
    fn operation(self) -> Operation {
        use ServiceSelection::{DisabledRun, Local, LocalRun, ManualRun, PreCommit, RunAll};

        match self {
            Self::Run => Operation::Local(Local),
            Self::Precommit => Operation::Local(PreCommit),
            Self::Manualrun => Operation::Local(ManualRun),
            Self::Disabledrun | Self::Dr => {
                let spelling = if matches!(self, Self::Dr) {
                    "dr"
                } else {
                    "disabledrun"
                };
                eprintln!(
                    "WARNING: Command '{spelling}' is obsolete,\n\
                     please convert your _service to use 'manual' and then 'manualrun/mr' instead."
                );
                Operation::Local(DisabledRun)
            }
            Self::Localrun | Self::Lr => {
                let spelling = if matches!(self, Self::Lr) {
                    "lr"
                } else {
                    "localrun"
                };
                eprintln!("WARNING: Command '{spelling}' is obsolete, please use 'run' instead.");
                Operation::Local(LocalRun)
            }
            Self::Runall => Operation::Local(RunAll),
            Self::Remoterun => Operation::Remote(ServiceCommand::Run),
            Self::Wait => Operation::Remote(ServiceCommand::Wait),
            Self::Merge => Operation::Remote(ServiceCommand::Merge),
        }
    }
}

enum Operation {
    Local(ServiceSelection),
    Remote(ServiceCommand),
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    match args.command.operation() {
        Operation::Local(selection) => run_local(context, selection, &args.target).await,
        Operation::Remote(command) => run_remote(context, command, &args.target).await,
    }
}

async fn run_local(
    context: &Context,
    selection: ServiceSelection,
    target: &[String],
) -> Result<()> {
    let single = if let [name] = target {
        Some(name.as_str())
    } else {
        ensure_no_remaining_args(target)?;
        None
    };
    let cwd = env::current_dir()?;
    context.check_working_copy_conflict(&cwd, StoreKind::Package)?;
    let package = PackageWc::open(&cwd)?;
    let host = context.for_working_copy(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let quiet = context.general().quiet;
    service::run_local(&remote, &package, selection, single, |text| {
        if !quiet || text.starts_with("Aborting:") {
            print!("{text}");
            let _ = io::stdout().flush();
        }
    })
    .await?;
    Ok(())
}

async fn run_remote(context: &Context, command: ServiceCommand, target: &[String]) -> Result<()> {
    let cwd = env::current_dir()?;
    let mut remaining = target;
    let ProjectPackage {
        project: project_name,
        package,
    } = pop_project_package_from_args(&mut remaining, ProjectPackageOptions::WORKING_COPY, &cwd)
        .map_err(|error| {
            if error.is::<ValueError>() {
                wrong_args(error.to_string())
            } else {
                error
            }
        })?;
    ensure_no_remaining_args(remaining)?;
    let project = project_name
        .ok_or_else(|| wrong_args("Please specify a project"))?
        .parse::<ProjectName>()
        .map_err(|error| wrong_args(error.to_string()))?;
    let package = package
        .ok_or_else(|| wrong_args("Please specify a package"))?
        .parse::<PackageName>()
        .map_err(|error| wrong_args(error.to_string()))?;
    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let (project, package) = (project.as_str(), package.as_str());
    let result = match command {
        ServiceCommand::Run => remote.run_service(project, package).await,
        ServiceCommand::Wait => remote.wait_service(project, package).await,
        ServiceCommand::Merge => remote
            .merge_service(project, package)
            .await
            .map(|merged| println!("{}", visible(merged.code.as_deref().unwrap_or("None")))),
    };
    result.map_err(|error| service_error(error, project, package))?;
    if command != ServiceCommand::Merge {
        println!("ok");
    }
    Ok(())
}

fn service_error(error: ServiceError, project: &str, package: &str) -> anyhow::Error {
    match error {
        ServiceError::Request { command, source } => {
            let message = match command {
                ServiceCommand::Run => {
                    format!(
                        "could not trigger service run for project '{project}' package '{package}'"
                    )
                }
                ServiceCommand::Wait => {
                    format!("The service for project '{project}' package '{package}' failed")
                }
                ServiceCommand::Merge => {
                    format!(
                        "could not merge service files in project '{project}' package '{package}'"
                    )
                }
            };
            anyhow::Error::new(source).context(message)
        }
        ServiceError::UnexpectedStatus(code) => {
            ServiceError::UnexpectedStatus(code.map(|code| visible(&code))).into()
        }
        error => error.into(),
    }
}
