use std::env;

use anyhow::Result;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::check::{CheckState, Scope};
use obsr_osc_core::store::Store;

use crate::args::project;
use crate::context::Context;
use crate::errors::wrong_args;
use crate::output::visible;

#[derive(clap::Args)]
pub(crate) struct Args {
    #[command(subcommand)]
    flag: Flag,
}

#[derive(clap::Subcommand)]
enum Flag {
    /// List, resolve, or change build check rules.
    Check {
        project: Option<String>,
        #[arg(requires = "project")]
        package: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long, value_enum)]
        set: Option<Change>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Change {
    Enable,
    Disable,
    Inherit,
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    let Flag::Check {
        project: project_name,
        package,
        repo,
        arch,
        set,
    } = args.flag;
    let cwd = env::current_dir()?;
    let (project_name, package) = if let Some(name) = project_name {
        (
            project(&name, &context.general().project_separator).into_owned(),
            package,
        )
    } else {
        let store = Store::open_unchecked(&cwd)?;
        let package = store.package()?;
        let project_name = store.project()?.ok_or_else(|| {
            wrong_args("Specify a project or run inside an OBS project or package working copy")
        })?;
        if package.is_some() && store.exists("_packages")? {
            return Err(wrong_args(
                "Ambiguous project and package working copy; specify the target explicitly",
            ));
        }
        (project_name, package)
    };
    project_name.parse::<obsr_model::types::ProjectName>()?;
    if let Some(package) = &package {
        package.parse::<obsr_model::types::PackageName>()?;
        if package == "_meta" || package == "_project" || package == "_yocto" {
            return Err(wrong_args("Expected a source or logical package name"));
        }
    }
    if repo.as_deref() == Some("") || arch.as_deref() == Some("") {
        return Err(wrong_args("Repository and architecture must not be empty"));
    }

    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let scope = Scope {
        repository: repo.as_deref(),
        arch: arch.as_deref(),
    };
    let mut flags = remote
        .check_rules(&project_name, package.as_deref())
        .await?;
    if let Some(change) = set {
        let state = match change {
            Change::Enable => Some(CheckState::Enable),
            Change::Disable => Some(CheckState::Disable),
            Change::Inherit => None,
        };
        flags.write(scope, state).await?;
        return Ok(());
    }

    for (layer, state, scope) in flags.rules() {
        println!("{layer}: {state} {}", scope_label(scope));
    }
    if let (Some(repo), Some(arch)) = (repo.as_deref(), arch.as_deref()) {
        let (layer, state, matched) = flags.resolve(repo, arch).await?;
        println!("effective: {state} ({layer}, {})", scope_label(matched));
    }
    Ok(())
}

fn scope_label(scope: Scope<'_>) -> String {
    match (scope.repository, scope.arch) {
        (None, None) => "global".into(),
        (Some(repo), None) => format!("repo={}", visible(repo)),
        (None, Some(arch)) => format!("arch={}", visible(arch)),
        (Some(repo), Some(arch)) => {
            format!("repo={} arch={}", visible(repo), visible(arch))
        }
    }
}
