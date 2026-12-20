use std::borrow::Cow;
use std::env;
use std::io::{self, Write};

use anyhow::{Context as _, Result};
use obsr_osc_core::api::ApiError;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::build::RebuildQuery;
use obsr_osc_core::remote::source::base_package;
use obsr_osc_core::wc::WcError;

use super::results::{normalize_project, resolve_flavors};
use crate::args::{
    ArgOptions, ProjectPackage, ProjectPackageOptions, RepositoryArch, RepositoryArchOptions,
    ValueError, check_project_package_repository_arch_syntax, ensure_no_remaining_args,
    pop_project_package_repository_arch_from_args,
};
use crate::context::Context;
use crate::errors::{failure, wrong_args, wrong_options};

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(value_name = "PROJECT [PACKAGE[:FLAVOR] [REPOSITORY [ARCH]]]", num_args = 0..)]
    target: Vec<String>,
    #[arg(short, long, value_name = "ARCH")]
    arch: Option<String>,
    #[arg(short = 'r', long = "repo", value_name = "REPO")]
    repository: Option<String>,
    #[arg(short, long)]
    failed: bool,
    #[arg(short = 'M', long = "multibuild-package", value_name = "FLAVOR")]
    flavors: Vec<String>,
    #[arg(long)]
    all: bool,
}

pub(crate) async fn run(ctx: &Context, args: Args) -> Result<()> {
    let cwd = env::current_dir()?;
    let mut remaining = args.target.as_slice();
    let (ProjectPackage { project, package }, RepositoryArch { repository, arch }) =
        pop_project_package_repository_arch_from_args(
            &mut remaining,
            ProjectPackageOptions {
                package: ArgOptions {
                    optional: true,
                    ..ProjectPackageOptions::WORKING_COPY.package
                },
                require_working_copy_for_package: true,
                ..ProjectPackageOptions::WORKING_COPY
            },
            RepositoryArchOptions {
                repository: ArgOptions::OPTIONAL,
                arch: ArgOptions::OPTIONAL,
            },
            &cwd,
        )
        .or_else(|error| {
            // Report syntax problems before working-copy or fallback errors, as rebuild did.
            check_project_package_repository_arch_syntax(&args.target)?;
            Err(error)
        })
        .map_err(target_error)?;
    ensure_no_remaining_args(remaining)?;
    let project = project.context("missing working copy project")?;
    let project = normalize_project(ctx, &project);
    let package = package.as_deref();
    let repository = args
        .repository
        .as_deref()
        .filter(|repo| !repo.is_empty())
        .or(repository);
    let arch = args
        .arch
        .as_deref()
        .filter(|arch| !arch.is_empty())
        .or(arch);
    if !(args.all
        || args.failed
        || [package, repository, arch]
            .into_iter()
            .flatten()
            .any(|value| !value.is_empty()))
    {
        return Err(wrong_options(
            "No option has been provided. If you want to rebuild all packages of the entire project, use --all option.",
        ));
    }
    if args.all && package.is_some_and(|package| !package.is_empty()) {
        return Err(wrong_args(
            "Option '--all' conflicts with the 'package' argument. Omit the argument or run osc from outside a package working copy.",
        ));
    }

    let host = ctx.for_remote(&cwd)?;
    let client = ctx.client(Some(host))?;
    let terminal = ctx.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let mut query = RebuildQuery::default();
    query.repository = repository;
    query.arch = arch;
    query.failed = args.failed;

    if args.flavors.is_empty() {
        query.package = package;
        trigger(&remote, &project, &query).await
    } else {
        let package = package
            .filter(|package| !package.is_empty())
            .map(base_package)
            .ok_or_else(|| wrong_options("-M/--multibuild-package requires a package"))?;
        let flavors = resolve_flavors(&remote, &project, package, args.flavors).await?;
        for flavor in flavors {
            let name = if flavor.is_empty() {
                Cow::Borrowed(package)
            } else {
                Cow::Owned(format!("{package}:{flavor}"))
            };
            let mut query = query;
            query.package = Some(&name);
            trigger(&remote, &project, &query).await?;
        }
        Ok(())
    }
}

fn target_error(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<ValueError>().is_some() {
        failure(format!("*** Error: {error}"))
    } else if matches!(error.downcast_ref::<WcError>(), Some(WcError::Scm)) {
        failure("Command 'osc rebuild' is not supported with git.")
    } else {
        error
    }
}

async fn trigger(remote: &Remote<'_>, project: &str, query: &RebuildQuery<'_>) -> Result<()> {
    let status = match remote.rebuild(project, query).await {
        Ok(status) => status,
        Err(error @ ApiError::Http { .. }) => {
            let package = query.package.unwrap_or("None");
            return Err(anyhow::Error::from(error).context(format!(
                "could not trigger rebuild for project '{project}' package '{package}'"
            )));
        }
        Err(error) => return Err(error.into()),
    };
    writeln!(io::stdout(), "{}", status.code)?;
    Ok(())
}
