use std::borrow::Cow;
use std::env;
use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context as _, Result};
use obsr_osc_core::api::ApiError;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::build::RebuildQuery;

use super::results::{normalize_project, resolve_flavors, working_copy};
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
    let (project, package) = pair(&mut remaining, "project", "package")?;
    let (repository, arch) = pair(&mut remaining, "repository", "arch")?;
    if !remaining.is_empty() {
        return Err(wrong_args(format!(
            "Unexpected args: {}",
            remaining.join(" ")
        )));
    }
    let (project, package) = resolve_target(ctx, &cwd, project, package)?;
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

fn pair<'a>(
    args: &mut &'a [String],
    first: &str,
    second: &str,
) -> Result<(Option<&'a str>, Option<&'a str>)> {
    let Some((arg, tail)) = args.split_first() else {
        return Ok((None, None));
    };
    *args = tail;
    if let Some((left, right)) = arg.split_once('/') {
        if right.contains('/') {
            return Err(failure(format!(
                "*** Error: Argument doesn't match the '<{first}>/<{second}>' pattern: {arg}"
            )));
        }
        return Ok((Some(left), Some(right)));
    }
    let Some((next, tail)) = args.split_first() else {
        return Ok((Some(arg), None));
    };
    *args = tail;
    Ok((Some(arg), Some(next)))
}

fn resolve_target<'a>(
    ctx: &Context,
    cwd: &Path,
    project: Option<&'a str>,
    package: Option<&'a str>,
) -> Result<(Cow<'a, str>, Option<Cow<'a, str>>)> {
    let use_project = project.is_none_or(|project| project == ".");
    let use_package = project.is_none() || package == Some(".");
    let copy = (use_project || use_package)
        .then(|| working_copy(cwd, "rebuild"))
        .transpose()?;
    let project = if use_project {
        let value = copy
            .as_ref()
            .context("missing working copy")?
            .project()?
            .context("missing working copy project")?;
        match normalize_project(ctx, &value) {
            Cow::Borrowed(_) => Cow::Owned(value),
            Cow::Owned(name) => Cow::Owned(name),
        }
    } else {
        normalize_project(ctx, project.unwrap_or_default())
    };
    let package = if use_package {
        copy.as_ref()
            .context("missing working copy")?
            .package()?
            .map(Cow::Owned)
    } else {
        package.map(Cow::Borrowed)
    };
    Ok((project, package))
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
