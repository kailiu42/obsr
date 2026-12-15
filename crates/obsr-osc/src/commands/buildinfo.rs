use std::borrow::Cow;
use std::env;
use std::io::{self, Write as _};
use std::path::Path;

use anyhow::Result;
use obsr_model::types::KNOWN_ARCHS;
use obsr_model::xml::project::{ProjectChild, RepositoryChild};
use obsr_osc_core::local_build::recipe as local_recipe;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::build::LogTarget;
use obsr_osc_core::store::{Store, StoreKind};

use super::build::{host_arch, select_repository};
use super::results::{project_name, working_copy};
use crate::args::slash_split;
use crate::context::Context;
use crate::errors::wrong_args;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// [PROJECT PACKAGE] REPOSITORY ARCH [RECIPE]
    #[arg(value_name = "TARGET", num_args = 0..)]
    target: Vec<String>,
    /// Compute buildinfo for a different project using local sources.
    #[arg(long, value_name = "PROJECT")]
    alternative_project: Option<String>,
    /// Compute buildinfo for a multibuild flavor.
    #[arg(short = 'M', long = "multibuild-package", value_name = "FLAVOR")]
    flavor: Option<String>,
}

pub(crate) async fn run(ctx: &Context, args: Args) -> Result<()> {
    let cwd = env::current_dir()?;
    let (coordinates, explicit_recipe) = split_positionals(&args.target);
    let (project, package, repository, arch, from_checkout) = match coordinates.as_slice() {
        [project, package, repository, arch] if args.alternative_project.is_none() => {
            (*project, Some(*package), Some(*repository), *arch, false)
        }
        [_, _, _, _] => {
            return Err(wrong_args(
                "--alternative-project cannot be used with an explicit project",
            ));
        }
        [] | [_] | [_, _] => {
            let (repository, arch) = checkout_coordinates(&coordinates, host_arch());
            match args.alternative_project.as_deref() {
                Some(project) => (project, Some("_repository"), repository, arch, true),
                None => (".", None, repository, arch, true),
            }
        }
        _ => {
            return Err(wrong_args(
                "Expected [PROJECT PACKAGE] REPOSITORY ARCH [RECIPE]",
            ));
        }
    };
    if project.is_empty()
        || package.is_some_and(str::is_empty)
        || repository.is_some_and(str::is_empty)
        || arch.is_empty()
        || args.flavor.as_deref().is_some_and(str::is_empty)
        || explicit_recipe.is_some_and(|path| path.as_os_str().is_empty())
    {
        return Err(wrong_args("Build target components must not be empty"));
    }

    let use_checkout = project == "." || matches!(package, None | Some("."));
    let host = if use_checkout {
        ctx.for_working_copy(&cwd)?
    } else {
        ctx.for_remote(&cwd)?
    };
    let project = project_name(ctx, &cwd, "buildinfo", project)?;
    let package = match package {
        None | Some(".") => Cow::Owned(
            working_copy(&cwd, "buildinfo")?
                .package()?
                .ok_or_else(|| wrong_args("Buildinfo requires a package working copy"))?,
        ),
        Some(package) => Cow::Borrowed(package),
    };
    let client = ctx.client(Some(host))?;
    let terminal = ctx.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let repository = match repository {
        Some(repository) => Cow::Borrowed(repository),
        None => Cow::Owned(
            default_repository(&remote, &project, arch, &ctx.general().build_repository).await?,
        ),
    };
    let (base_package, embedded_flavor) = package
        .split_once(':')
        .map_or((package.as_ref(), None), |(base, flavor)| {
            (base, Some(flavor))
        });
    let flavor = args.flavor.as_deref().or(embedded_flavor);
    let candidates = if let Some(path) = explicit_recipe {
        Some(local_recipe::Recipes::explicit(cwd.join(path))?)
    } else if from_checkout {
        Some(local_recipe::Recipes::discover(&cwd)?)
    } else {
        None
    };
    let body = if let Some(candidates) = candidates {
        let kind = if candidates.is_mixed() {
            let config = remote.build_config(&project, &repository).await?;
            Some(local_recipe::Kind::from_config(arch, &config)?)
        } else {
            None
        };
        let local_package = if args.alternative_project.is_some() && explicit_recipe.is_none() {
            let store = Store::open_unchecked(&cwd)?;
            (store.kind()? == Some(StoreKind::Package))
                .then(|| store.package())
                .transpose()?
                .flatten()
        } else {
            None
        };
        let local_name = if args.alternative_project.is_some() {
            local_package
                .as_deref()
                .or_else(|| cwd.file_name().and_then(|name| name.to_str()))
                .unwrap_or(base_package)
        } else {
            base_package
        };
        candidates
            .select(flavor.unwrap_or(local_name), &repository, kind)?
            .map(|recipe| recipe.upload(&repository, arch))
            .transpose()?
    } else {
        None
    };
    let flavored;
    let package = if let Some(flavor) = flavor {
        flavored = format!("{base_package}:{flavor}");
        flavored.as_str()
    } else {
        base_package
    };
    let xml = remote
        .build_info(
            LogTarget {
                project: &project,
                package,
                repository: &repository,
                arch,
            },
            body,
        )
        .await?;
    io::stdout().lock().write_all(&xml)?;
    Ok(())
}

fn split_positionals(args: &[String]) -> (Vec<&str>, Option<&Path>) {
    let Some((last, prefix)) = args.split_last() else {
        return (Vec::new(), None);
    };
    let mut coordinates = slash_split(prefix);
    let path = Path::new(last);
    // Split slash shorthand only in coordinates, never in the recipe filename.
    if local_recipe::is_recipe(path)
        || path.is_absolute()
        || last.starts_with("./")
        || last.starts_with("../")
        || coordinates.len() == 4
        || (coordinates.len() == 2 && (!last.contains('/') || path.extension().is_some()))
    {
        (coordinates, Some(path))
    } else {
        coordinates.extend(slash_split(std::slice::from_ref(last)));
        (coordinates, None)
    }
}

fn checkout_coordinates<'a>(
    coordinates: &[&'a str],
    host_arch: &'a str,
) -> (Option<&'a str>, &'a str) {
    let Some((&first, rest)) = coordinates.split_first() else {
        return (None, host_arch);
    };
    if let Some(&arch) = rest.first() {
        (Some(first), arch)
    } else if first == host_arch || KNOWN_ARCHS.contains(&first) {
        (None, first)
    } else {
        (Some(first), host_arch)
    }
}

async fn default_repository(
    remote: &Remote<'_>,
    project: &str,
    arch: &str,
    configured: &str,
) -> Result<String> {
    let meta = remote.project_metadata(project).await?;
    let repos = meta.children.iter().filter_map(|child| match child {
        ProjectChild::Repository(repo)
            if repo.children.iter().any(
                |child| matches!(child, RepositoryChild::Arch(item) if item.as_str() == arch),
            ) =>
        {
            Some(repo.name.as_str())
        }
        _ => None,
    });
    select_repository(repos, configured)
        .map(str::to_owned)
        .ok_or_else(|| {
            wrong_args(format!(
                "No repositories for project '{project}' and architecture '{arch}'"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_slash_separated_targets_from_nested_recipe_paths() {
        let input = ["P/pkg", "repo/x86_64", "nested/pkg.spec"].map(str::to_owned);
        assert_eq!(
            split_positionals(&input),
            (
                vec!["P", "pkg", "repo", "x86_64"],
                Some(Path::new("nested/pkg.spec"))
            )
        );

        let input = ["repo", "x86_64", "nested/unknown.txt"].map(str::to_owned);
        assert_eq!(
            split_positionals(&input),
            (
                vec!["repo", "x86_64"],
                Some(Path::new("nested/unknown.txt"))
            )
        );
    }
}
