mod package;
mod project;

use std::borrow::Cow;
use std::env;
use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context as _, Result};
use obsr_model::xml::ResultList;
use obsr_model::xml::result::{BuildStatus, RepositoryResult, ResultEntry};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::build::ResultsQuery;
use obsr_osc_core::store::{Store, StoreError};
use obsr_osc_core::util::fnmatch;

use crate::args::{project as project_arg, slash_split};
use crate::context::Context;
use crate::errors::{failure, silent_failure, wrong_args, wrong_options};

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(value_name = "PROJECT [PACKAGE[:FLAVOR]]", num_args = 0..)]
    target: Vec<String>,
    #[arg(short = 'l', long)]
    last_build: bool,
    #[arg(short = 'r', long = "repo", value_name = "REPO")]
    repositories: Vec<String>,
    #[arg(short = 'a', long = "arch", value_name = "ARCH")]
    arches: Vec<String>,
    #[arg(short, long)]
    brief: bool,
    #[arg(long)]
    no_multibuild: bool,
    #[arg(short = 'M', long = "multibuild-package", value_name = "FLAVOR")]
    flavors: Vec<String>,
    #[arg(short = 'V', long)]
    vertical: bool,
    #[arg(short, long)]
    watch: bool,
    #[arg(short = 'F', long)]
    fail_on_error: bool,
    #[arg(short, long, value_name = "STATUS")]
    status_filter: Option<String>,
    #[arg(short, long)]
    failed: bool,
    #[arg(long)]
    xml: bool,
    #[arg(short = 'c', long)]
    csv: bool,
    #[arg(long)]
    format: Option<String>,
    #[arg(long)]
    show_excluded: bool,
}

pub(crate) async fn run(
    ctx: &Context,
    mut args: Args,
    verbose: bool,
    project_alias: bool,
) -> Result<()> {
    let command = if project_alias {
        "prjresults"
    } else {
        "results"
    };
    let cwd = env::current_dir()?;
    let target = if project_alias {
        if args.target.len() > 1 {
            return Err(wrong_args("Wrong number of arguments."));
        }
        args.target.iter().map(String::as_str).collect()
    } else {
        slash_split(&args.target)
    };
    let (project, package) = match target.as_slice() {
        [] => {
            let store = working_copy(&cwd, command)?;
            let project = store
                .project()?
                .ok_or_else(|| wrong_options("No project given"))?;
            let package = if project_alias {
                None
            } else {
                store.package()?
            };
            (Cow::Owned(project), package.map(Cow::Owned))
        }
        [project] => (project_name(ctx, &cwd, command, project)?, None),
        [project, package] => (
            project_name(ctx, &cwd, command, project)?,
            Some(Cow::Borrowed(*package)),
        ),
        _ => {
            return Err(wrong_args(
                "Too many arguments (required none, one, or two)",
            ));
        }
    };

    if args.failed
        && args
            .status_filter
            .as_ref()
            .is_some_and(|value| !value.is_empty())
    {
        return Err(wrong_args("-s and -f cannot be used together"));
    }
    if !args.flavors.is_empty() && args.no_multibuild {
        return Err(wrong_args(
            "-M/--multibuild-package and --no-multibuild are mutually exclusive",
        ));
    }
    if args.xml && args.format.as_ref().is_some_and(|value| !value.is_empty()) {
        return Err(wrong_args("--xml and --format are mutually exclusive"));
    }
    if package.is_some() && args.xml && args.csv {
        return Err(wrong_options("--xml and --csv are mutual exclusive"));
    }
    if package.is_none() && args.watch && !args.xml {
        println!("Please implement support for osc prjresults --watch without --xml.");
        return Err(wrong_args(""));
    }

    let host = ctx.for_remote(&cwd)?;
    let client = ctx.client(Some(host))?;
    let terminal = ctx.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let repositories: Vec<&str> = args.repositories.iter().map(String::as_str).collect();
    let arches: Vec<&str> = args.arches.iter().map(String::as_str).collect();
    let code = if args.failed {
        Some("failed")
    } else {
        args.status_filter.as_deref()
    };
    let mut output = io::stdout();
    let package = package.as_deref().map(|package| {
        if args.flavors.is_empty() {
            package
        } else {
            obsr_osc_core::remote::source::base_package(package)
        }
    });

    if package.is_none() && !args.xml {
        let page = remote.results(&project, &ResultsQuery::default()).await?;
        return project::print(&mut output, &page.results, &args, code, ctx.general().quiet);
    }

    let flavors = match package {
        Some(package) => {
            resolve_flavors(
                &remote,
                &project,
                package,
                std::mem::take(&mut args.flavors),
            )
            .await?
        }
        None => Vec::new(),
    };
    let mut multibuild = package.is_some() && !args.no_multibuild;
    let mut old_state = None;
    let mut failed = false;
    let mut printed = false;
    loop {
        let mut query = ResultsQuery::default();
        query.package = package;
        query.old_state = old_state.as_ref().map(obsr_model::types::Md5::as_str);
        query.multibuild = multibuild;
        query.last_build = package.is_some() && args.last_build;
        query.code = code.filter(|_| package.is_some());
        query.repositories = &repositories;
        query.arches = &arches;
        let page = remote.results(&project, &query).await?;
        multibuild = page.multibuild;
        let mut waiting = args.watch && is_waiting(&page.results);

        // Machine-readable output filters statuses and their now-empty targets before
        // display. If the filter removes everything, osc emits the final unfiltered page.
        let filter_page = (args.xml || args.csv) && !flavors.is_empty();
        let matches = filter_page
            && page.results.results.iter().any(|result| {
                statuses(result).any(|status| {
                    status
                        .package
                        .as_ref()
                        .is_some_and(|package| in_flavors(package.as_str(), &flavors))
                })
            });
        if filter_page && !matches {
            waiting = false;
        }
        if args.xml {
            if matches {
                package::write_filtered_xml(&mut output, &page.xml, &flavors)?;
            } else {
                output.write_all(&page.xml)?;
            }
            if package.is_none() {
                writeln!(output)?;
            }
        } else if args.csv {
            let selected = if matches { flavors.as_slice() } else { &[] };
            package::write_csv(&mut output, &page.results, &args, selected)?;
        } else {
            if printed {
                writeln!(output)?;
            }
            failed |=
                package::write_text(&mut output, &page.results, &args, &flavors, code, verbose)?;
            printed = true;
        }

        output.flush()?;
        if !waiting {
            break;
        }
        old_state = page.results.state;
    }
    if failed && args.fail_on_error {
        return Err(silent_failure());
    }
    Ok(())
}

fn statuses(result: &RepositoryResult) -> impl Iterator<Item = &BuildStatus> {
    result.entries.iter().filter_map(|entry| match entry {
        ResultEntry::Status(status) => Some(status),
        _ => None,
    })
}

fn is_waiting(page: &ResultList) -> bool {
    fn waiting_state(code: &str) -> bool {
        matches!(
            code,
            "blocked" | "scheduled" | "dispatching" | "building" | "signing" | "finished"
        )
    }
    page.results.iter().any(|result| {
        result.dirty.is_some()
            || result
                .code
                .as_ref()
                .is_some_and(|code| waiting_state(code.as_str()))
            || statuses(result).any(|status| {
                status
                    .code
                    .as_ref()
                    .is_some_and(|code| waiting_state(code.as_str()))
            })
    })
}

fn in_flavors(package: &str, flavors: &[String]) -> bool {
    let flavor = package.rsplit_once(':').map_or("", |(_, flavor)| flavor);
    flavors
        .binary_search_by(|candidate| candidate.as_str().cmp(flavor))
        .is_ok()
}

pub(super) async fn resolve_flavors(
    remote: &Remote<'_>,
    project: &str,
    package: &str,
    mut patterns: Vec<String>,
) -> Result<Vec<String>> {
    if patterns.iter().any(|pattern| pattern.contains('*')) {
        let available = remote.multibuild_flavors(project, package).await?;
        let mut selected = Vec::new();
        for pattern in patterns {
            if pattern.contains('*') {
                selected.extend(
                    available
                        .iter()
                        .filter(|name| fnmatch(&pattern, name))
                        .cloned(),
                );
            } else {
                selected.push(pattern);
            }
        }
        selected.sort_unstable();
        selected.dedup();
        return Ok(selected);
    }
    patterns.sort_unstable();
    patterns.dedup();
    Ok(patterns)
}

pub(super) fn working_copy(path: &Path, command: &str) -> Result<Store> {
    open_working_copy(path, command, || {
        failure(format!(
            "Directory '{}' is not a working copy",
            path.display()
        ))
    })
}

fn open_working_copy(
    path: &Path,
    command: &str,
    missing: impl FnOnce() -> anyhow::Error,
) -> Result<Store> {
    match Store::open(path) {
        Ok(store) => {
            if store.scmurl()?.is_some() {
                return Err(failure(format!(
                    "Command 'osc {command}' is not supported with git."
                )));
            }
            Ok(store)
        }
        Err(StoreError::NoWorkingCopy { .. }) if path.join(".git").exists() => Err(failure(
            format!("Command 'osc {command}' is not supported with git."),
        )),
        Err(StoreError::NoWorkingCopy { .. }) => Err(missing()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn project_name<'a>(
    ctx: &Context,
    cwd: &Path,
    command: &str,
    name: &'a str,
) -> Result<Cow<'a, str>> {
    if name == "." {
        let store = open_working_copy(cwd, command, || wrong_args("No working directory"))?;
        let project = store.project()?.context("missing working copy project")?;
        Ok(match normalize_project(ctx, &project) {
            Cow::Borrowed(_) => Cow::Owned(project),
            Cow::Owned(name) => Cow::Owned(name),
        })
    } else {
        Ok(normalize_project(ctx, name))
    }
}

pub(super) fn normalize_project<'a>(ctx: &Context, name: &'a str) -> Cow<'a, str> {
    project_arg(name, &ctx.general().project_separator)
}
