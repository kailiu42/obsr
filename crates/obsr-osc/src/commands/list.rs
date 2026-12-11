use std::borrow::Cow;
use std::env;
use std::fmt;

use anyhow::{Context as _, Result};
use obsr_model::xml::directory::{DirectoryItem, DirectoryRevision};
use obsr_model::xml::project::{ProjectChild, RepositoryChild};
use obsr_model::xml::{Directory, WireValue};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::source::FilesQuery;
use obsr_osc_core::store::Store;
use time::OffsetDateTime;

use crate::args::{project, slash_split};
use crate::context::Context;
use crate::errors::{failure, silent_failure, wrong_args};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// List binary artifacts instead of sources.
    #[arg(short, long)]
    binaries: bool,
    /// Restrict binaries to a repository.
    #[arg(short = 'r', long)]
    repo: Option<String>,
    /// Restrict binaries to an architecture.
    #[arg(short, long)]
    arch: Option<String>,
    /// Show expanded sources.
    #[arg(short = 'e', long)]
    expand: bool,
    /// Do not follow a source link.
    #[arg(short = 'u', long)]
    unexpand: bool,
    /// Show file sizes, revisions and modification times.
    #[arg(short = 'l', long)]
    long: bool,
    /// List deleted sources.
    #[arg(short = 'D', long)]
    deleted: bool,
    /// List metadata files instead of sources.
    #[arg(short = 'M', long)]
    meta: bool,
    /// List a particular source revision.
    #[arg(short = 'R', long)]
    revision: Option<String>,
    #[arg(value_name = "PROJECT [PACKAGE [FILE | REPO [ARCH]]]")]
    positional: Vec<String>,
}

#[derive(Clone, Copy)]
pub(crate) enum Alias {
    List,
    Ll,
    ExpandedLong,
}

pub(crate) async fn run(context: &Context, args: Args, alias: Alias) -> Result<()> {
    let positional = slash_split(&args.positional);
    let cwd = env::current_dir()?;
    let explicit_project = positional.first().copied().filter(|name| !name.is_empty());
    let from_store = explicit_project == Some(".") || (args.binaries && positional.is_empty());
    let store = from_store
        .then(|| Store::open_unchecked(&cwd))
        .transpose()?;
    let project_name = if let Some(store) = &store {
        let name = store.project()?;
        if explicit_project == Some(".") && name.is_none() {
            return Err(wrong_args("No working directory"));
        }
        name.map(|name| {
            if explicit_project == Some(".") {
                project(&name, &context.general().project_separator).into_owned()
            } else {
                name
            }
        })
        .map(Cow::Owned)
    } else {
        explicit_project.map(|name| project(name, &context.general().project_separator))
    };
    let store_package = store.as_ref().map(Store::package).transpose()?.flatten();
    let package = positional.get(1).copied().or(store_package.as_deref());
    let expanded = args.expand || matches!(alias, Alias::ExpandedLong);
    let year = (args.long || context.general().verbose || !matches!(alias, Alias::List))
        .then(|| OffsetDateTime::now_utc().year());

    if args.deleted && positional.len() > 2 {
        return Err(wrong_args(
            "Too many arguments when listing deleted packages",
        ));
    }
    if !args.binaries && positional.len() > 3 {
        return Err(wrong_args("Too many arguments"));
    }

    let binary_scope = if args.binaries {
        let repo = selected("repos", args.repo.as_deref(), positional.get(2).copied())?;
        let arch = selected("archs", args.arch.as_deref(), positional.get(3).copied())?;
        if expanded {
            return Err(wrong_args(
                "Sorry, --binaries and --expand are mutual exclusive.",
            ));
        }
        let project = project_name
            .as_deref()
            .ok_or_else(|| wrong_args("There are no binaries to list above project level."))?;
        if args
            .revision
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        {
            return Err(wrong_args(
                "Sorry, the --revision option is not supported for binaries.",
            ));
        }
        Some(BinaryScope {
            project,
            package,
            repo,
            arch,
        })
    } else {
        None
    };
    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    if let Some(scope) = binary_scope {
        return binaries(&remote, scope, year).await;
    }

    match (project_name.as_deref(), positional.len(), package) {
        (None, _, _) => {
            let listing = remote.list_projects(args.deleted).await?;
            let mut names: Vec<_> = entries(&listing)
                .filter_map(|entry| entry.name.as_deref().filter(|name| !name.is_empty()))
                .collect();
            names.sort_unstable();
            for name in names {
                println!("{name}");
            }
        }
        (Some(project), 1, _) => {
            let listing = remote
                .list_packages(project, args.deleted, expanded)
                .await?;
            for entry in entries(&listing) {
                println!("{}", entry.name.as_deref().unwrap_or("None"));
            }
        }
        (Some(project), _, Some(package)) => {
            let selection = FilesQuery {
                revision: args.revision.as_deref(),
                expand: expanded,
                deleted: args.deleted,
                meta: args.meta,
                ..FilesQuery::default()
            };
            let listing = remote.files_meta(project, package, selection).await?;
            let filename = positional.get(2).copied().filter(|name| !name.is_empty());
            let mut found = print_files(&listing, filename, year)?;
            if !expanded
                && !args.unexpand
                && entries(&listing).any(|entry| entry.name.as_deref() == Some("_link"))
            {
                let link_revision = context.general().linkcontrol.then_some("base");
                let metadata = if args.deleted
                    || args.meta
                    || link_revision.is_some()
                    || selection
                        .revision
                        .is_some_and(|rev| !rev.is_empty() && rev != "latest")
                    || !listing
                        .items
                        .iter()
                        .any(|item| matches!(item, DirectoryItem::LinkInfo(_)))
                {
                    remote
                        .files_meta(
                            project,
                            package,
                            FilesQuery {
                                link_revision,
                                ..FilesQuery::default()
                            },
                        )
                        .await?
                } else {
                    listing
                };
                let link = metadata
                    .items
                    .iter()
                    .find_map(|item| match item {
                        DirectoryItem::LinkInfo(link) => Some(link),
                        _ => None,
                    })
                    .context("missing source link information")?;
                if let Some(error) = link.error.as_deref().filter(|error| !error.is_empty()) {
                    return Err(failure(format!(
                        "Link \"{project}/{package}\" cannot be expanded:\n {error}\nUse \"osc repairlink\" to fix merge conflicts.\n"
                    )));
                }
                let project = link
                    .project
                    .as_ref()
                    .context("missing source link project")?;
                let package = link
                    .package
                    .as_ref()
                    .context("missing source link package")?;
                let revision = link
                    .rev
                    .as_ref()
                    .map(|rev| rev.as_str())
                    .unwrap_or("latest");
                println!("# -> {project} {package} ({revision})");
                let target = remote
                    .files_meta(
                        project.as_str(),
                        package.as_str(),
                        FilesQuery {
                            revision: Some(revision),
                            expand: true,
                            ..selection
                        },
                    )
                    .await?;
                found |= print_files(&target, filename, year)?;
            }
            if let Some(filename) = filename.filter(|_| !found) {
                println!("file '{filename}' does not exist");
                return Err(silent_failure());
            }
        }
        _ => return Err(wrong_args("Too few arguments")),
    }
    Ok(())
}

fn entries(
    directory: &Directory,
) -> impl Iterator<Item = &obsr_model::xml::directory::DirectoryEntry> {
    directory.items.iter().filter_map(|item| match item {
        DirectoryItem::Entry(entry) => Some(entry),
        _ => None,
    })
}

fn print_files(directory: &Directory, filename: Option<&str>, year: Option<i32>) -> Result<bool> {
    let revision = match &directory.rev {
        Some(DirectoryRevision::Revision(rev)) => rev.as_str(),
        Some(DirectoryRevision::Pattern) => "pattern",
        _ => "None",
    };
    let mut found = false;
    for entry in entries(directory) {
        let name = entry.name.as_deref().unwrap_or("None");
        if filename.is_some_and(|filter| filter != name) {
            continue;
        }
        found = true;
        if let Some(year) = year {
            let md5 = entry.md5.as_ref().map_or("None", |md5| md5.as_str());
            let size = entry.size.context("missing source file size")?;
            let time = shorttime(entry.mtime.context("missing source file mtime")?, year)?;
            println!("{md5} {revision:>7} {size:>9} {time} {name}");
        } else {
            println!("{name}");
        }
    }
    if year.is_none() && filename.is_none() && !found {
        println!();
    }
    Ok(found)
}

fn selected<'a>(
    name: &str,
    flag: Option<&'a str>,
    positional: Option<&'a str>,
) -> Result<Option<&'a str>> {
    let flag = flag.filter(|value| !value.is_empty());
    if let (Some(flag), Some(positional)) = (flag, positional)
        && flag != positional
    {
        return Err(wrong_args(format!(
            "conflicting {name} specified ('{flag}' vs '{positional}')"
        )));
    }
    Ok(flag.or(positional.filter(|value| !value.is_empty())))
}

struct BinaryScope<'a> {
    project: &'a str,
    package: Option<&'a str>,
    repo: Option<&'a str>,
    arch: Option<&'a str>,
}

async fn binaries(remote: &Remote<'_>, scope: BinaryScope<'_>, year: Option<i32>) -> Result<()> {
    let metadata;
    let repos: Vec<_> = match (scope.repo, scope.arch) {
        (Some(repo), Some(arch)) => vec![(repo, arch)],
        (repo_filter, arch_filter) => {
            metadata = remote.project_metadata(scope.project).await?;
            metadata
                .children
                .iter()
                .filter_map(|child| match child {
                    ProjectChild::Repository(repo)
                        if repo_filter.is_none_or(|name| name == repo.name.as_str()) =>
                    {
                        Some(repo)
                    }
                    _ => None,
                })
                .flat_map(|repo| {
                    repo.children.iter().filter_map(move |child| match child {
                        RepositoryChild::Arch(arch)
                            if arch_filter.is_none_or(|name| name == arch.as_str()) =>
                        {
                            Some((repo.name.as_str(), arch.as_str()))
                        }
                        _ => None,
                    })
                })
                .collect()
        }
    };
    let headings = repos.len() > 1;
    let mut results = Vec::with_capacity(repos.len());
    for (repo, arch) in repos {
        let listing = remote
            .binary_list(scope.project, repo, arch, scope.package)
            .await?;
        results.push((repo, arch, listing));
    }
    for (repo, arch, listing) in results {
        if headings {
            println!("{repo}/{arch}");
        }
        for file in listing.binaries {
            let name = file.filename.as_str();
            if let Some(year) = year {
                let size =
                    known(file.size).map_or_else(|| "unknown".into(), |size| size.to_string());
                let time = known(file.mtime)
                    .map(|time| shorttime(time, year))
                    .transpose()?;
                if let Some(time) = time {
                    println!("{size:>9} {time} {name:<40}");
                } else {
                    println!("{size:>9} {:>12} {name:<40}", "unknown");
                }
            } else {
                let indent = if headings { " " } else { "" };
                println!("{indent}{name}");
            }
        }
    }
    Ok(())
}

fn known(value: Option<WireValue<u64>>) -> Option<u64> {
    match value {
        Some(WireValue::Value(value)) if value != 0 => Some(value),
        _ => None,
    }
}

fn shorttime(seconds: u64, year: i32) -> Result<ShortTime> {
    Ok(ShortTime {
        stamp: OffsetDateTime::from_unix_timestamp(i64::try_from(seconds)?)?,
        year,
    })
}

struct ShortTime {
    stamp: OffsetDateTime,
    year: i32,
}

impl fmt::Display for ShortTime {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let month = MONTHS[usize::from(u8::from(self.stamp.month())) - 1];
        let day = self.stamp.day();
        if self.stamp.year() == self.year {
            write!(
                out,
                "{month} {day:02} {:02}:{:02}",
                self.stamp.hour(),
                self.stamp.minute()
            )
        } else {
            write!(out, "{month} {day:02}  {:04}", self.stamp.year())
        }
    }
}
