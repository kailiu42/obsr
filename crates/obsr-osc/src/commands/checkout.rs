use std::borrow::Cow;
use std::env;
use std::path::{Path, PathBuf};

use anyhow::Result;
use obsr_osc_core::config::GeneralOptions;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::store::{Store, StoreKind};
use obsr_osc_core::wc::checkout::{self, CheckoutOptions, Destination};
use obsr_osc_core::wc::update::LinkMode;

use super::status::kind_at;
use crate::args;
use crate::context::Context;
use crate::errors::{failure, wrong_args, wrong_options};

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(short = 'r', long, value_name = "REV")]
    revision: Option<String>,
    #[arg(long, value_name = "REV")]
    linkrev: Option<String>,
    #[arg(short = 'e', long)]
    expand_link: bool,
    #[arg(short = 'u', long)]
    unexpand_link: bool,
    #[arg(short = 'D', long)]
    deleted: bool,
    #[arg(short = 'M', long)]
    meta: bool,
    #[arg(short = 'c', long)]
    current_dir: bool,
    #[arg(short = 'o', long)]
    output_dir: Option<PathBuf>,
    #[arg(short = 's', long)]
    source_service_files: bool,
    #[arg(short = 'S', long)]
    server_side_source_service_files: bool,
    #[arg(short = 'l', long, value_name = "BYTES")]
    limit_size: Option<u64>,
    #[arg(long)]
    native_obs_package: bool,
    #[arg(value_name = "PROJECT/PACKAGE/FILE")]
    names: Vec<String>,
}

pub(crate) async fn run(context: &Context, options: Args) -> Result<()> {
    if options.source_service_files || options.server_side_source_service_files {
        return Err(wrong_options(
            "source services (-s/-S) are not supported yet",
        ));
    }
    if options.native_obs_package {
        return Err(wrong_options("--native-obs-package is not supported yet"));
    }
    if options.names.iter().any(|name| name.starts_with("obs://")) {
        return Err(wrong_args("obs:// URLs are not supported yet"));
    }

    let general = context.general();
    let cwd = Path::new(".");
    let here = Store::open_unchecked(cwd)?;
    let names = args::slash_split(&options.names);
    let (project, package, filename, in_project) = match names.as_slice() {
        [package] if here.kind()? == Some(StoreKind::Project) => {
            if cwd.join(".git").exists() || here.scmurl()?.is_some() {
                return Err(failure(
                    "Command 'osc checkout' is not supported with git. Use 'git-obs repo clone' instead.",
                ));
            }
            let project = here
                .project()?
                .ok_or_else(|| wrong_args("No working directory"))?;
            (Cow::Owned(project), Some(*package), None, true)
        }
        [project, rest @ ..] if rest.len() <= 2 => {
            let project = if *project == "." {
                Cow::Owned(
                    here.project()?
                        .ok_or_else(|| wrong_args("No working directory"))?,
                )
            } else {
                args::project(project, &general.project_separator)
            };
            (project, rest.first().copied(), rest.get(1).copied(), false)
        }
        _ => return Err(wrong_args("Incorrect number of arguments.")),
    };
    if options.deleted && package.is_none() {
        return Err(wrong_options(
            "-D | --deleted can only be used with a package",
        ));
    }
    if options.deleted && options.output_dir.is_none() {
        return Err(wrong_options(
            "-o | --output-dir is needed to get deleted sources",
        ));
    }

    let revision = args::revision(options.revision.as_deref().unwrap_or_default())?.0;
    let directory;
    let target = match (package, filename) {
        (Some(package), Some(filename)) => Target::File { package, filename },
        (Some(package), None) => match options.output_dir.as_deref() {
            Some(directory) if options.deleted => Target::Deleted { package, directory },
            Some(directory) => Target::Package {
                package,
                destination: Destination::Standalone(directory),
            },
            None => {
                directory = if options.current_dir || in_project {
                    env::current_dir()?
                } else {
                    project_root(&project, general)?
                };
                Target::Package {
                    package,
                    destination: Destination::Project(&directory),
                }
            }
        },
        (None, _) => Target::Project,
    };
    let host = if in_project {
        context.for_working_copy(cwd)?
    } else if let Target::Package {
        destination: Destination::Project(parent),
        ..
    } = target
        && kind_at(parent)? == Some(StoreKind::Project)
    {
        context.for_working_copy(parent)?
    } else {
        context.active()
    };
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    if let (Some(package), Some(revision)) = (package, revision)
        && !checkout::check_revision(&remote, &project, package, revision, general).await?
    {
        return Err(failure(format!("Revision '{revision}' does not exist")));
    }
    let checkout = CheckoutOptions {
        revision: revision.map(str::to_owned),
        linkrev: options.linkrev,
        size_limit: options.limit_size,
        meta: options.meta,
        link: if options.unexpand_link {
            LinkMode::Unexpand
        } else if options.expand_link {
            LinkMode::Expand
        } else {
            LinkMode::Preserve
        },
    };
    let output = |line: &str| print!("{line}");
    let created_working_copy = match target {
        Target::File { package, filename } => {
            checkout::checkout_file(
                &remote, &project, package, filename, cwd, &checkout, general,
            )
            .await?;
            false
        }
        Target::Deleted { package, directory } => {
            checkout::checkout_deleted(&remote, &project, package, directory, &checkout, output)
                .await?;
            false
        }
        Target::Package {
            package,
            destination,
        } => {
            checkout::checkout_package(
                &remote,
                &host.apiurl,
                &project,
                package,
                destination,
                &checkout,
                general,
                output,
            )
            .await?;
            true
        }
        Target::Project => {
            let directory = if let Some(target) = &options.output_dir {
                let target = target.to_string_lossy();
                PathBuf::from(target.replace(':', &general.project_separator))
            } else {
                PathBuf::from(project.replace(':', separator(general)))
            };
            checkout::checkout_project(
                &remote,
                &host.apiurl,
                &project,
                &directory,
                &checkout,
                general,
                output,
                |line| eprint!("{line}"),
            )
            .await?;
            true
        }
    };
    if created_working_copy && !context.is_persistent(&host.apiurl) {
        let url = &host.apiurl;
        eprintln!(
            "Warning: {url} is not configured in oscrc; later commands in this working copy need -A {url}"
        );
    }
    Ok(())
}

enum Target<'a> {
    File {
        package: &'a str,
        filename: &'a str,
    },
    Deleted {
        package: &'a str,
        directory: &'a Path,
    },
    Package {
        package: &'a str,
        destination: Destination<'a>,
    },
    Project,
}

fn separator(general: &GeneralOptions) -> &str {
    if general.checkout_no_colon {
        "/"
    } else {
        &general.project_separator
    }
}

fn project_root(project: &str, general: &GeneralOptions) -> Result<PathBuf> {
    let path = PathBuf::from(project.replace(':', separator(general)));
    if !general.checkout_rooted || path.is_absolute() {
        return Ok(path);
    }
    for (project_wc, ancestors) in [("..", 1), ("../..", 2), (".", 0)] {
        let store = Store::open_unchecked(Path::new(project_wc))?;
        if store.kind()? == Some(StoreKind::Project)
            && let Some(current) = store.project()?
        {
            let levels = if general.checkout_no_colon {
                current.split(':').count()
            } else {
                1
            };
            let root: PathBuf = std::iter::repeat_n("..", ancestors + levels).collect();
            if general.verbose {
                println!(
                    "{} is project dir of {current}. Root found at {}",
                    path.display(),
                    Store::open_unchecked(&root)?.root().display()
                );
            }
            return Ok(root.join(path));
        }
    }
    Ok(path)
}
