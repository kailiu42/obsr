use std::path::{Path, PathBuf};

use anyhow::Result;
use obsr_osc_core::store::StoreKind;
use obsr_osc_core::wc::changes::{AddFile, ChangeMode};
use obsr_osc_core::wc::{PackageWc, WcError};

use super::status::{kind_at, open_project, parent_path, reject_git, transaction_path, wc_error};
use crate::context::Context;
use crate::errors::{failure, wrong_args};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Add files even if they match an exclude_glob pattern.
    #[arg(short, long)]
    force: bool,
    /// Files or new project package directories to add.
    #[arg(value_name = "FILE")]
    pub(crate) paths: Vec<PathBuf>,
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    reject_git(Path::new("."), "add", "add")?;
    if args.paths.is_empty() {
        return Err(wrong_args("Incorrect number of arguments."));
    }
    let options = context.general();
    let mode = if args.force {
        ChangeMode::Force
    } else {
        ChangeMode::Normal
    };
    let check_error = |error| wc_error(error, "add", "add");
    for path in &args.paths {
        let exists = path.try_exists()?;
        if !exists && path.to_str().is_some_and(is_url) {
            return Err(failure("Adding source URLs is not supported yet."));
        }
        reject_git(path, "add", "add")?;
        if !exists {
            return Err(failure(format!("file '{}' does not exist", path.display())));
        }
        let parent = parent_path(path);
        if path.is_dir() {
            let kind = kind_at(path)?;
            if kind == Some(StoreKind::Package) && options.do_package_tracking {
                context.check_working_copy_conflict(path, StoreKind::Package)?;
                println!(
                    "osc: warning: '{}' is already under version control",
                    path.display()
                );
            } else if kind_at(parent)? == Some(StoreKind::Project) {
                if !options.do_package_tracking {
                    return Err(wrong_args(
                        "osc: cannot add a directory to a project unless \
                         'do_package_tracking' is enabled in the configuration file",
                    ));
                }
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| failure(format!("invalid package path '{}'", path.display())))?;
                let (project, _) = open_project(context, parent, "add", "add").await?;
                let added = project.add_package(name, options).map_err(check_error)?;
                let dir = transaction_path(path);
                println!("A    {}", dir.join("..").join(name).display());
                for entry in added.directories {
                    println!("skipping directory '{}'", dir.join(entry).display());
                }
                for entry in added.files {
                    println!("A    {}", dir.join(entry).display());
                }
            } else if kind_at(parent)? == Some(StoreKind::Package) {
                return Err(failure(format!(
                    "'{}' is a directory; adding directories inside packages is not supported",
                    path.display()
                )));
            } else if kind != Some(StoreKind::Package) {
                warn_unassociated(path);
            }
            continue;
        }
        context.check_working_copy_conflict(parent, StoreKind::Package)?;
        let (package, filename) = match PackageWc::discover(path) {
            Ok(selected) => selected,
            Err(WcError::NotWorkingCopy { .. }) => {
                warn_unassociated(path);
                continue;
            }
            Err(error) => return Err(check_error(error)),
        };
        let Some(filename) = filename else {
            return Err(failure(format!("'{}' is a directory", path.display())));
        };
        context.for_working_copy(package.store.root())?;
        let relative = transaction_path(parent).join(&filename);
        match package
            .add_file(&filename, options, mode)
            .map_err(check_error)?
        {
            AddFile::Scheduled => {
                let pathname = if parent == Path::new(".") {
                    &relative
                } else {
                    path
                };
                println!("A    {}", pathname.display());
            }
            AddFile::AlreadyTracked => {
                println!(
                    "osc: warning: '{}' is already under version control",
                    relative.display()
                );
            }
            AddFile::Excluded => {
                eprintln!("osc: warning: '{filename}' is excluded from a working copy");
            }
            AddFile::Skipped => {}
        }
    }
    Ok(())
}

fn is_url(path: &str) -> bool {
    if let Some(scp) = path.strip_prefix("git@") {
        return scp.split_once(':').is_some_and(|(host, repo)| {
            !host.is_empty() && !host.contains('/') && !repo.is_empty()
        });
    }
    path.ends_with(".git")
        || ["git://", "https://", "http://", "ftp://"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

fn warn_unassociated(path: &Path) {
    println!(
        "osc: warning: '{}' cannot be associated to a package",
        super::status::normpath(path).display()
    );
}
