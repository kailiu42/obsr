use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use obsr_osc_core::store::{Store, StoreKind};
use obsr_osc_core::wc::changes::{ChangeMode, RemoveFile, RemovePackage};
use obsr_osc_core::wc::{FileState, PackageWc, WcError};

use super::status::{
    kind_at, open_project, package_dir, parent_path, reject_git, transaction_path, wc_error,
};
use crate::context::Context;
use crate::errors::{failure, wrong_args};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Remove even locally modified files or newly added packages.
    #[arg(short, long)]
    force: bool,
    /// Files or project packages to remove.
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    reject_git(Path::new("."), "rm", "rm")?;
    if args.paths.is_empty() {
        return Err(wrong_args("Incorrect number of arguments."));
    }
    let options = context.general();
    let mode = if args.force {
        ChangeMode::Force
    } else {
        ChangeMode::Normal
    };

    let mut remaining = Vec::new();
    for path in args.paths {
        reject_git(&path, "rm", "rm")?;
        let parent = parent_path(&path);
        if options.do_package_tracking
            && !path.try_exists()?
            && kind_at(parent)? == Some(StoreKind::Project)
            && let Some(name) = path.file_name().and_then(|name| name.to_str())
        {
            let (project, _) = open_project(context, parent, "rm", "rm").await?;
            if project.remove_missing_package(name).map_err(remove_error)? {
                println!("D    {}", transaction_path(&path).display());
                continue;
            }
        }
        remaining.push(path);
    }

    for selection in group_paths(context, &remaining)? {
        let package = selection.package;
        if selection.files.is_empty() {
            let parent = package
                .store
                .root()
                .parent()
                .unwrap_or_else(|| Path::new("."));
            if kind_at(parent)? != Some(StoreKind::Project) {
                continue;
            }
            if !options.do_package_tracking {
                eprintln!("WARNING: package tracking is disabled, operation skipped !");
                continue;
            }
            let (project, _) = open_project(context, parent, "rm", "rm").await?;
            let name = package
                .store
                .package()?
                .ok_or_else(|| failure("package has no name"))?;
            match project
                .remove_package(&package, options, mode)
                .map_err(remove_error)?
            {
                RemovePackage::Discarded => println!("D    {name}"),
                RemovePackage::Scheduled(files) => {
                    for file in files {
                        println!("D    {}", selection.dir.join(file).display());
                    }
                    println!("D    {}", selection.dir.join("..").join(name).display());
                }
                RemovePackage::Modified => {
                    println!("package '{name}' has local modifications (see osc st for details)");
                }
                RemovePackage::Untracked => println!("package is not under version control"),
                RemovePackage::Unsupported => println!("unsupported state"),
            }
            continue;
        }
        for name in selection.files {
            package.clear_conflict(&name).map_err(remove_error)?;
            match package
                .remove_file(&name, options, mode)
                .map_err(remove_error)?
            {
                RemoveFile::Removed(_) => println!("D    {}", selection.dir.join(&name).display()),
                RemoveFile::Refused(FileState::Unversioned) => {
                    return Err(failure(format!("'{name}' is not under version control")));
                }
                RemoveFile::Refused(FileState::Added | FileState::Modified) => {
                    return Err(failure(format!(
                        "'{name}' has local modifications (use --force to remove this file)"
                    )));
                }
                RemoveFile::Refused(FileState::Skipped) => {
                    return Err(failure(format!(
                        "'{name}' is marked as skipped and no local file with this name exists"
                    )));
                }
                RemoveFile::Refused(_) => {}
            }
        }
    }
    Ok(())
}

struct Selection {
    package: PackageWc,
    dir: PathBuf,
    files: Vec<String>,
}

fn group_paths(context: &Context, paths: &[PathBuf]) -> Result<Vec<Selection>> {
    let mut by_root = HashMap::<PathBuf, usize>::new();
    let mut identities = HashMap::new();
    let mut selections: Vec<Selection> = Vec::new();
    for path in paths {
        let dir = package_dir(path);
        let root = Store::open_unchecked(dir)?.root().to_owned();
        if let Some(&index) = by_root.get(&root) {
            if dir != path {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| {
                        failure(format!("invalid working copy path '{}'", path.display()))
                    })?;
                let files = &mut selections[index].files;
                if !files.iter().any(|item| item == name) {
                    files.push(name.to_owned());
                }
            }
            continue;
        }
        context.check_working_copy_conflict(dir, StoreKind::Package)?;
        if dir == path
            && context.general().do_package_tracking
            && kind_at(dir)? == Some(StoreKind::Package)
            && let Some(parent) = root.parent()
        {
            context.check_working_copy_conflict(parent, StoreKind::Project)?;
        }
        let (package, file) = PackageWc::discover(path).map_err(remove_error)?;
        context.for_working_copy(package.store.root())?;
        let identity = (
            package.store.project()?,
            package.store.package()?,
            package.store.apiurl()?,
        );
        if identities.insert(identity, selections.len()).is_some() {
            return Err(failure("Duplicate package"));
        }
        by_root.insert(root, selections.len());
        selections.push(Selection {
            package,
            dir: transaction_path(dir),
            files: file.into_iter().collect(),
        });
    }
    Ok(selections)
}

fn remove_error(error: WcError) -> anyhow::Error {
    wc_error(error, "rm", "rm")
}
