use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::store::{Store, StoreKind};
use obsr_osc_core::wc::update::{self, LinkMode, UpdateOptions};
use obsr_osc_core::wc::{PackageWc, ProjectWc, WcError};

use super::status::{package_dir, reject_git, wc_error};
use crate::args;
use crate::context::Context;
use crate::errors::{failure, wrong_options};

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
    #[arg(short = 's', long)]
    source_service_files: bool,
    #[arg(short = 'S', long)]
    server_side_source_service_files: bool,
    #[arg(short = 'l', long, value_name = "BYTES")]
    limit_size: Option<u64>,
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,
}

pub(crate) async fn run(context: &Context, opts: Args) -> Result<()> {
    if opts.expand_link && opts.unexpand_link {
        return Err(wrong_options(
            "Sorry, the options --expand-link and --unexpand-link and are mutually exclusive.",
        ));
    }
    reject_git_update(Path::new("."))?;
    let general = context.general();
    let mut options = UpdateOptions {
        link: if opts.expand_link {
            LinkMode::Expand
        } else if opts.unexpand_link {
            LinkMode::Unexpand
        } else {
            LinkMode::Preserve
        },
        linkrev: opts.linkrev,
        size_limit: opts.limit_size,
        service_files: opts.server_side_source_service_files,
        run_local_services: opts.source_service_files,
        ..UpdateOptions::default()
    };
    let paths = if opts.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        opts.paths
    };
    for path in &paths {
        reject_git_update(package_dir(path))?;
    }
    let mut packages = Vec::new();
    let mut projects = HashSet::new();
    for path in paths {
        let store = Store::open_unchecked(&path)?;
        if path.is_dir() && store.kind()? == Some(StoreKind::Project) {
            if projects.insert(store.root().to_owned()) {
                context.check_working_copy_conflict(&path, StoreKind::Project)?;
                let project = ProjectWc::open(&path)?;
                let host = context.for_working_copy(project.store.root())?;
                let client = context.client(Some(host))?;
                let terminal = context.terminal(host);
                let remote = Remote::new(&client, &host.apiurl)?
                    .with_ui(terminal.as_ref().map(|ui| ui as _));
                update::update_project(
                    &remote,
                    &host.apiurl,
                    &project,
                    display_path(&path),
                    &options,
                    general,
                    |line| print!("{line}"),
                )
                .await?;
            }
        } else {
            packages.push(path);
        }
    }
    packages.sort();

    let explicit_revision = if packages.len() == 1 {
        args::revision(opts.revision.as_deref().unwrap_or_default())?.0
    } else {
        None
    };
    let mut unique = HashMap::new();
    let mut selected = Vec::new();
    for path in packages {
        let parent = package_dir(&path);
        context.check_working_copy_conflict(parent, StoreKind::Package)?;
        let (wc, _) = PackageWc::discover(&path)?;
        let identity = (wc.store.apiurl()?, wc.store.project()?, wc.store.package()?);
        if let Some(previous) = unique.get(&identity) {
            if previous == wc.store.root() {
                continue;
            }
            return Err(failure(format!(
                "PackageExists: {}/{}: Duplicate package",
                identity.1.as_deref().unwrap_or_default(),
                identity.2.as_deref().unwrap_or_default()
            )));
        }
        unique.insert(identity, wc.store.root().to_owned());
        selected.push((path, wc));
    }
    let multiple = selected.len() > 1;
    for (path, wc) in selected {
        let host = context.for_working_copy(wc.store.root())?;
        let client = context.client(Some(host))?;
        let terminal = context.terminal(host);
        let remote =
            Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
        if let Some(revision) = explicit_revision {
            if !update::check_revision(&remote, &wc, revision, general).await? {
                return Err(failure(format!("Revision '{revision}' does not exist")));
            }
            options.revision = Some(revision.to_owned());
        }
        if multiple {
            println!("Updating {}", wc.store.package()?.unwrap_or_default());
        }
        let path = if path.is_dir() {
            &path
        } else {
            path.parent().unwrap_or(Path::new("."))
        };
        update::update_package(
            &remote,
            &wc,
            display_path(path),
            &options,
            general,
            |line| print!("{line}"),
        )
        .await?;
    }
    Ok(())
}

fn reject_git_update(directory: &Path) -> Result<()> {
    // Unlike read-only working-copy detection, update must not write into a
    // Git worktree even when native OBS metadata is also present there.
    if directory.join(".git").try_exists()? {
        return Err(wc_error(WcError::Scm, "update", "pull"));
    }
    reject_git(directory, "update", "pull")
}

fn display_path(path: &Path) -> &Path {
    if path == Path::new(".") {
        Path::new("")
    } else {
        path
    }
}
