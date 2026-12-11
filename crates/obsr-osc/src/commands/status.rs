use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use anyhow::Result;
use obsr_osc_core::config::Host;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::store::{Store, StoreKind};
use obsr_osc_core::wc::state::Excluded;
use obsr_osc_core::wc::{FileState, PackageWc, ProjectWc, WcError, is_scm_managed};

use crate::context::Context;
use crate::errors::failure;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Also show unversioned files matched by exclude_glob.
    #[arg(short = 'e', long)]
    show_excluded: bool,
    /// Package, project or file to inspect.
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,
}

pub(crate) async fn run(context: &Context, args: Args, verbose: bool, quiet: bool) -> Result<()> {
    reject_git(Path::new("."), "status", "status")?;
    let options = context.general();
    let quiet = quiet || options.quiet;
    let verbose = verbose || options.verbose;
    let exclude_states: &[FileState] = if quiet {
        &[FileState::Unchanged, FileState::Unversioned]
    } else if verbose {
        &[]
    } else {
        &[FileState::Unchanged]
    };
    let excluded = if args.show_excluded {
        Excluded::Show
    } else {
        Excluded::Hide
    };
    let mut lines = String::new();
    let paths = if args.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.paths
    };
    for path in &paths {
        reject_git(path, "status", "status")?;
        let check_error = |error| wc_error(error, "status", "status");
        if kind_at(path)? == Some(StoreKind::Project) {
            let (project, _) = open_project(context, path, "status", "status").await?;
            for (name, state) in project.statuses(options).map_err(check_error)? {
                if quiet && state == '?' {
                    continue;
                }
                let dir = path.join(&name);
                let label = normpath(&dir);
                if matches!(state, '?' | '!') || state == 'D' && !dir.try_exists()? {
                    writeln!(lines, "{state}    {}", label.display())?;
                    continue;
                }
                context.check_working_copy_conflict(&dir, StoreKind::Package)?;
                let package = PackageWc::open(&dir).map_err(check_error)?;
                context.for_working_copy(package.store.root())?;
                if package.store.frozen_link()? {
                    writeln!(lines, "F    {}", label.display())?;
                } else if state != ' ' || verbose {
                    writeln!(lines, "{state}    {}", label.display())?;
                }
                for (name, state) in package
                    .get_status(None, options, excluded, exclude_states)
                    .map_err(check_error)?
                {
                    writeln!(lines, "{state}    {}", normpath(&dir.join(name)).display())?;
                }
            }
        } else {
            let dir = package_dir(path);
            context.check_working_copy_conflict(dir, StoreKind::Package)?;
            let (package, file) = PackageWc::discover(path).map_err(check_error)?;
            context.for_working_copy(package.store.root())?;
            for (name, state) in package
                .get_status(file.as_deref(), options, excluded, exclude_states)
                .map_err(check_error)?
            {
                writeln!(lines, "{state}    {}", normpath(&dir.join(name)).display())?;
            }
        }
    }
    print!("{lines}");
    Ok(())
}

pub(super) async fn open_project<'a>(
    context: &'a Context,
    path: &Path,
    command: &str,
    git: &str,
) -> Result<(ProjectWc, &'a Host)> {
    context.check_working_copy_conflict(path, StoreKind::Project)?;
    let project = ProjectWc::open(path).map_err(|error| wc_error(error, command, git))?;
    let host = context.for_working_copy(project.store.root())?;
    if context.general().do_package_tracking
        && project
            .store
            .path("_packages")?
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.len() == 0)
    {
        let client = context.client(Some(host))?;
        let ui = context.terminal(host);
        let remote = Remote::new(&client, &host.apiurl)?.with_ui(ui.as_ref().map(|ui| ui as _));
        project
            .migrate_empty_tracker(&remote)
            .await
            .map_err(|error| wc_error(error, command, git))?;
    }
    Ok((project, host))
}

pub(super) fn kind_at(path: &Path) -> Result<Option<StoreKind>> {
    if path.is_dir() {
        Ok(Store::open_unchecked(path)?.kind()?)
    } else {
        Ok(None)
    }
}

pub(super) fn parent_path(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) fn package_dir(path: &Path) -> &Path {
    if path.is_dir() {
        path
    } else {
        parent_path(path)
    }
}

pub(super) fn transaction_path(path: &Path) -> PathBuf {
    path.components()
        .filter(|part| *part != Component::CurDir)
        .collect()
}

pub(super) fn normpath(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(result.components().next_back(), Some(Component::Normal(_))) =>
            {
                result.pop();
            }
            Component::ParentDir if result.has_root() => {}
            part => result.push(part.as_os_str()),
        }
    }
    if result.as_os_str().is_empty() {
        result.push(".");
    }
    result
}

pub(super) fn reject_git(path: &Path, command: &str, git: &str) -> Result<()> {
    if is_scm_managed(path).map_err(|error| wc_error(error, command, git))? {
        Err(git_error(command, git))
    } else {
        Ok(())
    }
}

pub(super) fn wc_error(error: WcError, command: &str, git: &str) -> anyhow::Error {
    match error {
        WcError::Scm => git_error(command, git),
        WcError::Api(error) => error.into(),
        error => failure(error.to_string()),
    }
}

fn git_error(command: &str, git: &str) -> anyhow::Error {
    // Clap normalizes aliases before dispatch, but osc names the invoked command in this error.
    let aliases = match command {
        "status" => &["st"][..],
        "rm" => &["delete", "del", "remove"][..],
        _ => &[][..],
    };
    let mut invoked = command;
    if !aliases.is_empty() {
        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            let Some(arg) = arg.to_str() else { continue };
            match arg {
                "--apiurl" | "--config" | "--setopt" => {
                    args.next();
                }
                option if option.starts_with("--") => {}
                option if option.starts_with('-') => {
                    if option.find('A') == Some(option.len() - 1) {
                        args.next();
                    }
                }
                name => {
                    if let Some(alias) = aliases.iter().copied().find(|alias| *alias == name) {
                        invoked = alias;
                    }
                    break;
                }
            }
        }
    }
    failure(format!(
        "Command 'osc {invoked}' is not supported with git. Use 'git {git}' instead."
    ))
}
