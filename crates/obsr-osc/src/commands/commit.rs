use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::Result;
use obsr_osc_core::api::ApiClient;
use obsr_osc_core::config::Host;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::store::{Store, StoreKind};
use obsr_osc_core::wc::commit::{CommitOptions, ProjectCommit};
use obsr_osc_core::wc::{PackageWc, WcError, is_scm_managed};
use tokio::io::AsyncReadExt;

use super::status::{kind_at, open_project, package_dir, parent_path, transaction_path};
use crate::context::Context;
use crate::errors::failure;
use crate::message::{self, MessagePackage};

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(short, long, value_name = "TEXT")]
    message: Option<String>,
    #[arg(short = 'F', long, value_name = "FILE")]
    file: Option<PathBuf>,
    #[arg(short = 'n', long)]
    no_message: bool,
    #[arg(short, long)]
    force: bool,
    #[arg(long, visible_aliases = ["noservice", "no-service"])]
    skip_local_service_run: bool,
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,
}

pub(super) async fn run(context: &Context, mut args: Args) -> Result<()> {
    if is_scm_managed(Path::new("."))? {
        return Err(commit_error(WcError::Scm));
    }
    for path in &args.paths {
        if is_scm_managed(path)? {
            return Err(commit_error(WcError::Scm));
        }
    }
    args.no_message |= args.message.is_some() || args.file.is_some();
    let mut message = match args.message.take() {
        Some(message) => message,
        None => match &args.file {
            Some(path) if path == Path::new("-") => {
                let mut message = String::new();
                tokio::io::stdin().read_to_string(&mut message).await?;
                message
            }
            Some(path) => tokio::fs::read_to_string(path)
                .await
                .map_err(|_| failure(format!("could not open file '{}'.", path.display())))?,
            None => String::new(),
        },
    };
    let cwd = std::env::current_dir()?;
    let paths = if args.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        std::mem::take(&mut args.paths)
    };
    let mut projects: Vec<ProjectTarget> = Vec::new();
    let mut packages: Vec<PackageTarget> = Vec::new();
    let tracking = context.general().do_package_tracking;

    for path in paths {
        let store = Store::open_unchecked(&path)?;
        if tracking && kind_at(&path)? == Some(StoreKind::Project) {
            project_target(&mut projects, store.root(), &path).all = true;
            continue;
        }

        let dir = package_dir(&path);
        context.check_working_copy_conflict(dir, StoreKind::Package)?;
        if tracking && kind_at(dir)? == Some(StoreKind::Package) {
            let dir = Store::open_unchecked(dir)?;
            if let Some(parent) = dir.root().parent() {
                context.check_working_copy_conflict(parent, StoreKind::Project)?;
            }
        }
        let (package, file) = match PackageWc::discover(&path) {
            Ok((package, file)) => (Some(package), file),
            Err(error @ WcError::NotWorkingCopy { .. }) if tracking && !path.try_exists()? => {
                if let Some(parent) = store.root().parent()
                    && kind_at(parent)? == Some(StoreKind::Project)
                {
                    (None, None)
                } else {
                    return Err(commit_error(error));
                }
            }
            Err(error) => return Err(commit_error(error)),
        };
        let root = package.as_ref().map_or(store.root(), |wc| wc.store.root());
        let display = if root == cwd {
            Path::new("")
        } else if file.is_some() {
            parent_path(&path)
        } else {
            &path
        };
        let set = if let Some(parent) = root.parent()
            && tracking
            && kind_at(parent)? == Some(StoreKind::Project)
        {
            let parent_display = if root == cwd {
                Path::new("..")
            } else {
                parent_path(display)
            };
            &mut project_target(&mut projects, parent, parent_display).packages
        } else {
            &mut packages
        };
        if let Some(target) = set.iter_mut().find(|target| target.root == root) {
            if let Some(file) = file
                && !target.files.contains(&file)
            {
                target.files.push(file);
            }
        } else {
            set.push(PackageTarget {
                root: root.to_owned(),
                display: transaction_path(display),
                package,
                files: file.into_iter().collect(),
            });
        }
    }

    projects.sort_by_key(|project| !project.all);
    for project in projects {
        commit_project(context, &args, project, &mut message, &cwd).await?;
    }
    for target in packages {
        let package = target
            .package
            .as_ref()
            .ok_or_else(|| failure("missing package working copy"))?;
        let host = context.for_working_copy(&target.root)?;
        edit_if_needed(
            context,
            &args,
            &package.store,
            std::slice::from_ref(&target),
            &mut message,
        )
        .await?;
        let client = context.client(Some(host))?;
        let user = login(&client).await?;
        let terminal = context.terminal(host);
        let remote =
            Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
        let files = target.files.iter().map(String::as_str).collect::<Vec<_>>();
        package
            .commit(
                &remote,
                options(
                    context,
                    &args,
                    &message,
                    user.as_deref(),
                    &target.display,
                    &files,
                ),
                context.general(),
                print_progress,
            )
            .await
            .map_err(commit_error)?;
        package.store.write_file("_commit_msg", None)?;
    }
    Ok(())
}

struct PackageTarget {
    root: PathBuf,
    display: PathBuf,
    package: Option<PackageWc>,
    files: Vec<String>,
}

struct ProjectTarget {
    root: PathBuf,
    display: PathBuf,
    all: bool,
    packages: Vec<PackageTarget>,
}

fn project_target<'a>(
    projects: &'a mut Vec<ProjectTarget>,
    root: &Path,
    display: &Path,
) -> &'a mut ProjectTarget {
    let index = projects
        .iter()
        .position(|project| project.root == root)
        .unwrap_or_else(|| {
            let index = projects.len();
            projects.push(ProjectTarget {
                root: root.to_owned(),
                display: transaction_path(display),
                all: false,
                packages: Vec::new(),
            });
            index
        });
    &mut projects[index]
}

async fn commit_project(
    context: &Context,
    args: &Args,
    mut target: ProjectTarget,
    message: &mut String,
    cwd: &Path,
) -> Result<()> {
    let (project, host) =
        open_project(context, &target.root, "commit", "commit' and 'git push").await?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let mut commit = ProjectCommit::open(&project, &remote)
        .await
        .map_err(commit_error)?;
    if target.all {
        target.packages.clear();
        for (name, state) in commit.tracked() {
            let root = target.root.join(name);
            let package = if !root.is_dir() {
                if state != "D" {
                    return Err(failure(format!(
                        "commit failed: package '{name}' is missing"
                    )));
                }
                None
            } else {
                context.check_working_copy_conflict(&root, StoreKind::Package)?;
                match PackageWc::open(&root) {
                    Ok(package) => Some(package),
                    Err(WcError::NotWorkingCopy { .. }) if state == "D" => None,
                    Err(error) => return Err(commit_error(error)),
                }
            };
            target.packages.push(PackageTarget {
                root,
                display: target.display.join(name),
                package,
                files: Vec::new(),
            });
        }
    }
    edit_if_needed(context, args, &project.store, &target.packages, message).await?;
    let session = ProjectSession {
        host,
        client: &client,
        remote: &remote,
        message,
        cwd,
    };
    let result =
        commit_project_packages(context, args, session, &mut commit, &target.packages).await;
    let saved = commit.save().map_err(commit_error);
    result?;
    saved?;
    project.store.write_file("_commit_msg", None)?;
    Ok(())
}

struct ProjectSession<'a> {
    host: &'a Host,
    client: &'a ApiClient,
    remote: &'a Remote<'a>,
    message: &'a str,
    cwd: &'a Path,
}

async fn commit_project_packages(
    context: &Context,
    args: &Args,
    session: ProjectSession<'_>,
    commit: &mut ProjectCommit<'_>,
    packages: &[PackageTarget],
) -> Result<()> {
    let user = login(session.client).await?;
    for target in packages {
        let name = target
            .root
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| failure(format!("Invalid package path '{}'", target.root.display())))?;
        let files = target.files.iter().map(String::as_str).collect::<Vec<_>>();
        let state = commit
            .tracked()
            .find(|(package, _)| *package == name)
            .map(|(_, state)| state);
        let display = if target.root == session.cwd && matches!(state, Some("A" | "D")) {
            Path::new(name)
        } else {
            &target.display
        };
        let mut commit_options = options(
            context,
            args,
            session.message,
            user.as_deref(),
            display,
            &files,
        );
        let use_project_api = state == Some("D") || target.package.is_none();
        let host = if use_project_api {
            session.host
        } else {
            context.for_working_copy(&target.root)?
        };
        if host.apiurl == session.host.apiurl {
            commit
                .apply(
                    session.remote,
                    name,
                    target.package.as_ref(),
                    commit_options,
                    context.general(),
                    print_progress,
                )
                .await
                .map_err(commit_error)?;
        } else {
            let client = context.client(Some(host))?;
            let user = login(&client).await?;
            commit_options.user = user.as_deref();
            let terminal = context.terminal(host);
            let remote =
                Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
            commit
                .apply(
                    &remote,
                    name,
                    target.package.as_ref(),
                    commit_options,
                    context.general(),
                    print_progress,
                )
                .await
                .map_err(commit_error)?;
        }
    }
    Ok(())
}

async fn edit_if_needed(
    context: &Context,
    args: &Args,
    store: &Store,
    packages: &[PackageTarget],
    message: &mut String,
) -> Result<()> {
    if message.is_empty() && !args.no_message {
        let packages = packages.iter().filter_map(|target| {
            target.package.as_ref().map(|wc| MessagePackage {
                wc,
                display: &target.display,
                files: &target.files,
            })
        });
        *message = message::prepare(store, packages, context.general()).await?;
    }
    Ok(())
}

fn options<'a>(
    context: &'a Context,
    args: &Args,
    message: &'a str,
    user: Option<&'a str>,
    display: &'a Path,
    files: &'a [&'a str],
) -> CommitOptions<'a> {
    CommitOptions {
        files,
        message,
        user,
        force: args.force,
        skip_local_services: args.skip_local_service_run,
        display_path: Some(display),
        critical: Some(context.commit_critical()),
        ..CommitOptions::default()
    }
}

async fn login(client: &ApiClient) -> Result<Option<String>> {
    match client.authenticator() {
        Some(auth) => Ok(auth.current_login().await?),
        None => Ok(None),
    }
}

fn print_progress(message: &str) {
    print!("{message}");
    if !message.ends_with('\n') {
        let _ = io::stdout().flush();
    }
}

fn commit_error(error: WcError) -> anyhow::Error {
    match error {
        WcError::Api(error) => error.into(),
        WcError::Scm => failure(
            "Command 'osc commit' is not supported with git. Use 'git commit' and 'git push' instead.",
        ),
        error => failure(error.to_string()),
    }
}
