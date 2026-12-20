use std::borrow::Cow;
use std::io::{self, Write as _};
use std::path::Path;

use anyhow::{Result, anyhow};
use clap::Args as ClapArgs;
use obsr_osc_core::auth::DeviceFlowUi;
use obsr_osc_core::config::Host;
use obsr_osc_core::diff::{DiffSource, ServerDiff, ServerDiffFormat};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::store::StoreKind;
use obsr_osc_core::wc::diff::Unversioned;
use obsr_osc_core::wc::{PackageWc, WcError, is_scm_managed};

use super::status::package_dir;
use crate::context::Context;
use crate::{args, errors, pager};

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    #[arg(short, long, value_name = "REV", allow_negative_numbers = true)]
    change: Option<String>,
    #[arg(short, long, value_name = "REV1[:REV2]")]
    revision: Option<String>,
    #[arg(short = 'M', long)]
    meta: bool,
    #[arg(short, long)]
    plain: bool,
    #[arg(short, long)]
    link: bool,
    #[arg(long = "missingok")]
    missing_ok: bool,
    #[arg(short, long)]
    unexpand: bool,
    #[arg(value_name = "ARG")]
    paths: Vec<String>,
}

impl Args {
    pub(crate) fn working_path(&self, link_alias: bool) -> Option<&Path> {
        if (self.link || link_alias) && self.paths.len() == 2 {
            return None;
        }
        self.paths.first().map(Path::new)
    }

    fn server_format(&self) -> ServerDiffFormat {
        if self.plain {
            ServerDiffFormat::Plain
        } else {
            ServerDiffFormat::Unified
        }
    }
}

pub(crate) async fn run(
    context: &Context,
    args: Args,
    link_alias: bool,
    no_pager: bool,
) -> Result<()> {
    let command = if link_alias { "linkdiff" } else { "diff" };
    reject_scm(Path::new("."), command)?;
    let link = args.link || link_alias;
    if link && let [project, package] = args.paths.as_slice() {
        let host = context.for_remote(Path::new("."))?;
        return run_link(context, &args, no_pager, host, project, package).await;
    }

    let packages = working_packages(context, &args.paths, command)?;
    if link {
        let selected = &packages[0];
        let host = context.for_working_copy(selected.working.store.root())?;
        return run_link(
            context,
            &args,
            no_pager,
            host,
            &selected.project,
            &selected.package,
        )
        .await;
    }

    let Some((old, new)) = revisions(&args)? else {
        return Ok(());
    };
    let server_files: Vec<&str> = if args.paths == ["."] {
        Vec::new()
    } else {
        args.paths.iter().map(String::as_str).collect()
    };
    let mut output = Vec::new();
    let mut packages = packages.into_iter().peekable();
    while let Some(selected) = packages.next() {
        let bytes = if old.is_none() && new.is_none() {
            let files: Vec<_> = selected.files.iter().map(String::as_str).collect();
            selected
                .working
                .local_diff(&files, Unversioned::Error, context.general())
                .map_err(wc_error)?
                .into()
        } else {
            let host = context.for_working_copy(selected.working.store.root())?;
            let client = context.client(Some(host))?;
            let terminal = context.terminal(host);
            let remote = Remote::new(&client, &host.apiurl)?
                .with_ui(terminal.as_ref().map(|ui| ui as &(dyn DeviceFlowUi + Sync)));
            if let Some(new) = &new {
                let source = DiffSource {
                    project: &selected.project,
                    package: &selected.package,
                    revision: old.as_deref(),
                };
                remote
                    .server_diff(ServerDiff {
                        old: source,
                        new: DiffSource {
                            revision: Some(new),
                            ..source
                        },
                        expand: !args.unexpand,
                        format: args.server_format(),
                        missing_ok: args.missing_ok,
                        meta: args.meta,
                        file_limit: Some(0),
                        tar_limit: Some(0),
                        files: &server_files,
                    })
                    .await?
            } else if let Some(old) = &old {
                selected
                    .working
                    .remote_diff(&remote, old, context.general())
                    .await
                    .map_err(wc_error)?
                    .into()
            } else {
                unreachable!("a revision was selected before creating the remote");
            }
        };
        if output.is_empty() && packages.peek().is_none() {
            return pager::diff(&bytes, no_pager);
        }
        output.extend_from_slice(&bytes);
    }
    pager::diff(&output, no_pager)
}

type Revisions<'a> = (Option<Cow<'a, str>>, Option<Cow<'a, str>>);

fn revisions(options: &Args) -> Result<Option<Revisions<'_>>> {
    if let Some(value) = options.change.as_deref().filter(|value| !value.is_empty()) {
        let Ok(change) = value.trim().parse::<i128>() else {
            eprintln!("Revision '{value}' not an integer");
            return Ok(None);
        };
        let revision = change.unsigned_abs();
        if revision == 0 {
            return Ok(None);
        }
        let selected = Some(Cow::Owned(revision.to_string()));
        let previous =
            (revision != 1 || change > 0).then(|| Cow::Owned((revision - 1).to_string()));
        return Ok(Some(if change > 0 {
            (previous, selected)
        } else {
            (selected, previous)
        }));
    }
    let (old, new) = args::revision(options.revision.as_deref().unwrap_or_default())
        .map_err(|error| errors::failure(format!("*** Error: {error}")))?;
    Ok(Some((old.map(Cow::Borrowed), new.map(Cow::Borrowed))))
}

async fn run_link(
    context: &Context,
    args: &Args,
    no_pager: bool,
    host: &Host,
    project: &str,
    package: &str,
) -> Result<()> {
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?
        .with_ui(terminal.as_ref().map(|ui| ui as &(dyn DeviceFlowUi + Sync)));
    let link = remote
        .diff_link_base(project, package)
        .await?
        .ok_or_else(|| errors::failure("BuildService API error: package is not a source link"))?;
    let base = link.baserev.as_ref().map(AsRef::as_ref);
    {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "diff committed package against linked revision {}\n",
            base.unwrap_or("None")
        )?;
        out.flush()?;
    }
    let output = remote
        .server_diff(ServerDiff {
            old: DiffSource {
                project: link.project.as_ref().map_or("", AsRef::as_ref),
                package: link.package.as_ref().map_or("", AsRef::as_ref),
                revision: base,
            },
            new: DiffSource {
                project,
                package,
                revision: link.lsrcmd5.as_ref().map(AsRef::as_ref),
            },
            expand: true,
            format: args.server_format(),
            missing_ok: args.missing_ok,
            meta: false,
            file_limit: Some(0),
            tar_limit: Some(0),
            files: &[],
        })
        .await?;
    pager::diff(&output, no_pager)
}

struct Selection {
    project: String,
    package: String,
    apiurl: Option<String>,
    working: PackageWc,
    files: Vec<String>,
}

fn working_packages(context: &Context, paths: &[String], command: &str) -> Result<Vec<Selection>> {
    let mut packages = Vec::<Selection>::new();
    let fallback = paths.is_empty().then_some(".");
    for original in paths.iter().map(String::as_str).chain(fallback) {
        let path = Path::new(original);
        reject_scm(path, command)?;
        context.check_working_copy_conflict(package_dir(path), StoreKind::Package)?;
        let (working, file) = PackageWc::discover(path).map_err(wc_error)?;
        let project = working
            .store
            .project()?
            .ok_or_else(|| anyhow!("missing project name"))?;
        let package = working
            .store
            .package()?
            .ok_or_else(|| anyhow!("missing package name"))?;
        let apiurl = working.store.apiurl()?;
        if let Some(seen) = packages.iter_mut().find(|seen| {
            seen.project == project && seen.package == package && seen.apiurl == apiurl
        }) {
            if seen.working.store.root() != working.store.root() {
                return Err(errors::failure("Duplicate package"));
            }
            if let Some(file) = file
                && !seen.files.contains(&file)
            {
                seen.files.push(file);
            }
        } else {
            packages.push(Selection {
                project,
                package,
                apiurl,
                working,
                files: file.into_iter().collect(),
            });
        }
    }
    Ok(packages)
}

fn reject_scm(path: &Path, command: &str) -> Result<()> {
    if is_scm_managed(path).map_err(wc_error)? {
        return Err(errors::failure(format!(
            "Command 'osc {command}' is not supported with git. Use 'git diff' instead."
        )));
    }
    Ok(())
}

fn wc_error(error: WcError) -> anyhow::Error {
    match error {
        WcError::Api(error) => error.into(),
        _ => errors::failure(error.to_string()),
    }
}
