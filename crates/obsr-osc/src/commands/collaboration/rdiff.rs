use std::borrow::Cow;
use std::io::{self, Write as _};
use std::path::Path;

use anyhow::Result;
use obsr_osc_core::auth::DeviceFlowUi;
use obsr_osc_core::diff::{DiffSource, ServerDiff, ServerDiffFormat};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::source::base_package;

use crate::args::{self, ArgOptions, ProjectPackageOptions};
use crate::context::Context;
use crate::{errors, pager};

#[derive(Debug, clap::Args)]
pub(crate) struct RdiffArgs {
    /// Compare old revision N against new revision M; 0 means an empty tree.
    #[arg(short, long, value_name = "N[:M]")]
    revision: Option<String>,
    /// Show the change at revision N, or its reverse at -N.
    #[arg(short, long, value_name = "N", allow_negative_numbers = true)]
    change: Option<String>,
    /// Compare metadata without expanding source links.
    #[arg(short = 'M', long)]
    meta: bool,
    /// Use plain diff syntax and show changes within archives.
    #[arg(short, long)]
    plain: bool,
    /// Compare unexpanded sources.
    #[arg(short, long)]
    unexpand: bool,
    /// Do not fail if a project or package is missing.
    #[arg(long = "missingok")]
    missing_ok: bool,
    /// Show only added, changed and deleted issues.
    #[arg(long)]
    issues_only: bool,
    /// Output the diff as XML.
    #[arg(long)]
    xml: bool,
    /// Limit the comparison to a file or archive member; may be repeated.
    #[arg(long = "file", value_name = "PATH")]
    files: Vec<String>,
    /// Limit displayed lines per file (server default: 200; 0: unlimited).
    #[arg(long = "filelimit", visible_alias = "file-limit", value_name = "N")]
    file_limit: Option<u32>,
    /// Limit displayed lines per archive (server default: 16000; 0: unlimited).
    #[arg(long = "tarlimit", visible_alias = "tar-limit", value_name = "N")]
    tar_limit: Option<u32>,
    #[arg(value_name = "OLDPROJECT [OLDPACKAGE [NEWPROJECT [NEWPACKAGE]]]")]
    operands: Vec<String>,
}

pub(crate) async fn run(context: &Context, args: RdiffArgs, no_pager: bool) -> Result<()> {
    let cwd = Path::new(".");
    let mut operands = args.operands.as_slice();
    let (old, new) = args::pop_project_package_targetproject_targetpackage_from_args(
        &mut operands,
        ProjectPackageOptions {
            package: ArgOptions::OPTIONAL,
            ..Default::default()
        },
        ProjectPackageOptions {
            project: ArgOptions::OPTIONAL,
            package: ArgOptions::OPTIONAL,
            ..Default::default()
        },
        cwd,
    )?;
    args::ensure_no_remaining_args(operands)?;
    let project = old
        .project
        .as_deref()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| errors::wrong_args("Please specify a project"))?;
    let separator = &context.general().project_separator;
    let project = args::project(project, separator);
    let package = old
        .package
        .as_deref()
        .filter(|name| !name.is_empty())
        .map(base_package);
    let target_project = new
        .project
        .as_deref()
        .filter(|name| !name.is_empty())
        .map(|name| args::project(name, separator));
    let target_package = new
        .package
        .as_deref()
        .filter(|name| !name.is_empty())
        .map(base_package);
    let old_package = package.filter(|_| target_project.is_some() || target_package.is_some());
    let (new_project, new_package) = match package {
        Some(package) => (
            target_project.as_deref().unwrap_or(&project),
            target_package.unwrap_or(package),
        ),
        None => (project.as_ref(), "_project"),
    };

    let Some((old_revision, new_revision)) = args.revisions()? else {
        return Ok(());
    };
    let format = match (args.issues_only, args.xml, args.plain) {
        (true, true, _) => ServerDiffFormat::IssuesXml,
        (true, false, _) => ServerDiffFormat::Issues,
        (false, true, _) => ServerDiffFormat::Xml,
        (false, false, true) => ServerDiffFormat::Plain,
        (false, false, false) => ServerDiffFormat::Unified,
    };
    let host = context.for_remote(cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?
        .with_ui(terminal.as_ref().map(|ui| ui as &(dyn DeviceFlowUi + Sync)));
    let files: Vec<_> = args.files.iter().map(String::as_str).collect();
    let output = remote
        .server_diff(ServerDiff {
            old: DiffSource {
                // Omit the old object when comparing a single package so OBS selects the
                // preceding numeric revision, not that object's latest tree.
                project: old_package.map_or("", |_| project.as_ref()),
                package: old_package.unwrap_or_default(),
                revision: old_revision.as_deref(),
            },
            new: DiffSource {
                project: new_project,
                package: new_package,
                revision: new_revision.as_deref(),
            },
            expand: !args.meta && !args.unexpand,
            format,
            missing_ok: args.missing_ok,
            meta: args.meta,
            file_limit: args.file_limit,
            tar_limit: args.tar_limit,
            files: &files,
        })
        .await?;
    if args.issues_only && !args.xml {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&output)?;
        stdout.write_all(b"\n")?;
        return Ok(());
    }
    if args.xml {
        return pager::write(&output, true);
    }
    pager::diff(&output, no_pager)
}

type Revisions<'a> = (Option<Cow<'a, str>>, Option<Cow<'a, str>>);

impl RdiffArgs {
    fn revisions(&self) -> Result<Option<Revisions<'_>>> {
        if let Some(value) = self.change.as_deref().filter(|value| !value.is_empty()) {
            let Ok(change) = value.trim().parse::<i128>() else {
                eprintln!("Revision '{value}' not an integer");
                return Ok(None);
            };
            let revision = change.unsigned_abs();
            if revision == 0 {
                return Ok(None);
            }
            let selected = Some(Cow::Owned(revision.to_string()));
            let previous = Some(Cow::Owned((revision - 1).to_string()));
            return Ok(Some(if change > 0 {
                (previous, selected)
            } else {
                (selected, previous)
            }));
        }
        let value = self.revision.as_deref().unwrap_or_default();
        let (old, new) = args::revision(value)
            .map_err(|error| errors::failure(format!("*** Error: {error}")))?;
        let (old_token, new_token) = value.split_once(':').unwrap_or((value, ""));
        // In rdiff, an explicit latest selector is not the same as the omitted default.
        let old = old.or((old_token == "latest").then_some(old_token));
        let new = new.or((new_token == "latest").then_some(new_token));
        Ok(Some((old.map(Cow::Borrowed), new.map(Cow::Borrowed))))
    }
}
