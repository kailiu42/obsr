use std::borrow::Cow;
use std::path::Path;

use anyhow::{Context as _, Result};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::collaboration::branch::{
    BranchOptions, BranchOutcome, BranchSourceMode, ExistingBranch,
};
use obsr_osc_core::remote::source::base_package;
use obsr_osc_core::store::{Store, StoreKind};
use obsr_osc_core::wc::checkout::{self, CheckoutOptions, Destination};
use obsr_osc_core::wc::update::LinkMode;

use crate::args;
use crate::commands::checkout::project_root;
use crate::context::Context;
use crate::errors::{failure, wrong_args};

#[derive(Debug, clap::Args)]
pub(crate) struct BranchArgs {
    /// Check out the expanded branch after creating it.
    #[arg(short = 'c', long)]
    checkout: bool,
    /// Branch from the specified source without following its development location.
    #[arg(long = "nodevelproject", alias = "ignoredevel")]
    ignore_devel: bool,
    /// Overwrite an existing branch.
    #[arg(short, long)]
    force: bool,
    /// Add repositories even when the target project already exists.
    #[arg(long)]
    add_repositories: bool,
    /// Set the block strategy for added repositories.
    #[arg(long = "add-repositories-block", value_name = "STRATEGY")]
    repositories_block: Option<String>,
    /// Set the rebuild strategy for added repositories.
    #[arg(long = "add-repositories-rebuild", value_name = "STRATEGY")]
    repositories_rebuild: Option<String>,
    /// Create a hidden branch project.
    #[arg(long = "noaccess")]
    no_access: bool,
    /// Record a message for the branch operation.
    #[arg(short, long, value_name = "TEXT")]
    message: Option<String>,
    /// Allow branching a package that does not yet exist.
    #[arg(
        short = 'N',
        long,
        alias = "missingok",
        conflicts_with = "new_instance"
    )]
    new_package: bool,
    /// Request a new source instance instead of following a project link.
    #[arg(long = "newinstance", alias = "new-instance")]
    new_instance: bool,
    /// Branch a specific source revision.
    #[arg(short, long, value_name = "REV")]
    revision: Option<String>,
    /// Select the revision of the source link target.
    #[arg(long, value_name = "REV")]
    linkrev: Option<String>,
    #[arg(value_name = "PROJECT/PACKAGE [TARGET_PROJECT[/TARGET_PACKAGE]]")]
    names: Vec<String>,
}

impl BranchArgs {
    pub(crate) fn with_checkout(mut self) -> Self {
        self.checkout = true;
        self
    }
}

pub(crate) async fn run(context: &Context, args: BranchArgs) -> Result<()> {
    let cwd = Path::new(".");
    let general = context.general();
    let separator = &general.project_separator;
    let names = args::slash_split(&args.names);
    let (project, package, target_project, target_package) = match names.as_slice() {
        [] => {
            let store = Store::open_unchecked(cwd)?;
            if store.kind()? != Some(StoreKind::Package) {
                return Err(wrong_args("Specify a source project and package."));
            }
            if cwd.join(".git").exists() || store.scmurl()?.is_some() {
                return Err(failure(
                    "Command 'osc branch' is not supported with git. Use 'osc fork' or 'git-obs repo fork' instead.",
                ));
            }
            (
                Cow::Owned(store.project()?.context("working copy has no project")?),
                Cow::Owned(store.package()?.context("working copy has no package")?),
                None,
                None,
            )
        }
        [project, package, target @ ..] if target.len() <= 2 && !package.is_empty() => (
            project_name(project, separator, cwd)?,
            Cow::Borrowed(*package),
            target
                .first()
                .map(|name| project_name(name, separator, cwd))
                .transpose()?,
            target.get(1).copied(),
        ),
        _ => {
            return Err(wrong_args(
                "Specify a source project and package, and optionally a target.",
            ));
        }
    };
    let host = context.for_remote(cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let mut options = BranchOptions::default();
    options.revision = args.revision.as_deref();
    options.link_revision = args.linkrev.as_deref();
    options.target_project = target_project.as_deref();
    options.target_package = target_package;
    options.ignore_devel = args.ignore_devel;
    options.add_repositories = args.add_repositories;
    options.repositories_block = args.repositories_block.as_deref();
    options.repositories_rebuild = args.repositories_rebuild.as_deref();
    options.no_access = args.no_access;
    options.force = args.force;
    options.source_mode = if args.new_instance {
        BranchSourceMode::NewInstance
    } else if args.new_package {
        BranchSourceMode::AllowMissing
    } else {
        BranchSourceMode::Normal
    };
    options.existing = if args.checkout {
        ExistingBranch::Reuse
    } else {
        ExistingBranch::Reject
    };
    options.comment = args.message.as_deref();

    let target = match remote.branch_package(&project, &package, &options).await? {
        BranchOutcome::Created { source, target } => {
            let base = base_package(&package);
            if source.project.as_str() != project.as_ref() || source.package.as_str() != base {
                println!(
                    "Note: The branch was created from {}/{}.",
                    source.project, source.package
                );
            }
            target
        }
        BranchOutcome::Existing(target) => {
            eprintln!("Using existing branch project: {}", target.project);
            target
        }
    };
    let (project, package) = (target.project.as_str(), target.package.as_str());
    if args.checkout {
        let persisted =
            || format!("branch {project}/{package} exists on the server, but checkout failed");
        let root = project_root(project, general).with_context(persisted)?;
        checkout::checkout_package(
            &remote,
            &host.apiurl,
            project,
            package,
            Destination::Project(&root),
            &CheckoutOptions {
                link: LinkMode::Expand,
                ..CheckoutOptions::default()
            },
            general,
            |line| print!("{line}"),
        )
        .await
        .with_context(persisted)?;
        if !context.is_persistent(&host.apiurl) {
            let url = &host.apiurl;
            eprintln!(
                "Warning: {url} is not configured in oscrc; later commands in this working copy need -A {url}"
            );
        }
    } else {
        print!("A working copy of the branched package can be checked out with:\n\nosc ");
        if host.apiurl != context.active().apiurl || !context.is_persistent(&host.apiurl) {
            print!("-A {} ", host.apiurl);
        }
        println!("co {project}/{package}");
    }
    Ok(())
}

fn project_name<'a>(name: &'a str, separator: &str, cwd: &Path) -> Result<Cow<'a, str>> {
    if name == "." {
        return Store::open_unchecked(cwd)?
            .project()?
            .map(Cow::Owned)
            .ok_or_else(|| wrong_args("No working directory"));
    }
    Ok(args::project(name, separator))
}
