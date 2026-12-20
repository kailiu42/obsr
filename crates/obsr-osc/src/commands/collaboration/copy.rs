use std::io::{self, Write as _};
use std::path::Path;

use anyhow::{Result, anyhow};
use obsr_model::types::{LinkRev, PackageName, ProjectName, RevSpec};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::collaboration::copy::{self, CopyOptions, CopyReceipt};
use obsr_osc_core::remote::collaboration::descriptors::PackageRef;
use obsr_osc_core::remote::source::base_package;
use obsr_osc_core::store::Store;

use crate::context::Context;
use crate::errors::wrong_args;

#[derive(Debug, clap::Args)]
pub(crate) struct CopyArgs {
    /// Destination API URL or configured alias.
    #[arg(short = 't', long, value_name = "URL")]
    to_apiurl: Option<String>,
    /// Copy the specified revision.
    #[arg(short, long, value_name = "REV")]
    revision: Option<RevSpec>,
    /// Resume a failed client-side transfer using its printed checkpoint.
    #[arg(long, value_name = "CHECKPOINT", conflicts_with = "revision")]
    resume: Option<String>,
    /// Select the link target revision when expanding the source.
    #[arg(long = "linkrev", visible_alias = "link-revision", value_name = "REV")]
    link_revision: Option<LinkRev>,
    /// Use expanded sources when the source is a link.
    #[arg(short, long)]
    expand: bool,
    /// Keep an existing target link and use expanded sources.
    #[arg(short = 'K', long)]
    keep_link: bool,
    /// Transfer files via the client even on the same API.
    #[arg(short, long)]
    client_side_copy: bool,
    /// Commit message for the copied revision.
    #[arg(short, long, value_name = "TEXT")]
    message: Option<String>,
    #[arg(
        value_name = "SOURCE_PROJECT SOURCE_PACKAGE TARGET_PROJECT [TARGET_PACKAGE]",
        num_args = 2..=4
    )]
    packages: Vec<String>,
}

pub(crate) async fn run(context: &Context, args: CopyArgs) -> Result<()> {
    let mut operands = args.packages.iter().flat_map(|arg| arg.splitn(2, '/'));
    let (Some(project), Some(package), Some(target_project)) =
        (operands.next(), operands.next(), operands.next())
    else {
        return Err(wrong_args(
            "specify a source project and package and a target project",
        ));
    };
    let target_package = operands.next();
    if operands.next().is_some() {
        return Err(wrong_args("too many source and target operands"));
    }

    let source_project = project_name(project)?;
    let source_package = package_name(package)?;
    let target_project = project_name(target_project)?;
    let explicit_target = target_package.map(package_name).transpose()?;
    let source = PackageRef::new(&source_project, &source_package);
    let target = PackageRef::new(
        &target_project,
        explicit_target.as_ref().unwrap_or(&source_package),
    );

    let source_host = context.active();
    let target_host = args
        .to_apiurl
        .as_deref()
        .map(|selector| context.configured_target(selector))
        .transpose()?
        .unwrap_or(source_host);
    let cross_instance = source_host.apiurl != target_host.apiurl;
    let source_client = context.client(Some(source_host))?;
    let source_terminal = context.terminal(source_host);
    let source_remote = Remote::new(&source_client, &source_host.apiurl)?
        .with_ui(source_terminal.as_ref().map(|ui| ui as _));
    let target_client = cross_instance
        .then(|| context.client(Some(target_host)))
        .transpose()?;
    let target_terminal = if cross_instance {
        context.terminal(target_host)
    } else {
        None
    };
    let other_instance = target_client
        .as_ref()
        .map(|client| {
            Remote::new(client, &target_host.apiurl)
                .map(|remote| remote.with_ui(target_terminal.as_ref().map(|ui| ui as _)))
        })
        .transpose()?;
    let target_user = if (cross_instance || args.client_side_copy || args.resume.is_some())
        && let Some(auth) = target_client
            .as_ref()
            .unwrap_or(&source_client)
            .authenticator()
    {
        auth.current_login().await?
    } else {
        None
    };

    let result = copy::copy_package(
        &source_remote,
        other_instance.as_ref(),
        source,
        target,
        CopyOptions {
            revision: args.revision.as_ref(),
            resume: args.resume.as_deref(),
            link_revision: args.link_revision.as_ref(),
            expand: args.expand,
            keep_link: args.keep_link,
            client_side: args.client_side_copy,
            message: args.message.as_deref(),
            target_user: target_user.as_deref(),
        },
    )
    .await?;
    match result {
        CopyReceipt::Server(bytes) => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&bytes)?;
            if !bytes.ends_with(b"\n") {
                writeln!(stdout)?;
            }
        }
        CopyReceipt::Client => println!("Done."),
    }
    Ok(())
}

fn project_name(input: &str) -> Result<ProjectName> {
    if input == "." {
        let project = Store::open_unchecked(Path::new("."))?
            .project()?
            .ok_or_else(|| anyhow!("no project in the current working copy"))?;
        return Ok(project.try_into()?);
    }
    Ok(ProjectName::try_from(input)?)
}

fn package_name(input: &str) -> Result<PackageName> {
    if input == "." {
        let package = Store::open_unchecked(Path::new("."))?
            .package()?
            .ok_or_else(|| anyhow!("no package in the current working copy"))?;
        return Ok(PackageName::try_from(base_package(&package))?);
    }
    Ok(PackageName::try_from(base_package(input))?)
}
