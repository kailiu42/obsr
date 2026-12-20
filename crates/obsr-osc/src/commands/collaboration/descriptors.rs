use std::borrow::Cow;
use std::env;
use std::path::Path;

use anyhow::Result;
use obsr_model::types::{MultibuildName, PackageName, ProjectName, RevSpec};
use obsr_model::xml::link::CheckInCount;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::collaboration::descriptors::{
    AggregateOptions, DescriptorWrite, LinkOptions, LinkRevision, PackageRef, RepositoryMapping,
};
use obsr_osc_core::remote::source::base_package;

use crate::args::{self, ArgOptions, ProjectPackageOptions};
use crate::context::Context;
use crate::errors::{wrong_args, wrong_options};

#[derive(Debug, clap::Args)]
pub(crate) struct LinkArgs {
    #[arg(
        value_name = "PROJECT PACKAGE TARGET_PROJECT [TARGET_PACKAGE]",
        num_args = 1..=4
    )]
    packages: Vec<String>,
    /// Check-in counter policy.
    #[arg(short = 'C', long, value_enum, default_value = "copy")]
    cicount: Count,
    /// Pin the link to the current expanded source revision.
    #[arg(short, long)]
    current: bool,
    /// Pin the link to this source revision.
    #[arg(short, long, value_name = "REV")]
    revision: Option<String>,
    /// Overwrite an existing _link file.
    #[arg(short, long)]
    force: bool,
    /// Disable builds for the linked package.
    #[arg(long)]
    disable_build: bool,
    /// Disable publication for the linked package.
    #[arg(short = 'd', long)]
    disable_publish: bool,
    /// Allow a link to a source package that does not exist yet.
    #[arg(short = 'N', long)]
    new_package: bool,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Count {
    Add,
    Copy,
    Local,
}

impl From<Count> for CheckInCount {
    fn from(value: Count) -> Self {
        match value {
            Count::Add => Self::Add,
            Count::Copy => Self::Copy,
            Count::Local => Self::Local,
        }
    }
}

#[derive(Debug, clap::Args)]
pub(crate) struct AggregateArgs {
    #[arg(
        value_name = "PROJECT PACKAGE[:FLAVOR] TARGET_PROJECT [TARGET_PACKAGE]",
        num_args = 2..=4
    )]
    packages: Vec<String>,
    /// Ignore source RPMs when copying build results.
    #[arg(long)]
    nosources: bool,
    /// Repository mappings, as SRC=TARGET[,SRC=TARGET].
    #[arg(short, long, value_name = "SRC=TARGET[,SRC=TARGET]")]
    map_repo: Option<String>,
    /// Disable publication for the aggregating package.
    #[arg(short = 'd', long)]
    disable_publish: bool,
}

pub(crate) async fn link(context: &Context, args: LinkArgs) -> Result<()> {
    let cwd = env::current_dir()?;
    let packages = Operands::parse(
        &args.packages,
        ProjectPackageOptions::WORKING_COPY,
        &context.general().project_separator,
        &cwd,
    )?;
    let source = base_package(&packages.source_name).parse()?;
    let target = base_package(packages.target_name()).parse()?;
    let revision = args::revision(args.revision.as_deref().unwrap_or_default())?
        .0
        .map(str::parse::<RevSpec>)
        .transpose()?;
    let mut options = LinkOptions::default();
    options.revision = if args.current && !args.new_package {
        LinkRevision::Current {
            link_control: context.general().linkcontrol,
        }
    } else {
        revision
            .as_ref()
            .map_or(LinkRevision::Floating, LinkRevision::Explicit)
    };
    options.cicount = args.cicount.into();
    options.overwrite = args.force;
    options.allow_missing = args.new_package;
    options.disable_build = args.disable_build;
    options.disable_publish = args.disable_publish;

    let host = if packages.from_checkout {
        context.for_working_copy(&cwd)?
    } else {
        context.for_remote(&cwd)?
    };
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let result = remote
        .link_package(
            PackageRef::new(&packages.source_project, &source),
            PackageRef::new(&packages.target_project, &target),
            options,
        )
        .await?;
    if result == DescriptorWrite::Replaced {
        eprintln!("forced overwrite of existing _link file");
    }
    println!("Creating _link... Done.");
    Ok(())
}

pub(crate) async fn aggregate(context: &Context, args: AggregateArgs) -> Result<()> {
    let cwd = env::current_dir()?;
    let packages = Operands::parse(
        &args.packages,
        ProjectPackageOptions::default(),
        &context.general().project_separator,
        &cwd,
    )?;
    let producer = aggregate_producer(&packages.source_name)?;
    let target: PackageName = base_package(packages.target_name()).parse()?;
    let repositories = repository_mappings(args.map_repo.as_deref())?;
    let mut options = AggregateOptions::default();
    options.repositories = &repositories;
    options.nosources = args.nosources;
    options.disable_publish = args.disable_publish;

    let host = if packages.from_checkout {
        context.for_working_copy(&cwd)?
    } else {
        context.for_remote(&cwd)?
    };
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    remote
        .aggregate_package(
            &packages.source_project,
            &producer,
            PackageRef::new(&packages.target_project, &target),
            options,
        )
        .await?;
    println!("Creating _aggregate... Done.");
    Ok(())
}

fn aggregate_producer(name: &str) -> Result<MultibuildName> {
    // OBSR denotes the empty flavor with the plain package producer. Preserve
    // nonempty flavors verbatim, including case, on the descriptor.
    let name = match name.split_once(':') {
        Some((base, "")) => base,
        _ => name,
    };
    Ok(name.parse()?)
}

fn repository_mappings(input: Option<&str>) -> Result<Vec<RepositoryMapping>> {
    let mut mappings: Vec<RepositoryMapping> = Vec::new();
    if let Some(input) = input {
        let malformed = || wrong_options(format!("map {input:?} must be SRC=TARGET[,SRC=TARGET]"));
        for entry in input.split(',') {
            let (source, target) = entry.split_once('=').ok_or_else(malformed)?;
            let source = source.parse().map_err(|_| malformed())?;
            let target = target.parse().map_err(|_| malformed())?;
            if let Some(existing) = mappings.iter_mut().find(|mapping| mapping.source == source) {
                existing.target = target;
            } else {
                mappings.push(RepositoryMapping { source, target });
            }
        }
    }
    Ok(mappings)
}

struct Operands<'a> {
    source_project: ProjectName,
    source_name: Cow<'a, str>,
    target_project: ProjectName,
    target_name: Option<Cow<'a, str>>,
    from_checkout: bool,
}

impl<'a> Operands<'a> {
    fn parse(
        mut input: &'a [String],
        source_options: ProjectPackageOptions<'a>,
        separator: &str,
        cwd: &Path,
    ) -> Result<Self> {
        let (source, target) = args::pop_project_package_targetproject_targetpackage_from_args(
            &mut input,
            source_options,
            ProjectPackageOptions {
                package: ArgOptions::OPTIONAL,
                require_working_copy_for_package: true,
                ..ProjectPackageOptions::default()
            },
            cwd,
        )?;
        args::ensure_no_remaining_args(input)?;
        let source_project = source
            .project
            .ok_or_else(|| wrong_args("Please specify a project"))?;
        let source_name = source
            .package
            .ok_or_else(|| wrong_args("Please specify a package"))?;
        let target_project = target
            .project
            .ok_or_else(|| wrong_args("Please specify a target project"))?;
        let from_checkout = matches!(source_project, Cow::Owned(_))
            || matches!(source_name, Cow::Owned(_))
            || matches!(target_project, Cow::Owned(_))
            || matches!(target.package, Some(Cow::Owned(_)));
        Ok(Self {
            source_project: args::project(&source_project, separator).parse()?,
            source_name,
            target_project: args::project(&target_project, separator).parse()?,
            target_name: target.package,
            from_checkout,
        })
    }

    fn target_name(&self) -> &str {
        self.target_name.as_deref().unwrap_or(&self.source_name)
    }
}
