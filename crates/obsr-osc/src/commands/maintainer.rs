use std::env;
use std::fmt;
use std::str;

use anyhow::{Context as _, Result};
use obsr_model::types::{GroupTitle, LocalRole, Login, PackageName, ProjectName};
use obsr_osc_core::api::{ApiError, RequestBody};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::source::{MetaRead, MetaTarget, MetaWrite};
use obsr_osc_core::roles::{Assignment, MetadataKind, MetadataRoles, Principal, RoleEdit};
use reqwest::StatusCode;

use crate::args::{
    ArgOptions, ProjectPackageOptions, ValueError, ensure_no_remaining_args,
    pop_project_package_from_args, project,
};
use crate::context::Context;
use crate::errors::{failure, wrong_args};
use crate::output::visible;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Give a role to a user, or to a group specified as group:TITLE.
    #[arg(
        short,
        long,
        value_name = "USER|group:TITLE",
        conflicts_with = "delete"
    )]
    add: Option<String>,
    /// Remove a local role from a user, or from a group specified as group:TITLE.
    #[arg(short, long, value_name = "USER|group:TITLE")]
    delete: Option<String>,
    /// Select a role. Repeat to select both.
    #[arg(short, long, value_enum, conflicts_with_all = ["bugowner", "bugowner_only"])]
    role: Vec<Role>,
    /// Select only the bugowner role.
    #[arg(short = 'b', long, conflicts_with = "bugowner")]
    bugowner_only: bool,
    /// Show bugowners, falling back to maintainers if none are defined.
    #[arg(short = 'B', long, conflicts_with_all = ["add", "delete"])]
    bugowner: bool,
    /// Project and optional package (defaults to the current working copy).
    #[arg(value_name = "PROJECT[/PACKAGE] [PACKAGE]")]
    positional: Vec<String>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Role {
    Bugowner,
    Maintainer,
}

impl From<Role> for LocalRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Bugowner => Self::Bugowner,
            Role::Maintainer => Self::Maintainer,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target<'a> {
    Project(&'a str),
    Package(&'a str, &'a str),
}

impl fmt::Display for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Project(project) => f.write_str(project),
            Self::Package(project, package) => write!(f, "{project}/{package}"),
        }
    }
}

impl<'a> Target<'a> {
    fn meta(self) -> MetaTarget<'a> {
        match self {
            Self::Project(project) => MetaTarget::Project(project),
            Self::Package(project, package) => MetaTarget::Package(project, package),
        }
    }

    fn metadata_kind(self) -> MetadataKind {
        match self {
            Self::Project(_) => MetadataKind::Project,
            Self::Package(..) => MetadataKind::Package,
        }
    }

    fn origin<'meta>(self, metadata: &'meta MetadataRoles<'_>) -> Target<'meta>
    where
        'a: 'meta,
    {
        match self {
            Self::Project(project) => Target::Project(metadata.name().unwrap_or(project)),
            Self::Package(project, package) => Target::Package(
                metadata.project().unwrap_or(project),
                metadata.name().unwrap_or(package),
            ),
        }
    }
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    let edit = if let Some(name) = &args.add {
        Some((RoleEdit::Add, parse_principal(name)?))
    } else if let Some(name) = &args.delete {
        Some((RoleEdit::Delete, parse_principal(name)?))
    } else {
        None
    };
    let configured_roles: Vec<_> = args.role.into_iter().map(LocalRole::from).collect();
    let roles: &[LocalRole] = if !configured_roles.is_empty() {
        &configured_roles
    } else if args.bugowner_only || args.bugowner {
        &[LocalRole::Bugowner]
    } else if edit.is_some() {
        &[LocalRole::Maintainer]
    } else {
        &[LocalRole::Bugowner, LocalRole::Maintainer]
    };

    let cwd = env::current_dir()?;
    let mut positional = args.positional.as_slice();
    let uses_store = positional.is_empty()
        || positional
            .iter()
            .flat_map(|name| name.split('/'))
            .any(|part| part == ".");
    let host = if uses_store {
        context.for_working_copy(&cwd)?
    } else {
        context.for_remote(&cwd)?
    };
    // An explicit package placeholder must never degrade to a project edit.
    let package_given =
        positional.len() > 1 || positional.first().is_some_and(|name| name.contains('/'));
    let names = pop_project_package_from_args(
        &mut positional,
        ProjectPackageOptions {
            package: ArgOptions {
                optional: !package_given,
                default: Some("."),
            },
            require_working_copy_for_package: package_given,
            ..ProjectPackageOptions::WORKING_COPY
        },
        &cwd,
    )
    .map_err(|error| match error.downcast_ref::<ValueError>() {
        Some(error) => wrong_args(error.to_string()),
        None => error,
    })?;
    ensure_no_remaining_args(positional)?;
    let project_name = names
        .project
        .as_deref()
        .ok_or_else(|| wrong_args("Please specify a project"))?;
    let project_name = project(project_name, &context.general().project_separator)
        .parse::<ProjectName>()
        .map_err(|error| wrong_args(error.to_string()))?;
    let package_name = names
        .package
        .as_deref()
        .map(str::parse::<PackageName>)
        .transpose()
        .map_err(|error| wrong_args(error.to_string()))?;
    let target = package_name.as_ref().map_or_else(
        || Target::Project(project_name.as_str()),
        |package| Target::Package(project_name.as_str(), package.as_str()),
    );

    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    if let Some((edit, principal)) = edit {
        let changed = update(&remote, target, edit, &principal, roles).await?;
        if !context.general().quiet {
            if changed {
                println!("Updated local roles for {principal} in {target}.");
            } else {
                println!("No local role changes needed in {target}.");
            }
        }
    } else {
        let sites = lookup(&remote, target, &project_name).await?;
        let roles = if args.bugowner
            && !sites.iter().any(|site| {
                site.assignments
                    .iter()
                    .any(|entry| entry.role == LocalRole::Bugowner)
            }) {
            &[LocalRole::Maintainer]
        } else {
            roles
        };
        print_roles(target, &sites, roles);
    }
    Ok(())
}

fn parse_principal(input: &str) -> Result<Principal> {
    if let Some(group) = input.strip_prefix("group:") {
        group
            .parse::<GroupTitle>()
            .map(|value| Principal::Group(value.into()))
            .map_err(|error| wrong_args(error.to_string()))
    } else {
        input
            .parse::<Login>()
            .map(|value| Principal::Person(value.into()))
            .map_err(|error| wrong_args(error.to_string()))
    }
}

struct RoleSite {
    inherited_from: Option<String>,
    assignments: Vec<Assignment>,
}

async fn lookup(
    remote: &Remote<'_>,
    target: Target<'_>,
    project: &ProjectName,
) -> Result<Vec<RoleSite>> {
    let mut sites = Vec::new();
    let direct = read_meta(remote, target).await?;
    sites.push(role_site(target, target, &direct)?);

    if matches!(target, Target::Package(..)) {
        let project_target = Target::Project(project.as_str());
        let inherited = read_meta(remote, project_target).await?;
        sites.push(role_site(target, project_target, &inherited)?);
    }
    for parent in project.parents() {
        let parent = Target::Project(parent);
        match read_meta(remote, parent).await {
            Ok(inherited) => sites.push(role_site(target, parent, &inherited)?),
            Err(ApiError::Http {
                code: StatusCode::NOT_FOUND,
                ..
            }) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(sites)
}

fn role_site(target: Target<'_>, scope: Target<'_>, xml: &[u8]) -> Result<RoleSite> {
    let metadata = parse_meta(scope, xml)?;
    let origin = scope.origin(&metadata);
    Ok(RoleSite {
        inherited_from: (origin != target).then(|| origin.to_string()),
        assignments: metadata.into_assignments(),
    })
}

fn print_roles(target: Target<'_>, sites: &[RoleSite], roles: &[LocalRole]) {
    for (i, role) in roles.iter().enumerate() {
        if roles[..i].contains(role) {
            continue;
        }
        println!("{role} of {target} : ");
        let mut first = true;
        for site in sites {
            for assignment in site.assignments.iter().filter(|entry| entry.role == *role) {
                print!("{}", if first { " " } else { ", " });
                first = false;
                print!("{}", visible(&assignment.principal.to_string()));
                if let Some(source) = &site.inherited_from {
                    print!(" (inherited from {})", visible(source));
                }
            }
        }
        if first {
            print!(" -");
        }
        println!("\n");
    }
}

async fn read_meta(remote: &Remote<'_>, target: Target<'_>) -> Result<Vec<u8>, ApiError> {
    Ok(remote
        .meta_get(target.meta(), MetaRead::default())
        .await?
        .bytes()
        .await?
        .into())
}

fn parse_meta<'xml>(target: Target<'_>, xml: &'xml [u8]) -> Result<MetadataRoles<'xml>> {
    let context = || format!("reading metadata for {target}");
    let xml = str::from_utf8(xml).with_context(context)?;
    MetadataRoles::parse(xml, target.metadata_kind()).with_context(context)
}

async fn update(
    remote: &Remote<'_>,
    target: Target<'_>,
    edit: RoleEdit,
    principal: &Principal,
    roles: &[LocalRole],
) -> Result<bool> {
    let original = read_meta(remote, target).await?;
    let edited = {
        let metadata = parse_meta(target, &original)?;
        let origin = target.origin(&metadata);
        if origin != target {
            return Err(failure(format!(
                "Cannot edit roles in {target}: metadata is inherited from {}.",
                visible(&origin.to_string())
            )));
        }
        metadata.apply(edit, principal, roles)
    };
    let Some(edited) = edited else {
        return Ok(false);
    };

    if read_meta(remote, target).await? != original {
        return Err(failure(format!(
            "Metadata for {target} changed before the update; no roles were written."
        )));
    }
    drop(original);
    // XML PUT has no compare-and-swap precondition. The second read detects changes
    // before PUT, but cannot close the race between the read and the write.
    remote
        .meta_put(
            target.meta(),
            MetaWrite::default(),
            RequestBody::bytes(edited),
        )
        .await?;

    let verification = || format!("Could not verify the role update in {target} after writing");
    let written = read_meta(remote, target).await.with_context(verification)?;
    let metadata = parse_meta(target, &written).with_context(verification)?;
    if target.origin(&metadata) != target || !metadata.satisfies(edit, principal, roles) {
        return Err(failure(format!(
            "{}; no retry was attempted.",
            verification()
        )));
    }
    Ok(true)
}
