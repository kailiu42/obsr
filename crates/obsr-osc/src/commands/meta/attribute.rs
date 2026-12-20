use std::env;
use std::io::{self, Write as _};

use anyhow::{Context as _, Result};
use obsr_osc_core::api::ApiError;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::attribute::{Name, ReadOptions, Scope};
use obsr_osc_core::store::Store;

use crate::args::project;
use crate::context::Context;
use crate::errors::wrong_args;

#[derive(clap::Args)]
pub(super) struct AttributeArgs {
    /// Select one attribute.
    #[arg(short = 'a', long = "attribute", value_name = "NAMESPACE:NAME")]
    name: Option<String>,
    /// Include defined attribute defaults.
    #[arg(long = "attribute-defaults")]
    defaults: bool,
    /// Include project values if missing at package scope.
    #[arg(long = "attribute-project")]
    project_values: bool,
    /// Create an attribute without values.
    #[arg(short, long)]
    create: bool,
    /// Replace attribute values with a comma-separated list.
    #[arg(short, long, value_name = "VALUES", conflicts_with = "add")]
    set: Option<String>,
    /// Append comma-separated values, skipping duplicates.
    #[arg(long, value_name = "VALUES")]
    add: Option<String>,
}

impl AttributeArgs {
    pub(super) fn is_used(&self) -> bool {
        self.name.is_some()
            || self.defaults
            || self.project_values
            || self.create
            || self.set.is_some()
            || self.add.is_some()
    }
}

enum Action<'a> {
    Show(Option<Name<'a>>),
    Delete(Name<'a>),
    Replace(Name<'a>, Option<&'a str>),
    Add(Name<'a>, &'a str),
}

impl<'a> Action<'a> {
    fn from_args(args: &'a super::Args) -> Result<Self> {
        let options = &args.attribute;
        let replacing = options.create || options.set.is_some();
        if args.delete && (replacing || options.add.is_some()) {
            return Err(wrong_args(
                "--delete cannot be combined with --create, --set, or --add",
            ));
        }
        let name = options
            .name
            .as_deref()
            .map(|value| {
                Name::parse(value)
                    .ok_or_else(|| wrong_args("Given attribute is not in \"NAMESPACE:NAME\" style"))
            })
            .transpose()?;
        if args.delete || replacing || options.add.is_some() {
            let name = name.ok_or_else(|| wrong_args("Please specify --attribute"))?;
            if args.delete {
                Ok(Self::Delete(name))
            } else if let Some(values) = options.add.as_deref() {
                Ok(Self::Add(name, values))
            } else {
                Ok(Self::Replace(name, options.set.as_deref()))
            }
        } else {
            Ok(Self::Show(name))
        }
    }
}

pub(super) async fn run(context: &Context, names: &[&str], args: &super::Args) -> Result<()> {
    let Some((&project_name, package_and_binary)) = names.split_first() else {
        return Err(wrong_args("Too few arguments."));
    };
    let (package, binary) = match package_and_binary {
        [] => (None, None),
        [package] => (Some(*package), None),
        [package, binary] => (Some(*package), Some(*binary)),
        _ => return Err(wrong_args("Too many arguments.")),
    };
    args.check_revision_and_message()?;
    if args.edit || args.file.is_some() {
        return Err(wrong_args(
            "meta attribute does not support --edit or --file",
        ));
    }
    if args.attribute.project_values && package.is_none() {
        return Err(wrong_args(
            "--attribute-project works only when also a package is given",
        ));
    }
    let action = Action::from_args(args)?;
    let cwd = env::current_dir()?;
    let stored_project;
    let project_name = if project_name == "." {
        stored_project = Store::open_unchecked(&cwd)?
            .project()?
            .ok_or_else(|| wrong_args("No working directory"))?;
        stored_project.as_str()
    } else {
        project_name
    };
    let project_name = project(project_name, &context.general().project_separator);
    let scope = match (package, binary) {
        (Some(package), Some(binary)) => Scope::Binary(&project_name, package, binary),
        (Some(package), None) => Scope::Package(&project_name, package),
        (None, _) => Scope::Project(&project_name),
    };
    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let response = match action {
        Action::Show(name) => remote
            .attribute_get(
                scope,
                name,
                ReadOptions {
                    with_default: args.attribute.defaults,
                    with_project: args.attribute.project_values,
                },
            )
            .await
            .with_context(|| {
                let package = package.unwrap_or("None");
                format!("Error getting meta for project '{project_name}' package '{package}'")
            })?,
        Action::Delete(name) => remote.attribute_delete(scope, name).await?,
        Action::Replace(name, values) => {
            let values = values.into_iter().flat_map(|csv| csv.split(','));
            remote.attribute_replace(scope, name, values).await?
        }
        Action::Add(name, values) => remote.attribute_add(scope, name, values.split(',')).await?,
    };
    let body = response.bytes().await.map_err(ApiError::from)?;
    io::stdout().lock().write_all(&body)?;
    Ok(())
}
