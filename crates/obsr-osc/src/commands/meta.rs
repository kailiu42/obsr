use std::env;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use obsr_osc_core::api::{ApiClient, ApiError, RequestBody};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::source::{MetaRead, MetaTarget, MetaWrite};
use obsr_osc_core::store::Store;
use reqwest::StatusCode;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader, stdin};

use crate::args::{project, slash_split};
use crate::context::Context;
use crate::errors::{failure, wrong_args};
use crate::output::visible;

mod attribute;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Edit metadata using the configured editor.
    #[arg(short, long)]
    edit: bool,
    /// Read metadata from a file, or from stdin if FILE is '-'.
    #[arg(short = 'F', long, value_name = "FILE")]
    file: Option<PathBuf>,
    /// Force saving project metadata.
    #[arg(short, long)]
    force: bool,
    /// Also remove repositories linking to removed repositories.
    #[arg(short = 'R', long)]
    remove_linking_repositories: bool,
    /// Set the log message for a project metadata or configuration change.
    #[arg(short, long)]
    message: Option<String>,
    /// Select a project metadata or configuration revision.
    #[arg(short, long)]
    revision: Option<String>,
    /// Show the author and time of each line.
    #[arg(long)]
    blame: bool,
    /// Delete a pattern or attribute.
    #[arg(long)]
    delete: bool,
    #[command(flatten)]
    attribute: attribute::AttributeArgs,
    #[arg(value_name = "TYPE [PROJECT [PACKAGE [BINARY]] | USER | GROUP]")]
    positional: Vec<String>,
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    let positional = slash_split(&args.positional);
    let Some((kind, names)) = positional.split_first() else {
        return Err(unknown_type());
    };
    if *kind == "attribute" {
        return attribute::run(context, names, &args).await;
    }
    let (min, max) = match *kind {
        "pkg" => (0, 2),
        "prj" | "prjconf" => (0, 1),
        "user" | "group" => (1, 1),
        "pattern" => return Err(wrong_args("meta pattern is not supported yet")),
        _ => return Err(unknown_type()),
    };
    if names.len() < min {
        return Err(wrong_args("Too few arguments."));
    }
    if names.len() > max {
        return Err(wrong_args("Too many arguments."));
    }
    if args.attribute.is_used() {
        return Err(wrong_args("attribute options require 'meta attribute'"));
    }

    let cwd = env::current_dir()?;
    let project_name;
    let package_name;
    let target = match *kind {
        "prj" | "prjconf" | "pkg" => {
            let infer = names.len() < max;
            let dot = !infer && names.first() == Some(&".");
            project_name = if infer || dot {
                let store = Store::open_unchecked(&cwd)?;
                let stored = store.project()?.ok_or_else(|| {
                    if dot {
                        wrong_args("No working directory")
                    } else {
                        failure(format!(
                            "Directory '{}' is not a working copy",
                            cwd.display()
                        ))
                    }
                })?;
                if dot {
                    project(&stored, &context.general().project_separator)
                        .into_owned()
                        .into()
                } else {
                    stored.into()
                }
            } else {
                project(names[0], &context.general().project_separator)
            };
            match *kind {
                "prj" => MetaTarget::Project(&project_name),
                "prjconf" => MetaTarget::Config(&project_name),
                _ => {
                    let package = if let Some(package) = names.last() {
                        *package
                    } else {
                        package_name =
                            Store::open_unchecked(&cwd)?.package()?.ok_or_else(|| {
                                failure(format!(
                                    "Directory '{}' is not an OBS SCM working copy of a package",
                                    cwd.display()
                                ))
                            })?;
                        &package_name
                    };
                    MetaTarget::Package(&project_name, package)
                }
            }
        }
        "user" => MetaTarget::User(names[0]),
        "group" => MetaTarget::Group(names[0]),
        _ => return Err(unknown_type()),
    };

    let project_meta = matches!(target, MetaTarget::Project(_));
    if !project_meta && !matches!(target, MetaTarget::Config(_)) {
        args.check_revision_and_message()?;
    }
    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    if args.file.is_some() || args.edit {
        let options = MetaWrite {
            force: project_meta && args.force,
            remove_linking_repositories: project_meta && args.remove_linking_repositories,
            message: args.message.as_deref(),
        };
        update(&remote, &client, target, options, &args).await?;
    } else if !args.delete {
        show(
            &remote,
            target,
            MetaRead {
                revision: args.revision.as_deref(),
                blame: args.blame,
            },
        )
        .await?;
    }
    if args.delete {
        return Err(wrong_args(
            "The --delete switch is only for pattern metadata or attributes.",
        ));
    }
    Ok(())
}

impl Args {
    fn check_revision_and_message(&self) -> Result<()> {
        if [self.revision.as_deref(), self.message.as_deref()]
            .into_iter()
            .flatten()
            .any(|value| !value.is_empty())
        {
            return Err(wrong_args(
                "options --revision and --message are only supported for the prj or prjconf subcommand",
            ));
        }
        Ok(())
    }
}

fn unknown_type() -> anyhow::Error {
    wrong_args(
        "Unknown meta type. Choose one of prj, pkg, attribute, prjconf, user, group, pattern.",
    )
}

async fn show(remote: &Remote<'_>, target: MetaTarget<'_>, options: MetaRead<'_>) -> Result<()> {
    let response = match remote.meta_get(target, options).await {
        Ok(response) => response,
        Err(error @ ApiError::Http { code, .. }) => match target {
            MetaTarget::User(user) => {
                println!("user '{user}' not found");
                return Ok(());
            }
            MetaTarget::Group(group) => {
                println!("group '{group}' not found");
                return Ok(());
            }
            MetaTarget::Package(project, package) => {
                return Err(error).with_context(|| {
                    format!("Error getting meta for project '{project}' package '{package}'")
                });
            }
            MetaTarget::Project(project)
                if options
                    .revision
                    .is_some_and(|revision| !revision.is_empty()) =>
            {
                let help = match (code, error.error_code()) {
                    (StatusCode::NOT_FOUND, Some("unknown_package")) => {
                        "option -r|--revision is not supported by this OBS version".into()
                    }
                    (_, Some(label)) => format!("{label} ({}) project: {project}", code.as_u16()),
                    (_, None) => code.as_u16().to_string(),
                };
                return Err(error).with_context(|| format!("BuildService API error: {help}"));
            }
            _ => return Err(error.into()),
        },
        Err(error) => return Err(error.into()),
    };
    let body = response.bytes().await.map_err(ApiError::from)?;
    io::stdout().lock().write_all(&body)?;
    Ok(())
}

async fn update(
    remote: &Remote<'_>,
    client: &ApiClient,
    target: MetaTarget<'_>,
    options: MetaWrite<'_>,
    args: &Args,
) -> Result<()> {
    let mut data = if let Some(file) = &args.file {
        read_upload(file).await?
    } else {
        Vec::new()
    };
    if data.is_empty() {
        data = match remote.meta_get(target, MetaRead::default()).await {
            Ok(response) => response.bytes().await.map_err(ApiError::from)?.into(),
            Err(ApiError::Http {
                code: StatusCode::NOT_FOUND,
                ..
            }) if !matches!(target, MetaTarget::Config(_)) => {
                template(client, target).await?.into_bytes()
            }
            Err(error) => return Err(error.into()),
        };
    }

    if let MetaTarget::Package(project, package) = target {
        #[derive(Deserialize)]
        struct PackageOrigin {
            #[serde(rename = "@project")]
            project: Option<String>,
        }
        let origin: PackageOrigin = obsr_model::xml::from_str(std::str::from_utf8(&data)?)?;
        if let Some(source_project) = origin.project.filter(|source| source != project) {
            println!("The package is linked from a different project.");
            println!("If you want to edit the meta of the package create first a branch.");
            println!("  osc branch {source_project} {package} {project}");
            println!("  osc meta pkg {project} {package} -e");
            return Ok(());
        }
    }

    if args.edit {
        edit(remote, target, options, data).await
    } else {
        upload(remote, target, options, RequestBody::bytes(data)).await?;
        Ok(())
    }
}

async fn read_upload(file: &Path) -> Result<Vec<u8>> {
    let contents = if file == Path::new("-") {
        let mut contents = String::new();
        stdin().read_to_string(&mut contents).await?;
        contents
    } else {
        tokio::fs::read_to_string(file)
            .await
            .map_err(|_| failure(format!("could not open file '{}'.", file.display())))?
    };
    // The original command opens uploads as text with universal newlines.
    if contents.contains('\r') {
        Ok(contents
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .into_bytes())
    } else {
        Ok(contents.into_bytes())
    }
}

async fn upload(
    remote: &Remote<'_>,
    target: MetaTarget<'_>,
    options: MetaWrite<'_>,
    body: RequestBody,
) -> Result<(), ApiError> {
    println!("Sending meta data...");
    remote.meta_put(target, options, body).await?;
    println!("Done.");
    Ok(())
}

async fn edit(
    remote: &Remote<'_>,
    target: MetaTarget<'_>,
    options: MetaWrite<'_>,
    original: Vec<u8>,
) -> Result<()> {
    let suffix = if matches!(target, MetaTarget::Config(_)) {
        ".txt"
    } else {
        ".xml"
    };
    let mut file = tempfile::Builder::new()
        .prefix("osc_metafile.")
        .suffix(suffix)
        .tempfile()?;
    file.write_all(&original)?;
    let file = file.into_temp_path();
    let result = edit_loop(remote, target, options, &original, &file).await;
    if !matches!(result, Ok(true)) {
        println!("discarding {}", file.display());
    }
    result.map(|_| ())
}

async fn edit_loop(
    remote: &Remote<'_>,
    target: MetaTarget<'_>,
    options: MetaWrite<'_>,
    original: &[u8],
    file: &Path,
) -> Result<bool> {
    let mut force_retry = false;
    let mut input = BufReader::new(stdin());
    let mut answer = String::new();
    loop {
        if !force_retry {
            crate::editor::edit(file).await?;
            if tokio::fs::read(file).await? == original {
                println!("File unchanged. Not saving.");
                return Ok(true);
            }
        }
        let options = MetaWrite {
            force: force_retry || options.force,
            ..options
        };
        match upload(remote, target, options, RequestBody::File(file.into())).await {
            Ok(()) => return Ok(true),
            Err(error @ ApiError::Http { .. }) => {
                for line in api_error_lines(&error) {
                    eprintln!("{line}");
                }
            }
            Err(error) => return Err(error.into()),
        }
        print!("Try again? ([y/N/f]): ");
        io::stdout().flush()?;
        answer.clear();
        if input.read_line(&mut answer).await? == 0 {
            return Err(failure("aborted."));
        }
        match answer.trim_end_matches(['\r', '\n']) {
            "y" | "Y" => force_retry = false,
            "f" | "F" => force_retry = true,
            _ => return Ok(false),
        }
    }
}

fn api_error_lines(error: &ApiError) -> Vec<String> {
    let ApiError::Http { code, .. } = error else {
        return Vec::new();
    };
    let first = if let Some(label) = error.error_code() {
        format!(
            "BuildService API error: {} ({})",
            visible(label),
            code.as_u16()
        )
    } else {
        format!("BuildService API error: {}", code.as_u16())
    };
    let mut lines = vec![first];
    lines.extend(error.summary().map(visible));
    lines
}

async fn template(client: &ApiClient, target: MetaTarget<'_>) -> Result<String> {
    // These are the templates shown by the pinned Python osc when creating a resource.
    let name = match target {
        MetaTarget::Project(name) | MetaTarget::Package(_, name) => name,
        MetaTarget::User(login) => return Ok(USER_TEMPLATE.replace("%(user)s", login)),
        MetaTarget::Group(group) => return Ok(GROUP_TEMPLATE.replace("%(group)s", group)),
        MetaTarget::Config(_) => unreachable!("a missing project config has no creation template"),
    };
    let user = match client.authenticator() {
        Some(auth) => auth.current_login().await?,
        None => None,
    };
    if matches!(target, MetaTarget::Package(..)) {
        Ok(obsr_osc_core::wc::commit::package_meta_template(
            name,
            user.as_deref(),
        ))
    } else {
        Ok(PROJECT_TEMPLATE
            .replace("%(name)s", name)
            .replace("%(user)s", user.as_deref().unwrap_or("None")))
    }
}

const PROJECT_TEMPLATE: &str = r#"<project name="%(name)s">

  <!-- Short title of the project. -->
  <title></title>

  <!-- Longer description of the purpose of the project. -->
  <description></description>

  <!-- Uncomment and specify a URL and branch if your project is managed in Git.
  <scmsync>url#branch</scmsync>
  -->

  <person role="maintainer" userid="%(user)s" />
  <person role="bugowner" userid="%(user)s" />

  <publish>
    <!-- Change to 'enable' to publish your packages on the mirrors. -->
    <disable />
  </publish>

  <build>
    <enable />
  </build>

  <debuginfo>
    <enable />
  </debuginfo>

<!--
  Uncomment to enable one or more build targets.
  Add corresponding i586 entries if your packages use baselibs.conf and produce -32bit packages, or if you want i586 builds.

  <repository name="openSUSE_Factory">
    <path project="openSUSE:Factory" repository="snapshot" />
    <arch>x86_64</arch>
  </repository>
  <repository name="16.0">
    <path project="openSUSE:Leap:16.0" repository="standard"/>
    <arch>x86_64</arch>
  </repository>
  <repository name="Fedora_Rawhide">
    <path project="Fedora:Rawhide" repository="standard" />
    <arch>x86_64</arch>
  </repository>
-->

</project>
"#;

const USER_TEMPLATE: &str = r#"<person>
  <login>%(user)s</login>
  <email>PUT_EMAIL_ADDRESS_HERE</email>
  <realname>PUT_REAL_NAME_HERE</realname>
  <watchlist>
    <project name="home:%(user)s"/>
  </watchlist>
</person>
"#;

const GROUP_TEMPLATE: &str = r#"<group>
  <title>%(group)s</title>
  <person>
    <person userid=""/>
  </person>
</group>
"#;

#[cfg(test)]
mod tests {
    use obsr_model::xml::ApiStatus;
    use obsr_model::xml::status::StatusItem;

    use super::*;

    #[test]
    fn meta_edit_error_keeps_server_text_but_removes_controls() {
        let error = ApiError::Http {
            code: StatusCode::BAD_REQUEST,
            origin: "https://example.test".into(),
            error_code: Some("bad\u{1b}_request\r".into()),
            body: None,
            status: Some(Box::new(ApiStatus {
                code: "400".into(),
                origin: None,
                items: vec![StatusItem::Summary("Invalid\u{7} metadata\r".into())],
            })),
        };
        assert_eq!(
            api_error_lines(&error),
            [
                "BuildService API error: bad_request (400)",
                "Invalid metadata"
            ]
        );
    }
}
