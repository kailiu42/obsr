use std::borrow::Cow;
use std::env;

use anyhow::Result;
use obsr_model::xml::directory::DirectorySource;
use obsr_osc_core::api::ApiError;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::source::{FileQuery, FilesQuery};
use obsr_osc_core::store::Store;
use reqwest::Response;
use tokio::io::{AsyncWriteExt, stdout};

use crate::args::{project, revision, slash_split};
use crate::context::Context;
use crate::errors::{failure, wrong_args};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Print the selected source revision.
    #[arg(short, long)]
    revision: Option<String>,
    /// Expand source links (the default).
    #[arg(short = 'e', long = "expand")]
    _expand: bool,
    /// Fetch the file directly without expanding source links.
    #[arg(short = 'u', long)]
    unexpand: bool,
    /// Read from a deleted package.
    #[arg(short = 'D', long)]
    deleted: bool,
    /// Fetch a metadata file.
    #[arg(short = 'M', long)]
    meta: bool,
    #[arg(value_name = "PROJECT PACKAGE FILE | FILE")]
    positional: Vec<String>,
}

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Cat,
    Less,
    Blame,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Cat => "cat",
            Self::Less => "less",
            Self::Blame => "blame",
        }
    }
}

pub(crate) async fn run(context: &Context, args: Args, mode: Mode, no_pager: bool) -> Result<()> {
    if let [target] = args.positional.as_slice()
        && (target.starts_with("http://") || target.starts_with("https://"))
    {
        return Err(wrong_args("URL arguments are not supported yet"));
    }
    let positional = slash_split(&args.positional);
    let cwd = env::current_dir()?;
    let package_name;
    let (project_name, package, filename) = match positional.as_slice() {
        [name, package, filename] => {
            let project_name = if *name == "." {
                let store = Store::open_unchecked(&cwd)?;
                let name = store
                    .project()?
                    .ok_or_else(|| wrong_args("No working directory"))?;
                Cow::Owned(project(&name, &context.general().project_separator).into_owned())
            } else {
                project(name, &context.general().project_separator)
            };
            (project_name, *package, *filename)
        }
        [filename] => {
            let store = Store::open_unchecked(&cwd)?;
            if cwd.join(".git").exists() || store.scmurl()?.is_some() {
                return Err(failure(format!(
                    "Command 'osc {}' is not supported with git. Use 'git show <revision>:<path>' instead.",
                    mode.name()
                )));
            }
            let (Some(project), Some(package)) = (store.project()?, store.package()?) else {
                return Err(wrong_args("Wrong number of arguments."));
            };
            package_name = package;
            (Cow::Owned(project), package_name.as_str(), *filename)
        }
        _ => return Err(wrong_args("Wrong number of arguments.")),
    };

    if let Some(value) = &args.revision {
        revision(value)?;
    }
    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let expand = !args.unexpand;
    let directory;
    let effective_revision = if expand {
        directory = remote
            .files_meta(
                &project_name,
                package,
                FilesQuery {
                    revision: args.revision.as_deref(),
                    link_revision: context.general().linkcontrol.then_some("base"),
                    meta: args.meta,
                    deleted: args.deleted,
                    expand,
                    ..FilesQuery::default()
                },
            )
            .await?;
        match &directory.srcmd5 {
            Some(DirectorySource::Digest(hash)) => Some(hash.as_str()),
            Some(DirectorySource::Pattern) => Some("pattern"),
            Some(DirectorySource::Upload) => Some("upload"),
            _ => None,
        }
    } else {
        args.revision.as_deref()
    };
    let response = remote
        .get_file(
            &project_name,
            package,
            filename,
            FileQuery {
                revision: effective_revision,
                meta: args.meta,
                deleted: args.deleted,
                expand,
                blame: matches!(mode, Mode::Blame),
            },
        )
        .await?;
    if matches!(mode, Mode::Less) {
        let content = response.bytes().await.map_err(ApiError::from)?;
        crate::pager::write(&content, no_pager)?;
    } else {
        stream_stdout(response).await?;
    }
    Ok(())
}

async fn stream_stdout(mut response: Response) -> Result<()> {
    let content_length = response.content_length();
    let mut written = 0u64;
    let mut out = stdout();
    let transport_error = loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                written += chunk.len() as u64;
                for part in chunk.chunks(8192) {
                    out.write_all(part).await?;
                }
            }
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };
    out.flush().await?;
    if let Some(expected) = content_length.filter(|length| *length != written) {
        return Err(failure(format!(
            "Content-Length is not matching file size for {}: {expected} vs {written} file size",
            response.url()
        )));
    }
    if let Some(error) = transport_error {
        return Err(ApiError::from(error).into());
    }
    Ok(())
}
