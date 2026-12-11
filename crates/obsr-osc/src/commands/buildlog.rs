use std::env;
use std::io::{self, IsTerminal};

use anyhow::{Context as _, Result, ensure};
use obsr_model::xml::PackageMeta;
use obsr_model::xml::package::PackageChild;
use obsr_model::xml::project::{FlagRule, ProjectChild, RepositoryChild};
use obsr_osc_core::api::{ApiClient, ApiError};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::build::{LogSelection, LogTarget};
use obsr_osc_core::remote::source::{MetaRead, MetaTarget};
use obsr_osc_core::util::sanitize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use url::Url;

use super::results::{project_name, working_copy};
use crate::args::slash_split;
use crate::context::Context;
use crate::errors::{failure, wrong_args};

const TAIL_BYTES: i64 = 8 * 1024;
const TRUNCATED_RETRIES: u8 = 3;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(value_name = "TARGET", num_args = 0..)]
    target: Vec<String>,
    #[arg(short, long)]
    last: bool,
    #[arg(long = "lastsucceeded", visible_alias = "last-succeeded")]
    last_succeeded: bool,
    #[arg(short = 'M', long = "multibuild-package", value_name = "FLAVOR")]
    flavor: Option<String>,
    #[arg(short, long, allow_negative_numbers = true)]
    offset: Option<i64>,
    #[arg(short, long)]
    strip_time: bool,
}

pub(crate) async fn run(ctx: &Context, args: Args, tail: bool) -> Result<()> {
    let cwd = env::current_dir()?;
    let command = if tail { "buildlogtail" } else { "buildlog" };
    let url;
    let project;
    let package;
    let arch;
    let host;
    let base;
    let mut target;

    if let [input] = args.target.as_slice()
        && input.starts_with("http")
    {
        (url, target) = parse_log_url(input)?;
        host = ctx.host_for(&url);
        base = &url;
    } else {
        let args = slash_split(&args.target);
        let local_host = ctx.for_remote(&cwd)?;
        host = Some(local_host);
        base = &local_host.apiurl;
        target = match args.as_slice() {
            [prj, pkg, repository, arch] => {
                project = project_name(ctx, &cwd, command, prj)?;
                LogTarget {
                    project: &project,
                    package: pkg,
                    repository,
                    arch,
                }
            }
            [prj, pkg, repository] => {
                project = project_name(ctx, &cwd, command, prj)?;
                arch = host_arch().await?;
                LogTarget {
                    project: &project,
                    package: pkg,
                    repository,
                    arch: &arch,
                }
            }
            [..] if args.len() > 4 => return Err(wrong_args("Too many arguments.")),
            _ => {
                let store = working_copy(&cwd, command)?;
                let package_name = store.package()?.ok_or_else(|| {
                    failure(format!(
                        "Directory '{}' is not an OBS SCM working copy of a package",
                        cwd.display()
                    ))
                })?;
                package = package_name;
                project = store
                    .project()?
                    .context("missing working copy project")?
                    .into();
                if let [repository, arch] = args.as_slice()
                    && !repository.is_empty()
                    && !arch.is_empty()
                {
                    LogTarget {
                        project: &project,
                        package: &package,
                        repository,
                        arch,
                    }
                } else {
                    let client = ctx.client(host)?;
                    let terminal = ctx.terminal(local_host);
                    let remote =
                        Remote::new(&client, base)?.with_ui(terminal.as_ref().map(|ui| ui as _));
                    show_repositories(&remote, &project, &package).await?;
                    return Err(wrong_args("Missing arguments"));
                }
            }
        };
    }
    let flavored;
    if let Some(flavor) = args.flavor.as_deref().filter(|flavor| !flavor.is_empty()) {
        flavored = format!("{}:{flavor}", target.package);
        target.package = &flavored;
    }

    let client = ctx.client(host)?;
    let terminal = host.and_then(|host| ctx.terminal(host));
    let remote = Remote::new(&client, base)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let selection = LogSelection {
        last: args.last,
        last_succeeded: args.last_succeeded,
    };
    let offset = if tail {
        remote
            .log_entry(target, selection)
            .await?
            .saturating_sub(args.offset.unwrap_or(TAIL_BYTES))
            .max(0)
    } else {
        args.offset.unwrap_or_default()
    };
    let strip_time = args.strip_time || ctx.general().buildlog_strip_time;
    stream_log(&remote, target, selection, offset, strip_time).await
}

fn parse_log_url(input: &str) -> Result<(Url, LogTarget<'_>)> {
    let invalid = || wrong_args(format!("'{input}' does not look like url with a build log"));
    let (base, path) = input.rsplit_once("/build/").ok_or_else(invalid)?;
    let mut parts = path.split('/');
    let (Some(project), Some(repository), Some(arch), Some(package), Some("_log"), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid());
    };
    if [project, repository, arch, package]
        .iter()
        .any(|part| part.is_empty())
    {
        return Err(invalid());
    }
    let base = Url::parse(base).map_err(|_| invalid())?;
    Ok((
        base,
        LogTarget {
            project,
            repository,
            arch,
            package,
        },
    ))
}

async fn host_arch() -> Result<String> {
    let output = tokio::process::Command::new("uname")
        .arg("-m")
        .kill_on_drop(true)
        .output()
        .await?;
    ensure!(
        output.status.success(),
        "uname -m exited with {}",
        output.status
    );
    let arch = String::from_utf8(output.stdout)?;
    Ok(match arch.trim() {
        "i686" => "i586",
        "parisc" => "hppa",
        arch => arch,
    }
    .to_owned())
}

async fn show_repositories(remote: &Remote<'_>, project: &str, package: &str) -> Result<()> {
    println!("Valid arguments for this package are:\n");
    let response = remote
        .meta_get(MetaTarget::Package(project, package), MetaRead::default())
        .await?;
    let package: PackageMeta = ApiClient::decode_xml(response).await?;
    let disabled: Vec<_> = package
        .children
        .iter()
        .filter_map(|child| {
            let PackageChild::Build(rules) = child else {
                return None;
            };
            Some(rules.rules.iter().filter_map(|rule| match rule {
                FlagRule::Disable(scope) => Some(scope),
                _ => None,
            }))
        })
        .flatten()
        .collect();
    let project = remote.project_metadata(project).await?;
    let mut entries = Vec::new();
    for child in &project.children {
        let ProjectChild::Repository(repo) = child else {
            continue;
        };
        for child in &repo.children {
            let RepositoryChild::Arch(arch) = child else {
                continue;
            };
            if !disabled.iter().any(|scope| {
                (scope.repository.is_some() || scope.arch.is_some())
                    && scope
                        .repository
                        .as_ref()
                        .is_none_or(|name| name == &repo.name)
                    && scope.arch.as_ref().is_none_or(|name| name == arch)
            }) {
                entries.push((repo.name.as_str(), arch.as_str()));
            }
        }
    }
    let width = entries
        .iter()
        .map(|(repo, _)| repo.chars().count())
        .max()
        .unwrap_or_default()
        + 2;
    for (repo, arch) in entries {
        println!("{repo:<width$}{arch}");
    }
    Ok(())
}

async fn stream_log(
    remote: &Remote<'_>,
    target: LogTarget<'_>,
    selection: LogSelection,
    mut offset: i64,
    strip_time: bool,
) -> Result<()> {
    let mut out = tokio::io::stdout();
    let tty = io::stdout().is_terminal();
    let mut pending = Vec::new();
    let mut retries = 0;
    'poll: loop {
        let start = offset;
        let mut response = match remote.log_chunk(target, offset, selection).await {
            Ok(response) => response,
            Err(error) => {
                emit(&mut out, &pending, strip_time).await?;
                out.flush().await?;
                return Err(error.into());
            }
        };
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if !chunk.is_empty() => {
                    offset = offset
                        .checked_add(i64::try_from(chunk.len())?)
                        .context("build log offset overflow")?;
                    if let Some(last) = chunk.iter().rposition(|byte| *byte == b'\n') {
                        let mut complete = &chunk[..=last];
                        if !pending.is_empty()
                            && let Some(first) = complete.iter().position(|byte| *byte == b'\n')
                        {
                            pending.extend_from_slice(&complete[..=first]);
                            emit(&mut out, &pending, strip_time).await?;
                            pending.clear();
                            complete = &complete[first + 1..];
                        }
                        emit(&mut out, complete, strip_time).await?;
                        pending.extend_from_slice(&chunk[last + 1..]);
                        if tty {
                            out.flush().await?;
                        }
                    } else {
                        pending.extend_from_slice(&chunk);
                    }
                }
                Ok(_) => break,
                Err(error)
                    if retries < TRUNCATED_RETRIES && (error.is_body() || error.is_decode()) =>
                {
                    retries += 1;
                    continue 'poll;
                }
                Err(error) => {
                    emit(&mut out, &pending, strip_time).await?;
                    out.flush().await?;
                    return Err(ApiError::from(error).into());
                }
            }
        }
        if offset == start {
            break;
        }
    }
    emit(&mut out, &pending, strip_time).await?;
    out.flush().await?;
    Ok(())
}

async fn emit(
    out: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    strip_time: bool,
) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut lines: Option<Vec<u8>> = None;
    let mut offset = 0;
    if strip_time {
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            let text = strip_timestamp(line);
            if text.len() < line.len() && lines.is_none() {
                let mut stripped = Vec::with_capacity(bytes.len());
                stripped.extend_from_slice(&bytes[..offset]);
                lines = Some(stripped);
            }
            if let Some(lines) = &mut lines {
                lines.extend_from_slice(text);
            }
            offset += line.len();
        }
    }
    let data = lines.as_deref().unwrap_or(bytes);
    out.write_all(&sanitize(data)).await
}

fn strip_timestamp(line: &[u8]) -> &[u8] {
    if line.starts_with(b"[")
        && let Some(end) = line.iter().position(|byte| *byte == b']')
        && line.get(end + 1) == Some(&b' ')
    {
        return &line[end + 2..];
    }
    line
}
