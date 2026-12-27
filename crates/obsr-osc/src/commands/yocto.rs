use std::cell::Cell;
use std::collections::HashMap;
use std::env;
use std::future::Future;
use std::io::{self, Write as _};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use obsr_osc_core::remote::{
    Remote,
    yocto::{PlanPhase, RequestedPlan, Selection, SyncStatus, clean},
};
use serde::Serialize;
use tokio::time::{Instant, sleep, timeout_at};

use crate::context::Context;

#[derive(clap::Args)]
#[command(after_help = "\
Examples:
  osc yocto config Project --history --limit 20
  osc yocto config Project --edit --comment 'Update layers'
  osc yocto sync Layer --wait
  osc yocto plan Project --repository images --arch aarch64 --wait
  osc yocto why Project images aarch64 recipe --task do_compile --xml")]
pub(crate) struct Args {
    /// Emit one XML document on success.
    #[arg(long, global = true)]
    xml: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Read, list revisions of, or edit a project's Yocto YAML configuration.
    #[command(after_help = "\
Examples:
  osc yocto config Project --rev 2
  osc yocto config Project --history --before 9 --limit 5
  osc yocto config Project --edit --comment 'Update layers'

Edit compares the current configuration with the original before saving.
The comparison and upload are not atomic; concurrent changes may still race.
If saving fails, the edited YAML is retained in a temporary file.")]
    Config(ConfigArgs),
    /// Request synchronization of a Yocto layer.
    #[command(after_help = "Example: osc yocto sync Layer --wait --timeout 120")]
    Sync {
        layer: String,
        #[command(flatten)]
        wait: Wait,
    },
    /// Request Yocto build plans for the selected targets.
    #[command(
        after_help = "Example: osc yocto plan Project --repository images --arch aarch64 --wait"
    )]
    Plan {
        project: String,
        /// Select a repository.
        #[arg(long)]
        repository: Option<String>,
        /// Select an architecture.
        #[arg(long)]
        arch: Option<String>,
        #[command(flatten)]
        wait: Wait,
    },
    /// Explain why a recipe changed, or show a task signature diff.
    #[command(
        after_help = "Example: osc yocto why Project images aarch64 recipe --task do_compile"
    )]
    Why {
        project: String,
        repository: String,
        arch: String,
        package: String,
        /// Show the signature diff for this task instead of recipe attribution.
        #[arg(long)]
        task: Option<String>,
    },
}

#[derive(clap::Args)]
struct ConfigArgs {
    project: String,
    /// Show this configuration revision instead of the latest one.
    #[arg(long, conflicts_with_all = ["history", "edit"], value_parser = clap::value_parser!(i64).range(1..))]
    rev: Option<i64>,
    /// List configuration revisions, newest first.
    #[arg(long, conflicts_with = "edit")]
    history: bool,
    /// List only revisions older than this revision.
    #[arg(long, requires = "history", value_parser = clap::value_parser!(i64).range(1..))]
    before: Option<i64>,
    /// Limit the number of history entries.
    #[arg(long, requires = "history", value_parser = clap::value_parser!(u16).range(1..))]
    limit: Option<u16>,
    /// Edit the current YAML using the configured editor.
    #[arg(long)]
    edit: bool,
    /// Record a comment with the new revision.
    #[arg(long, requires = "edit")]
    comment: Option<String>,
}

#[derive(clap::Args)]
struct Wait {
    /// Wait for completion without canceling server work on timeout.
    #[arg(long)]
    wait: bool,
    /// Maximum wait in seconds, including the trigger (default: 300).
    #[arg(long, requires = "wait", value_parser = clap::value_parser!(u64).range(1..))]
    timeout: Option<u64>,
}

impl Wait {
    fn deadline(self, operation: &'static str) -> Result<Option<Deadline>> {
        if !self.wait {
            return Ok(None);
        }
        let seconds = self.timeout.unwrap_or(300);
        let at = Instant::now()
            .checked_add(Duration::from_secs(seconds))
            .context("timeout is too large")?;
        Ok(Some(Deadline {
            at,
            seconds,
            operation,
        }))
    }
}

#[derive(Clone, Copy)]
struct Deadline {
    at: Instant,
    seconds: u64,
    operation: &'static str,
}

impl Deadline {
    fn elapsed(self) -> anyhow::Error {
        anyhow::anyhow!(
            "{} timed out after {}s; server work was not canceled",
            self.operation,
            self.seconds
        )
    }

    async fn run<T>(self, work: impl Future<Output = T>) -> Result<T> {
        if Instant::now() >= self.at {
            return Err(self.elapsed());
        }
        let result = timeout_at(self.at, work)
            .await
            .map_err(|_| self.elapsed())?;
        if Instant::now() >= self.at {
            return Err(self.elapsed());
        }
        Ok(result)
    }
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    let cwd = env::current_dir()?;
    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    match args.command {
        Command::Config(config) => configuration(&remote, config, args.xml).await,
        Command::Sync { layer, wait } => {
            sync(&remote, &layer, wait.deadline("Yocto sync")?, args.xml).await
        }
        Command::Plan {
            project,
            repository,
            arch,
            wait,
        } => {
            let selection = Selection {
                repository: repository.as_deref(),
                arch: arch.as_deref(),
            };
            plan(
                &remote,
                &project,
                selection,
                wait.deadline("Yocto plan")?,
                args.xml,
            )
            .await
        }
        Command::Why {
            project,
            repository,
            arch,
            package,
            task,
        } => {
            if let Some(task) = task {
                let diff = remote
                    .yocto_sigdiff(&project, &repository, &arch, &package, &task)
                    .await?;
                return document(args.xml, "sigdiff", &diff);
            }
            let why = remote
                .yocto_why(&project, &repository, &arch, &package)
                .await?;
            if args.xml {
                return xml("why", &why);
            }
            let mut out = io::stdout().lock();
            for cause in why.direct {
                write!(out, "Direct: {}", cause.kind)?;
                for detail in [cause.name, cause.layer, cause.path, cause.unit]
                    .into_iter()
                    .flatten()
                {
                    write!(out, " {detail}")?;
                }
                writeln!(out)?;
            }
            if let Some(root) = why.root {
                writeln!(out, "Root: {root}")?;
            }
            if let Some(origin) = why.origin {
                writeln!(out, "Origin: {origin}")?;
            }
            for append in why.appends.items {
                writeln!(
                    out,
                    "Append: {} {} ({})",
                    append.layer, append.path, append.commit
                )?;
            }
            Ok(())
        }
    }
}

async fn configuration(remote: &Remote<'_>, args: ConfigArgs, as_xml: bool) -> Result<()> {
    if args.history {
        let history = remote
            .yocto_history(&args.project, args.before, args.limit)
            .await?;
        if as_xml {
            return xml("history", &history);
        }
        let mut out = io::stdout().lock();
        for revision in history.revisions {
            writeln!(
                out,
                "{} {} {} {}",
                revision.rev, revision.sha256, revision.time, revision.user
            )?;
            if let Some(comment) = revision.comment {
                writeln!(out, "  {comment}")?;
            }
        }
        if let Some(before) = history.next_before {
            writeln!(out, "Next page: --before {before}")?;
        }
        return Ok(());
    }
    let original = remote.yocto_config(&args.project, args.rev).await?;
    if !args.edit {
        let config = original.context("no Yocto configuration exists")?;
        let mut yaml =
            String::from_utf8(config.body).context("Yocto configuration is not UTF-8")?;
        clean(&mut yaml, true);
        return document(as_xml, "config", &yaml);
    }

    let mut file = tempfile::Builder::new()
        .prefix("osc-yocto-")
        .suffix(".yaml")
        .tempfile()?;
    let initial = original
        .as_ref()
        .map_or(&[][..], |config| config.body.as_slice());
    file.write_all(initial)?;
    let file = file.into_temp_path();
    let edited = async {
        crate::editor::edit(&file).await?;
        let body = tokio::fs::read(&file).await?;
        if body == initial {
            return Ok(false);
        }
        if remote.yocto_config(&args.project, None).await? != original {
            bail!("Yocto configuration changed on the server; not saving");
        }
        remote
            .yocto_put(&args.project, args.comment.as_deref(), body)
            .await?;
        Ok(true)
    }
    .await;
    let saved = match edited {
        Ok(saved) => saved,
        Err(error) => {
            let path = file.keep().map_err(|keep| {
                anyhow::anyhow!(
                    "{error:#}; could not retain the draft at {}: {}",
                    keep.path.display(),
                    keep.error
                )
            })?;
            return Err(error).with_context(|| format!("draft retained at {}", path.display()));
        }
    };
    if saved {
        outcome(as_xml, "config", "saved", "Yocto configuration saved.")
    } else {
        outcome(
            as_xml,
            "config",
            "unchanged",
            "Yocto configuration unchanged.",
        )
    }
}

const POLL_INTERVAL: Duration = Duration::from_millis(250);

async fn sync(
    remote: &Remote<'_>,
    layer: &str,
    deadline: Option<Deadline>,
    as_xml: bool,
) -> Result<()> {
    let trigger = remote.yocto_sync(layer);
    let Some(deadline) = deadline else {
        trigger.await?;
        return outcome(
            as_xml,
            "sync",
            "requested",
            "Yocto synchronization requested.",
        );
    };
    deadline.run(trigger).await??;
    loop {
        match deadline.run(remote.yocto_sync_status(layer)).await?? {
            SyncStatus::Idle => {
                return outcome(as_xml, "sync", "idle", "Yocto synchronization complete.");
            }
            SyncStatus::Failed { code: Some(code) } => {
                bail!("Yocto synchronization failed: {code}")
            }
            SyncStatus::Failed { code: None } => bail!("Yocto synchronization failed"),
            SyncStatus::Pending | SyncStatus::Running => deadline.run(sleep(POLL_INTERVAL)).await?,
        }
    }
}

async fn plan(
    remote: &Remote<'_>,
    project: &str,
    selection: Selection<'_>,
    deadline: Option<Deadline>,
    as_xml: bool,
) -> Result<()> {
    let trigger = remote.yocto_plan(project, selection);
    let receipt = match deadline {
        Some(deadline) => deadline.run(trigger).await??,
        None => trigger.await?,
    };
    if let Some(deadline) = deadline {
        let targets: HashMap<_, _> = receipt
            .iter()
            .map(|target| {
                (
                    (target.repository.as_str(), target.arch.as_str()),
                    Cell::new(Some(target.generation)),
                )
            })
            .collect();
        let mut remaining = targets.len();
        loop {
            let statuses = deadline
                .run(remote.yocto_plan_status(project, selection))
                .await??;
            for status in statuses {
                let target = (status.repository.as_str(), status.arch.as_str());
                let Some(pending) = targets.get(&target) else {
                    continue;
                };
                let Some(generation) = pending.get() else {
                    continue;
                };
                if status.installed.is_none_or(|id| id < generation) {
                    continue;
                }
                // Active phases can mask a failed installed generation; wait for a terminal phase.
                match status.phase {
                    PlanPhase::Idle => {
                        pending.set(None);
                        remaining -= 1;
                    }
                    PlanPhase::Failed => bail!(
                        "Yocto planning failed for {}/{} (requested generation {})",
                        status.repository,
                        status.arch,
                        generation,
                    ),
                    PlanPhase::Resolving | PlanPhase::Planning => {}
                }
            }
            if remaining == 0 {
                break;
            }
            deadline.run(sleep(POLL_INTERVAL)).await?;
        }
    }
    let state = if deadline.is_some() {
        "complete"
    } else {
        "requested"
    };
    if as_xml {
        return xml(
            "plan",
            &PlanOutput {
                state,
                targets: &receipt,
            },
        );
    }
    let mut out = io::stdout().lock();
    for target in receipt {
        writeln!(
            out,
            "{}/{}: generation {} {state}",
            target.repository, target.arch, target.generation
        )?;
    }
    Ok(())
}

#[derive(Serialize)]
struct PlanOutput<'a> {
    #[serde(rename = "@state")]
    state: &'static str,
    #[serde(rename = "target")]
    targets: &'a [RequestedPlan],
}

fn outcome(as_xml: bool, root: &str, state: &str, message: &str) -> Result<()> {
    #[derive(Serialize)]
    struct Outcome<'a> {
        #[serde(rename = "@state")]
        state: &'a str,
    }
    if as_xml {
        xml(root, &Outcome { state })
    } else {
        writeln!(io::stdout().lock(), "{message}")?;
        Ok(())
    }
}

fn document(as_xml: bool, root: &str, text: &str) -> Result<()> {
    #[derive(Serialize)]
    struct Document<'a> {
        #[serde(rename = "$text")]
        text: &'a str,
    }
    if as_xml {
        xml(root, &Document { text })
    } else {
        io::stdout().lock().write_all(text.as_bytes())?;
        Ok(())
    }
}

fn xml(root: &str, value: &impl Serialize) -> Result<()> {
    let text = quick_xml::se::to_string_with_root(root, value)?;
    writeln!(io::stdout().lock(), "{text}")?;
    Ok(())
}
