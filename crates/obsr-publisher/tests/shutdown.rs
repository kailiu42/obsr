//! Shutdown settles published or interrupted claims before the runner returns.

pub mod common;

use std::fs;
use std::future::Future;
use std::io::ErrorKind;
use std::num::NonZeroU32;
use std::ops::AsyncFnMut;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use obsr_db::events::{self, NewEvent};
use obsr_model::events::{EventPayload, RepoFinishedV2};
use obsr_publisher::Publisher;
use tokio::time;
use tokio_util::sync::CancellationToken;

use common::{FIRST, Fixture, RPM1, X86, verify_metadata};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const PROMPT_STOP: Duration = Duration::from_secs(3);

#[tokio::test]
async fn drain_completes_in_flight_round() -> Result<()> {
    let f = Fixture::start().await?;
    let tool = generator(
        &f,
        r#"#!/bin/sh
set -eu
sleep 2
exec "${0%/*}/generate" "$@"
"#,
    )?;
    f.import(X86, 1).await?;
    emit_request(&f).await?;

    let drain = Duration::from_secs(10);
    let task = run_until(f.with_tool(tool), drain, drain, async {
        wait_for(STARTUP_TIMEOUT, async || running_task(&f).await)
            .await
            .context("waiting for the outbox request to be claimed")
    })
    .await?;

    let state: String = sqlx::query_scalar("SELECT state FROM tasks WHERE id = $1")
        .bind(task)
        .fetch_one(f.db().pool())
        .await?;
    assert_eq!(
        state, "succeeded",
        "the claimed round must finish on shutdown"
    );
    verify_publication(&f)?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn drain_timeout_releases_claim() -> Result<()> {
    let f = Fixture::start().await?;
    let tool = generator(
        &f,
        r#"#!/bin/sh
set -eu
printf '%s\n' "$$" > "${0%/*}/generator.pid"
exec sleep 600
"#,
    )?;
    let pid_file = tool.with_file_name("generator.pid");
    f.import(X86, 1).await?;
    emit_request(&f).await?;

    let drain = Duration::from_secs(1);
    let (task, child) = run_until(f.with_tool(tool), drain, PROMPT_STOP, async {
        wait_for(STARTUP_TIMEOUT, async || {
            if let Some(id) = running_task(&f).await?
                && let Some(pid) = generator_pid(&pid_file)?
            {
                let child = PathBuf::from(format!("/proc/{pid}"));
                assert!(
                    child.try_exists()?,
                    "generator {pid} exited before shutdown"
                );
                return Ok(Some((id, child)));
            }
            Ok(None)
        })
        .await
        .context("waiting for the claimed round to start its generator")
    })
    .await?;

    let (state, owner, retry_soon): (String, Option<String>, bool) = sqlx::query_as(
        "SELECT state, lease_owner, run_at <= now() + interval '5 seconds'
         FROM tasks WHERE id = $1",
    )
    .bind(task)
    .fetch_one(f.db().pool())
    .await?;
    assert_eq!(state, "pending", "the interrupted round must be retried");
    assert_eq!(owner, None, "the interrupted round must release its lease");
    assert!(
        retry_soon,
        "the task must be eligible within its first retry delay"
    );
    wait_for(PROMPT_STOP, async || {
        Ok((!child.try_exists()?).then_some(()))
    })
    .await
    .with_context(|| {
        format!(
            "the interrupted generator still exists at {}",
            child.display()
        )
    })?;

    run_until(f.publisher.clone(), drain, PROMPT_STOP, async {
        wait_for(Duration::from_secs(20), async || {
            let succeeded: bool =
                sqlx::query_scalar("SELECT state = 'succeeded' FROM tasks WHERE id = $1")
                    .bind(task)
                    .fetch_one(f.db().pool())
                    .await?;
            Ok(succeeded.then_some(()))
        })
        .await
        .context("the replacement publisher did not finish the same claim before lease expiry")
    })
    .await?;
    verify_publication(&f)?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn shutdown_while_idle_returns_promptly() -> Result<()> {
    let f = Fixture::start().await?;
    let consumer = format!("publisher-{}", f.shard_id);
    run_until(
        f.publisher.clone(),
        Duration::from_secs(20),
        Duration::from_secs(1),
        async {
            // A committed batch proves the loop started, not just that it registered.
            wait_for(STARTUP_TIMEOUT, async || {
                let consuming: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT FROM event_consumers WHERE name = $1 AND last_tx_id <> '0'
                     )",
                )
                .bind(&consumer)
                .fetch_one(f.db().pool())
                .await?;
                Ok(consuming.then_some(()))
            })
            .await
            .context("waiting for the idle publisher to consume its first batch")
        },
    )
    .await?;
    f.close().await;
    Ok(())
}

fn generator(f: &Fixture, script: &str) -> Result<PathBuf> {
    let tool = f.tool.with_file_name("slow-generator");
    fs::write(&tool, script)?;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
    Ok(tool)
}

fn generator_pid(path: &Path) -> Result<Option<u32>> {
    match fs::read_to_string(path) {
        Ok(pid) if pid.is_empty() => Ok(None),
        Ok(pid) => Ok(Some(pid.trim().parse()?)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

async fn emit_request(f: &Fixture) -> Result<()> {
    let event = RepoFinishedV2::new(f.prpa(X86)?, f.id.try_into()?, None);
    let mut tx = f.db().pool().begin().await?;
    events::append(
        &mut tx,
        &NewEvent {
            kind: RepoFinishedV2::TYPE,
            version: RepoFinishedV2::VERSION.try_into()?,
            payload: &serde_json::to_value(event)?,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn running_task(f: &Fixture) -> Result<Option<i64>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM tasks
         WHERE queue = $1 AND kind = 'publish' AND unique_key IS NULL AND state = 'running'",
    )
    .bind(f.queue())
    .fetch_optional(f.db().pool())
    .await?)
}

async fn run_until<T>(
    publisher: Publisher,
    drain: Duration,
    stop_timeout: Duration,
    condition: impl Future<Output = Result<T>>,
) -> Result<T> {
    let shutdown = CancellationToken::new();
    let run = publisher.run(NonZeroU32::MIN, drain, shutdown.clone());
    tokio::pin!(run);
    let value = tokio::select! {
        result = &mut run => {
            result?;
            bail!("publisher exited before shutdown");
        }
        result = condition => result?,
    };
    shutdown.cancel();
    time::timeout(stop_timeout, run)
        .await
        .context("publisher did not stop after cancellation")??;
    Ok(value)
}

async fn wait_for<T>(
    budget: Duration,
    mut check: impl AsyncFnMut() -> Result<Option<T>>,
) -> Result<T> {
    time::timeout(budget, async {
        loop {
            if let Some(value) = check().await? {
                return Ok(value);
            }
            time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?
}

fn verify_publication(f: &Fixture) -> Result<()> {
    let tree = f.current()?.join("tree");
    assert_eq!(fs::read(tree.join("noarch").join(FIRST))?, RPM1);
    verify_metadata(&tree)
}
