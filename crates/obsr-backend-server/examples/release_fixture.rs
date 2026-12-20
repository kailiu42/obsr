//! Runs the Release integration fixture for the backend facade test harness.

use std::io::{self, BufRead as _, Write as _};

use anyhow::{Context, Result, anyhow, bail};
use obsr_db::pool::{Db, DbOptions};
use serde_json::from_str;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[path = "../tests/support/build.rs"]
mod build_fixture;
#[path = "../src/roles/transfer.rs"]
#[expect(
    dead_code,
    reason = "the fixture uses direct execution, not background recovery"
)]
mod coordinator;
#[path = "../tests/support/server.rs"]
mod fixture_server;
#[path = "release_fixture/gate.rs"]
mod gate;
#[path = "../../obsr-backend/src/testing/release/protocol.rs"]
mod protocol;
#[path = "../tests/support/release_source.rs"]
mod release_source;
#[path = "release_fixture/setup.rs"]
mod setup;
#[path = "../tests/support/signer.rs"]
mod signer_fixture;
#[path = "../tests/support/storage.rs"]
mod storage_fixture;

use protocol::{Command, Reply};
use setup::Fixture;

#[tokio::main]
async fn main() -> Result<()> {
    let stop = CancellationToken::new();
    let mut stdin = input(&stop)?;
    let mut stdout = io::stdout().lock();
    if let Err(error) = run(&mut stdin, &mut stdout, &stop).await {
        reply(&mut stdout, Reply::Failed(format!("{error:#}")))?;
        return Err(error);
    }
    Ok(())
}

fn input(stop: &CancellationToken) -> Result<mpsc::UnboundedReceiver<String>> {
    let (sender, receiver) = mpsc::unbounded_channel();
    let stop = stop.clone();
    std::thread::Builder::new()
        .name("release-fixture-stdin".into())
        .spawn(move || {
            for line in io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
            // Unlike Tokio's blocking-backed stdin, this reader is not joined
            // when the runtime exits. It can observe EOF while Wait is pending.
            drop(sender);
            stop.cancel();
        })?;
    Ok(receiver)
}

async fn run(
    stdin: &mut mpsc::UnboundedReceiver<String>,
    stdout: &mut io::StdoutLock<'_>,
    stop: &CancellationToken,
) -> Result<()> {
    let Some(url) = stdin
        .recv()
        .await
        .map(|frame| from_str::<String>(&frame))
        .transpose()
        .map_err(|_| anyhow!("invalid fixture database frame"))?
    else {
        return Ok(());
    };
    let (fixture, scenario) = tokio::select! {
        biased;
        () = stop.cancelled() => return Ok(()),
        started = async {
            let db = Db::connect(&DbOptions::new(url))
                .await
                .map_err(|_| anyhow!("connect to fixture database"))?;
            Fixture::start(db, stop.clone()).await.context("start release fixture")
        } => started?,
    };
    let commands: Result<bool> = async {
        reply(stdout, Reply::Ready(Box::new(scenario)))?;
        loop {
            let line = tokio::select! {
                biased;
                () = stop.cancelled() => return Ok(false),
                line = stdin.recv() => line,
            };
            let Some(line) = line else { return Ok(false) };
            let command = from_str(&line).context("decode fixture command")?;
            let response = tokio::select! {
                biased;
                () = stop.cancelled() => return Ok(false),
                response = async {
                    Ok::<_, anyhow::Error>(match command {
                        Command::Arm => {
                            fixture.gate.arm()?;
                            Reply::Armed
                        }
                        Command::Wait => Reply::Paused(fixture.gate.wait().await?),
                        Command::Resume(pause) => {
                            fixture.gate.resume(pause)?;
                            Reply::Resumed
                        }
                        Command::Source(target) => Reply::Bytes(fixture.source(target).await?),
                        Command::Binary(target) => Reply::Bytes(fixture.binary(target).await?),
                        Command::Shutdown => Reply::Stopped,
                    })
                } => response?,
            };
            if matches!(response, Reply::Stopped) {
                return Ok(true);
            }
            reply(stdout, response)?;
        }
    }
    .await;
    stop.cancel();
    let cleanup = fixture.close().await;
    if commands? {
        cleanup?;
        reply(stdout, Reply::Stopped)?;
    } else {
        cleanup?;
        if !stdin.is_closed() {
            bail!("fixture pause expired without resuming");
        }
    }
    Ok(())
}

fn reply(stdout: &mut io::StdoutLock<'_>, value: Reply) -> Result<()> {
    serde_json::to_writer(&mut *stdout, &value)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}
