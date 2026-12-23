// SPDX-License-Identifier: GPL-2.0-or-later

use std::{fs, path::Path, process::Command};

use anyhow::{Context, Result, bail, ensure};
use obsr_builder::core::{SessionState, StartDisposition, checked_chunk_end};
use obsr_proto::builder::v1::{Outcome, StopReason};
use serde_json::Value;

#[derive(Default)]
struct Replay {
    session: SessionState,
    digest: u8,
    offset: u64,
    verified: bool,
}

impl Replay {
    fn event(&mut self, event: &str) -> Result<&'static str> {
        Ok(match event {
            "init" | "reset" => {
                *self = Self::default();
                "ok"
            }
            "start" | "retry" | "changed" => {
                let digest = if event == "changed" { 2 } else { 1 };
                match self.session.start([digest; 32]) {
                    Ok(StartDisposition::Started) => {
                        self.digest = digest;
                        "ok"
                    }
                    Ok(StartDisposition::Duplicate) => "duplicate",
                    Err(_) => "reject",
                }
            }
            "first" => self.chunk(0, 2),
            "tail" => self.chunk(2, 2),
            "gap" => self.chunk(1, 1),
            "overrun" => self.chunk(2, 3),
            "verify" => {
                if self.offset == 4 && self.session.verified().is_ok() {
                    self.verified = true;
                    "ok"
                } else {
                    "reject"
                }
            }
            "finish" => accepted(self.session.finish(Outcome::Success).is_ok(), "reject"),
            "cancel" => accepted(self.session.cancel(StopReason::Canceled), "ignore"),
            "lease" => accepted(self.session.cancel(StopReason::LeaseExpired), "ignore"),
            "disconnect" => accepted(self.session.disconnect(), "ignore"),
            _ => bail!("unknown Quint action: {event}"),
        })
    }

    fn chunk(&mut self, offset: u64, len: usize) -> &'static str {
        if self.session.outcome().is_some() {
            return "ignore";
        }
        if self.digest != 0
            && let Some(end) = checked_chunk_end(self.offset, offset, len, 4)
        {
            self.offset = end;
            return "ok";
        }
        self.session.disconnect();
        "reject"
    }

    fn outcome(&self) -> Result<&'static str> {
        Ok(match self.session.outcome() {
            None => "open",
            Some(Outcome::Success) => "success",
            Some(Outcome::Canceled) => "canceled",
            Some(Outcome::InfrastructureFailure) => "infrastructure",
            Some(outcome) => bail!("unexpected terminal outcome: {outcome:?}"),
        })
    }
}

fn accepted(ok: bool, otherwise: &'static str) -> &'static str {
    if ok { "ok" } else { otherwise }
}

fn natural(value: &Value) -> Result<u64> {
    Ok(value["#bigint"]
        .as_str()
        .context("expected ITF integer")?
        .parse()?)
}

#[test]
#[ignore = "requires the pinned Quint CLI: (cd spec && npm ci --ignore-scripts)"]
fn quint_session_trace_conforms_to_rust() -> Result<()> {
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let scratch = tempfile::tempdir()?;
    let trace = scratch.path().join("session.itf.json");
    let output = Command::new(spec.join("node_modules/.bin/quint"))
        .current_dir(&spec)
        .args([
            "run",
            "builder/session.qnt",
            "--main",
            "session",
            "--backend",
            "typescript",
            "--step",
            "replayStep",
            "--invariants",
            "safety",
            "--max-samples",
            "1",
            "--max-steps",
            "45",
            "--seed",
            "0x432",
            "--out-itf",
        ])
        .arg(&trace)
        .output()
        .context("run pinned Quint CLI from spec/node_modules")?;
    ensure!(
        output.status.success(),
        "Quint failed ({})\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let trace: Value = serde_json::from_slice(&fs::read(trace)?)?;
    let states = trace["states"].as_array().context("missing ITF states")?;
    let mut replay = Replay::default();
    for (index, state) in states.iter().enumerate() {
        let event = state["lastEvent"].as_str().context("missing ITF action")?;
        let model = &state["state"];
        let response = replay.event(event)?;
        assert_eq!(natural(&state["pc"])? as usize, index);
        assert_eq!(model["response"], response, "{index}: {event}");
        assert_eq!(model["outcome"], replay.outcome()?, "{index}: {event}");
        assert_eq!(natural(&model["digest"])?, u64::from(replay.digest));
        assert_eq!(
            natural(&model["offset"])?,
            replay.offset,
            "{index}: {event}"
        );
        assert_eq!(model["verified"], replay.verified, "{index}: {event}");
    }
    assert_eq!(states.len(), 46, "Quint did not replay every scenario");
    Ok(())
}
