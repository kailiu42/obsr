//! The shared ITF projection, not a Rust model of the worker.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer};
use tokio::process::Command;
use tokio::time::timeout;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub(super) enum Event {
    Init,
    Welcome,
    Ready,
    Assign,
    AdminDrain,
    HostDrain,
    Disconnect,
    Retry,
    Resume,
    Finish,
    Queue,
    Receipt,
    Check,
    Close,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub(super) enum Phase {
    Accepting,
    Draining,
    Closing,
    Exited,
}

#[derive(Debug, Deserialize)]
pub(super) struct State {
    pub(super) event: Event,
    pub(super) mode: Phase,
    #[serde(deserialize_with = "integer")]
    pub(super) runs: u32,
    #[serde(deserialize_with = "integer")]
    pub(super) ready: u32,
    #[serde(rename = "exitCode", deserialize_with = "integer")]
    pub(super) exit_code: u32,
}

fn integer<'de, D: Deserializer<'de>>(de: D) -> Result<u32, D::Error> {
    #[derive(Deserialize)]
    struct BigInt {
        #[serde(rename = "#bigint")]
        value: String,
    }
    let BigInt { value } = BigInt::deserialize(de)?;
    value.parse().map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
struct Itf {
    states: Vec<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Clone, Copy)]
pub(super) struct Scenario {
    pub(super) main: &'static str,
    max_states: usize,
    fixed: bool,
}

pub(super) fn scenarios() -> impl Iterator<Item = (Scenario, String)> {
    [
        ("worker_replay_idle", 6),
        ("worker_replay_busy", 10),
        ("worker_replay_resume", 14),
    ]
    .into_iter()
    .map(|(main, max_states)| {
        (
            Scenario {
                main,
                max_states,
                fixed: true,
            },
            "0x4f425352".into(),
        )
    })
    .chain(std::env::var("QUINT_SEED").ok().map(|seed| {
        (
            Scenario {
                main: "worker_replay_random",
                max_states: 14,
                fixed: false,
            },
            seed,
        )
    }))
}

pub(super) async fn generate(scenario: Scenario, seed: &str) -> Result<Vec<State>> {
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let temp = tempfile::tempdir().context("create worker ITF directory")?;
    let itf = temp.path().join("worker.itf.json");
    let output = timeout(
        Duration::from_secs(30),
        Command::new("quint")
            .kill_on_drop(true)
            .arg("run")
            .arg(spec.join("worker/replay.qnt"))
            .args(["--main", scenario.main, "--seed", seed])
            .args(["--max-samples", "1", "--n-threads", "1", "--verbosity", "0"])
            // Quint's step bound excludes Init, which is an ITF state.
            .args(["--max-steps", &(scenario.max_states - 1).to_string()])
            .arg("--out-itf")
            .arg(&itf)
            .output(),
    )
    .await
    .context("Quint timed out generating worker replay ITF")?
    .context("run Quint (add spec/node_modules/.bin to PATH)")?;
    ensure!(
        output.status.success(),
        "{} seed {seed}: Quint failed ({}):\n{}\n{}",
        scenario.main,
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let bytes = std::fs::read(&itf).context("read Quint worker replay ITF")?;
    let Itf { states } = serde_json::from_slice(&bytes).context("decode Quint worker ITF")?;
    let prefix = format!("{}::worker_replay_driver::", scenario.main);
    let states = states
        .into_iter()
        .enumerate()
        .map(|(index, state)| {
            let projection = state
                .into_iter()
                .filter_map(|(key, value)| Some((key.strip_prefix(&prefix)?.to_owned(), value)))
                .collect();
            serde_json::from_value::<State>(serde_json::Value::Object(projection))
                .with_context(|| format!("{} seed {seed}: decode ITF state {index}", scenario.main))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        (!scenario.fixed || states.len() == scenario.max_states)
            && states
                .first()
                .is_some_and(|state| state.event == Event::Init)
            && states
                .last()
                .is_some_and(|state| state.event == Event::Close),
        "{} seed {seed}: incomplete worker trace: {states:?}",
        scenario.main,
    );
    Ok(states)
}
