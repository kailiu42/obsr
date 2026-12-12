//! The batch oracle protocol (`dump.pl --batch`) and its two transports.
//!
//! Requests and answers are JSON lines with one request in flight, so neither
//! side can block on a full pipe while the other waits.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::{self, Case, Kind, SpecRequest};

/// One request: the `case-input.py` encoding plus an id and a kind.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) id: u64,
    pub(crate) kind: Kind,
    pub(crate) arches: Vec<String>,
    /// Base64 contents of each config layer.
    pub(crate) configs: Vec<String>,
    pub(crate) probe_macros: bool,
    pub(crate) requests: Vec<Vec<String>>,
    pub(crate) extract_native: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) binary_versions: bool,
    /// Base64 contents of the main input.
    pub(crate) input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    profiles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipe_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    obspackage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buildflavor: Option<String>,
    /// Base64 contents of the package includes, keyed by package filename.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    includes: BTreeMap<String, String>,
}

impl Record {
    pub(crate) fn new(id: u64, kind: Kind, case: &Case, input: &[u8], layers: &[Vec<u8>]) -> Self {
        let spec = case.spec.as_ref();
        Self {
            id,
            kind,
            arches: case.arches.clone(),
            configs: layers.iter().map(|layer| STANDARD.encode(layer)).collect(),
            probe_macros: case.probe_macros,
            requests: case.requests.clone(),
            extract_native: case.extract_native,
            binary_versions: case.binary_versions,
            input: STANDARD.encode(input),
            recipe_path: case.recipe_path.clone(),
            profiles: spec.map_or_else(Vec::new, |spec| spec.profiles.clone()),
            recipe_name: spec.and_then(|spec| spec.recipe_name.clone()),
            obspackage: spec.and_then(|spec| spec.obspackage.clone()),
            buildflavor: spec.and_then(|spec| spec.buildflavor.clone()),
            includes: spec.map_or_else(BTreeMap::new, |spec| {
                spec.includes
                    .iter()
                    .map(|(name, content)| (name.clone(), STANDARD.encode(content.as_slice())))
                    .collect()
            }),
        }
    }

    fn decode(self) -> Result<(Case, Vec<u8>, Vec<Vec<u8>>)> {
        let layers = self
            .configs
            .into_iter()
            .map(|layer| STANDARD.decode(layer))
            .collect::<Result<Vec<_>, _>>()?;
        let spec = if self.kind == Kind::Spec {
            let includes = self
                .includes
                .into_iter()
                .map(|(name, content)| STANDARD.decode(content).map(|bytes| (name, bytes.into())))
                .collect::<Result<_, _>>()?;
            Some(SpecRequest {
                profiles: self.profiles,
                recipe_name: self.recipe_name,
                obspackage: self.obspackage,
                buildflavor: self.buildflavor,
                includes,
            })
        } else {
            None
        };
        let case = Case {
            arches: self.arches,
            probe_macros: self.probe_macros,
            requests: self.requests,
            extract_native: self.extract_native,
            binary_versions: self.binary_versions,
            recipe_path: self.recipe_path,
            spec,
            ..Case::default()
        };
        Ok((case, STANDARD.decode(self.input)?, layers))
    }
}

/// The oracle's result for one record.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Answer {
    /// Canonical output, keyed by architecture.
    Result(Value),
    /// The oracle could not evaluate this record (died, timed out, crashed).
    Failure(String),
}

pub(crate) trait Oracle {
    /// Evaluates one record. An error means that no oracle can be started.
    fn ask(&mut self, record: &Record) -> Result<Answer>;
}

/// Starts a new oracle; used for the long-running one and for fresh rechecks.
pub(crate) type Factory<'a> = dyn FnMut() -> Result<Box<dyn Oracle>> + 'a;

#[derive(Deserialize)]
struct Ready {
    ready: u8,
    protocol: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    id: Option<u64>,
    result: Option<Value>,
    failure: Option<Vec<u8>>,
}

struct Running {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<std::io::Result<String>>,
}

/// A long-running `dump.pl --batch` process, restarted after a failure.
pub(crate) struct ProcessOracle {
    command: Vec<String>,
    stderr: Arc<Mutex<File>>,
    timeout: Duration,
    running: Option<Running>,
}

const READY_TIMEOUT: Duration = Duration::from_secs(120);
const TERM_GRACE: Duration = Duration::from_secs(5);

impl ProcessOracle {
    /// Prepares `command`; its standard error is appended to `stderr`.
    pub(crate) fn new(
        command: Vec<String>,
        stderr: Arc<Mutex<File>>,
        timeout: Duration,
    ) -> Result<Self> {
        ensure!(!command.is_empty(), "empty oracle command");
        let mut oracle = Self {
            command,
            stderr,
            timeout,
            running: None,
        };
        oracle.start()?;
        Ok(oracle)
    }

    fn start(&mut self) -> Result<()> {
        let mut child = Command::new(&self.command[0])
            .args(&self.command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("cannot start oracle {:?}", self.command))?;
        let (Some(stdin), Some(stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            bail!("oracle pipes are missing");
        };
        let log = Arc::clone(&self.stderr);
        thread::spawn(move || {
            let mut buffer = [0; 8192];
            while let Ok(read @ 1..) = stderr.read(&mut buffer) {
                if let Ok(mut log) = log.lock() {
                    let _ = log.write_all(&buffer[..read]);
                }
            }
        });
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut running = Running {
            child,
            stdin,
            lines,
        };
        let ready = match running.lines.recv_timeout(READY_TIMEOUT) {
            Ok(Ok(line)) => serde_json::from_str::<Ready>(&line)
                .ok()
                .filter(|ready| ready.ready == 1 && ready.protocol == 2)
                .is_some(),
            _ => false,
        };
        if !ready {
            terminate(&mut running.child);
            bail!(
                "oracle {:?} did not complete the handshake; see the oracle log",
                self.command
            );
        }
        self.running = Some(running);
        Ok(())
    }

    fn exchange(
        running: &mut Running,
        record: &Record,
        timeout: Duration,
    ) -> Result<Answer, String> {
        let mut line = serde_json::to_vec(record).map_err(|error| error.to_string())?;
        line.push(b'\n');
        running
            .stdin
            .write_all(&line)
            .and_then(|()| running.stdin.flush())
            .map_err(|error| format!("oracle write failed: {error}"))?;
        let line = match running.lines.recv_timeout(timeout) {
            Ok(Ok(line)) => line,
            Ok(Err(error)) => return Err(format!("oracle read failed: {error}")),
            Err(RecvTimeoutError::Timeout) => return Err("oracle timed out".to_owned()),
            Err(RecvTimeoutError::Disconnected) => return Err("oracle exited".to_owned()),
        };
        let reply: Reply =
            serde_json::from_str(&line).map_err(|error| format!("bad oracle reply: {error}"))?;
        if reply.id != Some(record.id) {
            return Err(format!(
                "oracle answered {:?} instead of {}",
                reply.id, record.id
            ));
        }
        match (reply.result, reply.failure) {
            (Some(result), None) => Ok(Answer::Result(result)),
            (None, Some(failure)) => Ok(Answer::Failure(
                String::from_utf8_lossy(&failure).trim_end().to_owned(),
            )),
            _ => Err("oracle reply needs exactly one of result and failure".to_owned()),
        }
    }
}

impl Oracle for ProcessOracle {
    fn ask(&mut self, record: &Record) -> Result<Answer> {
        if self.running.is_none() {
            self.start()?;
        }
        let Some(running) = self.running.as_mut() else {
            bail!("oracle is not running");
        };
        match Self::exchange(running, record, self.timeout) {
            Ok(answer) => Ok(answer),
            Err(reason) => {
                // The stream may be out of step now; never reuse it.
                if let Some(mut running) = self.running.take() {
                    terminate(&mut running.child);
                }
                Ok(Answer::Failure(reason))
            }
        }
    }
}

impl Drop for ProcessOracle {
    fn drop(&mut self) {
        if let Some(Running {
            mut child, stdin, ..
        }) = self.running.take()
        {
            // End of input stops the batch loop.
            drop(stdin);
            if !wait_for(&mut child, TERM_GRACE) {
                terminate(&mut child);
            }
        }
    }
}

fn wait_for(child: &mut Child, grace: Duration) -> bool {
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Stops a child that this harness started: SIGTERM first, so a container
/// runtime can forward it, then SIGKILL.
fn terminate(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .stderr(Stdio::null())
        .status();
    if !wait_for(child, TERM_GRACE) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Evaluates records with the Rust implementation after a JSON round trip.
///
/// Tests use it to cover the protocol encoding without Perl.
pub(crate) struct InProcessOracle;

impl Oracle for InProcessOracle {
    fn ask(&mut self, record: &Record) -> Result<Answer> {
        let line = serde_json::to_string(record)?;
        let record: Record = serde_json::from_str(&line)?;
        let kind = record.kind;
        let answer = record
            .decode()
            .and_then(|(case, input, layers)| common::evaluate(kind, &case, &input, &layers));
        Ok(match answer {
            Ok(value) => Answer::Result(serde_json::from_str(&serde_json::to_string(&value)?)?),
            Err(error) => Answer::Failure(format!("{error:#}")),
        })
    }
}
