//! The controller's private PVC is authoritative for resume. It never stores tickets.

use std::{
    fs,
    io::{self, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use obsr_proto::worker::v1::{AssignJob, ResourceTelemetry};
use prost::Message as _;
use serde::{Deserialize, Serialize};

pub(super) const ASSIGNMENT: &str = "assignment.pb";
const LEASE: &str = "lease";
const PROGRESS: &str = "progress.json";
pub(super) const RESULT: &str = "result.pb";
pub(super) const NATIVE_RESULT: &str = "retired-native-result.pb";
pub(super) const REJECT: &str = "rejected";
pub(super) const DISCARD: &str = "discarded";

pub(super) fn terminal(root: &Path) -> Result<bool> {
    for marker in [RESULT, NATIVE_RESULT, REJECT, DISCARD] {
        if root.join(marker).try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Progress {
    // Read old native round-zero progress, but never resume legacy replacement
    // state or write any of its fields.
    #[serde(default, skip_serializing)]
    round: u8,
    #[serde(default, skip_serializing)]
    excluded: Vec<String>,
    pub(super) started: bool,
    pub(super) transfer_started: bool,
    pub(super) wait_since: Option<u64>,
    pub(super) pull_since: Option<u64>,
    pub(super) deadline: u64,
    pub(super) began: u64,
    #[serde(default, skip_serializing)]
    replacement: Option<serde::de::IgnoredAny>,
    pub(super) last_log: u64,
    pub(super) source_offset: u64,
    pub(super) log_bytes: u64,
    #[serde(default)]
    pub(super) log_finalized: bool,
    pub(super) sample_seq: Option<u64>,
    sample: Vec<u8>,
}

impl Progress {
    pub(super) fn load(root: &Path) -> Result<Self> {
        match fs::read(root.join(PROGRESS)) {
            Ok(bytes) => {
                let progress: Self =
                    serde_json::from_slice(&bytes).context("decoding Kubernetes job state")?;
                ensure!(
                    progress.round == 0
                        && progress.excluded.is_empty()
                        && progress.replacement.is_none(),
                    "legacy Kubernetes node replacement cannot be recovered"
                );
                Ok(progress)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn save(&self, root: &Path) -> Result<()> {
        atomic(root, PROGRESS, &serde_json::to_vec(self)?)
    }

    pub(super) fn sample(&self) -> Option<ResourceTelemetry> {
        (!self.sample.is_empty())
            .then(|| ResourceTelemetry::decode(self.sample.as_slice()).ok())
            .flatten()
    }

    pub(super) fn record_sample(&mut self, seq: u64, sample: &ResourceTelemetry) {
        if self.sample_seq.is_none_or(|previous| seq > previous) {
            self.sample_seq = Some(seq);
            self.sample = sample.encode_to_vec();
        }
    }
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn atomic(root: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(root.join(name)).map_err(|error| error.error)?;
    fs::File::open(root)?.sync_all()?;
    Ok(())
}

pub(super) fn lease(root: &Path, lease_id: u64) -> Result<()> {
    atomic(root, LEASE, &lease_id.to_le_bytes())
}

pub(super) fn load_assignment(root: &Path) -> Result<AssignJob> {
    let mut assign = AssignJob::decode(fs::read(root.join(ASSIGNMENT))?.as_slice())?;
    ensure!(
        assign.capability_token.is_empty(),
        "unexpected credential in controller state"
    );
    if let Some(raw) = read_optional(root, LEASE)? {
        assign.lease_id = u64::from_le_bytes(raw.as_slice().try_into()?);
    }
    Ok(assign)
}

pub(super) fn read_optional(root: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
    match fs::read(root.join(name)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn initialize(root: &Path, assign: &AssignJob) -> Result<()> {
    ensure!(
        assign.capability_token.is_empty(),
        "refusing to persist a Kubernetes job ticket"
    );
    let parent = root.parent().context("missing Kubernetes state base")?;
    let dir = tempfile::Builder::new()
        .prefix(".pending-")
        .tempdir_in(parent)?;
    for name in [".build.log", ".build.meta"] {
        fs::File::create_new(dir.path().join(name))?.sync_all()?;
    }
    atomic(dir.path(), ASSIGNMENT, &assign.encode_to_vec())?;
    ensure!(
        !root.try_exists()?,
        "Kubernetes slot already has a persisted assignment"
    );
    fs::rename(dir.path(), root)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignment_restores_the_latest_generation_without_any_ticket() -> Result<()> {
        let base = tempfile::tempdir()?;
        let root = base.path().join("0");
        let mut assignment = AssignJob {
            job_id: 11,
            attempt: 2,
            lease_id: 3,
            ..Default::default()
        };
        initialize(&root, &assignment)?;
        lease(&root, 4)?;
        assignment.lease_id = 4;
        assert_eq!(load_assignment(&root)?, assignment);
        assert!(initialize(&root, &assignment).is_err());
        assignment.capability_token = "do-not-persist".into();
        assert!(initialize(&base.path().join("1"), &assignment).is_err());
        assert!(!base.path().join("1").exists());
        Ok(())
    }
}
