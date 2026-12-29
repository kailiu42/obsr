//! Short-lived, deployment-wide evidence for explicit SCC policy activation.

use std::{
    collections::HashSet,
    fs::{self, File},
    io::Read as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::Deserialize;
use time::OffsetDateTime;
use tokio::sync::Semaphore;

use crate::SccPolicyCapabilities;

const MAX_LIFETIME_SECONDS: i64 = 300;
const MAX_BYTES: u64 = 256 * 1024;
const READ_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub(crate) enum Source {
    Fixed(SccPolicyCapabilities),
    Deployment(Arc<DeploymentFile>),
}

impl Default for Source {
    fn default() -> Self {
        Self::Fixed(SccPolicyCapabilities::default())
    }
}

pub(crate) struct DeploymentFile {
    path: PathBuf,
    reader: Arc<Semaphore>,
}

impl Source {
    pub(crate) fn deployment(path: Option<PathBuf>) -> Self {
        match path {
            Some(path) => Self::Deployment(Arc::new(DeploymentFile {
                path,
                reader: Arc::new(Semaphore::new(1)),
            })),
            None => Self::default(),
        }
    }

    pub(crate) async fn snapshot(&self) -> Snapshot {
        match self {
            Self::Fixed(capabilities) => Snapshot {
                capabilities: *capabilities,
                validity: None,
            },
            Self::Deployment(file) => {
                tokio::time::timeout(READ_TIMEOUT, async {
                    let permit = file.reader.clone().acquire_owned().await.ok()?;
                    let file = file.clone();
                    tokio::task::spawn_blocking(move || {
                        // A timed-out read may still be running. Do not start another
                        // one until it releases the slot.
                        let _permit = permit;
                        read(&file.path)
                    })
                    .await
                    .ok()
                    .flatten()
                })
                .await
                .ok()
                .flatten()
                .unwrap_or_default()
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Snapshot {
    capabilities: SccPolicyCapabilities,
    validity: Option<std::ops::Range<i64>>,
}

impl Snapshot {
    pub(crate) fn current(&self) -> SccPolicyCapabilities {
        self.at(now())
    }

    fn at(&self, now: i64) -> SccPolicyCapabilities {
        if self
            .validity
            .as_ref()
            .is_some_and(|validity| !validity.contains(&now))
        {
            return SccPolicyCapabilities::default();
        }
        self.capabilities
    }
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn read(path: &Path) -> Option<Snapshot> {
    // Deployment publishers replace a regular file atomically. Reject special
    // files (such as a pipe with no writer) and cap even a growing file.
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_BYTES {
        return None;
    }
    let proof: Proof = serde_json::from_slice(&bytes).ok()?;
    proof.snapshot(now())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    version: u32,
    deployment: String,
    issued_at: i64,
    expires_at: i64,
    schedulers: Coverage<Scheduler>,
    repository_shards: Option<Coverage<Shard>>,
    dispatchers: Option<Coverage<Isolation>>,
    publishers: Option<Coverage<Isolation>>,
    other_isolation: Option<Coverage<Isolation>>,
}

impl Proof {
    fn snapshot(&self, now: i64) -> Option<Snapshot> {
        let validity = self.issued_at..self.expires_at;
        if self.version != 1
            || self.deployment.trim().is_empty()
            || !validity.contains(&now)
            || self.expires_at.saturating_sub(self.issued_at) > MAX_LIFETIME_SECONDS
        {
            return None;
        }

        let deployment = &self.deployment;
        let observe = self
            .schedulers
            .confirms(deployment, false, |evidence| evidence.observe);
        let bounded = observe
            && self
                .schedulers
                .reports
                .iter()
                .all(|report| report.evidence.bounded)
            && self.repository_shards.as_ref().is_some_and(|shards| {
                shards.confirms(deployment, false, |evidence| {
                    evidence.status == 204 && evidence.scheduler_headers == ["1"]
                })
            })
            && [
                (&self.dispatchers, false),
                (&self.publishers, false),
                (&self.other_isolation, true),
            ]
            .into_iter()
            .all(|(group, allow_empty)| {
                group.as_ref().is_some_and(|group| {
                    group.confirms(deployment, allow_empty, |e| e.private_view_isolation)
                })
            });
        Some(Snapshot {
            capabilities: SccPolicyCapabilities {
                observe,
                bounded,
                rpm_interface_v1: false,
            },
            validity: Some(validity),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Coverage<T> {
    expected: Vec<String>,
    reports: Vec<Report<T>>,
}

impl<T> Coverage<T> {
    fn confirms(&self, deployment: &str, allow_empty: bool, supports: impl Fn(&T) -> bool) -> bool {
        if (!allow_empty && self.expected.is_empty()) || self.expected.len() != self.reports.len() {
            return false;
        }
        let mut remaining = HashSet::with_capacity(self.expected.len());
        self.expected
            .iter()
            .all(|id| !id.trim().is_empty() && remaining.insert(id.as_str()))
            && self.reports.iter().all(|report| {
                report.deployment == deployment
                    && remaining.remove(report.id.as_str())
                    && supports(&report.evidence)
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report<T> {
    id: String,
    deployment: String,
    evidence: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scheduler {
    observe: bool,
    bounded: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Shard {
    status: u16,
    scheduler_headers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Isolation {
    private_view_isolation: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scc_snapshot_cannot_activate_if_it_expires_during_the_project_lock_wait() {
        let proof: Proof = serde_json::from_str(
            r#"{
                "version": 1, "deployment": "rollout", "issued_at": 100, "expires_at": 400,
                "schedulers": {
                    "expected": ["scheduler-1"],
                    "reports": [{
                        "id": "scheduler-1", "deployment": "rollout",
                        "evidence": {"observe": true, "bounded": false}
                    }]
                }
            }"#,
        )
        .unwrap();
        assert!(proof.snapshot(99).is_none());
        let before_lock = proof.snapshot(100).unwrap();
        assert!(before_lock.at(399).observe);
        assert!(!before_lock.at(400).observe);
        assert!(!before_lock.at(99).observe);
        assert!(proof.snapshot(400).is_none());
        assert!(
            Proof {
                expires_at: 401,
                ..proof
            }
            .snapshot(100)
            .is_none()
        );
    }

    #[test]
    fn scc_evidence_reader_refuses_oversized_proofs_and_directories() {
        let directory = tempfile::tempdir().unwrap();
        assert!(read(directory.path()).is_none());
        let path = directory.path().join("capabilities.json");
        let issued_at = now() - 1;
        let json = serde_json::json!({
            "version": 1, "deployment": "rollout",
            "issued_at": issued_at, "expires_at": issued_at + MAX_LIFETIME_SECONDS,
            "schedulers": {
                "expected": ["scheduler-1"],
                "reports": [{
                    "id": "scheduler-1", "deployment": "rollout",
                    "evidence": {"observe": true, "bounded": false}
                }]
            }
        });
        let mut bytes = serde_json::to_vec(&json).unwrap();
        fs::write(&path, &bytes).unwrap();
        assert!(read(&path).unwrap().current().observe);
        bytes.resize(MAX_BYTES as usize + 1, b' ');
        fs::write(&path, bytes).unwrap();
        assert!(read(&path).is_none());
    }
}
