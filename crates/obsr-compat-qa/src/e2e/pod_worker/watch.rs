use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

use super::{
    Config, OWNER, OWNER_SELECTOR,
    evidence::{Evidence, Scenario},
    isolation,
};

#[derive(Default)]
struct Jobs {
    uids: BTreeMap<String, String>,
    deleted: BTreeMap<String, String>,
}

impl Jobs {
    fn append(&mut self, event: &Value) -> Result<()> {
        let kind = event["type"].as_str().context("missing Job event type")?;
        let metadata = &event["object"]["metadata"];
        match kind {
            "BOOKMARK" => return Ok(()),
            "ADDED" | "MODIFIED" | "DELETED" => {}
            _ => bail!("Job watch failed"),
        }
        let name = metadata["name"]
            .as_str()
            .context("missing observed Job name")?;
        if name == "obsrb-preflight" {
            return Ok(());
        }
        let uid = metadata["uid"]
            .as_str()
            .context("missing observed Job UID")?;
        match self.uids.get(name) {
            Some(prior) => ensure!(prior == uid, "attempt Job was recreated"),
            None => {
                ensure!(kind == "ADDED", "Job watch missed an add event");
                self.uids.insert(name.into(), uid.into());
            }
        }
        if kind == "DELETED" {
            self.deleted.insert(name.into(), uid.into());
        }
        Ok(())
    }

    fn settled(&self) -> bool {
        !self.uids.is_empty() && self.uids == self.deleted
    }
}

struct Watch<T> {
    state: Arc<Mutex<T>>,
    reader: JoinHandle<Result<()>>,
}

impl<T> Drop for Watch<T> {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl<T: Send + 'static> Watch<T> {
    async fn start(
        config: &Config,
        path: &str,
        state: T,
        append: impl Fn(&mut T, &Value) -> Result<()> + Send + 'static,
    ) -> Result<Self> {
        let query = reqwest::Url::parse_with_params(
            "http://localhost",
            [("labelSelector", OWNER_SELECTOR)],
        )?;
        let query = query.query().context("watch selector is missing")?;
        let list = config.raw(&format!("{path}?{query}")).await?;
        ensure!(
            list["items"]
                .as_array()
                .is_some_and(|items| items.iter().all(|v| {
                    let m = &v["metadata"];
                    m["name"] == "obsrb-preflight" || m["labels"]["job-name"] == "obsrb-preflight"
                })),
            "previous build objects still exist before submission"
        );
        let version = list["metadata"]["resourceVersion"]
            .as_str()
            .context("watch resourceVersion is missing")?;
        ensure!(
            version.bytes().all(|b| b.is_ascii_digit()) && !version.is_empty(),
            "invalid resourceVersion"
        );
        // Starting from the list revision closes the gap even if submission
        // beats TCP setup. Do not relist on HTTP 410; absence is not proof.
        let url =
            format!("{path}?{query}&watch=true&allowWatchBookmarks=true&resourceVersion={version}");
        let mut child = config
            .kubectl()
            .args(["get", "--raw", &url])
            .stdout(Stdio::piped())
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .context("Kubernetes watch stdout unavailable")?;
        let state = Arc::new(Mutex::new(state));
        let target = Arc::clone(&state);
        let reader = tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Some(line) = lines.next_line().await? {
                // Do not save raw manifests or include them in parse errors.
                let event: Value =
                    serde_json::from_str(&line).context("invalid Kubernetes watch event")?;
                append(
                    &mut *target
                        .lock()
                        .map_err(|_| anyhow::anyhow!("watch state poisoned"))?,
                    &event,
                )?;
            }
            let status = child.wait().await?;
            bail!("Kubernetes watch disconnected ({status})")
        });
        Ok(Self { state, reader })
    }

    async fn alive(&mut self) -> Result<()> {
        if self.reader.is_finished() {
            (&mut self.reader).await??;
            bail!("Kubernetes watch ended before evidence was complete");
        }
        Ok(())
    }

    fn state(&self) -> Result<MutexGuard<'_, T>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("watch state poisoned"))
    }
}

pub(super) struct Observation {
    pods: Watch<Evidence>,
    jobs: Watch<Jobs>,
    scratch: JoinHandle<Result<()>>,
}

impl Drop for Observation {
    fn drop(&mut self) {
        self.scratch.abort();
    }
}

pub(super) struct Outcome {
    pub(super) summary: Value,
    pub(super) attempts: Vec<(u64, u32)>,
    pub(super) limits: Vec<(u64, u64)>,
}

impl Observation {
    pub(super) async fn start(config: &Config) -> Result<Self> {
        Self::start_with_probe(config, false).await
    }

    pub(super) async fn start_disk(config: &Config) -> Result<Self> {
        Self::start_with_probe(config, true).await
    }

    async fn start_with_probe(config: &Config, disk_probe: bool) -> Result<Self> {
        let pods = format!("/api/v1/namespaces/{}/pods", config.namespace);
        let jobs = format!("/apis/batch/v1/namespaces/{}/jobs", config.namespace);
        let mode = config.mode.clone();
        let scratch = ScratchPin::load(config.work())?;
        let node = scratch.node_name.clone();
        let (pods, jobs) = tokio::try_join!(
            Watch::start(
                config,
                &pods,
                Evidence::new(&config.namespace, OWNER),
                move |evidence, event| {
                    let pod = &event["object"];
                    ensure!(
                        pod["spec"]["nodeName"].is_null() || pod["spec"]["nodeName"] == node,
                        "native Pod was scheduled outside the pinned build Node"
                    );
                    if event["type"] == "ADDED"
                        && !pod["metadata"]["ownerReferences"]
                            .as_array()
                            .is_some_and(|refs| {
                                refs.iter()
                                    .any(|o| o["kind"] == "Job" && o["name"] == "obsrb-preflight")
                            })
                    {
                        isolation::validate_pod(pod, &mode)?;
                    }
                    evidence.append(event)
                }
            ),
            Watch::start(config, &jobs, Jobs::default(), Jobs::append)
        )?;
        let scratch = tokio::spawn(observe_scratch(
            scratch,
            config.work().to_owned(),
            config.namespace.clone(),
            Arc::clone(&pods.state),
            disk_probe,
        ));
        Ok(Self {
            pods,
            jobs,
            scratch,
        })
    }

    pub(super) async fn alive(&mut self) -> Result<()> {
        self.pods.alive().await?;
        self.jobs.alive().await?;
        if self.scratch.is_finished() {
            (&mut self.scratch).await??;
            bail!("native scratch observer stopped before evidence was complete");
        }
        Ok(())
    }

    pub(super) async fn running_job(&mut self) -> Result<Option<String>> {
        self.alive().await?;
        let pods = self.pods.state()?;
        if !pods.has_running_build() {
            return Ok(None);
        }
        let name = pods
            .only_job_name()
            .context("expected exactly one build Pod")?;
        Ok(Some(name.to_owned()))
    }

    pub(super) async fn mark_restart(&mut self) -> Result<()> {
        self.alive().await?;
        self.pods.state()?.restart_boundary()
    }

    pub(super) async fn settled(&mut self) -> Result<bool> {
        self.alive().await?;
        Ok(self.pods.state()?.all_deleted() && self.jobs.state()?.settled())
    }

    pub(super) async fn finish(
        mut self,
        scenario: Scenario,
        overhead: u64,
        poll: Duration,
    ) -> Result<Outcome> {
        let end = Instant::now() + Duration::from_secs(90);
        while !self.settled().await? {
            ensure!(
                Instant::now() < end,
                "native Job, Pod or scratch did not retire before the deadline"
            );
            sleep(poll).await;
        }
        self.alive().await?;
        let pods = self.pods.state()?;
        let jobs = self.jobs.state()?;
        let summary = pods.validate(scenario, overhead)?;
        let attempts: Vec<_> = pods.attempts().collect();
        ensure!(
            attempts.len() == jobs.uids.len()
                && pods
                    .job_owners()
                    .all(|(name, uid)| jobs.uids.get(name).is_some_and(|job| job == uid)),
            "Kubernetes Job creation does not match the observed OBS attempts"
        );
        Ok(Outcome {
            summary,
            attempts,
            limits: pods.attempt_limits().collect(),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScratchPin {
    pub(super) runtime: String,
    pub(super) profile_digest: String,
    pub(super) node_name: String,
    pub(super) node_uid: String,
    pub(super) boot_id: String,
    broker_url: String,
    input_bytes: u64,
    output_bytes: u64,
    geometry: BTreeMap<u64, Geometry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Geometry {
    length: u64,
    advertised_blocks: u64,
    free_blocks: u64,
    inodes: u64,
    journal_blocks: u64,
}

impl ScratchPin {
    pub(super) fn load(work: &Path) -> Result<Self> {
        serde_json::from_slice(&fs::read(work.join("scratch.json"))?)
            .context("invalid certified scratch scope")
    }

    fn verify_mounts(&self, status: &Value, id: &str, job: &str, pod: &str) -> Result<u64> {
        let evidence = status["evidence"]
            .as_array()
            .context("missing native D/I/A evidence")?;
        ensure!(
            evidence.len() == 3
                && status["jobUID"] == job
                && status["podUID"] == pod
                && hex_id(&status["evidenceRevision"]),
            "native release did not bind the watched Job and Pod to three mounts"
        );
        let disk = decimal(&evidence[0]["bytes"]).context("missing native D grant")?;
        for (i, ((role, path, bytes), mount)) in [
            ("D", "/work", disk),
            ("I", "/input", self.input_bytes),
            ("A", "/output", self.output_bytes),
        ]
        .into_iter()
        .zip(evidence)
        .enumerate()
        {
            let geometry = self
                .geometry
                .get(&bytes)
                .context("uncertified native grant")?;
            ensure!(
                mount["reservationID"] == id
                    && mount["jobUID"] == job
                    && mount["podUID"] == pod
                    && mount["nodeUID"] == self.node_uid
                    && mount["bootID"] == self.boot_id
                    && mount["profileDigest"] == self.profile_digest
                    && mount["role"] == role
                    && hex_id(&mount["attemptNonce"])
                    && mount["attemptNonce"] == evidence[0]["attemptNonce"]
                    && mount["readOnly"] == (role == "I")
                    && decimal(&mount["bytes"]) == Some(bytes)
                    && decimal(&mount["blockSize"]) == Some(4096)
                    && geometry.advertised_blocks.checked_mul(4096) == Some(bytes)
                    && decimal(&mount["length"]) == Some(geometry.length)
                    && decimal(&mount["freeBlocks"]) == Some(geometry.free_blocks)
                    && decimal(&mount["inodes"]) == Some(geometry.inodes)
                    && decimal(&mount["journalBlocks"]) == Some(geometry.journal_blocks)
                    && decimal(&mount["mountID"]).is_some_and(|id| id != 0)
                    && decimal(&mount["major"]).is_some_and(|major| major != 0)
                    && decimal(&mount["minor"]).is_some()
                    && ["lvUUID", "fsUUID"]
                        .iter()
                        .all(|key| { mount[key].as_str().is_some_and(|uuid| !uuid.is_empty()) })
                    && evidence[..i].iter().all(|other| {
                        other["lvUUID"] != mount["lvUUID"]
                            && other["fsUUID"] != mount["fsUUID"]
                            && other["mountID"] != mount["mountID"]
                            && (other["major"] != mount["major"]
                                || other["minor"] != mount["minor"])
                    }),
                "native released mount identity or calibrated geometry does not match role {role}"
            );
            ensure!(
                match self.runtime.as_str() {
                    "obsr-scratch-userns" =>
                        mount["mountMode"] == "userns-idmapped-ext4" && mount["kata"].is_null(),
                    "obsr-scratch-kata" => {
                        mount["mountMode"] == "kata_virtio_blk"
                            && mount["kata"]["guestPath"] == path
                            && decimal(&mount["kata"]["guestDeviceBytes"]) == Some(geometry.length)
                            && mount["kata"]["sandboxID"] == evidence[0]["kata"]["sandboxID"]
                            && mount["kata"]["sandboxID"]
                                .as_str()
                                .is_some_and(|id| id.len() == 64)
                            && mount["kata"]["serial"]
                                .as_str()
                                .is_some_and(|serial| !serial.is_empty())
                            && evidence[..i]
                                .iter()
                                .all(|other| other["kata"]["serial"] != mount["kata"]["serial"])
                    }
                    _ => false,
                },
                "released native mount does not match the certified runtime for role {role}"
            );
        }
        Ok(disk)
    }
}

fn decimal(value: &Value) -> Option<u64> {
    let raw = value.as_str()?;
    (!raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()))
        .then(|| raw.parse().ok())
        .flatten()
}

fn hex_id(value: &Value) -> bool {
    value.as_str().is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

async fn broker_status(pin: &ScratchPin, work: &Path, reservation: &str) -> Result<Value> {
    let output = Command::new("curl")
        .args([
            "--disable",
            "--fail",
            "--silent",
            "--noproxy",
            "*",
            "--max-time",
            "5",
        ])
        .current_dir(work.join(".obsr-pod-worker-vm"))
        .args(["--unix-socket", "broker.sock"])
        .arg("--cacert")
        .arg(work.join("private/scratch-worker/ca.crt"))
        .arg("--cert")
        .arg(work.join("private/scratch-worker/identity.pem"))
        .args(["--proto", "=https"])
        .arg(format!("{}/v1/reservations/{reservation}", pin.broker_url))
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await?;
    ensure!(
        output.status.success(),
        "native broker status request failed"
    );
    serde_json::from_slice(&output.stdout).context("invalid native broker status response")
}

async fn disk_probe(work: &Path, namespace: &str, pod: &str) -> Result<Option<u64>> {
    let mut command = Command::new("kubectl");
    command
        .arg("--kubeconfig")
        .arg(work.join("kubeconfig"))
        .args([
            "-n",
            namespace,
            "logs",
            pod,
            "-c",
            "build",
            "--tail=64",
            "--limit-bytes=8192",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = timeout(Duration::from_secs(5), command.output()).await??;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let (_, bytes) = line.split_once("obsr-qa native D ENOSPC bytes=")?;
            bytes.trim().parse().ok()
        }))
}

async fn observe_scratch(
    pin: ScratchPin,
    work: PathBuf,
    namespace: String,
    state: Arc<Mutex<Evidence>>,
    probe: bool,
) -> Result<()> {
    let lock = || {
        state
            .lock()
            .map_err(|_| anyhow::anyhow!("scratch evidence state poisoned"))
    };
    loop {
        let pending: Vec<_> = lock()?
            .reservations()
            .map(|r| {
                (
                    r.id.to_owned(),
                    r.job_uid.to_owned(),
                    r.pod_uid.to_owned(),
                    (probe && !r.probe_seen).then(|| r.name.to_owned()),
                )
            })
            .collect();
        for (id, job, pod, probe_for) in pending {
            let status = broker_status(&pin, &work, &id).await?;
            match status["status"].as_str() {
                Some("ReleasedForRun") if status["consumed"] == true => {
                    let disk = pin.verify_mounts(&status, &id, &job, &pod)?;
                    lock()?.released(&id, disk)?;
                }
                Some("Erased") => {
                    // The broker reaches Erased only after verified unpublish,
                    // mappings/volumes removal and durable capacity refund.
                    ensure!(
                        status["jobUID"] == job
                            && status["podUID"] == pod
                            && status["evidence"].as_array().is_some_and(Vec::is_empty),
                        "scratch erase tombstone does not match the watched attempt"
                    );
                    lock()?.reclaimed(&id)?;
                    continue;
                }
                Some("Reserved" | "Bound" | "Published" | "ReleasedForRun" | "Revoking") => {}
                _ => bail!("unknown native scratch phase"),
            }
            if let Some(name) = probe_for
                && let Some(bytes) = disk_probe(&work, &namespace, &name).await?
            {
                lock()?.exhausted(&id, bytes)?;
            }
        }
        sleep(Duration::from_millis(400)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn release_requires_each_certified_distinct_filesystem_bound_to_the_watched_pod() -> Result<()>
    {
        let pin = ScratchPin {
            runtime: "obsr-scratch-userns".into(),
            profile_digest: "profile".into(),
            node_name: "worker".into(),
            node_uid: "node".into(),
            boot_id: "boot".into(),
            broker_url: "https://192.168.252.2:9443".into(),
            input_bytes: 32768,
            output_bytes: 32768,
            geometry: BTreeMap::from([(
                32768,
                Geometry {
                    length: 40960,
                    advertised_blocks: 8,
                    free_blocks: 7,
                    inodes: 2,
                    journal_blocks: 1,
                },
            )]),
        };
        let id = "1".repeat(32);
        let mounts: Vec<_> = ["D", "I", "A"]
            .into_iter()
            .enumerate()
            .map(|(i, role)| {
                json!({
                    "reservationID": id, "jobUID": "job", "podUID": "pod",
                    "nodeUID": "node", "bootID": "boot", "profileDigest": "profile",
                    "role": role, "attemptNonce": "2".repeat(32), "readOnly": role == "I",
                    "bytes": "32768", "blockSize": "4096", "length": "40960", "freeBlocks": "7",
                    "inodes": "2", "journalBlocks": "1", "mountID": (10 + i).to_string(),
                    "major": "253", "minor": i.to_string(), "lvUUID": format!("lv-{i}"),
                    "fsUUID": format!("fs-{i}"), "mountMode": "userns-idmapped-ext4",
                })
            })
            .collect();
        let status = json!({
            "jobUID": "job", "podUID": "pod", "evidenceRevision": "3".repeat(32), "evidence": mounts
        });
        assert_eq!(pin.verify_mounts(&status, &id, "job", "pod")?, 32768);
        for (pointer, bad) in [
            ("/evidence/0/length", json!("45056")),
            ("/evidence/1/readOnly", json!(false)),
            ("/evidence/1/minor", json!("0")),
            ("/evidence/2/podUID", json!("replacement")),
            ("/evidence/0/bootID", json!("different-boot")),
        ] {
            let mut invalid = status.clone();
            *invalid
                .pointer_mut(pointer)
                .context("fixture field missing")? = bad;
            assert!(
                pin.verify_mounts(&invalid, &id, "job", "pod").is_err(),
                "{pointer}"
            );
        }
        Ok(())
    }
}
