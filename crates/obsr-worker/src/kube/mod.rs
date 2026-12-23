//! Kubernetes controller; the API identity never leaves this process.

mod execution;
mod manifest;
mod monitor;
mod state;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, HashSet},
    fs, io,
    net::IpAddr,
    path::PathBuf,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use obsr_kube::{Client, Error};
use obsr_proto::worker::v1::{AssignJob, ResourceVector};
use reqwest::{Method, StatusCode};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::{self, Instant};
use url::Url;

const OWNER: &str = "obsr.build/owner";
const PREFLIGHT_JOB: &str = "obsrb-preflight";
const POLL: Duration = Duration::from_secs(1);

pub(crate) use execution::{Completion, Report};

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Kubernetes {
    pub(crate) namespace: String,
    pub(crate) owner: String,
    pub(crate) image: String,
    pub(crate) runtime_class: Option<String>,
    pub(crate) apparmor_profile: Option<String>,
    pub(crate) storage_ip: IpAddr,
    pub(crate) storage_hostname: String,
    pub(crate) node_selector: BTreeMap<String, String>,
    #[serde(default = "disk_reserve")]
    pub(crate) disk_overhead_mib: u64,
}

const fn disk_reserve() -> u64 {
    4096
}

fn dns_label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Kubernetes {
    pub(crate) fn validate(&self, origins: &[String]) -> Result<()> {
        ensure!(
            dns_label(&self.namespace) && dns_label(&self.owner),
            "invalid Kubernetes namespace or owner label"
        );
        ensure!(
            self.runtime_class.as_deref().is_none_or(dns_label),
            "invalid Kubernetes RuntimeClass"
        );
        ensure!(
            self.runtime_class.is_some() || self.apparmor_profile.is_some(),
            "userns Kubernetes builds require a Localhost AppArmor profile"
        );
        ensure!(
            self.apparmor_profile
                .as_deref()
                .is_none_or(|name| name == "obsr-pod-build"),
            "Kubernetes AppArmor profile must be obsr-pod-build"
        );
        let Some((repository, digest)) = self.image.rsplit_once("@sha256:") else {
            bail!("Kubernetes build image must be pinned by SHA-256 digest");
        };
        ensure!(
            !repository.is_empty()
                && repository.bytes().all(|c| c.is_ascii_graphic())
                && digest.len() == 64
                && digest.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid pinned Kubernetes build image"
        );
        ensure!(
            self.node_selector
                .get("obsr.io.node-restriction.kubernetes.io/build")
                .is_some_and(|label| !label.is_empty()),
            "Kubernetes requires a dedicated build node selector"
        );
        ensure!(
            (1..=i64::MAX as u64 / crate::resources::MIB).contains(&self.disk_overhead_mib),
            "invalid Kubernetes disk reserve"
        );
        ensure!(
            self.storage_ip.is_ipv4() && obsr_kube::usable_ip(self.storage_ip),
            "Kubernetes requires a usable pinned IPv4 storage address"
        );
        ensure!(
            self.storage_hostname.len() <= 253
                && self.storage_hostname.split('.').all(dns_label)
                && self.storage_hostname.parse::<IpAddr>().is_err(),
            "invalid Kubernetes storage hostname"
        );
        ensure!(
            !origins.is_empty()
                && origins.iter().all(|origin| Url::parse(origin)
                    .is_ok_and(|url| url.host_str() == Some(self.storage_hostname.as_str())
                        && url.port_or_known_default() == Some(443))),
            "Kubernetes storage origins must use the pinned HTTPS hostname on port 443"
        );
        Ok(())
    }
}

pub(crate) struct Controller {
    client: Client,
    cfg: Kubernetes,
    root: PathBuf,
}

impl Controller {
    pub(crate) async fn new(cfg: &Kubernetes, build_root: PathBuf) -> Result<Self> {
        let client =
            Client::in_cluster(|controller_namespace| controller_namespace != cfg.namespace)
                .await
                .context("loading Kubernetes API credentials")?;
        let controller = Self::with_client(cfg, build_root, client).await?;
        controller.verify_boundary().await?;
        Ok(controller)
    }

    async fn with_client(cfg: &Kubernetes, build_root: PathBuf, client: Client) -> Result<Self> {
        let version = client.get("/version").await?;
        let major = version["major"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok());
        let minor = version["minor"]
            .as_str()
            .and_then(|s| s.trim_end_matches('+').parse::<u32>().ok());
        ensure!(
            major.zip(minor).is_some_and(|v| v >= (1, 36)),
            "Kubernetes worker requires Kubernetes 1.36 or later"
        );
        let root = build_root.join("kubernetes");
        match fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => fs::File::open(build_root)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                ensure!(
                    root.symlink_metadata()?.is_dir(),
                    "invalid Kubernetes PVC state directory"
                );
            }
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            client,
            cfg: cfg.clone(),
            root,
        })
    }

    async fn verify_boundary(&self) -> Result<()> {
        let api = "/apis/admissionregistration.k8s.io/v1";
        for policy in ["job", "pod", "input", "ticket", "access"] {
            let name = format!("obsr-build-{}-{policy}", self.cfg.namespace);
            let definition = self
                .client
                .get(&format!("{api}/validatingadmissionpolicies/{name}"))
                .await
                .context("missing build admission policy")?;
            let binding = self
                .client
                .get(&format!("{api}/validatingadmissionpolicybindings/{name}"))
                .await
                .context("missing build admission binding")?;
            ensure!(
                definition["spec"]["failurePolicy"] == "Fail"
                    && definition["status"]["typeChecking"].is_object()
                    && definition["status"]["typeChecking"]["expressionWarnings"]
                        .as_array()
                        .is_none_or(Vec::is_empty)
                    && binding["spec"]["policyName"] == name
                    && binding["spec"]["validationActions"] == json!(["Deny"])
                    && binding["spec"]["matchResources"]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
                        == self.cfg.namespace,
                "Kubernetes build admission policy is not enforced"
            );
        }
        let base = format!(
            "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies",
            self.cfg.namespace
        );
        let deny = self
            .client
            .get(&format!("{base}/obsr-build-default-deny"))
            .await
            .context("missing Kubernetes build default-deny policy")?;
        let storage = self
            .client
            .get(&format!("{base}/obsr-build-storage"))
            .await
            .context("missing Kubernetes build storage policy")?;
        let deny = &deny["spec"];
        let storage = &storage["spec"];
        let cidr = format!("{}/32", self.cfg.storage_ip);
        let empty = |value: &Value| value.is_null() || value.as_array().is_some_and(Vec::is_empty);
        ensure!(
            deny["podSelector"] == json!({})
                && deny["policyTypes"] == json!(["Ingress", "Egress"])
                && empty(&deny["ingress"])
                && empty(&deny["egress"])
                && storage["podSelector"] == json!({"matchLabels":manifest::labels(&self.cfg)})
                && storage["policyTypes"] == json!(["Egress"])
                && storage["egress"]
                    == json!([{"to":[{"ipBlock":{"cidr":cidr}}], "ports":[{"port":443,"protocol":"TCP"}]}]),
            "Kubernetes build NetworkPolicy does not match the pinned storage boundary"
        );
        Ok(())
    }

    pub(crate) async fn overhead(&self) -> Result<ResourceVector> {
        let Some(class) = &self.cfg.runtime_class else {
            return Ok(ResourceVector::default());
        };
        let class = self
            .client
            .get(&format!("/apis/node.k8s.io/v1/runtimeclasses/{class}"))
            .await?;
        let fixed = &class["overhead"]["podFixed"];
        let memory_bytes = quantity(
            &fixed["memory"],
            &[("Ki", 1024), ("Mi", 1 << 20), ("Gi", 1 << 30)],
            1,
        )
        .context("unsupported Kata RuntimeClass memory overhead")?;
        ensure!(
            memory_bytes > 0,
            "Kata RuntimeClass must declare guest memory overhead"
        );
        let cpu_millis = quantity(&fixed["cpu"], &[("m", 1)], 1000)
            .context("unsupported Kata RuntimeClass CPU overhead")?;
        Ok(ResourceVector {
            cpu_millis,
            memory_bytes,
            disk_bytes: 0,
        })
    }

    pub(crate) async fn preflight(&self) -> Result<()> {
        self.delete_job(PREFLIGHT_JOB).await?;
        let deadline = Instant::now() + Duration::from_secs(150);
        self.wait_removed(PREFLIGHT_JOB, deadline).await?;
        let job = self
            .create("jobs", PREFLIGHT_JOB, &manifest::preflight(&self.cfg))
            .await?;
        let result = async {
            loop {
                if let Some(pod) = self.pod(PREFLIGHT_JOB, uid(&job)?).await? {
                    match monitor::classify(&pod).outcome {
                        monitor::Outcome::Succeeded => return Ok(()),
                        monitor::Outcome::Running
                        | monitor::Outcome::Unschedulable
                        | monitor::Outcome::ImagePull => {}
                        _ => bail!("Kubernetes build node preflight failed"),
                    }
                }
                ensure!(
                    Instant::now() < deadline,
                    "Kubernetes build node preflight timed out"
                );
                time::sleep(POLL).await;
            }
        }
        .await;
        let deleted = self.delete_job(PREFLIGHT_JOB).await;
        result?;
        deleted
    }

    pub(crate) fn slot_root(&self, slot: u32) -> PathBuf {
        self.root.join(slot.to_string())
    }

    pub(crate) fn initialize(&self, slot: u32, assign: &AssignJob) -> Result<()> {
        state::initialize(&self.slot_root(slot), assign)
    }

    pub(crate) fn persist_lease(&self, slot: u32, lease_id: u64) -> Result<()> {
        state::lease(&self.slot_root(slot), lease_id)
    }

    pub(crate) fn forget(&self, slot: u32) -> Result<()> {
        let path = self.slot_root(slot);
        let retired = tempfile::Builder::new()
            .prefix(".retired-")
            .tempdir_in(&self.root)?;
        match fs::rename(path, retired.path().join("slot")) {
            Ok(()) => {
                fs::File::open(&self.root)?.sync_all()?;
                retired.close()?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub(crate) async fn recover(&self) -> Result<Vec<(u32, AssignJob, bool)>> {
        let mut slots = Vec::new();
        let mut active = HashSet::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(index) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            ensure!(
                name == index.to_string().as_str() && entry.file_type()?.is_dir(),
                "unexpected Kubernetes slot state entry"
            );
            let assign = state::load_assignment(&entry.path())?;
            let progress = state::Progress::load(&entry.path())?;
            active.insert(job_name(assign.job_id, assign.attempt, progress.round));
            slots.push((index, assign, progress.started));
        }
        let selector = format!("{OWNER}={}", self.cfg.owner);
        for job in self
            .client
            .list(
                &self.collection("jobs"),
                &[("labelSelector", &selector)],
                None,
            )
            .await?
        {
            let name = name(&job)?;
            if !active.contains(name) {
                self.delete_job(name).await?;
            }
        }
        slots.sort_unstable_by_key(|(slot, _, _)| *slot);
        Ok(slots)
    }

    fn collection(&self, kind: &str) -> String {
        let api = if kind == "jobs" {
            "/apis/batch/v1"
        } else {
            "/api/v1"
        };
        format!("{api}/namespaces/{}/{kind}", self.cfg.namespace)
    }

    fn resource(&self, kind: &str, name: &str) -> String {
        format!("{}/{name}", self.collection(kind))
    }

    fn own(&self, object: &Value, expected: &str) -> Result<()> {
        ensure!(
            name(object)? == expected
                && object["metadata"]["labels"][OWNER].as_str() == Some(self.cfg.owner.as_str()),
            "Kubernetes object is not owned by this controller"
        );
        Ok(())
    }

    async fn get(&self, kind: &str, expected: &str) -> Result<Option<Value>> {
        match self.client.get(&self.resource(kind, expected)).await {
            Ok(object) => {
                self.own(&object, expected)?;
                Ok(Some(object))
            }
            Err(Error::Status(StatusCode::NOT_FOUND)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    async fn create(&self, kind: &str, expected: &str, body: &Value) -> Result<Value> {
        match self
            .client
            .request(Method::POST, &self.collection(kind), &[], Some(body), None)
            .await
        {
            Ok(response) => {
                let object = obsr_kube::decode(response).await?;
                self.own(&object, expected)?;
                Ok(object)
            }
            Err(Error::Status(StatusCode::CONFLICT)) => self
                .get(kind, expected)
                .await?
                .context("Kubernetes object disappeared during creation"),
            Err(error) => Err(error.into()),
        }
    }

    async fn pod(&self, job: &str, job_uid: &str) -> Result<Option<Value>> {
        let selector = format!(
            "batch.kubernetes.io/job-name={job},{OWNER}={}",
            self.cfg.owner
        );
        let mut pods = self
            .client
            .list(
                &self.collection("pods"),
                &[("labelSelector", &selector)],
                None,
            )
            .await?;
        pods.retain(|pod| has_owner(pod, job_uid));
        ensure!(
            pods.len() <= 1,
            "multiple Pods for one Kubernetes execution"
        );
        Ok(pods.pop())
    }

    async fn delete_job(&self, name: &str) -> Result<()> {
        let Some(job) = self.get("jobs", name).await? else {
            return Ok(());
        };
        let options = json!({"propagationPolicy":"Foreground", "preconditions":{"uid":uid(&job)?}});
        match self
            .client
            .request(
                Method::DELETE,
                &self.resource("jobs", name),
                &[],
                Some(&options),
                None,
            )
            .await
        {
            Ok(_) | Err(Error::Status(StatusCode::NOT_FOUND)) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    async fn wait_removed(&self, name: &str, deadline: Instant) -> Result<()> {
        while self.get("jobs", name).await?.is_some() {
            ensure!(
                Instant::now() < deadline,
                "Kubernetes Job deletion did not complete"
            );
            time::sleep(POLL).await;
        }
        Ok(())
    }
}

use std::os::unix::fs::DirBuilderExt as _;

fn job_name(job: u64, attempt: u32, round: u8) -> String {
    format!("obsrb-{job:x}-{attempt:x}-{round}")
}

fn name(object: &Value) -> Result<&str> {
    object["metadata"]["name"]
        .as_str()
        .filter(|name| dns_label(name))
        .context("invalid Kubernetes object name")
}

fn uid(object: &Value) -> Result<&str> {
    object["metadata"]["uid"]
        .as_str()
        .filter(|value| !value.is_empty())
        .context("missing Kubernetes object UID")
}

fn has_owner(object: &Value, owner: &str) -> bool {
    object["metadata"]["ownerReferences"]
        .as_array()
        .is_some_and(|refs| {
            refs.iter().any(|reference| {
                reference["uid"].as_str() == Some(owner) && reference["kind"] == "Job"
            })
        })
}

fn quantity(value: &Value, suffixes: &[(&str, u64)], base: u64) -> Option<u64> {
    if value.is_null() {
        return Some(0);
    }
    let text = value.as_str()?;
    let (digits, scale) = suffixes
        .iter()
        .find_map(|(suffix, factor)| text.strip_suffix(suffix).map(|n| (n, *factor)))
        .unwrap_or((text, base));
    digits.parse::<u64>().ok()?.checked_mul(scale)
}
