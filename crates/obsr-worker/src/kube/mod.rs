//! Kubernetes controller; the API identity never leaves this process.

mod execution;
mod manifest;
mod monitor;
mod scratch;
mod state;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, HashSet},
    fs, io,
    net::IpAddr,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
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

use crate::slot::{DrainCause, Event, Job};

const OWNER: &str = "obsr.build/owner";
const PREFLIGHT_JOB: &str = "obsrb-preflight";
const POLL: Duration = Duration::from_secs(1);

pub(crate) use execution::{Completion, Report};
pub(crate) use scratch::{CAPABILITY as NATIVE_CAPABILITY, NativePod};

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
    pub(crate) native: Option<NativePod>,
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
    pub(crate) fn is_kata(&self) -> bool {
        self.runtime_class.is_some()
            || self
                .native
                .as_ref()
                .is_some_and(|native| native.runtime == obsr_scratch::admission::KATA_RUNTIME)
    }

    pub(crate) fn validate(&self, origins: &[String]) -> Result<()> {
        ensure!(
            dns_label(&self.namespace) && dns_label(&self.owner),
            "invalid Kubernetes namespace or owner label"
        );
        ensure!(
            self.runtime_class.as_deref().is_none_or(|runtime| {
                dns_label(runtime)
                    && !matches!(
                        runtime,
                        obsr_scratch::admission::USERNS_RUNTIME
                            | obsr_scratch::admission::KATA_RUNTIME
                    )
            }),
            "invalid Kubernetes RuntimeClass"
        );
        ensure!(
            self.is_kata() || self.apparmor_profile.is_some(),
            "userns Kubernetes builds require a Localhost AppArmor profile"
        );
        ensure!(
            self.apparmor_profile
                .as_deref()
                .is_none_or(|name| name == "obsr-pod-build"),
            "Kubernetes AppArmor profile must be obsr-pod-build"
        );
        if let Some(native) = &self.native {
            ensure!(
                self.namespace == scratch::NAMESPACE && self.runtime_class.is_none(),
                "native scratch requires the dedicated namespace and runtime setting"
            );
            native.validate()?;
        }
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
            (1..=i64::MAX as u64 / crate::resources::MIB).contains(&self.disk_overhead_mib)
                && self.native.as_ref().is_none_or(|native| {
                    (self.disk_overhead_mib * crate::resources::MIB)
                        .checked_add(native.disk_overhead(None))
                        .is_some_and(|bytes| bytes < i64::MAX as u64)
                }),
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
    scratch: Option<scratch::Scratch>,
    _scratch_writer: Option<fs::File>,
    native_quarantined: AtomicBool,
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
        let scratch_writer = if cfg.native.is_some() {
            use std::os::unix::fs::OpenOptionsExt as _;
            let writer = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(root.join(".scratch-writer"))?;
            writer
                .try_lock()
                .context("another controller owns the native scratch state")?;
            Some(writer)
        } else {
            None
        };
        Ok(Self {
            client,
            cfg: cfg.clone(),
            root,
            scratch: cfg.native.as_ref().map(scratch::Scratch::new).transpose()?,
            _scratch_writer: scratch_writer,
            native_quarantined: AtomicBool::new(false),
        })
    }

    pub(crate) fn native_quarantined(&self) -> bool {
        self.native_quarantined.load(Ordering::Acquire)
    }

    pub(crate) fn recipe_check_profile(&self) -> Option<(&str, &str, &str)> {
        let native = self
            .cfg
            .native
            .as_ref()
            .filter(|_| !self.native_quarantined())?;
        Some((&native.runtime, &native.profile_digest, &self.cfg.image))
    }

    fn quarantine_native(
        &self,
        job: &Job,
        events: &tokio::sync::mpsc::UnboundedSender<Event>,
        cause: DrainCause,
    ) {
        if !self.native_quarantined.swap(true, Ordering::AcqRel) {
            job.drain_host(events, cause);
        }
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
        if self.cfg.native.is_some() {
            let webhook = self
                .client
                .get(&format!(
                    "{api}/validatingwebhookconfigurations/obsr-scratch-native"
                ))
                .await
                .context("missing native scratch admission webhook")?;
            let hooks = webhook["webhooks"]
                .as_array()
                .context("missing scratch admission hooks")?;
            let service = json!({
                "name":"obsr-scratch-webhook", "namespace":"obsr-scratch-system",
                "port":443, "path":"/validate"
            });
            ensure!(
                hooks.iter().any(|hook| {
                    hook["name"] == "native.scratch.obsr.build" && hook["failurePolicy"] == "Fail"
                        && hook["clientConfig"]["service"] == service
                        && hook["namespaceSelector"].as_object().is_none_or(serde_json::Map::is_empty)
                        && hook["objectSelector"].as_object().is_none_or(serde_json::Map::is_empty)
                        && hook["matchPolicy"] == "Exact"
                        && hook["rules"] == json!([
                            {"operations":["CREATE","UPDATE"],"apiGroups":["batch"],"apiVersions":["v1"],
                                "resources":["jobs"],"scope":"Namespaced"},
                            {"operations":["CREATE","UPDATE"],"apiGroups":[""],"apiVersions":["v1"],
                                "resources":["pods","pods/ephemeralcontainers","pods/resize"],"scope":"Namespaced"},
                            {"operations":["CONNECT"],"apiGroups":[""],"apiVersions":["v1"],
                                "resources":["pods/exec","pods/attach","pods/portforward"],"scope":"Namespaced"}
                        ])
                }),
                "native scratch admission webhook is not enforced"
            );
            let policy = self
                .client
                .get(&format!(
                    "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies/{}",
                    self.cfg.namespace,
                    scratch::NAMESPACE
                ))
                .await
                .context("missing native scratch workload network policy")?;
            let policy = &policy["spec"];
            let cidr = format!("{}/32", self.cfg.storage_ip);
            ensure!(
                policy["podSelector"] == json!({})
                    && policy["policyTypes"] == json!(["Ingress", "Egress"])
                    && (policy["ingress"].is_null() || policy["ingress"] == json!([]))
                    && policy["egress"]
                        == json!([
                            {"to":[{"ipBlock":{"cidr":cidr}}],"ports":[{"port":443,"protocol":"TCP"}]}
                        ]),
                "native scratch workload NetworkPolicy differs from the pinned boundary"
            );
            return Ok(());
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
        let native = self.cfg.native.as_ref();
        let Some(class) = native
            .map(|cfg| &cfg.runtime)
            .or(self.cfg.runtime_class.as_ref())
        else {
            return Ok(ResourceVector::default());
        };
        let class = self
            .client
            .get(&format!("/apis/node.k8s.io/v1/runtimeclasses/{class}"))
            .await?;
        if let Some(native) = native {
            ensure!(
                class["handler"] == native.runtime,
                "invalid scratch RuntimeClass handler"
            );
            if !self.cfg.is_kata() {
                ensure!(
                    class["overhead"]["podFixed"].is_null(),
                    "unexpected userns RuntimeClass overhead"
                );
                return Ok(ResourceVector::default());
            }
        }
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
        if self.scratch.is_some() {
            return self.native_preflight().await;
        }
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
        ensure!(
            !self.native_quarantined(),
            "native RPM profile is quarantined"
        );
        state::initialize(&self.slot_root(slot), assign)
    }

    pub(crate) fn persist_lease(&self, slot: u32, lease_id: u64) -> Result<()> {
        state::lease(&self.slot_root(slot), lease_id)
    }

    pub(crate) fn forget(&self, slot: u32) -> Result<()> {
        let path = self.slot_root(slot);
        ensure!(
            scratch::Attempt::load(&path)?.is_none(),
            "refusing to retire a slot whose native scratch cleanup is incomplete"
        );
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
            let current = job_name(assign.job_id, assign.attempt, progress.round);
            if let Some(attempt) = scratch::Attempt::load(&entry.path())? {
                ensure!(
                    self.cfg
                        .native
                        .as_ref()
                        .is_some_and(|cfg| cfg.matches(&self.cfg, &attempt, &current)),
                    "durable scratch attempt no longer matches the configured platform"
                );
            }
            active.insert(current);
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
                ensure!(
                    self.scratch.is_none() && !scratch_job(&job),
                    "owned scratch Job has no durable reservation intent; reconcile on its original node"
                );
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
        ensure!(
            !scratch_job(&job),
            "refusing to delete a native Job before scratch revoke"
        );
        self.delete_job_uid(name, uid(&job)?).await
    }

    async fn delete_job_uid(&self, name: &str, uid: &str) -> Result<()> {
        let options = json!({"propagationPolicy":"Foreground", "preconditions":{"uid":uid}});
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

    async fn native_preflight(&self) -> Result<()> {
        let (profile, broker) = self.native();
        // A previous shutdown may have left erasure outstanding. Complete
        // terminal cleanup before asking the broker to reserve canary capacity.
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .and_then(|slot| slot.parse::<u32>().ok())
                .is_none()
            {
                continue;
            }
            ensure!(entry.file_type()?.is_dir(), "invalid scratch slot state");
            let path = entry.path();
            if let Some(attempt) = scratch::Attempt::load(&path)?
                && (state::terminal(&path)? || attempt.request.expiry.0 <= state::now())
            {
                let assignment = state::load_assignment(&path)?;
                self.retire_scratch(&path, &job_name(assignment.job_id, assignment.attempt, 0))
                    .await?;
            }
        }
        let root = self.root.join(".scratch-preflight");
        match fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => fs::File::open(&self.root)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                ensure!(
                    root.symlink_metadata()?.is_dir(),
                    "invalid native preflight state"
                );
            }
            Err(error) => return Err(error.into()),
        }
        self.retire_scratch(&root, PREFLIGHT_JOB).await?;
        let deadline = Instant::now() + Duration::from_secs(150);
        let result = async {
            let node = self.native_node(profile).await?;
            profile.boot(&node)?;
            let mut attempt = profile.plan(
                &self.cfg,
                PREFLIGHT_JOB.to_owned(),
                None,
                state::now() + 150,
            );
            attempt.save(&root)?;
            attempt.id = Some(broker.reserve(&attempt.request).await?);
            attempt.save(&root)?;
            let name = PREFLIGHT_JOB;
            let reservation = attempt.id()?.to_string();
            let unreserved = manifest::native_preflight(
                &self.cfg,
                &obsr_scratch::protocol::Id::new_random().to_string(),
                &profile.node_name,
            );
            ensure!(
                matches!(
                    self.client
                        .request(
                            Method::POST,
                            &self.collection("jobs"),
                            &[("dryRun", "All")],
                            Some(&unreserved),
                            None
                        )
                        .await,
                    Err(Error::Status(
                        StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY
                    ))
                ),
                "native scratch admission did not reject an unreserved Job"
            );
            let job = self
                .create(
                    "jobs",
                    name,
                    &manifest::native_preflight(&self.cfg, &reservation, &profile.node_name),
                )
                .await?;
            self.register_scratch(&root, &mut attempt, &job).await?;
            let mut consumed = false;
            loop {
                if let Some(pod) = self.pod(name, uid(&job)?).await? {
                    if !consumed {
                        consumed = self
                            .scratch_gate(&root, &mut attempt, &pod, state::now(), None)
                            .await?;
                    }
                    match monitor::classify(&pod).outcome {
                        monitor::Outcome::Succeeded if consumed => return Ok(()),
                        monitor::Outcome::Running
                        | monitor::Outcome::Unschedulable
                        | monitor::Outcome::ImagePull => {}
                        _ => bail!("native scratch preflight failed"),
                    }
                }
                ensure!(
                    Instant::now() < deadline,
                    "native scratch preflight timed out"
                );
                time::sleep(POLL).await;
            }
        }
        .await;
        let cleanup = self.retire_scratch(&root, PREFLIGHT_JOB).await;
        cleanup?;
        result
    }

    fn native(&self) -> (&NativePod, &scratch::Scratch) {
        (
            self.cfg
                .native
                .as_ref()
                .expect("native scratch uses a configured profile"),
            self.scratch
                .as_ref()
                .expect("native scratch uses a configured broker"),
        )
    }

    async fn native_node(&self, profile: &NativePod) -> Result<Value> {
        Ok(self
            .client
            .get(&format!("/api/v1/nodes/{}", profile.node_name))
            .await?)
    }

    async fn register_scratch(
        &self,
        root: &std::path::Path,
        attempt: &mut scratch::Attempt,
        job: &Value,
    ) -> Result<()> {
        ensure!(
            attempt.owns_job(job)?,
            "scratch reservation does not own the Job"
        );
        let uid = uid(job)?;
        if attempt.job_uid.is_none() {
            attempt.job_uid = Some(uid.to_owned());
            attempt.save(root)?;
        }
        self.native().1.register(attempt.id()?, uid).await
    }

    async fn scratch_gate(
        &self,
        root: &std::path::Path,
        attempt: &mut scratch::Attempt,
        pod: &Value,
        now: u64,
        job: Option<&crate::slot::Job>,
    ) -> Result<bool> {
        let (profile, broker) = self.native();
        let id = attempt.id()?;
        let status = broker.status(id).await?;
        let node = self.native_node(profile).await?;
        let boot = profile.boot(&node)?;
        if let Some(release) = status.verify(profile, attempt, pod, boot, now)? {
            attempt.release = Some(release);
            attempt.save(root)?;
            let release = attempt
                .release
                .as_ref()
                .context("missing durable scratch release")?;
            if let Some(job) = job {
                let lease = job
                    .current_lease()
                    .context("scratch release requires a live lease")?;
                time::timeout_at(lease.deadline, broker.release(id, release))
                    .await
                    .context("lease expired while releasing scratch")??;
            } else {
                broker.release(id, release).await?;
            }
        }
        Ok(status.consumed)
    }

    async fn retire_scratch(&self, root: &std::path::Path, name: &str) -> Result<()> {
        let Some(mut attempt) = scratch::Attempt::load(root)? else {
            ensure!(
                self.get("jobs", name).await?.is_none(),
                "native Job lacks scratch cleanup intent"
            );
            return Ok(());
        };
        let profile = self
            .cfg
            .native
            .as_ref()
            .context("cannot retire scratch without original platform configuration")?;
        ensure!(
            profile.matches(&self.cfg, &attempt, name),
            "cannot retire scratch on a different platform or Job"
        );
        let broker = self.native().1;
        if attempt.id.is_none() {
            // A cancelled or lost reserve reply is not proof that nothing was allocated.
            match broker.reserve(&attempt.request).await {
                Ok(id) => {
                    attempt.id = Some(id);
                    attempt.save(root)?;
                }
                Err(error)
                    if matches!(
                        error.downcast_ref::<obsr_scratch::protocol::Error>(),
                        Some(
                            obsr_scratch::protocol::Error::Expired
                                | obsr_scratch::protocol::Error::Capacity
                                | obsr_scratch::protocol::Error::Geometry
                        )
                    ) =>
                {
                    ensure!(
                        self.get("jobs", name).await?.is_none(),
                        "native Job lacks a reservation"
                    );
                    return scratch::Attempt::clear(root);
                }
                Err(error) => return Err(error),
            }
        }
        let id = attempt.id()?;
        broker.revoke(id).await?;
        if let Some(job) = self.get("jobs", name).await? {
            ensure!(
                attempt.owns_job(&job)?,
                "refusing to delete a different native Job"
            );
            self.delete_job_uid(name, uid(&job)?).await?;
            self.wait_removed(name, Instant::now() + Duration::from_secs(60))
                .await?;
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        while !broker.status(id).await?.erased() {
            ensure!(
                Instant::now() < deadline,
                "native scratch erasure has not completed"
            );
            time::sleep(POLL).await;
        }
        scratch::Attempt::clear(root)
    }
}

fn scratch_job(job: &Value) -> bool {
    let pod = &job["spec"]["template"]["spec"];
    matches!(
        pod["runtimeClassName"].as_str(),
        Some(obsr_scratch::admission::USERNS_RUNTIME | obsr_scratch::admission::KATA_RUNTIME)
    ) || pod["volumes"].as_array().is_some_and(|volumes| {
        volumes
            .iter()
            .any(|volume| volume["csi"]["driver"] == obsr_scratch::csi::DRIVER_NAME)
    })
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
