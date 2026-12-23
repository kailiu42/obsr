//! Kubernetes isolation policy and fixed templates for sandbox workloads.

use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, ready};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use obsr_kube::{Client, Error, METADATA, METADATA_LIST, ca_certificates, decode, usable_ip};
use obsr_model::service::ServiceProgram;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

const APP: &str = "obsr-source-service-job";
const INSTANCE: &str = "app.kubernetes.io/instance";
const NAME: &str = "app.kubernetes.io/name";
const NETWORK: &str = "obsr.io/network";
const WORKLOAD: &str = "obsr.io/workload";
const NODE_LABEL: &str = "obsr.io.node-restriction.kubernetes.io/source-service";
const PIDS_ATTESTATION: &str = "obsr.io/pod-pids-limit";
const TICKET_CA: &str = "source-service-transfer-ca";
const JOB_PREFIX: &str = "obsr-ss-";
const CREATE: &[(&str, &str)] = &[("fieldValidation", "Strict")];
const DRY_RUN: &[(&str, &str)] = &[("fieldValidation", "Strict"), ("dryRun", "All")];
const RUNNER: &str = "/usr/bin/obsr-service-runner";
const SERVICE_WRAPPER: &str = "/usr/bin/obsr-source-service";
const LAYER_FETCH: &str = "/usr/bin/obsr-layer-fetch";
const SCM_BRIDGE: &str = "/usr/bin/obsr-scm-bridge";
const GRACE: u64 = 5;
const TTL: u64 = 60;
const POLL: Duration = Duration::from_secs(1);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(25);
const INPUT_BYTES: u64 = 512 * 1024 * 1024;
const OUTPUT_BYTES: u64 = 896 * 1024 * 1024;
const LAYER_OUTPUT_FILES: u32 = 4;
pub(crate) const SCM_OUTPUT_FILES: u32 = 4096;
pub(crate) const SCM_PROXY_PORT: u16 = 8446;
const MAX_DEADLINE_SECONDS: u32 = 300;
const MAX_PIDS: u16 = 128;
const EXIT_TRANSFER_LIMIT: u64 = 42;
const EXIT_TRANSFER_VERIFICATION: u64 = 43;
const MAX_ARG_BYTES: usize = 64 * 1024;

/// Trusted deployment settings, independent of the package's service definition.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KubeConfig {
    pub(crate) namespace: String,
    pub(crate) controller_namespace: String,
    pub(crate) release: String,
    pub(crate) runtime_class: String,
    pub(crate) runtime_handler: String,
    pub(crate) transfer_service: String,
    pub(crate) transfer_url: String,
    pub(crate) transfer_ip: IpAddr,
    pub(crate) runner_image: String,
    pub(crate) offline_image: String,
    pub(crate) download_image: String,
    pub(crate) layer_image: Option<String>,
    pub(crate) proxy: Option<DownloadProxy>,
    pub(crate) file_bytes: u64,
    pub(crate) file_count: u32,
    pub(crate) deadline_seconds: u32,
}

/// The only extra network destination permitted for downloads or Layer fetches.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DownloadProxy {
    pub(crate) service: String,
    pub(crate) url: String,
    pub(crate) ip: IpAddr,
    pub(crate) namespace: String,
    pub(crate) pod_selector: BTreeMap<String, String>,
    pub(crate) port: u16,
}

/// A validated upstream executable and its already validated argument vector.
pub(crate) struct JobStep {
    program: ServiceProgram,
    args: Vec<String>,
}

impl JobStep {
    /// Bound the literal arguments before any Job in the plan can start.
    pub(crate) fn new(program: ServiceProgram, args: Vec<String>) -> Result<Self> {
        let valid = args.iter().try_fold(0usize, |total, argument| {
            if argument.contains('\0') {
                return None;
            }
            total
                .checked_add(argument.len() + 1)
                .filter(|&n| n <= MAX_ARG_BYTES)
        });
        valid.ok_or(JobError::Policy)?;
        Ok(Self { program, args })
    }

    pub(crate) fn program(&self) -> ServiceProgram {
        self.program
    }

    pub(crate) fn args(&self) -> &[String] {
        &self.args
    }
}

/// One-shot tickets and the independent budget for the send container.
pub(crate) struct TransferTickets<'a> {
    pub(crate) input: &'a str,
    pub(crate) output: &'a str,
    pub(crate) output_file_bytes: u64,
    pub(crate) output_file_count: u32,
}

/// A classified failure with no credentials, command lines, or response bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JobError {
    Infrastructure,
    Policy,
    Limit,
    Verification,
    Service,
    Cancelled,
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Infrastructure => "source service job infrastructure failed",
            Self::Policy => "source service job isolation policy rejected",
            Self::Limit => "source service job resource limit exceeded",
            Self::Verification => "source service transfer failed verification",
            Self::Service => "source service executable failed",
            Self::Cancelled => "source service job cancelled",
        })
    }
}

impl std::error::Error for JobError {}

impl From<Error> for JobError {
    fn from(error: Error) -> Self {
        match error {
            Error::Status(StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY)
            | Error::InvalidConfig
            | Error::UnexpectedKind => Self::Policy,
            Error::Environment | Error::Transport | Error::Status(_) | Error::Response => {
                Self::Infrastructure
            }
        }
    }
}

type Result<T> = std::result::Result<T, JobError>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workload {
    SourceService,
    LayerSync,
}

impl Workload {
    fn label(self) -> &'static str {
        match self {
            Self::SourceService => "source-service",
            Self::LayerSync => "layer-sync",
        }
    }
}

enum Work {
    SourceService(JobStep),
    LayerSync,
    ScmBridge,
}

struct PossibleOrphan<'a>(Option<&'a AtomicBool>);

impl PossibleOrphan<'_> {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for PossibleOrphan<'_> {
    fn drop(&mut self) {
        if let Some(dirty) = self.0 {
            dirty.store(true, Ordering::Relaxed);
        }
    }
}

impl Work {
    fn workload(&self) -> Workload {
        match self {
            Self::SourceService(_) => Workload::SourceService,
            Self::LayerSync | Self::ScmBridge => Workload::LayerSync,
        }
    }
}

/// Sandbox policy and Job lifecycle for the configured Kubernetes namespace.
pub(crate) struct Kube {
    client: Client,
    config: KubeConfig,
    transfer_host: String,
    proxy_host: Option<String>,
    workload: Workload,
    // Sweeps must wait for every foreground Job, not just the one that failed.
    active: RwLock<()>,
    dirty: AtomicBool,
}

impl Kube {
    /// Connect only to the in-cluster service IP, using its projected trust roots.
    pub(crate) async fn in_cluster(config: KubeConfig) -> Result<Self> {
        Self::connect(config, Workload::SourceService).await
    }

    /// Use a separate execution slot and orphan sweep for Layer Git synchronization.
    pub(crate) async fn in_cluster_layer(config: KubeConfig) -> Result<Self> {
        if config.layer_image.is_none() {
            return Err(JobError::Policy);
        }
        Self::connect(config, Workload::LayerSync).await
    }

    async fn connect(config: KubeConfig, workload: Workload) -> Result<Self> {
        let (transfer_host, proxy_host) = config.validate()?;
        let client =
            Client::in_cluster(|namespace| namespace == config.controller_namespace).await?;
        Ok(Self {
            client,
            config,
            transfer_host,
            proxy_host,
            workload,
            active: RwLock::new(()),
            dirty: AtomicBool::new(true),
        })
    }

    /// Fail closed before claiming work if the live isolation prerequisites are absent.
    pub(crate) async fn verify_isolation(&self) -> Result<()> {
        let namespace = &self.config.namespace;
        let runtime = &self.config.runtime_class;
        let ns_path = format!("/api/v1/namespaces/{namespace}");
        let runtime_path = format!("/apis/node.k8s.io/v1/runtimeclasses/{runtime}");
        let account_path = self.core("serviceaccounts/runner");
        let ca_path = self.core(&format!("configmaps/{TICKET_CA}"));
        let network_path = self.network_policies();
        let (ns, class, sa, ca, policies) = tokio::try_join!(
            self.client.get(&ns_path),
            self.client.get(&runtime_path),
            self.client.get(&account_path),
            self.client.get(&ca_path),
            self.client.list(&network_path, &[], None),
        )?;
        if ns["status"]["phase"] != "Active"
            || ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] != "restricted"
            || !class["metadata"]["deletionTimestamp"].is_null()
            || class["handler"] != self.config.runtime_handler
            || class["scheduling"]["nodeSelector"] != json!({(NODE_LABEL): runtime})
            || class["scheduling"]["tolerations"] != json!([dedicated_toleration()])
            // Pod PID limits are kubelet settings, not a PodSpec feature. This is
            // an explicit trusted platform assertion, not a read of kubelet state.
            || !class["metadata"]["annotations"][PIDS_ATTESTATION]
                .as_str()
                .and_then(|value| value.parse::<u16>().ok())
                .is_some_and(|value| (1..=MAX_PIDS).contains(&value))
            || sa["automountServiceAccountToken"] != false
            || !is_empty_array(&sa["secrets"])
            || !is_empty_array(&sa["imagePullSecrets"])
        {
            return Err(JobError::Policy);
        }
        ca_certificates(
            ca["data"]["ca.crt"]
                .as_str()
                .ok_or(JobError::Policy)?
                .as_bytes(),
        )?;
        self.verify_network_policies(policies)?;
        self.verify_services().await?;
        self.verify_admission().await?;

        // Positive probes exercise the actual API authorization, schema, and admission
        // chain. Negative probes are valid Kubernetes Jobs but violate our admission
        // contract, independently of Pod Security admission and Kubernetes schema checks.
        let name = new_job_name();
        let probe = match self.workload {
            Workload::LayerSync => {
                let bridge = self.template(&name, Work::ScmBridge, OUTPUT_BYTES, 1)?;
                self.dry_run(&bridge).await?;
                let mut wrong_network = bridge.clone();
                wrong_network["metadata"]["labels"][NETWORK] = json!("download");
                wrong_network["spec"]["template"]["metadata"]["labels"][NETWORK] =
                    json!("download");
                self.reject_dry_run(&wrong_network).await?;
                let mut wrong_limits = bridge.clone();
                wrong_limits["spec"]["template"]["spec"]["initContainers"][1]["env"][1]["value"] =
                    json!("2");
                self.reject_dry_run(&wrong_limits).await?;
                let mut wrong_command = bridge;
                wrong_command["spec"]["template"]["spec"]["initContainers"][1]["command"] =
                    json!(["/usr/bin/obs_scm_bridge"]);
                self.reject_dry_run(&wrong_command).await?;
                self.template(&name, Work::LayerSync, OUTPUT_BYTES, LAYER_OUTPUT_FILES)?
            }
            Workload::SourceService => {
                let recompress = JobStep::new(
                    ServiceProgram::Recompress,
                    ["--file", "probe", "--compression", "gz"]
                        .map(str::to_owned)
                        .to_vec(),
                )?;
                self.dry_run(&self.template(&name, Work::SourceService(recompress), 1, 1)?)
                    .await?;
                if self.proxy_host.is_some() && !self.config.download_image.is_empty() {
                    let download = JobStep::new(ServiceProgram::DownloadFiles, Vec::new())?;
                    self.dry_run(&self.template(&name, Work::SourceService(download), 1, 1)?)
                        .await?;
                }
                // A verification-only Job must be admitted with an exhausted output budget.
                let verify = JobStep::new(
                    ServiceProgram::VerifyFile,
                    vec![
                        "--file".into(),
                        "probe".into(),
                        "--checksum".into(),
                        "0".repeat(64),
                    ],
                )?;
                self.template(&name, Work::SourceService(verify), 0, 0)?
            }
        };
        self.dry_run(&probe).await?;
        let mut wrong_account = probe.clone();
        wrong_account["spec"]["template"]["spec"]["serviceAccountName"] = json!("default");
        self.reject_dry_run(&wrong_account).await?;
        let mut wrong_parallelism = probe.clone();
        wrong_parallelism["spec"]["parallelism"] = json!(2);
        self.reject_dry_run(&wrong_parallelism).await?;
        if self.workload == Workload::LayerSync {
            let mut wrong_args = probe.clone();
            wrong_args["spec"]["template"]["spec"]["initContainers"][1]["args"] = json!(["probe"]);
            self.reject_dry_run(&wrong_args).await?;
            let mut wrong_mount = probe;
            append(
                &mut wrong_mount["spec"]["template"]["spec"]["initContainers"][1]["volumeMounts"],
                mount("input-ticket", "/ticket", true),
            );
            self.reject_dry_run(&wrong_mount).await?;
        }

        self.check_permissions().await
    }

    async fn dry_run(&self, job: &Value) -> Result<()> {
        let admitted = self
            .client
            .request(Method::POST, &self.jobs(), DRY_RUN, Some(job), None)
            .await?;
        verify_admitted_job(job, decode(admitted).await?)
    }

    async fn reject_dry_run(&self, job: &Value) -> Result<()> {
        match self
            .client
            .request(Method::POST, &self.jobs(), DRY_RUN, Some(job), None)
            .await
        {
            Err(Error::Status(StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY)) => Ok(()),
            Err(error) => Err(error.into()),
            Ok(_) => Err(JobError::Policy),
        }
    }

    /// Remove no-longer-owned work before claims resume. Only the singleton controller
    /// may call this; the in-process writer excludes all concurrent Job execution.
    pub(crate) async fn reap_orphans(&self) -> Result<()> {
        let _guard = self.active.write().await;
        self.sweep_exclusive().await
    }

    async fn sweep_exclusive(&self) -> Result<()> {
        self.dirty.store(true, Ordering::Relaxed);
        timeout(CLEANUP_TIMEOUT, self.sweep())
            .await
            .map_err(|_| JobError::Infrastructure)??;
        self.dirty.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Execute one step, then foreground-delete the Job before another step can run.
    ///
    /// The controller owns the cancellation signal and must revoke the corresponding
    /// transfer tickets on lease loss independently of Kubernetes request latency.
    pub(crate) async fn run(
        &self,
        step: JobStep,
        tickets: TransferTickets<'_>,
        cancelled: impl Future<Output = ()>,
    ) -> Result<()> {
        self.run_work(Work::SourceService(step), tickets, cancelled)
            .await
    }

    /// Execute one SCM fetch and wait for foreground deletion of its Job.
    pub(crate) async fn run_scm(
        &self,
        bridge: bool,
        tickets: TransferTickets<'_>,
        cancelled: impl Future<Output = ()>,
    ) -> Result<()> {
        let work = if bridge {
            Work::ScmBridge
        } else {
            Work::LayerSync
        };
        self.run_work(work, tickets, cancelled).await
    }

    async fn run_work(
        &self,
        work: Work,
        tickets: TransferTickets<'_>,
        cancelled: impl Future<Output = ()>,
    ) -> Result<()> {
        tokio::pin!(cancelled);
        let _active = tokio::select! {
            biased;
            () = &mut cancelled => return Err(JobError::Cancelled),
            guard = async {
                loop {
                    let guard = self.active.read().await;
                    if !self.dirty.load(Ordering::Relaxed) {
                        break Ok::<_, JobError>(guard);
                    }
                    drop(guard);
                    let _exclusive = self.active.write().await;
                    if self.dirty.load(Ordering::Relaxed) {
                        self.verify_isolation().await?;
                        self.sweep_exclusive().await?;
                    }
                }
            } => guard?,
        };
        if tickets.input == tickets.output
            || !valid_ticket(tickets.input)
            || !valid_ticket(tickets.output)
        {
            return Err(JobError::Policy);
        }
        let name = new_job_name();
        let job = self.template(
            &name,
            work,
            tickets.output_file_bytes,
            tickets.output_file_count,
        )?;
        if cancellation_ready(cancelled.as_mut()).await {
            return Err(JobError::Cancelled);
        }
        let uncertainty = PossibleOrphan(Some(&self.dirty));
        let admitted = self.create_job(&job).await;
        let mut uid = None;
        let result = async {
            // Do not drop the create request in flight on cancellation: it could
            // commit later, after cleanup looked for it. Its own timeout is bounded.
            // A scheduled Pod has neither Secret volume until this response passes.
            let actual = admitted?;
            let owner = uid
                .insert(self.identity(&actual, &name)?.to_owned())
                .as_str();
            verify_admitted_job(&job, actual)?;
            if cancellation_ready(cancelled.as_mut()).await {
                return Err(JobError::Cancelled);
            }
            self.create_ticket(&job, owner, "output", tickets.output)
                .await?;
            if cancellation_ready(cancelled.as_mut()).await {
                return Err(JobError::Cancelled);
            }
            self.create_ticket(&job, owner, "input", tickets.input)
                .await?;
            tokio::select! {
                biased;
                () = &mut cancelled => Err(JobError::Cancelled),
                result = self.wait(&name, owner) => result,
            }
        }
        .await;
        timeout(CLEANUP_TIMEOUT, self.cleanup(&name, uid.as_deref()))
            .await
            .map_err(|_| JobError::Infrastructure)??;
        // An unknown create result cannot prove absence when its HTTP request
        // timed out; keep the orphan sweep armed before accepting new work.
        if uid.is_some() {
            uncertainty.disarm();
        }
        result
    }

    async fn create_job(&self, job: &Value) -> Result<Value> {
        let response = self
            .client
            .request(Method::POST, &self.jobs(), CREATE, Some(job), None)
            .await?;
        decode(response).await.map_err(JobError::from)
    }

    fn core(&self, resource: &str) -> String {
        format!("/api/v1/namespaces/{}/{resource}", self.config.namespace)
    }

    fn jobs(&self) -> String {
        format!("/apis/batch/v1/namespaces/{}/jobs", self.config.namespace)
    }

    fn network_policies(&self) -> String {
        format!(
            "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies",
            self.config.namespace
        )
    }

    fn selectors(&self) -> impl Iterator<Item = String> + '_ {
        let labels = format!("{NAME}={APP},{INSTANCE}={}", self.config.release);
        let current = format!("{labels},{WORKLOAD}={}", self.workload.label());
        // Missing and unknown workload labels differ: only unlabeled source resources
        // from older releases belong to a migration sweep.
        let legacy =
            (self.workload == Workload::SourceService).then(|| format!("{labels},!{WORKLOAD}"));
        std::iter::once(current).chain(legacy)
    }

    async fn check_permissions(&self) -> Result<()> {
        for (group, resource, verbs) in [
            ("batch", "jobs", &["get", "list", "delete"][..]),
            ("", "secrets", &["create", "list", "delete"][..]),
            ("", "pods", &["list"][..]),
        ] {
            for verb in verbs {
                let review = json!({
                    "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
                    "spec": {"resourceAttributes": {
                        "namespace": self.config.namespace, "verb": verb,
                        "group": group, "resource": resource
                    }}
                });
                let response = self
                    .client
                    .request(
                        Method::POST,
                        "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                        &[],
                        Some(&review),
                        None,
                    )
                    .await?;
                let result = decode(response).await?;
                if result["status"]["allowed"] != true
                    || result["status"]["evaluationError"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty())
                {
                    return Err(JobError::Policy);
                }
            }
        }
        Ok(())
    }

    fn verify_network_policies(&self, policies: Vec<Value>) -> Result<()> {
        let expected = 2
            + usize::from(self.proxy_host.is_some())
            + usize::from(self.config.layer_image.is_some());
        if policies.len() != expected {
            return Err(JobError::Policy);
        }
        let jobs = json!({"matchLabels": {(NAME): APP, (INSTANCE): self.config.release}});
        let mut download_jobs = jobs.clone();
        download_jobs["matchLabels"][NETWORK] = json!("download");
        let mut scm_jobs = jobs.clone();
        scm_jobs["matchLabels"][NETWORK] = json!("scm");
        let mut seen = [false; 4];
        for policy in policies {
            let spec = &policy["spec"];
            let (index, matches) = match policy["metadata"]["name"].as_str() {
                Some("default-deny") => (
                    0,
                    spec["podSelector"] == json!({})
                        && (spec["policyTypes"] == json!(["Ingress", "Egress"])
                            || spec["policyTypes"] == json!(["Egress", "Ingress"]))
                        && is_empty_array(&spec["ingress"])
                        && is_empty_array(&spec["egress"]),
                ),
                Some("transfer") => (
                    1,
                    spec["podSelector"] == jobs
                        && verify_egress(
                            spec,
                            &self.config.controller_namespace,
                            &self.config.service_selector("service-runner"),
                            8443,
                        ),
                ),
                Some("download-proxy") => {
                    let proxy = self.config.proxy.as_ref().ok_or(JobError::Policy)?;
                    (
                        2,
                        spec["podSelector"] == download_jobs
                            && verify_egress(
                                spec,
                                &proxy.namespace,
                                &json!(proxy.pod_selector),
                                proxy.port,
                            ),
                    )
                }
                Some("scm-proxy") if self.config.layer_image.is_some() => {
                    let proxy = self.config.proxy.as_ref().ok_or(JobError::Policy)?;
                    (
                        3,
                        spec["podSelector"] == scm_jobs
                            && verify_egress(
                                spec,
                                &proxy.namespace,
                                &json!(proxy.pod_selector),
                                SCM_PROXY_PORT,
                            ),
                    )
                }
                _ => return Err(JobError::Policy),
            };
            if !matches || seen[index] || !policy["metadata"]["deletionTimestamp"].is_null() {
                return Err(JobError::Policy);
            }
            seen[index] = true;
        }
        Ok(())
    }

    async fn verify_services(&self) -> Result<()> {
        self.verify_service(
            &self.config.controller_namespace,
            &self.config.transfer_service,
            self.config.transfer_ip,
            &self.config.service_selector("service-runner"),
            &[8443],
        )
        .await?;
        if let Some(proxy) = &self.config.proxy {
            self.verify_service(
                &proxy.namespace,
                &proxy.service,
                proxy.ip,
                &json!(proxy.pod_selector),
                if self.config.layer_image.is_some() {
                    &[8444, SCM_PROXY_PORT]
                } else {
                    &[8444]
                },
            )
            .await?;
        }
        Ok(())
    }

    async fn verify_service(
        &self,
        namespace: &str,
        name: &str,
        ip: IpAddr,
        selector: &Value,
        expected_ports: &[u16],
    ) -> Result<()> {
        let object = self
            .client
            .get(&format!("/api/v1/namespaces/{namespace}/services/{name}"))
            .await?;
        let spec = &object["spec"];
        let ports = spec["ports"].as_array().ok_or(JobError::Policy)?;
        if !object["metadata"]["deletionTimestamp"].is_null()
            || spec["clusterIP"] != ip.to_string()
            || spec["type"] != "ClusterIP"
            || !is_empty_array(&spec["externalIPs"])
            || &spec["selector"] != selector
            || ports.len() != expected_ports.len()
            || expected_ports.iter().any(|&port| {
                !ports.iter().any(|entry| {
                    entry["port"] == port
                        && entry["protocol"] == "TCP"
                        && (entry["targetPort"] == port
                            || (port != SCM_PROXY_PORT && entry["targetPort"] == "https"))
                })
            })
        {
            return Err(JobError::Policy);
        }
        Ok(())
    }

    async fn verify_admission(&self) -> Result<()> {
        let prefix = "/apis/admissionregistration.k8s.io/v1";
        for (resource, group, resources) in [
            ("job", "batch", &["jobs"][..]),
            ("pod", "", &["pods", "pods/ephemeralcontainers"][..]),
        ] {
            let name = format!("source-service-{}-{resource}", self.config.namespace);
            let policy_path = format!("{prefix}/validatingadmissionpolicies/{name}");
            let binding_path = format!("{prefix}/validatingadmissionpolicybindings/{name}");
            let (policy, binding) = tokio::try_join!(
                self.client.get(&policy_path),
                self.client.get(&binding_path),
            )?;
            let spec = &policy["spec"];
            let matches = &spec["matchConstraints"];
            let narrow = &binding["spec"]["matchResources"];
            let rules = matches["resourceRules"]
                .as_array()
                .ok_or(JobError::Policy)?;
            if spec["failurePolicy"] != "Fail"
                || !spec["validations"]
                    .as_array()
                    .is_some_and(|v| !v.is_empty())
                || !spec["paramKind"].is_null()
                || !is_empty_array(&spec["matchConditions"])
                || !empty_selector(&matches["namespaceSelector"])
                || !empty_selector(&matches["objectSelector"])
                || !is_empty_array(&matches["excludeResourceRules"])
                || rules.len() != 1
                || rules[0]
                    != json!({
                        "apiGroups": [group], "apiVersions": ["v1"],
                        "operations": ["CREATE", "UPDATE"], "resources": resources,
                        "scope": "Namespaced"
                    })
                || !is_empty_array(&policy["status"]["typeChecking"]["expressionWarnings"])
                || !policy["metadata"]["deletionTimestamp"].is_null()
                || !binding["metadata"]["deletionTimestamp"].is_null()
                || binding["spec"]["policyName"] != name
                || binding["spec"]["validationActions"] != json!(["Deny"])
                || !binding["spec"]["paramRef"].is_null()
                || !empty_selector(&narrow["objectSelector"])
                || !is_empty_array(&narrow["resourceRules"])
                || !is_empty_array(&narrow["excludeResourceRules"])
                || narrow["namespaceSelector"]
                    != json!({"matchLabels": {"kubernetes.io/metadata.name": self.config.namespace}})
            {
                return Err(JobError::Policy);
            }
        }
        Ok(())
    }

    fn template(
        &self,
        name: &str,
        work: Work,
        output_bytes: u64,
        output_count: u32,
    ) -> Result<Value> {
        if work.workload() != self.workload {
            return Err(JobError::Policy);
        }
        let networked = match &work {
            Work::SourceService(step) => step.program == ServiceProgram::DownloadFiles,
            Work::LayerSync | Work::ScmBridge => true,
        };
        let labels = json!({
            (NAME): APP, (INSTANCE): self.config.release,
            (NETWORK): match self.workload {
                Workload::LayerSync => "scm",
                Workload::SourceService if networked => "download",
                Workload::SourceService => "offline",
            },
            (WORKLOAD): self.workload.label(),
        });
        let mut volumes = vec![
            empty_dir("input", "512Mi"),
            empty_dir("output", "896Mi"),
            empty_dir("tmp", "128Mi"),
            json!({"name": "transfer-ca", "configMap": {
                "name": TICKET_CA, "defaultMode": 0o444, "items": [{"key": "ca.crt", "path": "ca.crt"}]
            }}),
            ticket_volume(name, "input"),
            ticket_volume(name, "output"),
        ];
        let mut receive = self.transfer_container(
            "receive",
            "input",
            self.config.file_bytes,
            self.config.file_count,
        );
        let mut aliases = vec![host_alias(&self.transfer_host, self.config.transfer_ip)];
        if networked {
            let proxy = self.config.proxy.as_ref().ok_or(JobError::Policy)?;
            let host = self.proxy_host.as_deref().ok_or(JobError::Policy)?;
            aliases.push(host_alias(host, proxy.ip));
        }
        let is_bridge = matches!(&work, Work::ScmBridge);
        let (mut service, output_count, work_copy) = match work {
            Work::SourceService(step) => (
                self.source_container(&step, networked)?,
                output_count.min(self.config.file_count),
                step.program == ServiceProgram::Recompress,
            ),
            Work::LayerSync | Work::ScmBridge => (
                container(
                    "service",
                    self.config.layer_image.as_deref().ok_or(JobError::Policy)?,
                    if is_bridge { SCM_BRIDGE } else { LAYER_FETCH },
                ),
                if is_bridge {
                    output_count.min(SCM_OUTPUT_FILES)
                } else {
                    output_count.min(LAYER_OUTPUT_FILES)
                },
                false,
            ),
        };
        service["workingDir"] = json!(if work_copy { "/work" } else { "/input" });
        let output_bytes = output_bytes.min(OUTPUT_BYTES);
        if is_bridge {
            service["env"] = json!([
                env("OBSR_FILE_BYTES", &output_bytes.to_string()),
                env("OBSR_FILE_COUNT", &output_count.to_string()),
            ]);
        }
        service["volumeMounts"] = json!([
            mount("input", "/input", true),
            mount("output", "/output", false),
            mount("tmp", "/tmp", false)
        ]);
        if work_copy || self.workload == Workload::LayerSync {
            volumes.push(empty_dir("work", "512Mi"));
            append(&mut service["volumeMounts"], mount("work", "/work", false));
        }
        if work_copy {
            append(&mut receive["env"], env("OBSR_WORK_COPY", "/work"));
            append(&mut receive["volumeMounts"], mount("work", "/work", false));
            let mut old = mount("input", "/work/.old", true);
            old["subPath"] = json!(".old");
            append(&mut service["volumeMounts"], old);
        }
        if networked && self.workload == Workload::SourceService {
            append(
                &mut service["volumeMounts"],
                mount("transfer-ca", "/trust", true),
            );
        }
        let send = self.transfer_container("send", "output", output_bytes, output_count);
        Ok(json!({
            "apiVersion": "batch/v1", "kind": "Job",
            "metadata": {"namespace": self.config.namespace, "name": name, "labels": labels},
            "spec": {
                "parallelism": 1, "completions": 1, "backoffLimit": 0,
                "podReplacementPolicy": "Failed",
                "ttlSecondsAfterFinished": TTL, "activeDeadlineSeconds": self.config.deadline_seconds,
                "template": {
                    "metadata": {"labels": labels},
                    "spec": {
                        "runtimeClassName": self.config.runtime_class,
                        "serviceAccountName": "runner", "automountServiceAccountToken": false,
                        "hostNetwork": false, "hostPID": false, "hostIPC": false,
                        "shareProcessNamespace": false, "enableServiceLinks": false,
                        "dnsPolicy": "None", "dnsConfig": {"nameservers": ["127.0.0.1"]},
                        "hostAliases": aliases,
                        "nodeSelector": {(NODE_LABEL): self.config.runtime_class},
                        "tolerations": [dedicated_toleration()],
                        "os": {"name": "linux"},
                        "restartPolicy": "Never", "terminationGracePeriodSeconds": GRACE,
                        "activeDeadlineSeconds": self.config.deadline_seconds,
                        "securityContext": {
                            "runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
                            "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "volumes": volumes, "initContainers": [receive, service], "containers": [send],
                    }
                }
            }
        }))
    }

    fn source_container(&self, step: &JobStep, download: bool) -> Result<Value> {
        let image = if download {
            if self.config.download_image.is_empty() {
                return Err(JobError::Policy);
            }
            &self.config.download_image
        } else {
            &self.config.offline_image
        };
        let mut service = container("service", image, SERVICE_WRAPPER);
        service["args"] = json!(
            [
                step.program.name().to_owned(),
                "--outdir".to_owned(),
                "/output".to_owned()
            ]
            .into_iter()
            // Kubelet expands $(VAR) even without a shell; preserve literal argv.
            .chain(
                step.args()
                    .iter()
                    .map(|argument| argument.replace('$', "$$"))
            )
            .collect::<Vec<_>>()
        );
        service["env"] = json!([
            env("HOME", "/nonexistent"),
            env("CURL_HOME", "/etc/obsr/source-services")
        ]);
        if download {
            let proxy = self.config.proxy.as_ref().ok_or(JobError::Policy)?;
            append(&mut service["env"], env("HTTPS_PROXY", &proxy.url));
        }
        Ok(service)
    }

    fn transfer_container(&self, verb: &str, data: &str, bytes: u64, count: u32) -> Value {
        let mut value = container(verb, &self.config.runner_image, RUNNER);
        value["args"] = json!([verb]);
        value["env"] = json!([
            env("OBSR_TRANSFER_URL", &self.config.transfer_url),
            env("OBSR_TRANSFER_TICKET", "/ticket/token"),
            env("OBSR_FILE_BYTES", &bytes.to_string()),
            env("OBSR_FILE_COUNT", &count.to_string()),
            env("OBSR_TRANSFER_CA", "/trust/ca.crt"),
        ]);
        value["volumeMounts"] = json!([
            mount(
                data,
                if data == "input" { "/input" } else { "/output" },
                data != "input"
            ),
            mount(&format!("{data}-ticket"), "/ticket", true),
            mount("transfer-ca", "/trust", true),
        ]);
        value
    }

    async fn create_ticket(
        &self,
        job: &Value,
        uid: &str,
        direction: &str,
        ticket: &str,
    ) -> Result<()> {
        let name = job["metadata"]["name"].as_str().ok_or(JobError::Policy)?;
        let secret = json!({
            "apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": true,
            "metadata": {
                "name": format!("{name}-{direction}"), "namespace": self.config.namespace,
                "labels": job["metadata"]["labels"],
                "ownerReferences": [{
                    "apiVersion": "batch/v1", "kind": "Job", "name": name, "uid": uid,
                    "controller": true, "blockOwnerDeletion": false
                }],
            },
            "stringData": {"token": ticket}
        });
        self.client
            .request(
                Method::POST,
                &self.core("secrets"),
                CREATE,
                Some(&secret),
                None,
            )
            .await?;
        Ok(())
    }

    async fn wait(&self, name: &str, uid: &str) -> Result<()> {
        let deadline = Duration::from_secs(u64::from(self.config.deadline_seconds) + GRACE);
        let path = format!("{}/{name}", self.jobs());
        timeout(deadline, async {
            loop {
                let job = self.client.get(&path).await?;
                if self.identity(&job, name)? != uid
                    || !job["metadata"]["deletionTimestamp"].is_null()
                {
                    return Err(JobError::Infrastructure);
                }
                match job_state(&job["status"]) {
                    JobState::Complete => return Ok(()),
                    JobState::Limit => return Err(JobError::Limit),
                    JobState::Failed => {
                        let selector = format!("batch.kubernetes.io/controller-uid={uid}");
                        let pods = self
                            .client
                            .list(&self.core("pods"), &[("labelSelector", &selector)], None)
                            .await?;
                        return Err(classify_pod_failure(&pods, uid));
                    }
                    JobState::Pending => sleep(POLL).await,
                }
            }
        })
        .await
        .map_err(|_| JobError::Limit)?
    }

    async fn cleanup(&self, name: &str, uid: Option<&str>) -> Result<()> {
        let path = format!("{}/{name}", self.jobs());
        if let Some(uid) = uid {
            return self.delete_and_wait(&path, uid).await;
        }
        // A timeout or cancelled POST may have committed before the response arrived.
        match self
            .client
            .request(Method::GET, &path, &[], None, Some(METADATA))
            .await
        {
            Ok(response) => {
                let job = decode(response).await?;
                self.delete_and_wait(&path, self.identity(&job, name)?)
                    .await
            }
            Err(Error::Status(StatusCode::NOT_FOUND)) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    async fn delete_and_wait(&self, path: &str, uid: &str) -> Result<()> {
        let options = json!({
            "apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid},
            "propagationPolicy": "Foreground", "gracePeriodSeconds": GRACE,
        });
        match self
            .client
            .request(Method::DELETE, path, &[], Some(&options), None)
            .await
        {
            Err(Error::Status(StatusCode::NOT_FOUND)) => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        loop {
            match self
                .client
                .request(Method::GET, path, &[], None, Some(METADATA))
                .await
            {
                Err(Error::Status(StatusCode::NOT_FOUND)) => return Ok(()),
                Err(error) => return Err(error.into()),
                Ok(response) => {
                    let current = decode(response).await?;
                    if current["metadata"]["uid"] != uid {
                        return Err(JobError::Infrastructure);
                    }
                    sleep(POLL).await;
                }
            }
        }
    }

    async fn sweep(&self) -> Result<()> {
        for selector in self.selectors() {
            self.sweep_selected(&selector).await?;
        }
        Ok(())
    }

    async fn sweep_selected(&self, selector: &str) -> Result<()> {
        let jobs = self
            .client
            .list(
                &self.jobs(),
                &[("labelSelector", selector)],
                Some(METADATA_LIST),
            )
            .await?;
        for job in jobs {
            let name = job["metadata"]["name"].as_str().ok_or(JobError::Policy)?;
            let uid = self.identity(&job, name)?;
            self.delete_and_wait(&format!("{}/{name}", self.jobs()), uid)
                .await?;
        }

        let secrets = self
            .client
            .list(
                &self.core("secrets"),
                &[("labelSelector", selector)],
                Some(METADATA_LIST),
            )
            .await?;
        for secret in secrets {
            let name = secret["metadata"]["name"]
                .as_str()
                .ok_or(JobError::Policy)?;
            let job = name
                .strip_suffix("-input")
                .or_else(|| name.strip_suffix("-output"))
                .ok_or(JobError::Policy)?;
            if !valid_job_name(job) || !self.has_labels(&secret) {
                return Err(JobError::Policy);
            }
            let uid = object_uid(&secret)?;
            let options = json!({
                "apiVersion": "v1", "kind": "DeleteOptions",
                "preconditions": {"uid": uid}, "propagationPolicy": "Background",
            });
            match self
                .client
                .request(
                    Method::DELETE,
                    &self.core(&format!("secrets/{name}")),
                    &[],
                    Some(&options),
                    None,
                )
                .await
            {
                Ok(_) | Err(Error::Status(StatusCode::NOT_FOUND)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn identity<'a>(&self, object: &'a Value, name: &str) -> Result<&'a str> {
        if !valid_job_name(name) || object["metadata"]["name"] != name || !self.has_labels(object) {
            return Err(JobError::Policy);
        }
        object_uid(object)
    }

    fn has_labels(&self, object: &Value) -> bool {
        let metadata = &object["metadata"];
        let labels = &metadata["labels"];
        metadata["namespace"] == self.config.namespace
            && labels[NAME] == APP
            && labels[INSTANCE] == self.config.release
            && match self.workload {
                Workload::SourceService => {
                    (labels[WORKLOAD] == self.workload.label() || labels.get(WORKLOAD).is_none())
                        && matches!(labels[NETWORK].as_str(), Some("offline" | "download"))
                }
                Workload::LayerSync => {
                    // Also recognize jobs and tickets from before the dedicated
                    // authenticated listener so an upgrade can clean them up.
                    labels[WORKLOAD] == self.workload.label()
                        && matches!(labels[NETWORK].as_str(), Some("scm" | "download"))
                }
            }
    }
}

impl KubeConfig {
    fn validate(&self) -> Result<(String, Option<String>)> {
        if !dns_label(&self.namespace)
            || !dns_label(&self.controller_namespace)
            || self.namespace == self.controller_namespace
            || self.namespace == "default"
            || self.namespace.starts_with("kube-")
            || !dns_label(&self.release)
            || !dns_label(&self.transfer_service)
            || !dns_label(&self.runtime_class)
            || !dns_label(&self.runtime_handler)
            || !digest_reference(&self.runner_image)
            || !digest_reference(&self.offline_image)
            || (self.proxy.is_some() && self.layer_image.is_none()
                || !self.download_image.is_empty())
                && !digest_reference(&self.download_image)
            || self
                .layer_image
                .as_deref()
                .is_some_and(|image| self.proxy.is_none() || !digest_reference(image))
            || self.file_bytes == 0
            || self.file_bytes > INPUT_BYTES
            || self.file_count == 0
            || !(1..=MAX_DEADLINE_SECONDS).contains(&self.deadline_seconds)
        {
            return Err(JobError::Policy);
        }
        let transfer = checked_service_host(
            &self.transfer_url,
            self.transfer_ip,
            &self.transfer_service,
            &self.controller_namespace,
            8443,
        )?;
        let proxy = self
            .proxy
            .as_ref()
            .map(|proxy| {
                if proxy.namespace != self.controller_namespace
                    || !dns_label(&proxy.service)
                    || proxy.service == self.transfer_service
                    || proxy.port != 8444
                    || proxy.ip == self.transfer_ip
                    || json!(proxy.pod_selector) != self.service_selector("service-runner-proxy")
                {
                    return Err(JobError::Policy);
                }
                checked_service_host(
                    &proxy.url,
                    proxy.ip,
                    &proxy.service,
                    &proxy.namespace,
                    proxy.port,
                )
            })
            .transpose()?;
        Ok((transfer, proxy))
    }

    fn service_selector(&self, component: &str) -> Value {
        json!({
            (INSTANCE): self.release, "app.kubernetes.io/part-of": "obsr",
            "app.kubernetes.io/component": component,
        })
    }
}

fn verify_egress(spec: &Value, namespace: &str, selector: &Value, port: u16) -> bool {
    spec["policyTypes"] == json!(["Egress"])
        && is_empty_array(&spec["ingress"])
        && spec["egress"]
            == json!([{
                "ports": [{"protocol": "TCP", "port": port}],
                "to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}},
                    "podSelector": {"matchLabels": selector},
                }],
            }])
}

async fn cancellation_ready(signal: Pin<&mut impl Future<Output = ()>>) -> bool {
    tokio::select! {
        biased;
        () = signal => true,
        () = ready(()) => false,
    }
}

fn checked_service_host(
    raw: &str,
    ip: IpAddr,
    service: &str,
    namespace: &str,
    port: u16,
) -> Result<String> {
    let host = format!("{service}.{namespace}.svc");
    if !usable_ip(ip) || raw != format!("https://{host}:{port}") {
        return Err(JobError::Policy);
    }
    Ok(host)
}

fn dns_label(value: &str) -> bool {
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    value.len() <= 63
        && value.as_bytes().first().is_some_and(alnum)
        && value.as_bytes().last().is_some_and(alnum)
        && value.bytes().all(|b| alnum(&b) || b == b'-')
}

fn digest_reference(value: &str) -> bool {
    let Some((repo, digest)) = value.split_once("@sha256:") else {
        return false;
    };
    let Some((registry, path)) = repo.split_once('/') else {
        return false;
    };
    let (host, port) = registry
        .split_once(':')
        .map_or((registry, None), |(host, port)| (host, Some(port)));
    value.len() <= 512
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && host.split('.').all(dns_label)
        && (host.contains('.') || port.is_some())
        && port.is_none_or(|p| {
            p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0)
        })
        && path.split('/').all(|component| {
            let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            component.as_bytes().first().is_some_and(alnum)
                && component.as_bytes().last().is_some_and(alnum)
                && component.bytes().all(|b| alnum(&b) || b"._-".contains(&b))
        })
}

fn valid_ticket(ticket: &str) -> bool {
    (32..=128).contains(&ticket.len())
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn new_job_name() -> String {
    format!("{JOB_PREFIX}{}", Uuid::new_v4().simple())
}

fn valid_job_name(name: &str) -> bool {
    name.strip_prefix(JOB_PREFIX).is_some_and(|id| {
        id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn object_uid(object: &Value) -> Result<&str> {
    let uid = object["metadata"]["uid"].as_str().ok_or(JobError::Policy)?;
    Uuid::try_parse(uid).map_err(|_| JobError::Policy)?;
    Ok(uid)
}

fn container(name: &str, image: &str, command: &str) -> Value {
    json!({
        "name": name, "image": image, "imagePullPolicy": "IfNotPresent", "command": [command],
        "terminationMessagePolicy": "File",
        "securityContext": {
            "allowPrivilegeEscalation": false, "privileged": false, "readOnlyRootFilesystem": true,
            "capabilities": {"drop": ["ALL"]},
        },
        "resources": {
            "requests": {"cpu": "100m", "memory": "64Mi", "ephemeral-storage": "16Mi"},
            "limits": {"cpu": "1", "memory": "512Mi", "ephemeral-storage": "2Gi"},
        },
    })
}

fn dedicated_toleration() -> Value {
    json!({"key": "obsr.io/source-service", "operator": "Equal", "value": "true", "effect": "NoSchedule"})
}

fn empty_dir(name: &str, limit: &str) -> Value {
    json!({"name": name, "emptyDir": {"sizeLimit": limit}})
}

fn mount(name: &str, path: &str, read_only: bool) -> Value {
    json!({"name": name, "mountPath": path, "readOnly": read_only})
}

fn ticket_volume(job: &str, direction: &str) -> Value {
    json!({
        "name": format!("{direction}-ticket"),
        "secret": {
            "secretName": format!("{job}-{direction}"), "defaultMode": 0o440,
            "items": [{"key": "token", "path": "token"}]
        },
    })
}

fn env(name: &str, value: &str) -> Value {
    json!({"name": name, "value": value})
}

fn append(values: &mut Value, value: Value) {
    values
        .as_array_mut()
        .expect("template field is defined as an array")
        .push(value);
}

fn host_alias(host: &str, ip: IpAddr) -> Value {
    json!({"ip": ip.to_string(), "hostnames": [host]})
}

fn is_empty_array(value: &Value) -> bool {
    value.is_null() || value.as_array().is_some_and(Vec::is_empty)
}

fn empty_selector(value: &Value) -> bool {
    value.is_null() || value.as_object().is_some_and(serde_json::Map::is_empty)
}

fn verify_admitted_job(expected: &Value, mut admitted: Value) -> Result<()> {
    // API defaults and Job-generated selectors are permitted; injected volumes,
    // mount options, security context, containers, or other Pod fields are not.
    let mut actual = admitted.get_mut("spec").ok_or(JobError::Policy)?.take();
    let uid = object_uid(&admitted)?;
    let name = &expected["metadata"]["name"];
    if actual["selector"] != json!({"matchLabels": {"batch.kubernetes.io/controller-uid": uid}}) {
        return Err(JobError::Policy);
    }
    for key in ["selector", "manualSelector", "completionMode", "suspend"] {
        match (key, &actual[key]) {
            ("selector", Value::Object(_)) => {}
            ("manualSelector" | "suspend", Value::Bool(false)) => {}
            ("completionMode", value) if value == "NonIndexed" => {}
            (_, Value::Null) => {}
            _ => return Err(JobError::Policy),
        }
        actual.as_object_mut().ok_or(JobError::Policy)?.remove(key);
    }
    let metadata = actual
        .pointer_mut("/template/metadata")
        .and_then(Value::as_object_mut)
        .ok_or(JobError::Policy)?;
    let labels = metadata
        .get_mut("labels")
        .and_then(Value::as_object_mut)
        .ok_or(JobError::Policy)?;
    for (key, value) in [
        ("batch.kubernetes.io/controller-uid", &json!(uid)),
        ("controller-uid", &json!(uid)),
        ("batch.kubernetes.io/job-name", name),
        ("job-name", name),
    ] {
        if labels.remove(key).as_ref() != Some(value) {
            return Err(JobError::Policy);
        }
    }
    metadata.remove("creationTimestamp");

    let pod = actual
        .pointer_mut("/template/spec")
        .ok_or(JobError::Policy)?;
    take_default(pod, "schedulerName", &json!("default-scheduler"))?;
    take_default(pod, "serviceAccount", &json!("runner"))?;
    for key in ["hostNetwork", "hostPID", "hostIPC"] {
        if pod[key].is_null() {
            pod[key] = json!(false);
        }
    }
    for group in ["initContainers", "containers"] {
        let containers = pod[group].as_array_mut().ok_or(JobError::Policy)?;
        for item in containers {
            take_default(
                item,
                "terminationMessagePath",
                &json!("/dev/termination-log"),
            )?;
            let mounts = item["volumeMounts"]
                .as_array_mut()
                .ok_or(JobError::Policy)?;
            for mount in mounts {
                let mount = mount.as_object_mut().ok_or(JobError::Policy)?;
                mount.entry("readOnly").or_insert(json!(false));
            }
        }
    }
    // Kubelet withholds all package data on admission of an altered template.
    if actual != expected["spec"]
        || admitted["metadata"]["name"] != expected["metadata"]["name"]
        || admitted["metadata"]["namespace"] != expected["metadata"]["namespace"]
        || admitted["metadata"]["labels"] != expected["metadata"]["labels"]
    {
        return Err(JobError::Policy);
    }
    Ok(())
}

fn take_default(object: &mut Value, key: &str, default: &Value) -> Result<()> {
    if object[key].is_null() || &object[key] == default {
        object.as_object_mut().ok_or(JobError::Policy)?.remove(key);
        Ok(())
    } else {
        Err(JobError::Policy)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobState {
    Pending,
    Complete,
    Limit,
    Failed,
}

fn job_state(status: &Value) -> JobState {
    let mut result = JobState::Pending;
    for condition in status["conditions"].as_array().into_iter().flatten() {
        if condition["status"] != "True" {
            continue;
        }
        match condition["type"].as_str() {
            Some("Failed" | "FailureTarget") if condition["reason"] == "DeadlineExceeded" => {
                return JobState::Limit;
            }
            Some("Failed") => return JobState::Failed,
            Some("Complete") => result = JobState::Complete,
            _ => {}
        }
    }
    result
}

fn classify_pod_failure(pods: &[Value], uid: &str) -> JobError {
    let mut failure = JobError::Infrastructure;
    for pod in pods {
        if !pod["metadata"]["ownerReferences"]
            .as_array()
            .is_some_and(|owners| {
                owners.iter().any(|owner| {
                    owner["uid"] == uid && owner["kind"] == "Job" && owner["controller"] == true
                })
            })
        {
            continue;
        }
        let status = &pod["status"];
        if matches!(
            status["reason"].as_str(),
            Some("DeadlineExceeded" | "OutOfcpu" | "OutOfmemory" | "OutOfephemeral-storage")
        ) || status["reason"] == "Evicted"
            && status["message"].as_str().is_some_and(|message| {
                message.contains("ephemeral-storage") || message.contains("local ephemeral storage")
            })
        {
            return JobError::Limit;
        }
        for group in ["initContainerStatuses", "containerStatuses"] {
            for container in status[group].as_array().into_iter().flatten() {
                let terminated = &container["state"]["terminated"];
                if terminated["reason"] == "OOMKilled" {
                    return JobError::Limit;
                }
                if terminated["reason"] == "Error"
                    && terminated["signal"].as_u64().unwrap_or(0) == 0
                {
                    match (container["name"].as_str(), terminated["exitCode"].as_u64()) {
                        (Some("receive" | "send"), Some(EXIT_TRANSFER_LIMIT)) => {
                            return JobError::Limit;
                        }
                        (Some("receive" | "send"), Some(EXIT_TRANSFER_VERIFICATION)) => {
                            failure = JobError::Verification;
                        }
                        (Some("service"), Some(41)) => return JobError::Policy,
                        (Some("service"), Some(1..)) if failure != JobError::Verification => {
                            failure = JobError::Service;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    failure
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kubernetes_errors_are_classified_for_the_controller() {
        for (error, expected) in [
            (Error::Environment, JobError::Infrastructure),
            (Error::InvalidConfig, JobError::Policy),
            (Error::Transport, JobError::Infrastructure),
            (Error::Status(StatusCode::FORBIDDEN), JobError::Policy),
            (
                Error::Status(StatusCode::UNPROCESSABLE_ENTITY),
                JobError::Policy,
            ),
            (
                Error::Status(StatusCode::NOT_FOUND),
                JobError::Infrastructure,
            ),
            (
                Error::Status(StatusCode::SERVICE_UNAVAILABLE),
                JobError::Infrastructure,
            ),
            (Error::Response, JobError::Infrastructure),
            (Error::UnexpectedKind, JobError::Policy),
        ] {
            assert_eq!(JobError::from(error), expected, "{error:?}");
        }
    }

    #[test]
    fn a_terminating_job_is_not_a_success() {
        assert_eq!(
            job_state(&json!({"conditions": [{"type": "SuccessCriteriaMet", "status": "True"}]})),
            JobState::Pending
        );
        assert_eq!(
            job_state(&json!({"conditions": [
                {"type": "Complete", "status": "False"},
                {"type": "FailureTarget", "status": "True", "reason": "DeadlineExceeded"}
            ]})),
            JobState::Limit
        );
    }

    #[test]
    fn transfer_errors_and_foreign_pod_errors_do_not_blame_the_service() {
        let pod = |uid: &str, container: &str, reason: &str, code: u64| {
            json!({
                "metadata": {"ownerReferences": [{"uid": uid, "kind": "Job", "controller": true}]},
                "status": {"initContainerStatuses": [{
                    "name": container, "state": {"terminated": {"reason": reason, "exitCode": code}}
                }]}
            })
        };
        assert_eq!(
            classify_pod_failure(
                &[
                    pod("ours", "receive", "Error", 1),
                    pod("other", "service", "Error", 43)
                ],
                "ours"
            ),
            JobError::Infrastructure
        );
        assert_eq!(
            classify_pod_failure(&[pod("ours", "service", "Error", 43)], "ours"),
            JobError::Service
        );
        assert_eq!(
            classify_pod_failure(&[pod("ours", "receive", "OOMKilled", 137)], "ours"),
            JobError::Limit
        );
        assert_eq!(
            classify_pod_failure(&[pod("ours", "send", "Error", 42)], "ours"),
            JobError::Limit
        );
        assert_eq!(
            classify_pod_failure(&[pod("ours", "send", "Error", 43)], "ours"),
            JobError::Verification
        );
    }

    #[test]
    fn additive_egress_is_rejected_even_when_approved_rules_are_present() {
        let mut spec = json!({
            "policyTypes": ["Egress"],
            "egress": [{
                "ports": [{"protocol": "TCP", "port": 8443}],
                "to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "obsr"}},
                    "podSelector": {"matchLabels": {"controller": "yes"}},
                }],
            }],
        });
        let selector = json!({"controller": "yes"});
        assert!(verify_egress(&spec, "obsr", &selector, 8443));
        append(&mut spec["egress"], json!({}));
        assert!(!verify_egress(&spec, "obsr", &selector, 8443));
    }

    #[test]
    fn mutating_admission_cannot_add_a_ticket_mount_to_the_service() {
        let uid = "1767b02d-a5f9-42a6-a03f-a17bb4bfa8e3";
        let name = "obsr-ss-1767b02da5f942a6a03fa17bb4bfa8e3";
        let job = json!({
            "metadata": {"name": name, "namespace": "sandbox"},
            "spec": {"template": {
                "metadata": {"labels": {}},
                "spec": {
                    "hostNetwork": false, "hostPID": false, "hostIPC": false,
                    "initContainers": [{"name": "service", "volumeMounts": [
                        {"name": "output", "mountPath": "/output", "readOnly": false}
                    ]}],
                    "containers": []
                }
            }}
        });
        let mut admitted = job.clone();
        admitted["metadata"]["uid"] = json!(uid);
        admitted["spec"]["selector"] = json!({
            "matchLabels": {"batch.kubernetes.io/controller-uid": uid}
        });
        admitted["spec"]["template"]["metadata"]["labels"] = json!({
            "batch.kubernetes.io/controller-uid": uid, "controller-uid": uid,
            "batch.kubernetes.io/job-name": name, "job-name": name,
        });
        assert_eq!(verify_admitted_job(&job, admitted.clone()), Ok(()));
        append(
            &mut admitted["spec"]["template"]["spec"]["initContainers"][0]["volumeMounts"],
            json!({"name": "output-ticket", "mountPath": "/ticket", "readOnly": true}),
        );
        assert_eq!(verify_admitted_job(&job, admitted), Err(JobError::Policy));
    }

    #[test]
    fn digest_pin_rejects_short_names_and_other_references() {
        let hex = "a".repeat(64);
        assert!(digest_reference(&format!(
            "registry.example/team/offline@sha256:{hex}"
        )));
        assert!(!digest_reference(&format!("offline@sha256:{hex}")));
        assert!(!digest_reference(&format!(
            "registry.example/team/offline:latest@sha256:{hex}"
        )));
    }
}
