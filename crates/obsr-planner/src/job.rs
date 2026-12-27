//! Fixed sandbox templates and UID-fenced Kubernetes Job lifecycle.

use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use obsr_db::yocto::tasks::TaskKind;
use obsr_kube::{Client, Error, STRICT_CREATE, decode, job_owner_reference, usable_ip};
use reqwest::{Method, StatusCode, Url};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};

use crate::{
    config::{number, required},
    output::{DiffLimits, SIGDATA_TAR_LIMIT},
    pvc,
};

pub(crate) use crate::transfer::Tickets as RoleTickets;

pub(crate) const NAME: &str = "app.kubernetes.io/name";
pub(crate) const INSTANCE: &str = "app.kubernetes.io/instance";
pub(crate) const APP: &str = "obsr-planner-task";
pub(crate) const DOMAIN: &str = "obsr.io/domain";
pub(crate) const PROBE: &str = "obsr.io/planner-probe";
pub(crate) const EPHEMERAL: &str = "obsr.io/ephemeral";
pub(crate) const NODE: &str = "obsr.io.node-restriction.kubernetes.io/planner";
pub(crate) const PID: &str = "obsr.io/pod-pids-limit";
pub(crate) const SA: &str = "planner-sandbox";
pub(crate) const CA: &str = "planner-transfer-ca";
pub(crate) const PORT: u16 = 8443;
pub(crate) const EGRESS_PORT: u16 = 8446;
pub(crate) const EGRESS_LABEL: &str = "obsr.dev/planner-egress";
const TASK: &str = "obsr.io/yocto-task";
const ATTEMPT: &str = "obsr.io/attempt";
const LEASE: &str = "obsr.io/lease-id";
const TOPOLOGY_LABELS: [&str; 2] = [
    "topology.kubernetes.io/zone",
    "topology.kubernetes.io/region",
];
const PLANNER: &str = "/usr/bin/obsr-planner";
const ROLES: [&str; 3] = ["prepare", "proxy", "send"];
const POLL: Duration = Duration::from_secs(1);
const DELETE_TIMEOUT: Duration = Duration::from_secs(30);
const GRACE: u64 = 5;
const MIB: usize = 1024 * 1024;
pub(crate) const PACK_PATH: &str = "/obsr/pack";

pub(crate) struct JobConfig {
    pub(crate) namespace: String,
    pub(crate) instance: String,
    pub(crate) image: String,
    pub(crate) executors: Vec<String>,
    pub(crate) runtime_class: String,
    pub(crate) runtime_handler: String,
    pub(crate) transfer_url: String,
    pub(crate) transfer_ip: IpAddr,
    pub(crate) controller_namespace: String,
    pub(crate) controller_service: String,
    pub(crate) work_storage_class: String,
    pub(crate) domain_storage_class: String,
    pub(crate) work_size: String,
    pub(crate) fetch_work_size: String,
    pub(crate) download_file_limit: u64,
    pub(crate) download_total_limit: u64,
    pub(crate) egress: Option<EgressNetwork>,
    pub(crate) domain_size: String,
    pub(crate) cpu: String,
    pub(crate) memory: String,
    pub(crate) deadline_seconds: u32,
    pub(crate) pids_limit: u16,
    pub(crate) plan_limit: usize,
    pub(crate) diff_limits: DiffLimits,
    pub(crate) retry_seconds: u32,
}

pub(crate) struct EgressNetwork {
    pub(crate) service_address: IpAddr,
    pub(crate) service_name: String,
}

pub(crate) fn mode(kind: TaskKind) -> &'static str {
    match kind {
        TaskKind::Resolve => "resolve",
        TaskKind::Plan => "plan",
        TaskKind::Fetch => "fetch",
    }
}

impl JobConfig {
    pub(crate) fn from_env() -> Result<Self> {
        let executors: BTreeMap<String, String> = serde_json::from_str(&required("EXECUTORS")?)
            .context("invalid planner executor allowlist")?;
        for (digest, image) in &executors {
            ensure!(
                image
                    .rsplit_once('@')
                    .is_some_and(|(_, suffix)| digest == suffix),
                "planner executor map key must match the image digest"
            );
        }
        let config = Self {
            namespace: required("NAMESPACE")?,
            instance: required("RELEASE")?,
            image: required("IMAGE")?,
            executors: executors.into_values().collect(),
            runtime_class: required("RUNTIME_CLASS")?,
            runtime_handler: number("RUNTIME_HANDLER", "kata".to_owned())?,
            transfer_url: required("TRANSFER_URL")?,
            transfer_ip: required("TRANSFER_IP")?.parse()?,
            controller_namespace: required("CONTROLLER_NAMESPACE")?,
            controller_service: required("TRANSFER_SERVICE")?,
            work_storage_class: required("WORK_STORAGE_CLASS")?,
            domain_storage_class: required("DOMAIN_STORAGE_CLASS")?,
            work_size: required("WORK_STORAGE_SIZE")?,
            fetch_work_size: number("FETCH_WORK_STORAGE_SIZE", "200Gi".to_owned())?,
            download_file_limit: number("DOWNLOAD_FILE_LIMIT", 16_u64 << 30)?,
            download_total_limit: number("DOWNLOAD_TOTAL_LIMIT", 200_u64 << 30)?,
            egress: std::env::var_os("OBSR_PLANNER_EGRESS_ADDRESS")
                .map(|_| -> Result<_> {
                    Ok(EgressNetwork {
                        service_address: required("EGRESS_ADDRESS")?.parse()?,
                        service_name: required("EGRESS_SERVICE")?,
                    })
                })
                .transpose()?,
            domain_size: required("DOMAIN_STORAGE_SIZE")?,
            cpu: number("CPU", 16_u32)?.to_string(),
            memory: number("MEMORY", "16Gi".to_owned())?,
            deadline_seconds: number("DEADLINE_SECONDS", 3600)?,
            pids_limit: number("PID_LIMIT", 128)?,
            plan_limit: number("PLAN_LIMIT", 16 * 1024 * 1024)?,
            diff_limits: DiffLimits::from_env()?,
            retry_seconds: number("RETRY_SECONDS", 90)?,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        for value in [
            &self.namespace,
            &self.instance,
            &self.runtime_class,
            &self.controller_namespace,
            &self.controller_service,
            &self.work_storage_class,
            &self.domain_storage_class,
        ] {
            ensure!(dns_name(value), "invalid planner Kubernetes name");
        }
        ensure!(
            self.namespace != self.controller_namespace,
            "planner namespace is not isolated"
        );
        ensure!(
            digest_image(&self.image)
                && !self.executors.is_empty()
                && self.executors.iter().all(|image| digest_image(image)),
            "planner and executor images must be digest pinned"
        );
        ensure!(
            self.runtime_handler == "kata" || self.runtime_handler.starts_with("kata-"),
            "planner runtime handler must be Kata"
        );
        ensure!(
            self.cpu.parse::<u32>().is_ok_and(|n| n > 0)
                && self.plan_limit > 0
                && self.deadline_seconds > 0
                && self.retry_seconds > 0
                && (1..=128).contains(&self.pids_limit),
            "invalid planner sandbox limits"
        );
        ensure!(
            self.download_file_limit > 0
                && self.download_file_limit <= self.download_total_limit
                && self.egress.as_ref().is_none_or(|egress| {
                    dns_name(&egress.service_name) && usable_ip(egress.service_address)
                }),
            "invalid planner fetch limits or egress service"
        );
        let expected_host = format!(
            "{}.{}.svc",
            self.controller_service, self.controller_namespace
        );
        let url = Url::parse(&self.transfer_url).context("invalid planner transfer URL")?;
        ensure!(
            usable_ip(self.transfer_ip)
                && url.scheme() == "https"
                && url.host_str() == Some(expected_host.as_str())
                && url.port() == Some(PORT)
                && url.path() == "/"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "invalid planner transfer origin (expected https://{expected_host}:{PORT}/)"
        );
        Ok(())
    }

    pub(crate) fn transfer_host(&self) -> String {
        format!(
            "{}.{}.svc",
            self.controller_service, self.controller_namespace
        )
    }

    pub(crate) fn controller_selector(&self) -> Value {
        json!({
            (INSTANCE): self.instance,
            "app.kubernetes.io/part-of": "obsr",
            "app.kubernetes.io/component": "planner",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JobIdentity {
    pub(crate) task_id: i64,
    pub(crate) attempt: i32,
    pub(crate) lease_id: i64,
    pub(crate) domain_id: i64,
}

impl JobIdentity {
    pub(crate) fn name(self) -> String {
        format!("obsr-plan-{}-{}", self.task_id, self.attempt)
    }

    fn valid(self) -> bool {
        self.task_id > 0 && self.attempt > 0 && self.lease_id > 0 && self.domain_id > 0
    }
}

pub(crate) struct LayerMount {
    pub(crate) mount: String,
    pub(crate) tree: String,
}

pub(crate) struct MountPlan {
    pub(crate) kind: TaskKind,
    pub(crate) layers: Vec<LayerMount>,
    pub(crate) bitbake_tree: String,
    pub(crate) bitbake_subdir: String,
    pub(crate) executor_image: String,
    pub(crate) parse_cache: bool,
}

#[derive(Clone)]
pub(crate) struct ManagedJob {
    pub(crate) identity: JobIdentity,
    pub(crate) name: String,
    pub(crate) uid: String,
    pub(crate) object: Value,
}

pub(crate) struct JobClient {
    pub(crate) client: Client,
    config: JobConfig,
}

impl JobClient {
    pub(crate) fn new(client: Client, config: JobConfig) -> Self {
        Self { client, config }
    }

    pub(crate) fn config(&self) -> &JobConfig {
        &self.config
    }

    pub(crate) fn core(&self, resource: &str) -> String {
        format!("/api/v1/namespaces/{}/{resource}", self.config.namespace)
    }

    pub(crate) fn jobs(&self) -> String {
        format!("/apis/batch/v1/namespaces/{}/jobs", self.config.namespace)
    }

    pub(crate) fn labels(&self) -> Value {
        json!({(NAME): APP, (INSTANCE): self.config.instance})
    }

    pub(crate) fn label_selector(&self) -> String {
        format!("{NAME}={APP},{INSTANCE}={}", self.config.instance)
    }

    pub(crate) fn pod_spec(
        &self,
        containers: Value,
        volumes: Value,
        deadline: Option<u32>,
    ) -> Value {
        let config = &self.config;
        let mut pod = json!({
            "restartPolicy": "Never",
            "runtimeClassName": config.runtime_class,
            "serviceAccountName": SA,
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "securityContext": {
                "runAsNonRoot": true, "runAsUser": 1000, "runAsGroup": 1000,
                "fsGroup": 1000, "fsGroupChangePolicy": "OnRootMismatch",
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "hostNetwork": false, "hostPID": false, "hostIPC": false,
            "nodeSelector": {(NODE): config.runtime_class},
            "tolerations": [toleration()],
            "hostAliases": [{"ip": config.transfer_ip.to_string(), "hostnames": [config.transfer_host()]}],
            "dnsPolicy": "ClusterFirst",
            "terminationGracePeriodSeconds": GRACE,
            "containers": containers, "volumes": volumes,
        });
        if let Some(deadline) = deadline {
            pod["activeDeadlineSeconds"] = json!(deadline);
        }
        pod
    }

    pub(crate) fn template(
        &self,
        id: JobIdentity,
        plan: &MountPlan,
        suspended: bool,
    ) -> Result<Value> {
        ensure!(id.valid(), "invalid planner Job identity");
        ensure!(
            self.config.executors.contains(&plan.executor_image),
            "unsupported executor"
        );
        ensure!(
            hex_key(&plan.bitbake_tree)
                && (plan.bitbake_subdir.is_empty() || safe_relative(&plan.bitbake_subdir))
                && plan
                    .layers
                    .iter()
                    .all(|layer| hex_key(&layer.mount) && hex_key(&layer.tree)),
            "invalid planner mount path"
        );
        let name = id.name();
        let online = plan.kind != TaskKind::Plan;
        ensure!(
            !online || self.config.egress.is_some(),
            "planner egress is disabled"
        );
        let labels = {
            let mut value = self.labels();
            value[TASK] = json!(id.task_id.to_string());
            value[ATTEMPT] = json!(id.attempt.to_string());
            value[DOMAIN] = json!(id.domain_id.to_string());
            if online {
                value[EGRESS_LABEL] = json!("true");
            }
            value
        };
        let mut volumes = vec![
            json!({"name": "domain", "persistentVolumeClaim": {"claimName": pvc::name(id.domain_id)}}),
            if plan.kind == TaskKind::Fetch {
                pvc::fetch_work_volume(self)
            } else {
                pvc::work_volume(self)
            },
            empty_dir("in", "16Mi", false),
            empty_dir(
                "out",
                &(self.config.plan_limit.saturating_add(64 * 1024)).to_string(),
                false,
            ),
            empty_dir("previous", "1Gi", false),
            empty_dir("bitbake-meta", "1Mi", true),
            empty_dir("sockets", "16Mi", true),
            empty_dir("downloads", "1Mi", false),
            ca_volume(),
            json!({"name": "request", "configMap": {
                "name": format!("{name}-request"), "defaultMode": 0o444,
                "items": [{"key": "request.json", "path": "request.json"}],
            }}),
        ];
        if online {
            volumes.push(json!({"name": "origin-ca", "configMap": {
                "name": format!("{name}-request"), "defaultMode": 0o444,
                "items": [{"key": "ca.pem", "path": "ca.pem"}],
            }}));
        } else {
            volumes.push(pack_volume(self.config.diff_limits.total_bytes));
        }
        volumes.extend(ROLES.map(|role| ticket_volume(&name, role)));
        let mut prepare = self.trusted_container(
            "prepare",
            vec![
                mount("domain", "/obsr/domain", false),
                mount("in", "/obsr/in", false),
                mount("bitbake-meta", "/obsr/bitbake-meta", false),
                mount("previous", "/obsr/previous", false),
                mount("request", "/obsr/config", true),
            ],
        );
        prepare["resources"] = resources("1", "1Gi");
        let mut proxy =
            self.trusted_container("proxy", vec![mount("sockets", "/obsr/sockets", false)]);
        proxy["restartPolicy"] = json!("Always");
        proxy["startupProbe"] = proxy_startup_probe(self.config.retry_seconds, online);
        let mode = mode(plan.kind);
        let mut mounts = bitbake_mounts(plan);
        if online {
            mounts.push(mount("origin-ca", "/obsr/proxy", true));
            proxy["env"]
                .as_array_mut()
                .context("missing proxy environment")?
                .push(env("OBSR_PLANNER_TASK_KIND", mode));
        }
        let bitbake = container(
            "bitbake",
            &plan.executor_image,
            json!([
                "/bin/sh",
                "-ec",
                format!(
                    "exec python3 /opt/obsr/runner/main.py {mode} < /obsr/in/request.json > /obsr/out/{mode}.json"
                )
            ]),
            mounts,
            &self.config.cpu,
            &self.config.memory,
        );
        let mut send_mounts = vec![
            mount("out", "/obsr/out", true),
            mount("work", "/obsr/work", true),
        ];
        if !online {
            send_mounts.push(mount("pack", PACK_PATH, false));
        }
        let mut send = self.trusted_container("send", send_mounts);
        send["env"]
            .as_array_mut()
            .context("missing send environment")?
            .extend([
                env(
                    "OBSR_PLANNER_PLAN_LIMIT",
                    &self.config.plan_limit.to_string(),
                ),
                env(
                    "OBSR_PLANNER_DIFF_FILE_BYTES",
                    &self.config.diff_limits.file_bytes.to_string(),
                ),
                env(
                    "OBSR_PLANNER_DIFF_TOTAL_BYTES",
                    &self.config.diff_limits.total_bytes.to_string(),
                ),
            ]);
        if online {
            let envs = send["env"]
                .as_array_mut()
                .context("missing send environment")?;
            envs.push(env("OBSR_PLANNER_TASK_KIND", mode));
            if plan.kind == TaskKind::Fetch {
                envs.extend([
                    env(
                        "OBSR_PLANNER_DOWNLOAD_FILE_LIMIT",
                        &self.config.download_file_limit.to_string(),
                    ),
                    env(
                        "OBSR_PLANNER_DOWNLOAD_TOTAL_LIMIT",
                        &self.config.download_total_limit.to_string(),
                    ),
                ]);
            }
        }
        let mut pod = self.pod_spec(json!([send]), json!(volumes), None);
        pod["initContainers"] = json!([prepare, proxy, bitbake]);
        Ok(json!({
            "apiVersion": "batch/v1", "kind": "Job",
            "metadata": {
                "name": name, "namespace": self.config.namespace, "labels": labels,
                "annotations": {(LEASE): id.lease_id.to_string()},
            },
            "spec": {
                "suspend": suspended, "backoffLimit": 0, "parallelism": 1, "completions": 1,
                "podReplacementPolicy": "Failed",
                "activeDeadlineSeconds": self.config.deadline_seconds,
                "template": {
                    "metadata": {"labels": labels, "annotations": {(PID): self.config.pids_limit.to_string()}},
                    "spec": pod,
                }
            }
        }))
    }

    fn trusted_container(&self, role: &str, mut mounts: Vec<Value>) -> Value {
        mounts.push(mount(&format!("{role}-ticket"), "/obsr/ticket", true));
        mounts.push(mount("transfer-ca", "/obsr/tls", true));
        let mut value = container(
            role,
            &self.config.image,
            json!([PLANNER, role]),
            mounts,
            "500m",
            "256Mi",
        );
        value["env"] = json!([
            env("OBSR_PLANNER_TRANSFER_URL", &self.config.transfer_url),
            env(
                "OBSR_PLANNER_RETRY_SECONDS",
                &self.config.retry_seconds.to_string()
            ),
        ]);
        value
    }

    pub(crate) async fn create(
        &self,
        id: &JobIdentity,
        plan: &MountPlan,
        request: &Value,
        tickets: &RoleTickets,
        origin_ca: Option<&str>,
    ) -> Result<ManagedJob> {
        let suspended = self.template(*id, plan, true)?;
        // Dry run and then create suspended: no process can use a template changed
        // by admission while only the API response is being checked.
        self.dry_run(&suspended).await?;
        let jobs = self.jobs();
        let job = match self.post_job(&jobs, &suspended).await {
            Ok(job) => job,
            Err(error) => {
                if let Some(job) = self.get(&id.name()).await?
                    && job.identity == *id
                    && job.object["spec"]["suspend"] == true
                {
                    self.delete(&job)
                        .await
                        .context("failed to clean up a suspended planner Job")?;
                }
                return Err(error);
            }
        };
        let result = self
            .start(&job, suspended, request, tickets, origin_ca)
            .await;
        if result.is_err() {
            self.delete(&job)
                .await
                .context("failed to clean up rejected planner Job")?;
        }
        result
    }

    async fn post_job(&self, path: &str, body: &Value) -> Result<ManagedJob> {
        let created = decode(
            self.client
                .request(Method::POST, path, STRICT_CREATE, Some(body), None)
                .await?,
        )
        .await?;
        self.identity(created)
    }

    async fn start(
        &self,
        job: &ManagedJob,
        mut expected: Value,
        request: &Value,
        tickets: &RoleTickets,
        origin_ca: Option<&str>,
    ) -> Result<ManagedJob> {
        verify_job(&expected, &job.object)?;
        let config_name = format!("{}-request", job.name);
        let mut data = json!({"request.json": serde_json::to_string(request)?});
        if let Some(ca) = origin_ca {
            data["ca.pem"] = json!(ca);
        }
        let configmap = json!({
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": true,
            "metadata": {
                "name": config_name, "namespace": self.config.namespace,
                "labels": job.object["metadata"]["labels"],
                "ownerReferences": [job_owner_reference(&job.name, &job.uid, true)],
            },
            "data": data,
        });
        let created = decode(
            self.client
                .request(
                    Method::POST,
                    &self.core("configmaps"),
                    STRICT_CREATE,
                    Some(&configmap),
                    None,
                )
                .await?,
        )
        .await?;
        self.verify_owned(job, &created, &config_name)?;
        ensure!(
            created["data"] == data && absent(&created["binaryData"]),
            "planner ConfigMap changed on admission"
        );
        for (role, token) in
            ROLES
                .into_iter()
                .zip([&tickets.prepare, &tickets.proxy, &tickets.send])
        {
            ensure!(hex_key(token), "invalid planner role ticket");
            let created = decode(
                self.client
                    .create_job_ticket(&job.object, &job.uid, role, token, true)
                    .await?,
            )
            .await?;
            ensure!(
                self.read_ticket(job, &created, role)? == *token,
                "planner Secret changed on admission"
            );
        }
        let path = format!("{}/{}", self.jobs(), job.name);
        let current = self.client.get(&path).await?;
        verify_job(&expected, &current)?;
        ensure!(
            uid(&current)? == job.uid,
            "planner Job UID changed before activation"
        );
        let resource_version = current["metadata"]["resourceVersion"]
            .as_str()
            .filter(|version| !version.is_empty())
            .context("missing Job resource version")?;
        expected["spec"]["suspend"] = json!(false);
        let updated = self
            .client
            .merge_patch(
                &path,
                &json!({
                    "metadata": {"resourceVersion": resource_version},
                    "spec": {"suspend": false},
                }),
            )
            .await?;
        verify_job(&expected, &updated)?;
        let updated = self.identity(updated)?;
        ensure!(updated.uid == job.uid, "planner Job UID changed");
        Ok(updated)
    }

    pub(crate) async fn dry_run(&self, expected: &Value) -> Result<()> {
        verify_job(
            expected,
            &self.client.dry_run_create(&self.jobs(), expected).await?,
        )
    }

    pub(crate) async fn list(&self) -> Result<Vec<ManagedJob>> {
        self.client
            .list(
                &self.jobs(),
                &[("labelSelector", &self.label_selector())],
                None,
            )
            .await?
            .into_iter()
            .map(|job| self.identity(job))
            .collect()
    }

    pub(crate) async fn get(&self, name: &str) -> Result<Option<ManagedJob>> {
        ensure!(dns_name(name), "invalid planner Job name");
        self.get_optional(&format!("{}/{name}", self.jobs()))
            .await?
            .map(|job| {
                let job = self.identity(job)?;
                ensure!(job.name == name, "unexpected planner Job name");
                Ok(job)
            })
            .transpose()
    }

    pub(crate) async fn get_optional(&self, path: &str) -> Result<Option<Value>> {
        match self.client.get(path).await {
            Ok(object) => Ok(Some(object)),
            Err(Error::Status(StatusCode::NOT_FOUND)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) async fn delete(&self, job: &ManagedJob) -> Result<()> {
        self.delete_and_wait(&format!("{}/{}", self.jobs(), job.name), &job.uid)
            .await
    }

    pub(crate) async fn delete_and_wait(&self, path: &str, uid: &str) -> Result<()> {
        if !self.client.delete_foreground(path, uid, GRACE).await? {
            return Ok(());
        }
        timeout(DELETE_TIMEOUT, async {
            while let Some(object) = self.get_optional(path).await? {
                ensure!(
                    object["metadata"]["uid"] == uid,
                    "Kubernetes object UID changed during deletion"
                );
                sleep(POLL).await;
            }
            Ok(())
        })
        .await
        .context("timed out waiting for foreground deletion")?
    }

    pub(crate) async fn adopt(
        &self,
        job: &ManagedJob,
        plan: &MountPlan,
        request: &Value,
    ) -> Result<RoleTickets> {
        verify_job(&self.template(job.identity, plan, false)?, &job.object)?;
        ensure!(
            job.object["metadata"]["deletionTimestamp"].is_null(),
            "planner Job is being deleted"
        );
        let config_name = format!("{}-request", job.name);
        let config = self
            .client
            .get(&self.core(&format!("configmaps/{config_name}")))
            .await?;
        self.verify_owned(job, &config, &config_name)?;
        ensure!(
            config["data"]
                .as_object()
                .is_some_and(|data| data.len() == 1)
                && absent(&config["binaryData"]),
            "unexpected planner request ConfigMap data"
        );
        let stored: Value = serde_json::from_str(
            config["data"]["request.json"]
                .as_str()
                .context("missing planner request")?,
        )
        .map_err(|_| anyhow::anyhow!("invalid planner request ConfigMap data"))?;
        ensure!(
            &stored == request,
            "planner Job provenance changed during controller restart"
        );
        let fetch = |role: &'static str| async move {
            let secret = self
                .client
                .get(&self.core(&format!("secrets/{}-{role}", job.name)))
                .await?;
            self.read_ticket(job, &secret, role)
        };
        let (prepare, proxy, send) =
            tokio::try_join!(fetch("prepare"), fetch("proxy"), fetch("send"))?;
        Ok(RoleTickets {
            prepare,
            proxy,
            send,
        })
    }

    pub(crate) async fn pod(&self, job: &ManagedJob) -> Result<Option<Value>> {
        let selector = format!("batch.kubernetes.io/controller-uid={}", job.uid);
        let pods = self
            .client
            .list(&self.core("pods"), &[("labelSelector", &selector)], None)
            .await?;
        let mut current = None;
        for pod in pods {
            ensure!(
                pod["metadata"]["namespace"] == self.config.namespace
                    && pod["metadata"]["ownerReferences"]
                        == json!([job_owner_reference(&job.name, &job.uid, true)]),
                "unexpected planner Pod owner"
            );
            let template = &job.object["spec"]["template"];
            ensure!(
                pod_labels_match(&template["metadata"]["labels"], &pod)
                    && pod["metadata"]["annotations"][PID]
                        == template["metadata"]["annotations"][PID],
                "unexpected planner Pod labels or PID attestation"
            );
            verify_pod_spec(&template["spec"], &pod["spec"])?;
            ensure!(
                current.replace(pod).is_none(),
                "multiple Pods owned by planner Job"
            );
        }
        Ok(current)
    }

    pub(crate) async fn runner_log(&self, pod: &str) -> Result<String> {
        self.log_tail(pod, "bitbake", 64 * 1024).await
    }

    pub(crate) async fn log_tail(
        &self,
        pod: &str,
        container: &str,
        limit: usize,
    ) -> Result<String> {
        ensure!(dns_name(pod), "invalid planner Pod name");
        // The API's limitBytes keeps the beginning of its selected logs, not the end.
        let path = self.core(&format!("pods/{pod}/log"));
        let mut response = self
            .client
            .request(Method::GET, &path, &[("container", container)], None, None)
            .await?;
        let mut body = VecDeque::new();
        while let Some(chunk) = response.chunk().await? {
            append_log_tail(&mut body, &chunk, limit);
        }
        Ok(String::from_utf8(Vec::from(body))
            .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned()))
    }

    fn identity(&self, object: Value) -> Result<ManagedJob> {
        let metadata = &object["metadata"];
        let labels = &metadata["labels"];
        let value = |key: &str| labels[key].as_str().context("missing planner Job label");
        let identity = JobIdentity {
            task_id: value(TASK)?.parse()?,
            attempt: value(ATTEMPT)?.parse()?,
            domain_id: value(DOMAIN)?.parse()?,
            lease_id: metadata["annotations"][LEASE]
                .as_str()
                .context("missing planner Job lease")?
                .parse()?,
        };
        let name = identity.name();
        ensure!(
            identity.valid()
                && metadata["name"] == name
                && metadata["namespace"] == self.config.namespace
                && value(NAME)? == APP
                && value(INSTANCE)? == self.config.instance,
            "unexpected planner Job identity"
        );
        let uid = uid(&object)?.to_owned();
        Ok(ManagedJob {
            identity,
            name,
            uid,
            object,
        })
    }

    fn verify_owned(&self, job: &ManagedJob, object: &Value, name: &str) -> Result<()> {
        let meta = &object["metadata"];
        ensure!(
            meta["namespace"] == self.config.namespace
                && meta["name"] == name
                && meta["labels"] == job.object["metadata"]["labels"]
                && meta["ownerReferences"]
                    == json!([job_owner_reference(&job.name, &job.uid, true)])
                && meta["deletionTimestamp"].is_null()
                && object["immutable"] == true,
            "unexpected Job-owned planner object"
        );
        Ok(())
    }

    fn read_ticket(&self, job: &ManagedJob, secret: &Value, role: &str) -> Result<String> {
        self.verify_owned(job, secret, &format!("{}-{role}", job.name))?;
        ensure!(
            secret["type"] == "Opaque"
                && secret["data"]
                    .as_object()
                    .is_some_and(|data| data.len() == 1),
            "invalid planner Secret"
        );
        let encoded = secret["data"]["token"]
            .as_str()
            .context("missing planner ticket")?;
        let raw = STANDARD
            .decode(encoded)
            .ok()
            .context("invalid encoded planner ticket")?;
        let token = String::from_utf8(raw)
            .ok()
            .context("invalid planner ticket encoding")?;
        ensure!(hex_key(&token), "invalid planner ticket");
        Ok(token)
    }
}

pub(crate) fn uid(object: &Value) -> Result<&str> {
    object["metadata"]["uid"]
        .as_str()
        .filter(|uid| {
            !uid.is_empty()
                && uid
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .context("missing or invalid Kubernetes UID")
}

pub(crate) fn dns_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn hex_key(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn digest_image(value: &str) -> bool {
    value.rsplit_once("@sha256:").is_some_and(|(name, digest)| {
        !name.is_empty()
            && !name.contains('@')
            && !name.contains(char::is_whitespace)
            && hex_key(digest)
    })
}

fn safe_relative(value: &str) -> bool {
    value
        .split('/')
        .all(|part| !matches!(part, "" | "." | ".."))
        && !value.contains(|c: char| c.is_control() || c == '\\')
}

pub(crate) fn toleration() -> Value {
    json!({"key": "obsr.io/planner", "operator": "Equal", "value": "true", "effect": "NoSchedule"})
}

fn proxy_startup_probe(retry_seconds: u32, online: bool) -> Value {
    let egress = if online {
        " && test -f /obsr/sockets/egress-ready"
    } else {
        ""
    };
    // The default initial delay is zero and the API omits it on round-trip.
    json!({
        "exec": {"command": ["/bin/sh", "-ec", format!(
            "test -S /obsr/sockets/sstate.sock && test -S /obsr/sockets/hashserv.sock && test -S /obsr/sockets/prserv.sock{egress}"
        )]},
        "failureThreshold": retry_seconds,
        "periodSeconds": 1, "timeoutSeconds": 1, "successThreshold": 1,
    })
}

fn append_log_tail(tail: &mut VecDeque<u8>, chunk: &[u8], limit: usize) {
    let chunk = &chunk[chunk.len().saturating_sub(limit)..];
    let discard = tail.len().saturating_sub(limit - chunk.len());
    if discard != 0 {
        drop(tail.drain(..discard));
    }
    tail.extend(chunk);
}

pub(crate) fn container(
    name: &str,
    image: &str,
    command: Value,
    mounts: Vec<Value>,
    cpu: &str,
    memory: &str,
) -> Value {
    json!({
        "name": name, "image": image, "command": command, "imagePullPolicy": "IfNotPresent",
        "terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File",
        "resources": resources(cpu, memory), "volumeMounts": mounts,
        "securityContext": {
            "runAsNonRoot": true, "runAsUser": 1000, "runAsGroup": 1000,
            "allowPrivilegeEscalation": false, "privileged": false, "readOnlyRootFilesystem": true,
            "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"},
        }
    })
}

fn resources(cpu: &str, memory: &str) -> Value {
    json!({"limits": {"cpu": cpu, "memory": memory}, "requests": {"cpu": cpu, "memory": memory}})
}

pub(crate) fn env(name: &str, value: &str) -> Value {
    json!({"name": name, "value": value})
}

pub(crate) fn mount(name: &str, path: &str, read_only: bool) -> Value {
    json!({"name": name, "mountPath": path, "readOnly": read_only})
}

fn bitbake_mounts(plan: &MountPlan) -> Vec<Value> {
    let mut bb_path = format!("layers/trees/{}", plan.bitbake_tree);
    if !plan.bitbake_subdir.is_empty() {
        bb_path.push('/');
        bb_path.push_str(&plan.bitbake_subdir);
    }
    let mut mounts = vec![
        mount("bitbake-meta", "/obsr/bitbake", true),
        sub_mount("/obsr/bitbake/source", &bb_path, true),
        mount("downloads", "/obsr/downloads", true),
        mount("work", "/obsr/work", false),
        mount("sockets", "/obsr/sockets", true),
        mount("out", "/obsr/out", false),
        mount("in", "/obsr/in", true),
        mount("previous", "/obsr/previous", true),
    ];
    if plan.parse_cache {
        mounts.push(sub_mount("/obsr/parse-cache", "parse-cache", false));
    }
    for layer in &plan.layers {
        mounts.push(sub_mount(
            &format!("/obsr/layers/{}", layer.mount),
            &format!("layers/trees/{}", layer.tree),
            true,
        ));
    }
    mounts
}

fn sub_mount(path: &str, source: &str, read_only: bool) -> Value {
    let mut value = mount("domain", path, read_only);
    value["subPath"] = json!(source);
    value
}

pub(crate) fn empty_dir(name: &str, size: &str, memory: bool) -> Value {
    let mut volume = json!({"name": name, "emptyDir": {"sizeLimit": size}});
    if memory {
        volume["emptyDir"]["medium"] = json!("Memory");
    }
    volume
}

fn pack_volume(diff_total_bytes: usize) -> Value {
    let mib = (SIGDATA_TAR_LIMIT + diff_total_bytes + MIB).div_ceil(MIB);
    empty_dir("pack", &format!("{mib}Mi"), false)
}

pub(crate) fn ca_volume() -> Value {
    json!({"name": "transfer-ca", "configMap": {
        "name": CA, "defaultMode": 0o444, "items": [{"key": "ca.crt", "path": "ca.crt"}],
    }})
}

fn ticket_volume(name: &str, role: &str) -> Value {
    json!({"name": format!("{role}-ticket"), "secret": {
        "secretName": format!("{name}-{role}"), "defaultMode": 0o444,
        "items": [{"key": "token", "path": "token"}],
    }})
}

pub(crate) fn absent(value: &Value) -> bool {
    value.is_null()
        || value.as_array().is_some_and(Vec::is_empty)
        || value.as_object().is_some_and(serde_json::Map::is_empty)
}

fn object(value: &mut Value) -> Result<&mut serde_json::Map<String, Value>> {
    value.as_object_mut().context("malformed Kubernetes object")
}

fn default_field(value: &mut Value, name: &str, default: &Value) -> Result<()> {
    ensure!(
        value[name].is_null() || &value[name] == default,
        "unexpected Kubernetes default for {name}"
    );
    object(value)?.remove(name);
    Ok(())
}

fn verify_job(expected: &Value, admitted: &Value) -> Result<()> {
    let uid = uid(admitted)?;
    for field in ["name", "namespace", "labels", "annotations"] {
        ensure!(
            admitted["metadata"][field] == expected["metadata"][field],
            "planner Job admission changed {field}"
        );
    }
    let mut actual = admitted["spec"].clone();
    ensure!(
        actual["selector"] == json!({"matchLabels": {"batch.kubernetes.io/controller-uid": uid}}),
        "unexpected planner Job selector"
    );
    object(&mut actual)?.remove("selector");
    for (name, default) in [
        ("manualSelector", json!(false)),
        ("completionMode", json!("NonIndexed")),
    ] {
        default_field(&mut actual, name, &default)?;
    }
    if expected["spec"]["suspend"] == false && actual["suspend"].is_null() {
        actual["suspend"] = json!(false);
    }
    let metadata = &mut actual["template"]["metadata"];
    for (key, value) in [
        ("batch.kubernetes.io/controller-uid", json!(uid)),
        ("controller-uid", json!(uid)),
        (
            "batch.kubernetes.io/job-name",
            expected["metadata"]["name"].clone(),
        ),
        ("job-name", expected["metadata"]["name"].clone()),
    ] {
        ensure!(
            object(&mut metadata["labels"])?.remove(key) == Some(value),
            "unexpected planner Job template label"
        );
    }
    default_field(metadata, "creationTimestamp", &Value::Null)?;
    let expected_spec = &expected["spec"];
    let expected_template = &expected_spec["template"];
    let template = &mut actual["template"];
    normalize_pod_template(&mut template["spec"])?;
    ensure!(
        template["spec"] == expected_template["spec"]
            && fields_match_except(template, expected_template, "spec")
            && fields_match_except(&actual, expected_spec, "template"),
        "planner Job admission changed the sandbox template"
    );
    Ok(())
}

fn fields_match_except(actual: &Value, expected: &Value, except: &str) -> bool {
    actual
        .as_object()
        .zip(expected.as_object())
        .is_some_and(|(actual, expected)| {
            actual.len() == expected.len()
                && actual
                    .iter()
                    .all(|(key, value)| key == except || expected.get(key) == Some(value))
        })
}

pub(crate) fn pod_labels_match(expected: &Value, pod: &Value) -> bool {
    let actual = &pod["metadata"]["labels"];
    // PodTopologyLabels copies these two labels from the node during binding.
    actual == expected
        || (pod["spec"]["nodeName"]
            .as_str()
            .is_some_and(|node| !node.is_empty())
            && expected
                .as_object()
                .zip(actual.as_object())
                .is_some_and(|(expected, actual)| {
                    expected
                        .iter()
                        .all(|(key, value)| actual.get(key) == Some(value))
                        && actual.iter().all(|(key, value)| {
                            expected.contains_key(key)
                                || (TOPOLOGY_LABELS.contains(&key.as_str()) && value.is_string())
                        })
                }))
}

pub(crate) fn verify_pod_spec(expected: &Value, admitted: &Value) -> Result<()> {
    let mut actual = admitted.clone();
    let mut expected = expected.clone();
    // These fields are populated only on concrete Pods by scheduler/admission.
    object(&mut actual)?.remove("nodeName");
    object(&mut actual)?.remove("overhead");
    default_field(&mut actual, "priority", &json!(0))?;
    default_field(
        &mut actual,
        "preemptionPolicy",
        &json!("PreemptLowerPriority"),
    )?;
    let tolerations = actual["tolerations"]
        .as_array_mut()
        .context("missing planner Pod tolerations")?;
    for key in [
        "node.kubernetes.io/not-ready",
        "node.kubernetes.io/unreachable",
    ] {
        let standard = json!({"key": key, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300});
        if let Some(i) = tolerations.iter().position(|value| *value == standard) {
            tolerations.remove(i);
        }
    }
    normalize_pod_template(&mut expected)?;
    normalize_pod_template(&mut actual)?;
    ensure!(
        actual == expected,
        "Kubernetes admission changed planner Pod isolation or mounts"
    );
    Ok(())
}

fn normalize_pod_template(actual: &mut Value) -> Result<()> {
    default_field(actual, "schedulerName", &json!("default-scheduler"))?;
    default_field(actual, "serviceAccount", &json!(SA))?;
    for key in ["hostNetwork", "hostPID", "hostIPC"] {
        if actual[key].is_null() {
            actual[key] = json!(false);
        }
    }
    for group in ["initContainers", "containers"] {
        if let Some(containers) = actual.get_mut(group).and_then(Value::as_array_mut) {
            for item in containers {
                // Kubernetes omits false values for these nonpointer fields.
                if let Some(mounts) = item.get_mut("volumeMounts").and_then(Value::as_array_mut) {
                    for mount in mounts {
                        object(mount)?.entry("readOnly").or_insert(json!(false));
                    }
                }
            }
        }
    }
    if let Some(volumes) = actual.get_mut("volumes").and_then(Value::as_array_mut) {
        for volume in volumes {
            if let Some(claim) = volume.get_mut("persistentVolumeClaim") {
                default_field(claim, "readOnly", &json!(false))?;
            }
            if let Some(claim) = volume.pointer_mut("/ephemeral/volumeClaimTemplate/metadata") {
                default_field(claim, "creationTimestamp", &Value::Null)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_startup_requires_prserv_in_both_modes_and_egress_only_online() -> Result<()> {
        use std::{fs, os::unix::net::UnixListener, process::Command};

        let temp = tempfile::tempdir()?;
        let run_probe = |online| {
            let probe = proxy_startup_probe(90, online);
            let command = probe["exec"]["command"].as_array().unwrap();
            Command::new(command[0].as_str().unwrap())
                .arg(command[1].as_str().unwrap())
                .arg(command[2].as_str().unwrap().replace("/obsr/sockets/", "./"))
                .current_dir(temp.path())
                .status()
                .map(|status| status.success())
        };
        let _sstate = UnixListener::bind(temp.path().join("sstate.sock"))?;
        let _hashserv = UnixListener::bind(temp.path().join("hashserv.sock"))?;
        let egress = temp.path().join("egress-ready");
        fs::write(&egress, [])?;
        assert!(!run_probe(false)?);
        assert!(!run_probe(true)?);

        let _prserv = UnixListener::bind(temp.path().join("prserv.sock"))?;
        assert!(run_probe(true)?);
        fs::remove_file(egress)?;
        assert!(run_probe(false)?);
        assert!(!run_probe(true)?);
        Ok(())
    }

    #[test]
    fn pack_volume_rounds_up_the_disk_budget_including_headroom() {
        for (diff, size) in [(MIB, "66Mi"), (MIB + 1, "67Mi"), (256 * MIB, "321Mi")] {
            assert_eq!(
                pack_volume(diff),
                json!({"name": "pack", "emptyDir": {"sizeLimit": size}})
            );
        }
    }

    #[test]
    fn bitbake_gets_only_the_fixed_mounts_and_the_context_trees() {
        let mut plan = MountPlan {
            kind: TaskKind::Plan,
            layers: vec![LayerMount {
                mount: "a".repeat(64),
                tree: "b".repeat(64),
            }],
            bitbake_tree: "c".repeat(64),
            bitbake_subdir: "tools/bitbake".into(),
            executor_image: String::new(),
            parse_cache: true,
        };
        let expected = json!([
            {"name":"bitbake-meta","mountPath":"/obsr/bitbake","readOnly":true},
            {"name":"domain","mountPath":"/obsr/bitbake/source","readOnly":true,
             "subPath":format!("layers/trees/{}/tools/bitbake", plan.bitbake_tree)},
            {"name":"downloads","mountPath":"/obsr/downloads","readOnly":true},
            {"name":"work","mountPath":"/obsr/work","readOnly":false},
            {"name":"sockets","mountPath":"/obsr/sockets","readOnly":true},
            {"name":"out","mountPath":"/obsr/out","readOnly":false},
            {"name":"in","mountPath":"/obsr/in","readOnly":true},
            {"name":"previous","mountPath":"/obsr/previous","readOnly":true},
            {"name":"domain","mountPath":"/obsr/parse-cache","readOnly":false,"subPath":"parse-cache"},
            {"name":"domain","mountPath":format!("/obsr/layers/{}", plan.layers[0].mount),
             "readOnly":true,"subPath":format!("layers/trees/{}", plan.layers[0].tree)}
        ]);
        assert_eq!(json!(bitbake_mounts(&plan)), expected);
        plan.parse_cache = false;
        assert!(
            bitbake_mounts(&plan)
                .iter()
                .all(|mount| mount["mountPath"] != "/obsr/parse-cache")
        );
    }

    #[test]
    fn pod_verification_rejects_admission_injected_credentials() {
        let expected = json!({
            "hostNetwork": false, "hostIPC": false, "hostPID": false,
            "tolerations": [toleration()], "schedulerName": "default-scheduler",
            "initContainers": [{"name": "bitbake", "volumeMounts": [{"name": "out", "mountPath": "/obsr/out"}]}],
            "containers": [{"name": "send"}]
        });
        let mut admitted = expected.clone();
        admitted["hostNetwork"] = Value::Null;
        admitted["initContainers"][0]["volumeMounts"][0]["readOnly"] = json!(false);
        assert!(verify_pod_spec(&expected, &admitted).is_ok());
        admitted["initContainers"][0]["volumeMounts"] = json!([{
            "name": "send-ticket", "mountPath": "/injected", "readOnly": true
        }]);
        assert!(verify_pod_spec(&expected, &admitted).is_err());
    }

    #[test]
    fn job_verification_accepts_defaulted_api_round_trip() -> Result<()> {
        let expected = json!({
            "metadata": {"name": "obsr-plan-1-1"},
            "spec": {
                "suspend": true, "backoffLimit": 0,
                "template": {
                    "metadata": {"labels": {(TASK): "1"}},
                    "spec": {
                        "hostNetwork": false, "hostPID": false, "hostIPC": false,
                        "initContainers": [{
                            "name": "proxy", "restartPolicy": "Always",
                            "startupProbe": proxy_startup_probe(90, false),
                            "volumeMounts": [{"name": "sockets", "mountPath": "/obsr/sockets", "readOnly": false}],
                        }],
                    },
                },
            },
        });
        let mut admitted = expected.clone();
        admitted["metadata"]["uid"] = json!("job-uid");
        admitted["spec"]["selector"] =
            json!({"matchLabels": {"batch.kubernetes.io/controller-uid": "job-uid"}});
        admitted["spec"]["manualSelector"] = json!(false);
        admitted["spec"]["completionMode"] = json!("NonIndexed");
        let template = &mut admitted["spec"]["template"];
        template["metadata"]["labels"] = json!({
            (TASK): "1",
            "batch.kubernetes.io/controller-uid": "job-uid", "controller-uid": "job-uid",
            "batch.kubernetes.io/job-name": "obsr-plan-1-1", "job-name": "obsr-plan-1-1",
        });
        let pod = object(&mut template["spec"])?;
        for key in ["hostNetwork", "hostPID", "hostIPC"] {
            pod.remove(key);
        }
        pod.insert("schedulerName".into(), json!("default-scheduler"));
        let proxy = &mut template["spec"]["initContainers"][0];
        object(&mut proxy["volumeMounts"][0])?.remove("readOnly");
        object(&mut proxy["startupProbe"])?.remove("initialDelaySeconds");
        verify_job(&expected, &admitted)?;

        admitted["spec"]["template"]["spec"]["initContainers"][0]["startupProbe"]["initialDelaySeconds"] =
            json!(10);
        assert!(verify_job(&expected, &admitted).is_err());
        Ok(())
    }

    #[test]
    fn pod_labels_accept_only_binding_topology_additions() {
        let expected = json!({(TASK): "1"});
        let mut pod = json!({"metadata": {"labels": expected}, "spec": {}});
        pod["metadata"]["labels"][TOPOLOGY_LABELS[0]] = json!("zone-a");
        assert!(!pod_labels_match(&expected, &pod));

        pod["spec"]["nodeName"] = json!("planner-node");
        pod["metadata"]["labels"][TOPOLOGY_LABELS[1]] = json!("region-a");
        assert!(pod_labels_match(&expected, &pod));

        pod["metadata"]["labels"][TASK] = json!("2");
        assert!(!pod_labels_match(&expected, &pod));
        pod["metadata"]["labels"][TASK] = json!("1");
        pod["metadata"]["labels"]["topology.kubernetes.io/rack"] = json!("rack-a");
        assert!(!pod_labels_match(&expected, &pod));
    }

    #[test]
    fn log_tail_keeps_final_bytes_across_and_within_chunks() {
        let mut body = VecDeque::new();
        append_log_tail(&mut body, b"old output", 8);
        append_log_tail(&mut body, b" last", 8);
        append_log_tail(&mut body, b" line\n", 8);
        assert_eq!(body.make_contiguous(), b"st line\n");
        append_log_tail(&mut body, b"another long line\n", 8);
        assert_eq!(body.make_contiguous(), b"ng line\n");
    }
}
