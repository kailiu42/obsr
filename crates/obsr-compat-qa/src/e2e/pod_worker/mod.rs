//! Per-build Kubernetes Job acceptance on a disposable cluster.

mod evidence;
mod isolation;
mod lifecycle;
mod packages;
mod watch;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use serde_json::Value;
use tokio::{process::Command, time::timeout};

use super::Run;
use evidence::Scenario;
use watch::Observation;

pub(super) const PACKAGE_STEPS: &[(&str, &[&str])] = packages::STEPS;
pub(super) const ISOLATION_STEPS: &[(&str, &[&str])] = &[("pod.isolation", &["pod.preflight"])];
pub(super) const STEPS: &[(&str, &[&str])] = &[
    ("auth.token", &[]),
    ("osc.whois", &["auth.token"]),
    ("pod.preflight", &["osc.whois"]),
    ("base.project", &["pod.preflight"]),
    ("base.upload", &["base.project"]),
    ("base.ready", &["base.upload"]),
    ("pod.oom", &["base.ready"]),
    ("pod.disk", &["base.ready"]),
    ("pod.restart", &["base.ready"]),
    ("pod.cancel", &["base.ready"]),
];

const MIB: u64 = 1024 * 1024;
const CONTROL_NS: &str = "obsr";
const OWNER: &str = "qa-pod-worker";
const OWNER_SELECTOR: &str = "app.kubernetes.io/name=obsr-build,obsr.build/owner=qa-pod-worker";
const BUILD_NODE_LABEL: &str = "obsr.io.node-restriction.kubernetes.io/build";
const CONTROL_NODE_LABEL: &str = "obsr.io.node-restriction.kubernetes.io/qa-control";

pub(super) struct Config {
    work: PathBuf,
    api: Url,
    pool: String,
    namespace: String,
    deployment: String,
    disk_overhead: u64,
    mode: String,
}

impl Config {
    pub(super) fn load(work: &Path) -> Result<Self> {
        let work = work.canonicalize()?;
        let env = fs::read_to_string(work.join("deploy.env"))?;
        let get = |key| {
            env.lines()
                .filter_map(|line| line.split_once('='))
                .find_map(|(name, value)| (name == key).then_some(value))
                .with_context(|| format!("Pod worker deployment is missing {key}"))
        };
        let mode = fs::read_to_string(work.join("mode"))?.trim().to_owned();
        ensure!(
            matches!(mode.as_str(), "userns" | "kata"),
            "invalid Pod mode"
        );
        let namespace = get("BUILD_NAMESPACE")?;
        let deployment = get("POD_WORKER_DEPLOYMENT")?;
        let deployment = deployment.strip_prefix("deployment/").unwrap_or(deployment);
        for name in [namespace, deployment] {
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "invalid namespace or Deployment name"
            );
        }
        Ok(Self {
            work,
            api: crate::http::credential_url(get("API_URL")?)?,
            pool: get("POD_WORKER_POOL")?.to_owned(),
            namespace: namespace.to_owned(),
            deployment: deployment.to_owned(),
            disk_overhead: get("DISK_OVERHEAD_MIB")?
                .parse::<u64>()?
                .checked_mul(MIB)
                .filter(|n| *n > 0)
                .context("invalid fixed disk overhead")?,
            mode,
        })
    }

    pub(super) fn work(&self) -> &Path {
        &self.work
    }

    pub(super) fn pool(&self) -> &str {
        &self.pool
    }

    pub(super) fn isolation(&self) -> &str {
        if self.mode == "kata" { "vm" } else { "any" }
    }

    pub(super) fn check_api(&self, api: &Url) -> Result<()> {
        ensure!(
            api == &self.api,
            "API differs from the disposable Pod worker deployment"
        );
        Ok(())
    }

    fn kubectl(&self) -> Command {
        let mut cmd = Command::new("kubectl");
        cmd.arg("--kubeconfig")
            .arg(self.work.join("kubeconfig"))
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        cmd
    }

    async fn command(&self, args: &[&str], limit: Duration) -> Result<Vec<u8>> {
        let output = timeout(limit, self.kubectl().args(args).output())
            .await
            .context("Kubernetes request timed out")??;
        ensure!(
            output.status.success(),
            "Kubernetes request failed: {}",
            output.status
        );
        Ok(output.stdout)
    }

    async fn get(&self, args: &[&str]) -> Result<Value> {
        let body = self.command(args, Duration::from_secs(20)).await?;
        serde_json::from_slice(&body).context("invalid Kubernetes response")
    }

    async fn raw(&self, path: &str) -> Result<Value> {
        self.get(&["get", "--raw", path]).await
    }

    async fn deployment(&self) -> Result<Value> {
        self.get(&[
            "-n",
            CONTROL_NS,
            "get",
            "deployment",
            &self.deployment,
            "-o",
            "json",
        ])
        .await
    }

    async fn preflight(&self, run: &Run) -> Result<()> {
        let version = self.raw("/version").await?;
        let git_version = version["gitVersion"]
            .as_str()
            .context("Kubernetes version absent")?;
        let minor = version["minor"]
            .as_str()
            .context("Kubernetes minor version absent")?;
        ensure!(
            version["major"] == "1"
                && minor.trim_end_matches('+').parse::<u16>()? >= 36
                && git_version.contains("+k3s"),
            "requires K3s ≥1.36"
        );
        let deployment = self.deployment().await?;
        let pods = self
            .get(&["-n", CONTROL_NS, "get", "pods", "-o", "json"])
            .await?;
        let nodes = self.raw("/api/v1/nodes").await?;
        let nodes = nodes["items"]
            .as_array()
            .context("missing node inventory")?;
        let (build, trusted): (Vec<_>, Vec<_>) = nodes
            .iter()
            .partition(|n| n["metadata"]["labels"][BUILD_NODE_LABEL] == "true");
        ensure!(
            build.len() == 1
                && trusted.len() == 1
                && trusted[0]["metadata"]["labels"][CONTROL_NODE_LABEL] == "true"
                && build[0]["metadata"]["labels"][CONTROL_NODE_LABEL].is_null()
                && nodes
                    .iter()
                    .all(|node| node["status"]["conditions"].as_array().is_some_and(
                        |conditions| conditions
                            .iter()
                            .any(|condition| condition["type"] == "Ready"
                                && condition["status"] == "True")
                    )),
            "requires a ready build node separate from the ready trusted node"
        );
        let scratch = watch::ScratchPin::load(&self.work)?;
        ensure!(
            build[0]["metadata"]["name"] == scratch.node_name
                && build[0]["metadata"]["uid"] == scratch.node_uid
                && build[0]["status"]["nodeInfo"]["bootID"] == scratch.boot_id
                && scratch.runtime == format!("obsr-scratch-{}", self.mode)
                && scratch
                    .profile_digest
                    .strip_prefix("sha256:")
                    .is_some_and(|digest| {
                        digest.len() == 64
                            && digest
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    }),
            "active build node or runtime differs from the certified scratch scope"
        );
        for pod in pods["items"]
            .as_array()
            .context("missing control plane Pod inventory")?
        {
            ensure!(
                !build
                    .iter()
                    .any(|node| pod["spec"]["nodeName"] == node["metadata"]["name"]),
                "a trusted OBSR service is on a build node"
            );
        }
        ensure!(
            deployment["spec"]["replicas"] == 1
                && deployment["spec"]["strategy"]["type"] == "Recreate"
                && deployment["status"]["readyReplicas"] == 1,
            "the Pod worker must be a ready single-replica Recreate controller"
        );
        for suffix in ["job", "pod", "input", "ticket", "access"] {
            let policy = self
                .get(&[
                    "get",
                    "validatingadmissionpolicy",
                    &format!("obsr-build-{}-{suffix}", self.namespace),
                    "-o",
                    "json",
                ])
                .await?;
            let binding = self
                .get(&[
                    "get",
                    "validatingadmissionpolicybinding",
                    &format!("obsr-build-{}-{suffix}", self.namespace),
                    "-o",
                    "json",
                ])
                .await?;
            let typing = &policy["status"]["typeChecking"];
            ensure!(
                policy["spec"]["failurePolicy"] == "Fail"
                    && typing.is_object()
                    && typing["expressionWarnings"]
                        .as_array()
                        .is_none_or(Vec::is_empty)
                    && binding["spec"]["validationActions"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == "Deny"))
                    && binding["spec"]["policyName"] == policy["metadata"]["name"],
                "sandbox admission policy {suffix} is absent, not Deny, or has CEL warnings"
            );
        }
        let network = self
            .get(&["-n", &self.namespace, "get", "networkpolicy", "-o", "json"])
            .await?;
        isolation::validate_network(&network)?;
        let uid = self
            .raw(&format!("/api/v1/namespaces/{}", self.namespace))
            .await?;
        let scope = isolation::Scope {
            commit: fs::read_to_string(self.work.join("commit"))?
                .trim()
                .to_owned(),
            namespace_uid: uid["metadata"]["uid"]
                .as_str()
                .context("namespace UID missing")?
                .into(),
            kubernetes: git_version.to_owned(),
            image: deployment["spec"]["template"]["spec"]["containers"][0]["image"]
                .as_str()
                .context("controller image missing")?
                .into(),
            mode: self.mode.clone(),
            node_uid: scratch.node_uid,
            profile_digest: scratch.profile_digest,
            runtime: scratch.runtime,
        };
        ensure!(
            scope.image.contains("@sha256:"),
            "Pod worker image is not digest pinned"
        );
        let scope = serde_json::to_vec_pretty(&scope)?;
        fs::write(run.private.join("pod-scope.json"), &scope)?;
        if let Some(path) = std::env::var_os("OBSR_QA_POD_SCOPE") {
            fs::write(path, &scope)?;
        }
        Ok(())
    }
}

fn config(run: &Run) -> Result<&Config> {
    run.pod_worker
        .as_ref()
        .context("Pod worker deployment configuration absent")
}

pub(super) async fn step(run: &mut Run, id: &str) -> Result<()> {
    let scenario = match id {
        "pod.preflight" => return config(run)?.preflight(run).await,
        "pod.isolation" => return isolation::verify(run, config(run)?),
        "pod.oom" => return lifecycle::run(run, Scenario::Oom).await,
        "pod.disk" => return lifecycle::run(run, Scenario::Disk).await,
        "pod.restart" => return lifecycle::run(run, Scenario::Restart).await,
        "pod.cancel" => return lifecycle::run(run, Scenario::Cancel).await,
        "pod.rpm.build" => Scenario::Success(1),
        "pod.debian.build" => Scenario::Success(3),
        "pod.arch.build" | "pod.alpine.build" => Scenario::Success(2),
        id if id.starts_with("pod.") => return packages::step(run, id).await,
        _ => bail!("unknown Pod worker step"),
    };
    let observation = Observation::start(config(run)?).await?;
    packages::step(run, id).await?;
    let evidence = observation
        .finish(scenario, config(run)?.disk_overhead, run.poll)
        .await?;
    lifecycle::match_package_attempts(run, id, &evidence).await?;
    save(run, &evidence.summary)
}

fn save(run: &Run, summary: &Value) -> Result<()> {
    fs::write(
        run.artifacts.join(format!("{}.json", run.step)),
        serde_json::to_vec_pretty(summary)?,
    )?;
    Ok(())
}
