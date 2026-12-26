//! Live acceptance on a disposable local kind cluster with the planner chart,
//! Kata, policy enforcement, and real PostgreSQL/srcstore/cachestore. Disable
//! schedulers for the fixture architectures: this test takes their normal
//! election lock to submit fixed contexts and install the validated index.
//! It never claims or completes planner work itself.
//!
//! Set `OBSR_PLANNER_E2E_KUBECONFIG` to a kind kubeconfig and
//! `OBSR_PLANNER_E2E_FIXTURE` to a local JSON file with these keys:
//! `kind_cluster`, `controller_namespace`, `deployment`, `sandbox_namespace`,
//! `runtime_class`, `srcstore_url`, `cachestore_url`, `cachestore_ca`, `kirkstone`,
//! and `scarthgap`. The two release objects each have `cold_context_id` and
//! `edited_context_id` (preseeded `yocto_contexts` on one composition target per
//! release, each in a separate unused trust domain), and `edited_unit` (for
//! example `obsr-leaf` from the runner fixtures). Publish the matched, benign
//! layer/tool snapshots to the single srcstore shard reachable from this runner.
//! The edited context must change exactly one regular `.bb` file's contents;
//! both contexts must include the edited recipe in the target closure and
//! successfully resolve `virtual/kernel`. Use the production, digest-pinned
//! executors and keep the chart's inert startup preflight enabled.
//!
//! Supply a direct test DB URL in `OBSR_PLANNER_E2E_DATABASE_URL` and readable
//! scoped internal service credential files in `OBSR_PLANNER_E2E_SRCSTORE_TOKEN`
//! and `OBSR_PLANNER_E2E_CACHESTORE_TOKEN` (not planner write credentials).
//! Run `cargo test -p obsr-planner --test e2e_kind -- --ignored --nocapture`.
//! The suite retains its real requests, receipts, and domain caches for review;
//! re-seed fresh fixture domains and targets before repeating it.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read as _,
    mem,
    num::NonZeroU16,
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_db::{
    build::SchedulerEpoch,
    leader::LeaderElector,
    pool::{Db, DbOptions},
    yocto::{
        planning::{self, PlanReceipt},
        plans::{self, PlanIndex},
        tasks::{self, Context},
    },
};
use obsr_model::{
    types::{MultibuildName, ProjectName, Sha256},
    yocto::{LayerPath, YoctoChangeOrigin, YoctoDirectCause},
};
use obsr_storage_client::{
    CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardId, ShardKind,
    ShardRouter, StorageClient,
    cache::{CacheClass, CacheKey},
    v1::layers::LayerManifest,
    worker::CacheClient,
};
use obsr_yocto::{
    context::ContextInputs,
    plan::{LayerSnapshot, PlanContext, PlanLimits, TargetResolution, ValidatedPlan, parse_plan},
};
use ruzstd::decoding::StreamingDecoder;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{process::Command, time};
use url::Url;

const PLAN_TIMEOUT: Duration = Duration::from_secs(75 * 60);
const POLL: Duration = Duration::from_millis(500);
const TAR_LIMIT: u64 = 64 << 20;
const OVERHEAD: u64 = 1 << 20;
const APP: &str = "obsr-planner-task";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    kind_cluster: String,
    controller_namespace: String,
    deployment: String,
    sandbox_namespace: String,
    runtime_class: String,
    srcstore_url: Url,
    cachestore_url: String,
    cachestore_ca: PathBuf,
    kirkstone: ReleaseFixture,
    scarthgap: ReleaseFixture,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseFixture {
    cold_context_id: i64,
    edited_context_id: i64,
    edited_unit: MultibuildName,
}

struct Cluster<'a> {
    kubeconfig: PathBuf,
    context: String,
    fixture: &'a Fixture,
}

impl Cluster<'_> {
    fn kubectl(&self) -> Command {
        let mut cmd = Command::new("kubectl");
        cmd.kill_on_drop(true)
            .stdin(Stdio::null())
            .arg("--kubeconfig")
            .arg(&self.kubeconfig)
            .args(["--context", &self.context]);
        cmd
    }

    async fn get(&self, namespace: Option<&str>, args: &[&str]) -> Result<Value> {
        let mut cmd = self.kubectl();
        if let Some(namespace) = namespace {
            cmd.args(["--namespace", namespace]);
        }
        let out = checked(
            cmd.args(["--request-timeout=10s", "get"])
                .args(args)
                .args(["-o", "json"]),
            "kubectl get",
        )
        .await
        .with_context(|| format!("read {}", args.join(" ")))?;
        if out.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&out)?)
    }

    async fn verify(&self) -> Result<()> {
        let f = self.fixture;
        let names = checked(
            Command::new("kind").kill_on_drop(true).args([
                "get",
                "nodes",
                "--name",
                &f.kind_cluster,
            ]),
            "kind get nodes",
        )
        .await?;
        let names: BTreeSet<_> = std::str::from_utf8(&names)?.lines().collect();
        let nodes = self.get(None, &["nodes"]).await?;
        let actual = items(&nodes)?
            .iter()
            .filter_map(|node| node["metadata"]["name"].as_str())
            .collect();
        ensure!(
            !names.is_empty() && names == actual,
            "kubeconfig does not address the named local kind cluster"
        );

        let ns = self.get(None, &["namespace", &f.sandbox_namespace]).await?;
        ensure!(
            ns["status"]["phase"] == "Active"
                && ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted",
            "planner namespace does not enforce restricted Pod Security"
        );
        let runtime = self.get(None, &["runtimeclass", &f.runtime_class]).await?;
        ensure!(
            runtime["handler"]
                .as_str()
                .is_some_and(|handler| handler.contains("kata")),
            "planner RuntimeClass does not select a Kata handler"
        );
        let deployment = self
            .get(
                Some(&f.controller_namespace),
                &["deployment", &f.deployment],
            )
            .await?;
        ensure!(
            deployment["status"]["availableReplicas"] == 1
                && deployment["status"]["observedGeneration"]
                    == deployment["metadata"]["generation"]
                && deployment["spec"]["selector"]["matchLabels"]["app.kubernetes.io/component"]
                    == "planner",
            "expected the observed, available planner controller Deployment"
        );
        let instance = deployment["metadata"]["labels"]["app.kubernetes.io/instance"]
            .as_str()
            .context("planner Deployment is missing its Helm release label")?;
        let policies = self
            .get(Some(&f.sandbox_namespace), &["networkpolicies"])
            .await?;
        let policies = items(&policies)?;
        ensure!(
            policies.len() == 2,
            "planner namespace must have exactly two NetworkPolicies"
        );
        let policy = |name| -> Result<&Value> {
            Ok(&policies
                .iter()
                .find(|item| item["metadata"]["name"] == name)
                .with_context(|| format!("missing planner NetworkPolicy {name}"))?["spec"])
        };
        let deny = policy("default-deny")?;
        ensure!(
            deny["podSelector"] == json!({})
                && deny["policyTypes"] == json!(["Ingress", "Egress"])
                && empty(&deny["ingress"])
                && empty(&deny["egress"]),
            "planner default-deny policy is open"
        );
        let transfer = policy("transfer")?;
        ensure!(
            transfer["policyTypes"] == json!(["Egress"])
                && transfer["podSelector"]
                    == json!({"matchLabels": {
                        "app.kubernetes.io/name": APP, "app.kubernetes.io/instance": instance,
                    }})
                && transfer["egress"]
                    == json!([{
                        "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": f.controller_namespace}},
                            "podSelector": deployment["spec"]["selector"]}],
                        "ports": [{"protocol": "TCP", "port": 8443}],
                    }]),
            "planner sandbox has unexpected egress"
        );
        for kind in ["job", "pod", "pvc"] {
            let name = format!("obsr-planner-{}-{kind}", f.sandbox_namespace);
            let binding = self
                .get(None, &["validatingadmissionpolicybinding", &name])
                .await?;
            let spec = &binding["spec"];
            let policy = self
                .get(None, &["validatingadmissionpolicy", &name])
                .await?;
            ensure!(
                spec["policyName"] == name
                    && spec["validationActions"] == json!(["Deny"])
                    && spec["matchResources"]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
                        == f.sandbox_namespace
                    && policy["spec"]["failurePolicy"] == "Fail",
                "planner {kind} admission is not fail-closed"
            );
        }
        Ok(())
    }

    async fn claim(&self, domain: i64) -> Result<Value> {
        self.get(
            Some(&self.fixture.sandbox_namespace),
            &[
                "pvc",
                &format!("obsr-planner-d{domain}"),
                "--ignore-not-found",
            ],
        )
        .await
    }

    async fn observe(
        &self,
        task_id: i64,
        domain: i64,
        executor_digest: &str,
    ) -> Result<ParseCounts> {
        let selector = format!("app.kubernetes.io/name={APP},obsr.io/yocto-task={task_id}");
        let ns = &self.fixture.sandbox_namespace;
        let list = loop {
            let list = self
                .get(Some(ns), &["pods", "--selector", &selector])
                .await?;
            let pods = items(&list)?;
            ensure!(pods.len() <= 1, "task {task_id} has more than one Pod");
            if let Some(pod) = pods.first()
                && pod["status"]["initContainerStatuses"]
                    .as_array()
                    .is_some_and(|containers| {
                        containers.iter().any(|c| {
                            c["name"] == "bitbake"
                                && (c["state"]["running"].is_object()
                                    || c["state"]["terminated"].is_object())
                        })
                    })
            {
                break list;
            }
            time::sleep(POLL).await;
        };
        let pod = &items(&list)?[0];
        let metadata = &pod["metadata"];
        let name = metadata["name"]
            .as_str()
            .context("planner Pod has no name")?;
        let owner = metadata["ownerReferences"]
            .as_array()
            .and_then(|owners| (owners.len() == 1).then(|| &owners[0]))
            .context("planner Pod does not have exactly one owner")?;
        let job = owner["name"]
            .as_str()
            .context("planner Pod owner has no name")?;
        let labels = &metadata["labels"];
        ensure!(
            metadata["namespace"] == *ns
                && owner["kind"] == "Job"
                && owner["controller"] == true
                && labels["obsr.io/domain"]
                    .as_str()
                    .and_then(|value| value.parse().ok())
                    == Some(domain)
                && labels["obsr.io/attempt"] == "1",
            "unexpected planner Pod identity for task {task_id}"
        );
        sandbox_pod(
            &pod["spec"],
            &self.fixture.runtime_class,
            domain,
            executor_digest,
        )?;

        // Open the live log before the controller deletes the finished Job and Pod.
        let mut kubectl = self.kubectl();
        let logs = checked(
            kubectl.args([
                "--namespace",
                ns,
                "logs",
                name,
                "--container=bitbake",
                "--follow",
            ]),
            "kubectl logs planner bitbake",
        );
        let get_job = ["job", job];
        let (logs, job) = tokio::try_join!(logs, self.get(Some(ns), &get_job))?;
        let job = &job["metadata"];
        ensure!(
            job["uid"].as_str().is_some_and(|uid| !uid.is_empty())
                && job["uid"] == owner["uid"]
                && job["labels"]["obsr.io/yocto-task"]
                    .as_str()
                    .and_then(|value| value.parse().ok())
                    == Some(task_id),
            "planner Job owner did not match task {task_id}"
        );
        parse_counts(&logs)
    }
}

fn sandbox_pod(spec: &Value, runtime: &str, domain: i64, digest: &str) -> Result<()> {
    ensure!(
        spec["runtimeClassName"] == runtime
            && spec["serviceAccountName"] == "planner-sandbox"
            && spec["automountServiceAccountToken"] == false
            && spec["enableServiceLinks"] == false
            && ["hostNetwork", "hostPID", "hostIPC"]
                .iter()
                .all(|key| spec[*key].as_bool() != Some(true))
            && spec["securityContext"]["runAsNonRoot"] == true
            && spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
            && empty(&spec["ephemeralContainers"]),
        "unexpected sandbox Pod security context"
    );
    let init = spec["initContainers"]
        .as_array()
        .context("missing sandbox init containers")?;
    ensure!(
        init.iter().map(|item| item["name"].as_str()).eq([
            Some("prepare"),
            Some("proxy"),
            Some("bitbake")
        ]),
        "unexpected sandbox init sequence"
    );
    let bitbake = &init[2];
    let executor = bitbake["image"]
        .as_str()
        .and_then(|image| image.rsplit_once('@'));
    ensure!(
        executor.is_some_and(|(_, actual)| actual == digest),
        "Pod ran the wrong BitBake executor"
    );
    let security = &bitbake["securityContext"];
    ensure!(
        security["allowPrivilegeEscalation"] == false
            && security["readOnlyRootFilesystem"] == true
            && security["privileged"].as_bool() != Some(true)
            && security["capabilities"]["drop"] == json!(["ALL"])
            && empty(&security["capabilities"]["add"])
            && empty(&bitbake["envFrom"]),
        "BitBake container has elevated privileges"
    );
    let volumes = spec["volumes"]
        .as_array()
        .context("missing sandbox volumes")?;
    ensure!(
        volumes
            .iter()
            .all(|v| v["hostPath"].is_null() && v["projected"].is_null())
            && volumes.iter().any(|v| v["name"] == "domain"
                && v["persistentVolumeClaim"]["claimName"] == format!("obsr-planner-d{domain}")),
        "unexpected sandbox storage"
    );
    let mounts = bitbake["volumeMounts"]
        .as_array()
        .context("missing BitBake volume mounts")?;
    for mount in mounts {
        let name = mount["name"].as_str().context("unnamed BitBake mount")?;
        ensure!(
            volumes
                .iter()
                .any(|v| v["name"] == name && v["secret"].is_null()),
            "BitBake can mount a ticket or an unexpected volume"
        );
    }
    ensure!(
        mounts.iter().any(|m| m["name"] == "domain"
            && m["mountPath"] == "/obsr/parse-cache"
            && m["subPath"] == "parse-cache"),
        "BitBake did not mount its domain's parse cache"
    );
    Ok(())
}

struct ParseCounts {
    cached: u64,
    parsed: u64,
}

fn parse_counts(logs: &[u8]) -> Result<ParseCounts> {
    let mut found = None;
    for line in String::from_utf8_lossy(logs).lines() {
        if let Some((cached, parsed)) = line
            .strip_prefix("BitBake recipes: ")
            .and_then(|line| line.strip_suffix(" parsed"))
            .and_then(|line| line.split_once(" cached, "))
        {
            let count = ParseCounts {
                cached: cached.parse()?,
                parsed: parsed.parse()?,
            };
            // Ignore empty events emitted by subsequent cache-only traversals.
            if count.parsed > 0 {
                ensure!(
                    found.replace(count).is_none(),
                    "multiple recipe parsing passes in one planner job"
                );
            }
        }
    }
    found.context("BitBake did not log its recipe parse counters")
}

// The fixture's storage shard is reachable from the runner, not necessarily at
// the in-cluster URL persisted in PostgreSQL. Requests still use the actual
// project's snapshot routes, not files derived from the untrusted plan.
struct SourceShard(Url);

impl ShardCatalog for SourceShard {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async {
            Ok(vec![ShardEndpoint {
                kind: ShardKind::Source,
                id: ShardId(1),
                name: "kind-fixture".into(),
                internal_url: self.0.clone(),
                external_url: self.0.clone(),
            }])
        })
    }

    fn placement<'a>(
        &'a self,
        _project: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async {
            Ok(Some(ProjectPlacement {
                src: ShardId(1),
                repo: ShardId(1),
            }))
        })
    }
}

async fn checked(cmd: &mut Command, operation: &str) -> Result<Vec<u8>> {
    let out = cmd
        .output()
        .await
        .with_context(|| format!("run {operation}"))?;
    ensure!(
        out.status.success(),
        "{operation} exited with {}",
        out.status
    );
    Ok(out.stdout)
}

fn required(name: &str) -> Result<String> {
    const PREFIX: &str = "OBSR_PLANNER_E2E_";
    let key = format!("{PREFIX}{name}");
    let value = env::var(&key).with_context(|| format!("set {key} for live kind acceptance"))?;
    ensure!(!value.is_empty(), "{key} cannot be empty");
    Ok(value)
}

fn items(value: &Value) -> Result<&[Value]> {
    value["items"]
        .as_array()
        .map(Vec::as_slice)
        .context("expected a Kubernetes list")
}

fn empty(value: &Value) -> bool {
    value.is_null() || value.as_array().is_some_and(Vec::is_empty)
}

async fn load(pool: &PgPool, id: i64, release: &str) -> Result<(Context, ContextInputs)> {
    let ctx = tasks::context(&mut *pool.acquire().await?, id)
        .await?
        .with_context(|| format!("preseeded context {id} was not found"))?;
    let inputs = ContextInputs::deserialize(&ctx.inputs)?;
    ensure!(
        inputs.release.to_string() == release
            && inputs.digest()? == ctx.digest
            && inputs.targets.iter().any(|t| t == "virtual/kernel"),
        "preseeded context {id} does not match the release, digest or kernel target"
    );
    Ok((ctx, inputs))
}

async fn manifest(
    source: &StorageClient,
    project: &ProjectName,
    snapshot: i64,
) -> Result<LayerManifest> {
    let manifest = source
        .get_layer_manifest(project, snapshot)
        .await
        .map_err(|_| anyhow::anyhow!("read fixture source manifest for snapshot {snapshot}"))?;
    manifest.validate()?;
    Ok(manifest)
}

async fn edited_recipe(
    source: &StorageClient,
    cold: &ContextInputs,
    edited: &ContextInputs,
) -> Result<(ProjectName, LayerPath)> {
    let mut different = cold
        .layers
        .iter()
        .zip(&edited.layers)
        .enumerate()
        .filter(|(_, (a, b))| a != b);
    let (index, (a, b)) = different.next().context("fixture must change one layer")?;
    ensure!(
        different.next().is_none(),
        "fixture must change only one layer"
    );
    let mut expected = cold.clone();
    expected.layers[index].snapshot_id = b.snapshot_id;
    expected.layers[index].commit = b.commit.clone();
    ensure!(
        &expected == edited && a.commit != b.commit && a.snapshot_id != b.snapshot_id,
        "hot-cache context may only change the selected layer snapshot and commit"
    );
    let old = manifest(source, &a.project, a.snapshot_id).await?;
    let new = manifest(source, &b.project, b.snapshot_id).await?;
    ensure!(
        old.entries.len() == new.entries.len(),
        "recipe edit added or removed files"
    );
    let mut recipe = None;
    for (old, new) in old.entries.iter().zip(&new.entries) {
        if old != new {
            ensure!(
                old.path == new.path
                    && new.path.as_str().ends_with(".bb")
                    && mem::discriminant(&old.kind) == mem::discriminant(&new.kind)
                    && matches!((old.kind.blob(), new.kind.blob()), (Some((a, _)), Some((b, _))) if a != b)
                    && recipe
                        .replace(new.path.as_str().parse::<LayerPath>()?)
                        .is_none(),
                "expected only one existing regular recipe's contents to change"
            );
        }
    }
    Ok((
        b.project.clone(),
        recipe.context("fixture recipe contents did not change")?,
    ))
}

async fn layers(
    source: &StorageClient,
    inputs: &ContextInputs,
) -> Result<BTreeMap<ProjectName, LayerSnapshot>> {
    let default_core = "obsr:oe-core".parse()?;
    let core = &inputs.core_snapshot;
    let sources = std::iter::once((
        inputs.core_project.as_ref().unwrap_or(&default_core),
        &core.project,
        core.snapshot_id,
        &core.commit,
        Some("meta"),
    ))
    .chain(inputs.layers.iter().map(|layer| {
        (
            &layer.project,
            &layer.project,
            layer.snapshot_id,
            &layer.commit,
            layer.subdir.as_ref().map(LayerPath::as_str),
        )
    }));
    let mut layers = BTreeMap::new();
    for (name, project, snapshot, commit, root) in sources {
        let regular_files = manifest(source, project, snapshot)
            .await?
            .entries
            .into_iter()
            .filter(|entry| {
                entry.kind.blob().is_some()
                    && root.is_none_or(|root| {
                        entry
                            .path
                            .as_str()
                            .strip_prefix(root)
                            .is_some_and(|s| s.starts_with('/'))
                    })
            })
            .map(|entry| entry.path.as_str().parse::<LayerPath>())
            .collect::<Result<_, _>>()?;
        layers.insert(
            name.clone(),
            LayerSnapshot {
                commit: commit.clone(),
                regular_files,
            },
        );
    }
    Ok(layers)
}

struct Storage {
    source: StorageClient,
    cache: CacheClient,
    token: ServiceToken,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    blob_sha256: Sha256,
    stats: Stats,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stats {
    context_id: i64,
    previous_context_id: Option<i64>,
    target_overrides: BTreeMap<String, MultibuildName>,
    attribution: Attribution,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attribution {
    sigdata_sha256: Sha256,
    diff_sha256: Option<Sha256>,
}

async fn receipt(pool: &PgPool, ctx: &Context, task_id: i64, generation: i64) -> Result<Receipt> {
    loop {
        let mut conn = pool.acquire().await?;
        let state = planning::snapshot(&mut conn, &ctx.target)
            .await?
            .context("planning target disappeared")?;
        if let Some(ready) = state.ready_plan.filter(|p| p.task_id == task_id) {
            ensure!(
                ready.attempt == 1
                    && ready.generation == generation
                    && ready.input.context_id == ctx.id
                    && ready.input.digest == ctx.digest,
                "unexpected receipt identity for task {task_id}"
            );
            let digest = match &ready.receipt {
                PlanReceipt::Artifact(digest) => digest,
                PlanReceipt::Failed(error) => bail!(
                    "controller plan task {task_id} failed: {}",
                    error["code"].as_str().unwrap_or("unknown")
                ),
            };
            let value = tasks::output(&mut conn, task_id)
                .await?
                .context("successful task has no durable output")?;
            let receipt: Receipt = serde_json::from_value(value)?;
            ensure!(
                &receipt.blob_sha256 == digest && receipt.stats.context_id == ctx.id,
                "persisted planner receipt does not match its context or artifact digest"
            );
            return Ok(receipt);
        }
        drop(conn);
        time::sleep(POLL).await;
    }
}

async fn validate(
    storage: &Storage,
    inputs: &ContextInputs,
    receipt: &Receipt,
    unit: &MultibuildName,
) -> Result<ValidatedPlan> {
    let limits = PlanLimits::default();
    let domain = inputs.domain_id;
    let digest = &receipt.blob_sha256;
    let key = CacheKey::new(domain, CacheClass::Plan, &format!("{digest}.json.zst"))?;
    let mut plan = Vec::new();
    storage
        .cache
        .read_internal(
            &key,
            digest,
            &storage.token,
            limits.max_bytes as u64 + OVERHEAD,
            &mut plan,
        )
        .await?;
    let mut expanded = Vec::new();
    StreamingDecoder::new_with_max_window_size(plan.as_slice(), limits.max_bytes as u64)?
        .take(limits.max_bytes as u64 + 1)
        .read_to_end(&mut expanded)?;
    let context = PlanContext {
        layers: layers(&storage.source, inputs).await?,
        resolved_autorev: inputs.revisions.clone(),
        targets: inputs.targets.iter().cloned().collect(),
        target_overrides: receipt.stats.target_overrides.clone(),
        limits,
        ..PlanContext::default()
    };
    let plan = parse_plan(&expanded, &context)?;
    ensure!(
        matches!(
            plan.targets().get("virtual/kernel"),
            Some(TargetResolution::Unit(_))
        ),
        "BitBake did not resolve virtual/kernel via its persisted binding"
    );

    let key = CacheKey::new(
        domain,
        CacheClass::Attribution,
        &format!("{digest}/sigdata.tar.zst"),
    )?;
    let mut sigdata = Vec::new();
    storage
        .cache
        .read_internal(
            &key,
            &receipt.stats.attribution.sigdata_sha256,
            &storage.token,
            TAR_LIMIT + OVERHEAD,
            &mut sigdata,
        )
        .await?;
    let decoder = StreamingDecoder::new_with_max_window_size(sigdata.as_slice(), TAR_LIMIT)?;
    let mut archive = tar::Archive::new(decoder.take(TAR_LIMIT + 1));
    let mut evidence = false;
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path()?;
        let path = path.to_str().context("sigdata entry path is not UTF-8")?;
        let (name, task) = path
            .split_once('/')
            .context("sigdata is not indexed by unit and task")?;
        ensure!(
            entry.header().entry_type().is_file()
                && entry.size() > 0
                && task.starts_with("do_")
                && task.ends_with(".sigdata")
                && !task.contains('/'),
            "unexpected persisted sigdata entry"
        );
        evidence |= name == unit.as_str();
    }
    ensure!(
        evidence,
        "persisted sigdata does not describe edited recipe unit {unit}"
    );
    if receipt.stats.previous_context_id.is_some() {
        let diff = receipt
            .stats
            .attribution
            .diff_sha256
            .as_ref()
            .context("warm plan lacks native signature differences")?;
        let key = CacheKey::new(
            domain,
            CacheClass::Attribution,
            &format!("{digest}/diff.tar.zst"),
        )?;
        let mut compressed = Vec::new();
        storage
            .cache
            .read_internal(
                &key,
                diff,
                &storage.token,
                TAR_LIMIT + OVERHEAD,
                &mut compressed,
            )
            .await?;
        let decoder = StreamingDecoder::new_with_max_window_size(compressed.as_slice(), TAR_LIMIT)?;
        let mut archive = tar::Archive::new(decoder.take(TAR_LIMIT + 1));
        let mut edited_unit_diff = false;
        for entry in archive.entries()? {
            let entry = entry?;
            let path = entry.path()?;
            let (name, task) = path
                .to_str()
                .and_then(|path| path.split_once('/'))
                .context("diff is not indexed by unit and task")?;
            ensure!(
                entry.header().entry_type().is_file()
                    && entry.size() > 0
                    && task.starts_with("do_")
                    && task.ends_with(".diff")
                    && !task.contains('/'),
                "unexpected persisted diff entry"
            );
            edited_unit_diff |= name == unit.as_str();
        }
        ensure!(
            edited_unit_diff,
            "persisted diffs do not describe edited recipe unit {unit}"
        );
    } else {
        ensure!(
            receipt.stats.attribution.diff_sha256.is_none(),
            "cold plan has unexpected signature differences"
        );
    }
    Ok(plan)
}

async fn exercise(
    cluster: &Cluster<'_>,
    storage: &Storage,
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    seed: &(Context, ContextInputs),
    previous: Option<i64>,
    edited_unit: &MultibuildName,
) -> Result<(ValidatedPlan, ParseCounts)> {
    let (ctx, inputs) = seed;
    let mut tx = pool.begin().await?;
    let generation = plans::request(&mut tx, &ctx.target).await?;
    let task_id = plans::start_plan(
        &mut tx,
        epoch,
        &ctx.target,
        generation,
        ctx.id,
        NonZeroU16::MIN,
    )
    .await?
    .context("new generation did not enqueue a planner task")?;
    tx.commit().await?;
    let domain = inputs.domain_id;
    let (receipt, counts) = time::timeout(PLAN_TIMEOUT, async {
        tokio::try_join!(
            receipt(pool, ctx, task_id, generation),
            cluster.observe(task_id, domain, &inputs.executor_image)
        )
    })
    .await
    .with_context(|| format!("timed out observing planner task {task_id}"))??;
    ensure!(
        receipt.stats.previous_context_id == previous,
        "task {task_id} did not use the expected prior installed context"
    );
    let plan = validate(storage, inputs, &receipt, edited_unit).await?;
    let mut tx = pool.begin().await?;
    let plan_id = plans::ingest(
        &mut tx,
        epoch,
        &ctx.target,
        task_id,
        Some(PlanIndex {
            blob_sha256: &receipt.blob_sha256,
            units: &plan.output().units,
        }),
    )
    .await?;
    tx.commit().await?;
    let installed = planning::snapshot(&mut *pool.acquire().await?, &ctx.target)
        .await?
        .and_then(|state| state.current_plan)
        .context("validated receipt was not installed")?;
    ensure!(
        installed.id == plan_id
            && installed.task_id == task_id
            && installed.context_digest == ctx.digest
            && installed.blob_sha256.as_ref() == Some(&receipt.blob_sha256),
        "installed plan differs from its validated controller receipt"
    );
    eprintln!(
        "{} task={task_id} plan={plan_id}: {} cached, {} parsed",
        inputs.release, counts.cached, counts.parsed
    );
    Ok((plan, counts))
}

async fn release(
    cluster: &Cluster<'_>,
    storage: &Storage,
    db: &Db,
    name: &str,
    cold: (Context, ContextInputs),
    edited: (Context, ContextInputs),
    unit: &MultibuildName,
) -> Result<()> {
    let pool = db.pool();
    let target = &cold.0.target;
    let domain = cold.1.domain_id;
    ensure!(
        *target == edited.0.target,
        "release contexts address different targets"
    );
    let (project, recipe) = edited_recipe(&storage.source, &cold.1, &edited.1).await?;
    ensure!(
        cluster.claim(domain).await?.is_null(),
        "release {name} must start with an unused trust domain PVC"
    );
    let leadership = LeaderElector::new(db)
        .acquire(
            &SchedulerEpoch::election_name(&target.arch),
            "planner-kind-e2e",
        )
        .await?
        .context(
            "disable the scheduler for the seed target's architecture before running acceptance",
        )?;
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: leadership.epoch(),
    };
    let initial = planning::snapshot(&mut *pool.acquire().await?, target).await?;
    ensure!(
        initial.is_none_or(|s| s.current_plan.is_none() && s.ready_plan.is_none()),
        "fixture target already has a completed plan"
    );
    let (first, counts) = exercise(cluster, storage, pool, &epoch, &cold, None, unit).await?;
    ensure!(
        counts.cached == 0 && counts.parsed > 1,
        "release {name} did not start from a cold parse cache"
    );
    let pvc = cluster.claim(domain).await?;
    let uid = pvc["metadata"]["uid"]
        .as_str()
        .context("cold plan's domain PVC has no UID")?;
    ensure!(
        pvc["status"]["phase"] == "Bound"
            && pvc["spec"]["accessModes"] == json!(["ReadWriteOncePod"]),
        "cold plan did not use the expected exclusive domain PVC"
    );
    let (second, counts) = exercise(
        cluster,
        storage,
        pool,
        &epoch,
        &edited,
        Some(cold.0.id),
        unit,
    )
    .await?;
    ensure!(
        counts.cached > 0 && counts.parsed == 1,
        "release {name} re-parsed more than the edited recipe"
    );
    ensure!(
        cluster.claim(domain).await?["metadata"]["uid"] == uid,
        "hot plan did not reuse the cold plan's domain PVC"
    );
    let old = first
        .unit(unit)
        .context("edited recipe was not in the cold plan")?;
    let new = second
        .unit(unit)
        .context("edited recipe was not in the hot plan")?;
    ensure!(
        new.layer == project && new.recipe_path == recipe && old.signature != new.signature,
        "edited recipe did not produce a changed task signature"
    );
    let cause = new
        .reason
        .as_ref()
        .context("edited recipe has no change attribution")?;
    let commit = &edited
        .1
        .layers
        .iter()
        .find(|layer| layer.project == project)
        .context("edited layer is absent")?
        .commit;
    ensure!(
        matches!(&cause.origin, Some(YoctoChangeOrigin::LayerCommit { layer, commit: revision })
        if layer == &project && revision == commit)
            && cause.direct.iter().any(
                |cause| matches!(cause, YoctoDirectCause::File { layer, path }
            if layer == &project && path == &recipe)
            ),
        "hot plan did not attribute the change to the edited recipe and commit"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "needs a disposable kind + Kata cluster and preseeded source fixtures"]
async fn kind_kata_planner_cold_and_hot() -> Result<()> {
    let fixture: Fixture = serde_json::from_slice(&fs::read(required("FIXTURE")?)?)?;
    let cluster = Cluster {
        kubeconfig: required("KUBECONFIG")?.into(),
        context: format!("kind-{}", fixture.kind_cluster),
        fixture: &fixture,
    };
    cluster.verify().await?;
    let db = Db::connect(
        &DbOptions::new(required("DATABASE_URL")?).application_name("planner-kind-e2e"),
    )
    .await?;
    let source = StorageClient::new(
        ShardRouter::new(Arc::new(SourceShard(fixture.srcstore_url.clone()))),
        ServiceToken::new(required("SRCSTORE_TOKEN")?),
    )
    .map_err(reqwest::Error::without_url)?;
    let ca = fs::read(&fixture.cachestore_ca)?;
    let storage = Storage {
        source,
        cache: CacheClient::builder(&fixture.cachestore_url)?
            .ca_pem(&ca)
            .build()?,
        token: ServiceToken::new(required("CACHESTORE_TOKEN")?),
    };
    let mut domains = BTreeSet::new();
    for (name, fixture) in [
        ("kirkstone", &fixture.kirkstone),
        ("scarthgap", &fixture.scarthgap),
    ] {
        let cold = load(db.pool(), fixture.cold_context_id, name).await?;
        let edited = load(db.pool(), fixture.edited_context_id, name).await?;
        ensure!(
            domains.insert(cold.1.domain_id),
            "release fixtures must use independent trust domains"
        );
        // The deployed controller cannot handle these leases until its built-in
        // admission and inert Kata runtime preflight has succeeded.
        release(
            &cluster,
            &storage,
            &db,
            name,
            cold,
            edited,
            &fixture.edited_unit,
        )
        .await
        .with_context(|| format!("planner acceptance for {name}"))?;
    }
    Ok(())
}
