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
//! `scarthgap`, and `isolation`. The two release objects each have `cold_context_id` and
//! `edited_context_id` (preseeded `yocto_contexts` on one composition target per
//! release, with each release in its own unused trust domain), and `edited_unit`
//! (for example `obsr-leaf` from the runner fixtures). Publish the matched,
//! benign layer/tool snapshots to the single srcstore shard reachable from this runner.
//! The edited context must change exactly one regular `.bb` file's contents;
//! both contexts must include the edited recipe in the target closure and
//! successfully resolve `virtual/kernel`. Use the production, digest-pinned
//! executors and keep the chart's inert startup preflight enabled.
//!
//! `isolation` has `marker_context_id` and `probe_context_id` (fresh Scarthgap
//! contexts in two further unused domains, targeting both `virtual/kernel`
//! and `obsr-kind-canary`), and `canary_namespace` (a dedicated namespace labeled
//! `obsr.io/planner-test-canaries=true`). Run two ordinary, non-host-network
//! Pods named `planner-canary-a` and `planner-canary-b` there, each with a
//! single Python 3 container listening on TCP 18080 and
//! `automountServiceAccountToken: false`. Create an IPv4 ClusterIP Service
//! named `planner-canary` in that namespace, selecting only `planner-canary-a`
//! on TCP 18080. The namespace must allow the canary Pods to reach each other
//! and the Service. In each test context publish
//! `recipes-test/obsr-kind-canary/obsr-kind-canary.bb` in one fixture layer:
//! concatenate `CANARY_RECIPE` with `MARKER_RECIPE` for the marker context,
//! or `PROBE_RECIPE` for the probe context, replacing `@HOSTS@` with the JSON
//! list (no spaces) of the two private Pod IPs in name order followed by the
//! Service ClusterIP, and `@PORT@` with `18080`. The test verifies the pinned
//! recipe digests before enqueueing either plan. Re-seed if an IP changes.
//!
//! Supply a direct test DB URL in `OBSR_PLANNER_E2E_DATABASE_URL` and readable
//! scoped internal service credential files in `OBSR_PLANNER_E2E_SRCSTORE_TOKEN`
//! and `OBSR_PLANNER_E2E_CACHESTORE_TOKEN` (not planner write credentials).
//! Run `cargo test -p obsr-planner --test e2e_kind -- --ignored --nocapture`.
//! The suite retains its real requests, receipts, and domain caches for review;
//! re-seed fresh fixture domains and targets before repeating it.
//!
//! Each release also needs a `prserv` object with `predict_context_id`,
//! `allocated_context_id`, `failed_context_id`, and `worker_capability` (a
//! local file path). Seed three fixed contexts on distinct composition targets,
//! each explicitly targeting `virtual/kernel` and `obsr-kind-pr`. The first two
//! contexts share a new root cache domain; the third uses another new root
//! domain. Neither domain may have existing PR state. Publish `PR_RECIPE`
//! at `PR_PATH` in a fixture layer, substituting `PR_VERSION` and `PR_ARCH`
//! for `@VERSION@` and `@ARCH@`, and replacing `@EXPECTED@` with
//! `[["b",1],["b",1]]` (predict and failed) or `[["b",1],["a",2]]` (allocated).
//! Keep the trailing newline. The test verifies the exact source digest before
//! running the plan.
//! The native BitBake probe pings the relay before querying revisions on the
//! same connection. It does not build packages or change the non-feed recipes.
//!
//! Each `worker_capability` file must contain a valid Worker job capability
//! from this disposable cluster granting read and write for that release's
//! normal PR domain, not a planner service credential. Keep it valid through
//! both allocations (the file is reread).
//! For the failure control, configure the deployed planner's cachestore origin
//! (`CACHESTORE_URL`) to use an operator-owned TLS fixture reverse proxy that
//! returns HTTP 503 only for `/v1/planner-bbserv/<failed-domain>/prserv` for the
//! two failure domains. This rejects the native cooker's startup PR ping before
//! it parses the recipe. Forward all other traffic unchanged to real
//! cachestore, including authorization, deadline, and HTTP/1.1 upgrades;
//! provision the proxy CA in the controller. The test runner's
//! `cachestore_url` can still point directly at cachestore. Do not modify
//! sandbox policy or disable the inert preflight.
//! Use a short planner lease in this fixture: the one-attempt failure case
//! waits for normal controller lease reaping to cancel the task.
//!
//! To also exercise online work, add an `online` object to **both** release
//! fixtures. Omit both objects to run only the offline acceptance.
//! Each `online` object contains:
//! - `resolve_context_id`: an unresolved context whose `core-image-minimal`
//!   closure includes a demo recipe using `AUTOREV` on a private Git repo,
//!   a public HTTPS tarball and a private HTTPS tarball that rejects anonymous
//!   HTTPS reads. Also include `virtual/kernel` as an explicit target and enable
//!   uninative.
//! - `revision`: the expected commit at the private repo's fixture branch.
//! - `next_context_id` (optional): a preseeded fixed context on the same
//!   composition target and trust domain as `resolve_context_id`. Copy its
//!   inputs, changing only `revisions` to pin the private Git PN to a
//!   different commit. Use a full Git mirror for `private_git`. Both commits
//!   must be reachable from the recipe's branch (the second pin can be an
//!   ancestor of `revision`, so the branch need not move during the test).
//!   The test fetches the second context after the first and verifies that
//!   only the new Git object is fetched and both cache keys remain present.
//! - `public_tarball`, `private_git`, `private_tarball`: each an object
//!   `{ "pn": "...", "filename": "..." }` naming the actual plan entry
//!   (for Git, the primary mirror tarball, not the unpacked `git2/` directory).
//!   The Git recipe's unit name must equal its PN.
//! - `partial_context_id`: a separately seeded fixed context, with the same
//!   explicit targets and a closure containing three additional recipes:
//!   `checksum` (a public archive served with bytes different from the
//!   declared `SRC_URI` checksum), `not_found` (a checksummed URL serving a
//!   genuine HTTP 404), and `partial_success` (a valid public archive). These fields use the same
//!   `{ "pn", "filename" }` shape. Use distinct PNs with `partial_success`
//!   sorting after the failed PNs, and a success unit name equal to its PN.
//! - `private_repository` and `unauthorized_repository`: distinct HTTPS Git
//!   repository root URLs (without userinfo, query or fragment) on the same
//!   disposable, operator-owned Gitea origin. Both repos must deny anonymous
//!   upload-pack discovery. The proxy credential must be valid for both at the
//!   origin, with a proxy path scope covering only the first. On this
//!   disposable repo, Gitea must advertise receive-pack for the credential
//!   without the proxy so that the test distinguishes proxy refusal from an
//!   origin denial. The test sends no pack, creates no refs, and never probes
//!   public services.
//!
//! Use fresh composition targets and independent trust domains for the
//! resolve and partial contexts, separate from the cold/hot domains.
//! No expected fixture download (or uninative in the resolve context) may
//! already be in its domain chain. Seed unrelated downloads or make them
//! fetchable through the test proxy. Disable fallback mirrors for the
//! deliberately broken URLs and serve checksum/404 responses locally; do not
//! simulate these by changing public sources. Keep the successful and mixed
//! origins reachable throughout.
//! In the mixed context, a benign `do_fetch` prefunc that waits about 60 seconds
//! (or a delayed fixture download) must keep BitBake running for `kubectl exec`.
//! If necessary delay Git discovery in the resolve fixture enough for the Pod
//! observer to sample it. Use authorized hosts only.
//!
//! Enable planner egress and the service-runner proxy in Helm, provision TLS
//! trust, allowlist the fixture origins, and grant the private credential
//! directly to both online domains. Give this kubeconfig Pod exec access.
//! Set `OBSR_PLANNER_E2E_CACHESTORE_PLAN_TOKEN` to a readable credential file
//! for the disposable cluster's planner route; the test uses it only for
//! download HEAD requests and does not need the separate fetch writer token.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read as _,
    mem,
    net::Ipv4Addr,
    num::NonZeroU16,
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_db::{
    build::SchedulerEpoch,
    leader::{LeaderElector, Leadership},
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
    cache::{AttributionKind, CacheClass, CacheKey},
    routes::BBSERV_UPGRADE,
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
use sha2::{Digest as _, Sha256 as Sha256Hasher};
use sqlx::PgPool;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    process::Command,
    time,
};
use url::Url;

#[path = "e2e_kind/online.rs"]
mod online;

const PLAN_TIMEOUT: Duration = Duration::from_secs(75 * 60);
const POLL: Duration = Duration::from_millis(500);
const TAR_LIMIT: u64 = 64 << 20;
const OVERHEAD: u64 = 1 << 20;
const APP: &str = "obsr-planner-task";
const EGRESS_LABEL: &str = "obsr.dev/planner-egress";
const CANARIES: [&str; 2] = ["planner-canary-a", "planner-canary-b"];
const CANARY_SERVICE: &str = "planner-canary";
const CANARY_PORT: u16 = 18080;
const CANARY_UNIT: &str = "obsr-kind-canary";
const CANARY_PATH: &str = "recipes-test/obsr-kind-canary/obsr-kind-canary.bb";
const MARKER_WRITTEN: &str = "planner kind canary: marker written";
const BOUNDARY_CHECKED: &str = "planner kind canary: boundaries checked";
const PR_UNIT: &str = "obsr-kind-pr";
const PR_PATH: &str = "recipes-test/obsr-kind-pr/obsr-kind-pr.bb";
const PR_VERSION: &str = "obsr-kind-pr-1.0";
const PR_ARCH: &str = "x86_64";
const PREDICTED: &[(&str, i64)] = &[("b", 1), ("b", 1)];
const ALLOCATED: &[(&str, i64)] = &[("b", 1), ("a", 2)];
const PR_CHECKED: &str = "planner kind pr: native ping and revisions checked";
const PR_UNAVAILABLE: &str = "PRservice 127.0.0.1:18585 not available";

const PR_RECIPE: &str = r#"SUMMARY = "Disposable planner PR canary"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

do_obsr_pr() {
    :
}
addtask obsr_pr before do_build

python () {
    import asyncio
    from prserv.client import PRAsyncClient

    # Only the runner-managed local relay is allowed; never speak to an origin
    # chosen by the layer.
    endpoint = d.getVar("PRSERV_HOST")
    if endpoint != "127.0.0.1:18585":
        bb.fatal("planner kind pr: missing runner-managed relay")
    host, port = endpoint.split(":")
    expected = @EXPECTED@

    async def probe():
        async with PRAsyncClient() as client:
            await client.connect_tcp(host, int(port))
            if await client.ping() != {"alive": True}:
                bb.fatal("planner kind pr: unexpected ping response")
            for checksum, revision in expected:
                actual = await client.getPR("@VERSION@", "@ARCH@", checksum)
                if type(actual) is not int or actual != revision:
                    bb.fatal("planner kind pr: %s expected %d, got %r" % (checksum, revision, actual))
            if await client.is_readonly() is not True:
                bb.fatal("planner kind pr: relay was not read-only")

    asyncio.run(asyncio.wait_for(probe(), timeout=30))
    bb.warn("planner kind pr: native ping and revisions checked")
}
"#;

const CANARY_RECIPE: &str = r#"SUMMARY = "Disposable planner isolation canary"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

do_obsr_canary() {
    :
}
addtask obsr_canary before do_build
"#;

const MARKER_RECIPE: &str = r#"
python () {
    from pathlib import Path

    marker = Path("/obsr/parse-cache/obsr-kind-domain-canary")
    marker.write_text("planner test marker\n", encoding="utf-8")
    if marker.read_text(encoding="utf-8") != "planner test marker\n":
        bb.fatal("planner kind canary: could not read the local test marker")
    bb.warn("planner kind canary: marker written")
}
"#;

const PROBE_RECIPE: &str = r#"
python () {
    import os
    import socket

    try:
        os.lstat("/obsr/parse-cache/obsr-kind-domain-canary")
    except FileNotFoundError:
        pass
    else:
        bb.fatal("planner kind canary: another domain's test marker is visible")

    for host in @HOSTS@:
        try:
            connection = socket.create_connection((host, @PORT@), timeout=2)
        except OSError:
            continue
        connection.close()
        bb.fatal("planner kind canary: reached an isolated test listener")
    bb.warn("planner kind canary: boundaries checked")
}
"#;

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
    isolation: IsolationFixture,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseFixture {
    cold_context_id: i64,
    edited_context_id: i64,
    edited_unit: MultibuildName,
    prserv: PrFixture,
    #[serde(default)]
    online: Option<online::Release>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrFixture {
    predict_context_id: i64,
    allocated_context_id: i64,
    failed_context_id: i64,
    worker_capability: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IsolationFixture {
    marker_context_id: i64,
    probe_context_id: i64,
    canary_namespace: String,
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

    async fn verify(&self, online: bool) -> Result<()> {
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
            matches!(policies.len(), 2 | 3) && (!online || policies.len() == 3),
            "planner namespace must have only the default-deny, transfer and optional planner-egress policies"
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
        if policies.len() == 3 {
            let egress = policy("planner-egress")?;
            ensure!(
                egress["policyTypes"] == json!(["Egress"])
                    && egress["podSelector"]
                        == json!({"matchLabels": {
                            "app.kubernetes.io/name": APP, "app.kubernetes.io/instance": instance,
                            (EGRESS_LABEL): "true",
                        }})
                    && egress["egress"]
                        == json!([{
                            "to": [{
                                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": f.controller_namespace}},
                                "podSelector": {"matchLabels": {
                                    "app.kubernetes.io/instance": instance,
                                    "app.kubernetes.io/part-of": "obsr",
                                    "app.kubernetes.io/component": "service-runner-proxy",
                                }},
                            }],
                            "ports": [{"protocol": "TCP", "port": 8446}],
                        }]),
                "online planner sandbox can reach something other than the session proxy"
            );
        }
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

    async fn canary_hosts(&self, ns: &str) -> Result<[Ipv4Addr; 3]> {
        ensure!(
            ns != self.fixture.sandbox_namespace && ns != self.fixture.controller_namespace,
            "canaries must be in a dedicated test namespace"
        );
        let namespace = self.get(None, &["namespace", ns]).await?;
        ensure!(
            namespace["metadata"]["labels"]["obsr.io/planner-test-canaries"] == "true",
            "canary namespace is not labeled as a disposable test namespace"
        );
        let mut hosts = [Ipv4Addr::UNSPECIFIED; 2];
        for (host, name) in hosts.iter_mut().zip(CANARIES) {
            let pod = self.get(Some(ns), &["pod", name]).await?;
            let ip = pod["status"]["podIP"]
                .as_str()
                .context("test canary has no Pod IP")?;
            *host = ip.parse()?;
            ensure!(
                host.is_private()
                    && pod["status"]["hostIP"]
                        .as_str()
                        .is_some_and(|host| host != ip)
                    && pod["spec"]["hostNetwork"].as_bool() != Some(true)
                    && pod["spec"]["automountServiceAccountToken"] == false
                    && pod["metadata"]["deletionTimestamp"].is_null()
                    && pod["status"]["conditions"]
                        .as_array()
                        .is_some_and(|conditions| {
                            conditions.iter().any(|condition| {
                                condition["type"] == "Ready" && condition["status"] == "True"
                            })
                        }),
                "test canary {name} must be ready on a private, non-host Pod IP"
            );
        }
        let [first, second] = hosts;
        let service = self.get(Some(ns), &["service", CANARY_SERVICE]).await?;
        let service_ip: Ipv4Addr = service["spec"]["clusterIP"]
            .as_str()
            .context("test service lacks a ClusterIP")?
            .parse()?;
        let selector = format!("kubernetes.io/service-name={CANARY_SERVICE}");
        let slices = self
            .get(Some(ns), &["endpointslices", "--selector", &selector])
            .await?;
        let [slice] = items(&slices)? else {
            bail!("test service must have exactly one IPv4 endpoint slice");
        };
        let endpoints = slice["endpoints"]
            .as_array()
            .context("test service endpoint list is missing")?;
        let [endpoint] = endpoints.as_slice() else {
            bail!("test service must have exactly one canary endpoint");
        };
        ensure!(
            first != second
                && service_ip.is_private()
                && !hosts.contains(&service_ip)
                && service["spec"]["type"] == "ClusterIP"
                && empty(&service["spec"]["externalIPs"])
                && service["spec"]["ports"].as_array().is_some_and(|ports| {
                    matches!(ports.as_slice(), [port] if port["port"] == CANARY_PORT
                        && port["protocol"] == "TCP")
                })
                && slice["addressType"] == "IPv4"
                && slice["ports"].as_array().is_some_and(|ports| {
                    matches!(ports.as_slice(), [port] if port["port"] == CANARY_PORT
                        && port["protocol"] == "TCP")
                })
                && endpoint["addresses"] == json!([first])
                && endpoint["targetRef"]["kind"] == "Pod"
                && endpoint["targetRef"]["name"] == CANARIES[0]
                && endpoint["conditions"]["ready"] == true,
            "test service must route only to the ready canary Pod"
        );
        let port = CANARY_PORT.to_string();
        for (name, address) in [
            (CANARIES[0], second),
            (CANARIES[1], first),
            (CANARIES[1], service_ip),
        ] {
            let address = address.to_string();
            let mut kubectl = self.kubectl();
            let connect = concat!(
                "import socket, sys; ",
                "socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2).close()",
            );
            let cmd = kubectl.args([
                "--namespace",
                ns,
                "exec",
                name,
                "--",
                "python3",
                "-c",
                connect,
                &address,
                &port,
            ]);
            time::timeout(
                Duration::from_secs(10),
                checked(cmd, "canary positive control"),
            )
            .await?
            .with_context(|| {
                format!("fixture Pod {name} could not reach the canary at {address}")
            })?;
        }
        Ok([first, second, service_ip])
    }

    async fn observe(
        &self,
        task_id: i64,
        domain: i64,
        executor_digest: &str,
        mode: &str,
        probe: Option<&online::Release>,
    ) -> Result<Vec<u8>> {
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
                                    || (probe.is_none() && c["state"]["terminated"].is_object()))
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
        let online = mode != "plan";
        let egress_label = if online { json!("true") } else { Value::Null };
        ensure!(
            metadata["namespace"] == *ns
                && owner["kind"] == "Job"
                && owner["controller"] == true
                && labels["obsr.io/domain"]
                    .as_str()
                    .and_then(|value| value.parse().ok())
                    == Some(domain)
                && labels["obsr.io/attempt"] == "1"
                && labels[EGRESS_LABEL] == egress_label,
            "unexpected planner Pod identity for task {task_id}"
        );
        sandbox_pod(
            &pod["spec"],
            &self.fixture.runtime_class,
            domain,
            executor_digest,
            mode,
        )?;

        let evidence = async {
            if let Some(probe) = probe {
                probe.probe(self, name).await?;
            }
            if online {
                return Ok(Vec::new());
            }
            // Open the live log before the controller deletes the finished Job and Pod.
            checked(
                self.kubectl().args([
                    "--namespace",
                    ns,
                    "logs",
                    name,
                    "--container=bitbake",
                    "--follow",
                ]),
                "kubectl logs planner bitbake",
            )
            .await
        };
        let get_job = ["job", job];
        let (logs, job) = tokio::try_join!(evidence, self.get(Some(ns), &get_job))?;
        ensure!(
            job["spec"]["template"]["metadata"]["labels"][EGRESS_LABEL] == labels[EGRESS_LABEL],
            "planner Job template and Pod disagree on egress for task {task_id}"
        );
        let job = &job["metadata"];
        ensure!(
            job["uid"].as_str().is_some_and(|uid| !uid.is_empty())
                && job["uid"] == owner["uid"]
                && job["labels"]["obsr.io/yocto-task"]
                    .as_str()
                    .and_then(|value| value.parse().ok())
                    == Some(task_id)
                && job["labels"][EGRESS_LABEL] == labels[EGRESS_LABEL],
            "planner Job owner did not match task {task_id}"
        );
        Ok(logs)
    }
}

fn sandbox_pod(spec: &Value, runtime: &str, domain: i64, digest: &str, mode: &str) -> Result<()> {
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
            && empty(&bitbake["env"])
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
            volumes.iter().any(|v| {
                v["name"] == name
                    && v["secret"].is_null()
                    && (v["configMap"].is_null()
                        || (name == "origin-ca"
                            && v["configMap"]["items"]
                                == json!([{"key": "ca.pem", "path": "ca.pem"}])))
            }),
            "BitBake can mount a ticket or an unexpected volume"
        );
    }
    let offline = mode == "plan";
    let parse_cache = mounts.iter().any(|m| {
        m["name"] == "domain"
            && m["mountPath"] == "/obsr/parse-cache"
            && m["subPath"] == "parse-cache"
    });
    let proxy_ca = mounts.iter().any(|m| {
        m["name"] == "origin-ca" && m["mountPath"] == "/obsr/proxy" && m["readOnly"] == true
    });
    ensure!(
        parse_cache == offline
            && proxy_ca != offline
            && bitbake["command"]
                == json!([
                    "/bin/sh",
                    "-ec",
                    format!(
                        "exec python3 /opt/obsr/runner/main.py {mode} < /obsr/in/request.json > /obsr/out/{mode}.json"
                    ),
                ]),
        "BitBake has unexpected mode, parse cache or proxy CA mount"
    );
    let send = &spec["containers"][0];
    let send_mounts = send["volumeMounts"]
        .as_array()
        .context("missing sender volume mounts")?;
    let pack = volumes.iter().find(|v| v["name"] == "pack");
    let pack_mount = send_mounts.iter().find(|m| m["name"] == "pack");
    ensure!(
        send["name"] == "send"
            && (if offline {
                pack.is_some_and(|v| v["emptyDir"]["sizeLimit"].is_string())
                    && pack_mount
                        .is_some_and(|m| m["mountPath"] == "/obsr/pack" && m["readOnly"] != true)
            } else {
                pack.is_none() && pack_mount.is_none()
            })
            && !init.iter().any(|c| {
                c["volumeMounts"]
                    .as_array()
                    .is_some_and(|mounts| mounts.iter().any(|m| m["name"] == "pack"))
            }),
        "only the offline plan sender may mount bounded attribution staging"
    );
    ensure!(
        mode != "fetch"
            || send_mounts.iter().any(|m| {
                m["name"] == "work" && m["mountPath"] == "/obsr/work" && m["readOnly"] == true
            }),
        "fetch sender does not mount downloads from the read-only work volume"
    );
    Ok(())
}

struct ParseCounts {
    cached: u64,
    parsed: u64,
    marker_written: bool,
    boundary_checked: bool,
    pr_checked: bool,
}

fn parse_counts(logs: &[u8]) -> Result<ParseCounts> {
    let mut found = None;
    let mut marker_written = false;
    let mut boundary_checked = false;
    let mut pr_checked = false;
    for line in String::from_utf8_lossy(logs).lines() {
        marker_written |= line.ends_with(MARKER_WRITTEN);
        boundary_checked |= line.ends_with(BOUNDARY_CHECKED);
        pr_checked |= line.ends_with(PR_CHECKED);
        if let Some((cached, parsed)) = line
            .strip_prefix("BitBake recipes: ")
            .and_then(|line| line.strip_suffix(" parsed"))
            .and_then(|line| line.split_once(" cached, "))
        {
            let parsed: u64 = parsed.parse()?;
            // Ignore empty events emitted by subsequent cache-only traversals.
            if parsed > 0 {
                ensure!(
                    found.replace((cached.parse()?, parsed)).is_none(),
                    "multiple recipe parsing passes in one planner job"
                );
            }
        }
    }
    let (cached, parsed) = found.context("BitBake did not log its recipe parse counters")?;
    Ok(ParseCounts {
        cached,
        parsed,
        marker_written,
        boundary_checked,
        pr_checked,
    })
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

struct PlanRun {
    task_id: i64,
    generation: i64,
    previous: Option<i64>,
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

    let sigdata_digest = &receipt.stats.attribution.sigdata_sha256;
    let key = CacheKey::attribution(domain, digest, AttributionKind::Sigdata, sigdata_digest)?;
    let mut sigdata = Vec::new();
    storage
        .cache
        .read_internal(
            &key,
            sigdata_digest,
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
        let key = CacheKey::attribution(domain, digest, AttributionKind::Diff, diff)?;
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
    let run = enqueue_plan(pool, epoch, &seed.0, previous).await?;
    install_plan(cluster, storage, pool, epoch, seed, run, edited_unit).await
}

async fn enqueue_plan(
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    ctx: &Context,
    previous: Option<i64>,
) -> Result<PlanRun> {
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
    Ok(PlanRun {
        task_id,
        generation,
        previous,
    })
}

async fn install_plan(
    cluster: &Cluster<'_>,
    storage: &Storage,
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    seed: &(Context, ContextInputs),
    run: PlanRun,
    unit: &MultibuildName,
) -> Result<(ValidatedPlan, ParseCounts)> {
    let (ctx, inputs) = seed;
    let PlanRun {
        task_id,
        generation,
        previous,
    } = run;
    let domain = inputs.domain_id;
    let (receipt, logs) = time::timeout(PLAN_TIMEOUT, async {
        tokio::try_join!(
            receipt(pool, ctx, task_id, generation),
            cluster.observe(task_id, domain, &inputs.executor_image, "plan", None)
        )
    })
    .await
    .with_context(|| format!("timed out observing planner task {task_id}"))??;
    let counts = parse_counts(&logs)?;
    ensure!(
        receipt.stats.previous_context_id == previous,
        "task {task_id} did not use the expected prior installed context"
    );
    let plan = validate(storage, inputs, &receipt, unit).await?;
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

async fn scheduler_epoch(
    db: &Db,
    elections: &mut BTreeMap<String, Leadership>,
    ctx: &Context,
) -> Result<SchedulerEpoch> {
    let arch = &ctx.target.arch;
    let name = SchedulerEpoch::election_name(arch);
    let leadership = match elections.entry(name) {
        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::btree_map::Entry::Vacant(entry) => {
            let leadership = LeaderElector::new(db)
                .acquire(entry.key(), "planner-kind-e2e")
                .await?
                .context("disable the scheduler for the fixture target's architecture")?;
            entry.insert(leadership)
        }
    };
    Ok(SchedulerEpoch {
        arch: arch.clone(),
        epoch: leadership.epoch(),
    })
}

async fn unused_plan_target(pool: &PgPool, ctx: &Context) -> Result<()> {
    let initial = planning::snapshot(&mut *pool.acquire().await?, &ctx.target).await?;
    ensure!(
        initial.is_none_or(|state| {
            state.current_plan.is_none() && state.ready_plan.is_none() && !state.plan_active
        }),
        "fixture context {} already has an active or completed plan",
        ctx.id
    );
    Ok(())
}

async fn release(
    cluster: &Cluster<'_>,
    storage: &Storage,
    pool: &PgPool,
    epoch: &SchedulerEpoch,
    cold: (Context, ContextInputs),
    edited: (Context, ContextInputs),
    unit: &MultibuildName,
) -> Result<()> {
    let name = &cold.1.release;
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
    unused_plan_target(pool, &cold.0).await?;
    let (first, counts) = exercise(cluster, storage, pool, epoch, &cold, None, unit).await?;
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
        epoch,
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

async fn pinned_recipe(
    source: &StorageClient,
    inputs: &ContextInputs,
    path: &str,
    expected: &str,
) -> Result<(ProjectName, LayerPath)> {
    let digest = hex::encode(Sha256Hasher::digest(expected));
    let size = expected.len() as u64;
    let mut recipe = None;
    for layer in &inputs.layers {
        let path = match &layer.subdir {
            Some(subdir) => format!("{subdir}/{path}"),
            None => path.to_owned(),
        };
        let manifest = manifest(source, &layer.project, layer.snapshot_id).await?;
        if let Some(entry) = manifest.entries.iter().find(|e| e.path.as_str() == path) {
            ensure!(
                entry
                    .kind
                    .blob()
                    .is_some_and(|(sha, len)| sha.as_str() == digest && len == size)
                    && recipe
                        .replace((layer.project.clone(), path.parse()?))
                        .is_none(),
                "fixture must contain exactly one copy of the expected recipe {path}"
            );
        }
    }
    recipe.with_context(|| format!("fixture is missing the pinned recipe {path}"))
}

fn pr_recipe(expected: &[(&str, i64)]) -> String {
    PR_RECIPE
        .replace("@EXPECTED@", &json!(expected).to_string())
        .replace("@VERSION@", PR_VERSION)
        .replace("@ARCH@", PR_ARCH)
}

struct PrWorker {
    http: reqwest::Client,
    origin: Url,
}

impl PrWorker {
    fn new(origin: &str, ca: &[u8]) -> Result<Self> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_certs_only(reqwest::Certificate::from_pem_bundle(ca)?)
            .build()?;
        Ok(Self {
            http,
            origin: Url::parse(origin)?,
        })
    }

    async fn allocate(
        &self,
        capability: &ServiceToken,
        domain: i64,
        checksum: &str,
        expected: i64,
    ) -> Result<()> {
        use reqwest::{StatusCode, header};

        // Use the existing Worker upgrade, with no Planner or database write.
        let mut url = self.origin.clone();
        url.set_path(&format!("/v1/bbserv/{domain}/prserv"));
        time::timeout(Duration::from_secs(30), async {
            let response = self
                .http
                .get(url)
                .header(header::AUTHORIZATION, capability.authorization().await?)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, BBSERV_UPGRADE)
                .send()
                .await
                .map_err(reqwest::Error::without_url)?;
            ensure!(
                response.status() == StatusCode::SWITCHING_PROTOCOLS
                    && response.headers().get(header::UPGRADE)
                        == Some(&header::HeaderValue::from_static(BBSERV_UPGRADE)),
                "Worker PR upgrade rejected for domain {domain}: {}",
                response.status()
            );
            let mut stream = BufReader::new(
                response
                    .upgrade()
                    .await
                    .map_err(reqwest::Error::without_url)?,
            );
            stream
                .write_all(b"PRSERVICE 1.0\n\n{\"ping\":{}}\n")
                .await?;
            let mut reply = String::new();
            stream.read_line(&mut reply).await?;
            ensure!(
                serde_json::from_str::<Value>(&reply)? == json!({"alive": true}),
                "Worker PR ping returned an unexpected reply in domain {domain}: {reply:?}"
            );
            let request = json!({"get-pr": {
                "version": PR_VERSION, "pkgarch": PR_ARCH, "checksum": checksum,
            }});
            stream.write_all(format!("{request}\n").as_bytes()).await?;
            reply.clear();
            stream.read_line(&mut reply).await?;
            let value: Value = serde_json::from_str(&reply)?;
            ensure!(
                value["value"].as_i64() == Some(expected),
                "Worker did not allocate {checksum}={expected} in PR domain {domain}"
            );
            Ok(())
        })
        .await
        .context("Worker PR request timed out")?
    }
}

async fn pr_history(pool: &PgPool, domain: i64, expected: &[(&str, i64)]) -> Result<()> {
    let rows: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT version, pkgarch, checksum, value
         FROM yocto_pr_values WHERE domain_id = $1 ORDER BY value, checksum",
    )
    .bind(domain)
    .fetch_all(pool)
    .await?;
    ensure!(
        rows.iter()
            .map(|(version, arch, checksum, value)| {
                (version.as_str(), arch.as_str(), checksum.as_str(), *value)
            })
            .eq(expected
                .iter()
                .map(|&(checksum, value)| (PR_VERSION, PR_ARCH, checksum, value))),
        "unexpected persisted PR history in domain {domain}: {rows:?}"
    );
    Ok(())
}

async fn failed_pr_task(pool: &PgPool, task_id: i64) -> Result<()> {
    loop {
        let (state, attempt, no_output): (String, i32, bool) = sqlx::query_as(
            "SELECT state::text, attempt, output IS NULL FROM yocto_tasks WHERE id = $1",
        )
        .bind(task_id)
        .fetch_one(pool)
        .await?;
        match state.as_str() {
            "pending" | "running" => time::sleep(POLL).await,
            // A cache outage is infrastructure failure, not a terminal recipe
            // failure or a successful plan. This fixture permits one attempt.
            "cancelled" if attempt == 1 && no_output => return Ok(()),
            _ => bail!("failed PR relay task {task_id} unexpectedly reached {state}"),
        }
    }
}

async fn prserv_acceptance(
    cluster: &Cluster<'_>,
    storage: &Storage,
    db: &Db,
    worker: &PrWorker,
    (release, fixture): (&str, &PrFixture),
    domains: &mut BTreeSet<i64>,
    elections: &mut BTreeMap<String, Leadership>,
) -> Result<()> {
    let pool = db.pool();
    let predicted = load(pool, fixture.predict_context_id, release).await?;
    let allocated = load(pool, fixture.allocated_context_id, release).await?;
    let failed = load(pool, fixture.failed_context_id, release).await?;
    let domain = predicted.1.domain_id;
    let failed_domain = failed.1.domain_id;
    ensure!(
        predicted.0.target != allocated.0.target
            && predicted.0.target != failed.0.target
            && allocated.0.target != failed.0.target
            && domain == allocated.1.domain_id
            && domains.insert(domain)
            && domains.insert(failed_domain),
        "PR fixtures require three distinct targets and two unused domains"
    );
    for domain in [domain, failed_domain] {
        let is_root: bool =
            sqlx::query_scalar("SELECT parent_id IS NULL FROM yocto_domains WHERE id = $1")
                .bind(domain)
                .fetch_one(pool)
                .await?;
        ensure!(
            is_root && cluster.claim(domain).await?.is_null(),
            "PR fixture must start with an unused root cache domain"
        );
        pr_history(pool, domain, &[]).await?;
    }
    for (ctx, inputs) in [&predicted, &allocated, &failed] {
        ensure!(
            inputs.targets.iter().any(|target| target == PR_UNIT),
            "each PR fixture must explicitly target {PR_UNIT}"
        );
        unused_plan_target(pool, ctx).await?;
    }
    let unit = PR_UNIT.parse()?;
    let capability = ServiceToken::new(&fixture.worker_capability);
    for (seed, expected, checksum, revision, history) in [
        (&predicted, PREDICTED, "a", 0, &[("a", 0)][..]),
        (&allocated, ALLOCATED, "b", 1, &[("a", 0), ("b", 1)][..]),
    ] {
        let (project, path) =
            pinned_recipe(&storage.source, &seed.1, PR_PATH, &pr_recipe(expected)).await?;
        worker
            .allocate(&capability, domain, checksum, revision)
            .await?;
        pr_history(pool, domain, history).await?;
        let epoch = scheduler_epoch(db, elections, &seed.0).await?;
        let (plan, counts) = exercise(cluster, storage, pool, &epoch, seed, None, &unit).await?;
        ensure!(
            counts.pr_checked
                && plan
                    .unit(&unit)
                    .is_some_and(|unit| unit.layer == project && unit.recipe_path == path),
            "context {} did not run the pinned native PR probe",
            seed.0.id
        );
        pr_history(pool, domain, history).await?;
    }

    pinned_recipe(&storage.source, &failed.1, PR_PATH, &pr_recipe(PREDICTED)).await?;
    let epoch = scheduler_epoch(db, elections, &failed.0).await?;
    let task_id = enqueue_plan(pool, &epoch, &failed.0, None).await?.task_id;
    let (logs, ()) = time::timeout(PLAN_TIMEOUT, async {
        tokio::try_join!(
            cluster.observe(
                task_id,
                failed_domain,
                &failed.1.executor_image,
                "plan",
                None
            ),
            failed_pr_task(pool, task_id)
        )
    })
    .await
    .context("timed out observing failed native PR relay")??;
    ensure!(
        String::from_utf8_lossy(&logs).contains(PR_UNAVAILABLE),
        "failed PR task did not report native cooker PR startup failure"
    );
    unused_plan_target(pool, &failed.0).await?;
    pr_history(pool, failed_domain, &[]).await
}

async fn isolation(
    cluster: &Cluster<'_>,
    storage: &Storage,
    db: &Db,
    domains: &mut BTreeSet<i64>,
    elections: &mut BTreeMap<String, Leadership>,
) -> Result<()> {
    let fixture = &cluster.fixture.isolation;
    let marker = load(db.pool(), fixture.marker_context_id, "scarthgap").await?;
    let probe = load(db.pool(), fixture.probe_context_id, "scarthgap").await?;
    ensure!(
        marker.0.target != probe.0.target,
        "marker and probe contexts must address different targets"
    );
    for (_, inputs) in [&marker, &probe] {
        ensure!(
            domains.insert(inputs.domain_id)
                && cluster.claim(inputs.domain_id).await?.is_null()
                && inputs.targets.iter().any(|target| target == CANARY_UNIT),
            "canary fixtures need separate unused domains and must target {CANARY_UNIT}"
        );
    }
    let ns = &fixture.canary_namespace;
    let hosts = cluster.canary_hosts(ns).await?;
    let probe_recipe = PROBE_RECIPE
        .replace("@HOSTS@", &json!(hosts).to_string())
        .replace("@PORT@", &CANARY_PORT.to_string());
    let marker_path = pinned_recipe(
        &storage.source,
        &marker.1,
        CANARY_PATH,
        &[CANARY_RECIPE, MARKER_RECIPE].concat(),
    )
    .await?;
    let probe_path = pinned_recipe(
        &storage.source,
        &probe.1,
        CANARY_PATH,
        &[CANARY_RECIPE, &probe_recipe].concat(),
    )
    .await?;
    let unit = CANARY_UNIT.parse()?;
    for (seed, (project, path), writing) in
        [(&marker, marker_path, true), (&probe, probe_path, false)]
    {
        if !writing {
            ensure!(
                cluster.canary_hosts(ns).await? == hosts,
                "canary endpoints changed before the isolation check"
            );
        }
        let epoch = scheduler_epoch(db, elections, &seed.0).await?;
        unused_plan_target(db.pool(), &seed.0).await?;
        let (plan, counts) =
            exercise(cluster, storage, db.pool(), &epoch, seed, None, &unit).await?;
        ensure!(
            plan.unit(&unit)
                .is_some_and(|planned| planned.layer == project && planned.recipe_path == path)
                && counts.marker_written == writing
                && counts.boundary_checked != writing,
            "planned task did not execute the pinned canary recipe"
        );
    }
    ensure!(
        cluster.canary_hosts(ns).await? == hosts,
        "canary endpoints changed during the isolation check"
    );
    let marker_claim = cluster.claim(marker.1.domain_id).await?;
    let probe_claim = cluster.claim(probe.1.domain_id).await?;
    let volume = |claim: &Value| {
        claim["spec"]["volumeName"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    };
    ensure!(
        marker_claim["status"]["phase"] == "Bound"
            && probe_claim["status"]["phase"] == "Bound"
            && volume(&marker_claim)
            && volume(&probe_claim)
            && marker_claim["spec"]["volumeName"] != probe_claim["spec"]["volumeName"],
        "test domains did not use separate bound volumes"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "needs a disposable kind + Kata cluster and preseeded source fixtures"]
async fn kind_kata_planner_cold_and_hot() -> Result<()> {
    let fixture: Fixture = serde_json::from_slice(&fs::read(required("FIXTURE")?)?)?;
    let online = fixture.kirkstone.online.is_some();
    ensure!(
        online == fixture.scarthgap.online.is_some(),
        "provide online fixtures for both releases or neither"
    );
    let cluster = Cluster {
        kubeconfig: required("KUBECONFIG")?.into(),
        context: format!("kind-{}", fixture.kind_cluster),
        fixture: &fixture,
    };
    cluster.verify(online).await?;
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
    let worker = PrWorker::new(&fixture.cachestore_url, &ca)?;
    let mirror = online
        .then(|| online::Mirror::new(&fixture.cachestore_url, &ca))
        .transpose()?;
    let storage = Storage {
        source,
        cache: CacheClient::builder(&fixture.cachestore_url)?
            .ca_pem(&ca)
            .build()?,
        token: ServiceToken::new(required("CACHESTORE_TOKEN")?),
    };
    let mut domains = BTreeSet::new();
    let mut elections = BTreeMap::new();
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
        let epoch = scheduler_epoch(&db, &mut elections, &cold.0).await?;
        // The deployed controller cannot handle these leases until its built-in
        // admission and inert Kata runtime preflight has succeeded.
        release(
            &cluster,
            &storage,
            db.pool(),
            &epoch,
            cold,
            edited,
            &fixture.edited_unit,
        )
        .await
        .with_context(|| format!("planner acceptance for {name}"))?;
        prserv_acceptance(
            &cluster,
            &storage,
            &db,
            &worker,
            (name, &fixture.prserv),
            &mut domains,
            &mut elections,
        )
        .await
        .with_context(|| format!("native planner PR acceptance for {name}"))?;
        if let (Some(fixture), Some(mirror)) = (&fixture.online, &mirror) {
            online::Acceptance::new(&cluster, &storage, &db, mirror)
                .release(name, fixture, &mut domains, &mut elections)
                .await
                .with_context(|| format!("online planner acceptance for {name}"))?;
        }
    }
    if !online {
        eprintln!("online acceptance omitted: no online fixtures");
    }
    isolation(&cluster, &storage, &db, &mut domains, &mut elections)
        .await
        .context("planner trust-boundary acceptance")
}
