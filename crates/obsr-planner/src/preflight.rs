//! Fail-closed policy and runtime checks before the controller can claim tasks.

use std::{env as process_env, net::SocketAddr, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use obsr_kube::{Error, STRICT_CREATE, ca_certificates, decode, usable_ip};
use reqwest::{Method, StatusCode, Url};
use serde_json::{Value, json};
use tokio::{
    net::lookup_host,
    time::{sleep, timeout},
};
use uuid::Uuid;

use crate::{
    config::{number, required},
    job::{self, CA, JobClient, JobIdentity, MountPlan, NODE, PID, PORT, PROBE, SA},
    pvc,
};

const NETWORKING: &str = "/apis/networking.k8s.io/v1/namespaces";
const ADMISSION: &str = "/apis/admissionregistration.k8s.io/v1";
const SUCCESS: &str = "obsr-planner-probe: verified";
const PROBE_PREFIX: &str = "obsr-planner-probe-";

pub(crate) struct ProbeConfig {
    database: ProbeDatabase,
    external: SocketAddr,
    timeout: Duration,
}

enum ProbeDatabase {
    Address(SocketAddr),
    Host { host: String, port: u16 },
}

impl ProbeConfig {
    pub(crate) fn from_env() -> Result<Self> {
        let database = match process_env::var("OBSR_PLANNER_PROBE_DATABASE") {
            Ok(value) => ProbeDatabase::Address(
                value
                    .parse()
                    .context("invalid planner database probe address")?,
            ),
            Err(process_env::VarError::NotPresent) => {
                let url = Url::parse(&required("DATABASE_URL")?)
                    .context("invalid planner database URL")?;
                ensure!(
                    !url.query_pairs().any(|(key, _)| matches!(
                        key.as_ref(),
                        "host" | "hostaddr" | "port" | "service"
                    )),
                    "set OBSR_PLANNER_PROBE_DATABASE when the database URL overrides its TCP destination"
                );
                let host = url
                    .host_str()
                    .context("planner database URL needs a TCP host")?;
                ProbeDatabase::Host {
                    host: host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_owned(),
                    port: url.port().unwrap_or(5432),
                }
            }
            Err(error) => return Err(error).context("read OBSR_PLANNER_PROBE_DATABASE"),
        };
        let external = number("PROBE_EXTERNAL", SocketAddr::from(([1, 1, 1, 1], 443)))?;
        let seconds = number("PROBE_TIMEOUT_SECONDS", 180)?;
        ensure!(
            seconds > 0 && external.port() != 0 && usable_ip(external.ip()),
            "invalid planner probe settings"
        );
        Ok(Self {
            database,
            external,
            timeout: Duration::from_secs(seconds),
        })
    }

    async fn resolve_database(&self) -> Result<Vec<SocketAddr>> {
        let mut addresses: Vec<_> = match &self.database {
            ProbeDatabase::Address(address) => vec![*address],
            ProbeDatabase::Host { host, port } => {
                timeout(Duration::from_secs(5), lookup_host((host.as_str(), *port)))
                    .await
                    .context("planner database probe lookup timed out")??
                    .collect()
            }
        };
        addresses.sort_unstable();
        addresses.dedup();
        ensure!(
            (1..=16).contains(&addresses.len())
                && addresses
                    .iter()
                    .all(|addr| addr.port() != 0 && usable_ip(addr.ip())),
            "planner database probe requires usable TCP endpoints"
        );
        Ok(addresses)
    }
}

pub(crate) async fn run(kube: &JobClient, settings: &ProbeConfig) -> Result<()> {
    verify_static(kube).await?;
    reap_probes(kube).await?;
    dry_runs(kube).await?;
    let api = SocketAddr::new(
        process_env::var("KUBERNETES_SERVICE_HOST")?.parse()?,
        process_env::var("KUBERNETES_SERVICE_PORT_HTTPS")?.parse()?,
    );
    ensure!(
        api.port() != 0 && usable_ip(api.ip()),
        "invalid Kubernetes probe endpoint"
    );
    let db = settings.resolve_database().await?;
    for executor in &kube.config().executors {
        runtime(kube, settings, executor, api, &db).await?;
    }
    Ok(())
}

async fn reap_probes(kube: &JobClient) -> Result<()> {
    // The single Recreate controller has no other live instance running probes.
    let pods = kube.core("pods");
    let selector = format!("{},{PROBE}=true", kube.label_selector());
    let orphans = kube
        .client
        .list(&pods, &[("labelSelector", &selector)], None)
        .await?;
    for pod in orphans {
        let meta = &pod["metadata"];
        let name = meta["name"].as_str().context("missing probe Pod name")?;
        let config = kube.config();
        ensure!(
            meta["namespace"] == config.namespace
                && meta["labels"][job::NAME] == job::APP
                && meta["labels"][job::INSTANCE] == config.instance
                && meta["labels"][PROBE] == "true"
                && job::absent(&meta["ownerReferences"])
                && probe_name(name),
            "unexpected orphan runtime probe Pod identity"
        );
        kube.delete_and_wait(&format!("{pods}/{name}"), job::uid(&pod)?)
            .await
            .with_context(|| format!("clean up orphan runtime probe Pod {name}"))?;
    }
    Ok(())
}

fn probe_name(name: &str) -> bool {
    name.strip_prefix(PROBE_PREFIX).is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

async fn verify_static(kube: &JobClient) -> Result<()> {
    let config = kube.config();
    let ns_path = format!("/api/v1/namespaces/{}", config.namespace);
    let sa_path = kube.core(&format!("serviceaccounts/{SA}"));
    let ca_path = kube.core(&format!("configmaps/{CA}"));
    let work_path = format!(
        "/apis/storage.k8s.io/v1/storageclasses/{}",
        config.work_storage_class
    );
    let domain_path = format!(
        "/apis/storage.k8s.io/v1/storageclasses/{}",
        config.domain_storage_class
    );
    let (ns, class, sa, ca, work, domain) = tokio::try_join!(
        kube.client.get(&ns_path),
        kube.client.runtime_class(&config.runtime_class),
        kube.client.get(&sa_path),
        kube.client.get(&ca_path),
        kube.client.get(&work_path),
        kube.client.get(&domain_path),
    )?;
    ensure!(
        live(&ns)
            && ns["status"]["phase"] == "Active"
            && ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted",
        "planner namespace lacks restricted Pod Security Admission"
    );
    ensure!(
        live(&class)
            && class["handler"] == config.runtime_handler
            && class["scheduling"]["nodeSelector"] == json!({(NODE): config.runtime_class})
            && class["scheduling"]["tolerations"] == json!([job::toleration()])
            && class["metadata"]["annotations"][PID]
                .as_str()
                .and_then(|value| value.parse().ok())
                == Some(config.pids_limit),
        "planner RuntimeClass lacks the required Kata, node, or PID attestation"
    );
    ensure!(
        live(&sa)
            && sa["automountServiceAccountToken"] == false
            && job::absent(&sa["secrets"])
            && job::absent(&sa["imagePullSecrets"]),
        "planner sandbox service account is not credential-free"
    );
    ensure!(live(&ca), "planner transfer CA ConfigMap is being deleted");
    ca_certificates(
        ca["data"]["ca.crt"]
            .as_str()
            .context("planner transfer CA is absent")?
            .as_bytes(),
    )?;
    ensure!(
        live(&work) && live(&domain),
        "planner work or domain StorageClass is being deleted"
    );
    tokio::try_join!(
        verify_network(kube),
        verify_admission(kube),
        verify_permissions(kube)
    )?;
    Ok(())
}

async fn verify_network(kube: &JobClient) -> Result<()> {
    let config = kube.config();
    let sandbox = format!("{NETWORKING}/{}/networkpolicies", config.namespace);
    let inbound = format!(
        "{NETWORKING}/{}/networkpolicies/{}",
        config.controller_namespace, config.controller_service
    );
    let service = format!(
        "/api/v1/namespaces/{}/services/{}",
        config.controller_namespace, config.controller_service
    );
    let (policies, inbound, service) = tokio::try_join!(
        kube.client.list(&sandbox, &[], None),
        kube.client.get(&inbound),
        kube.client.get(&service)
    )?;
    let controller_selector = config.controller_selector();
    let ports = json!([{"protocol": "TCP", "port": PORT}]);
    let expected_egress = json!([{
        "to": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": config.controller_namespace}},
            "podSelector": {"matchLabels": controller_selector},
        }],
        "ports": ports,
    }]);
    ensure!(
        policies.len() == 2,
        "unexpected NetworkPolicy set in planner namespace"
    );
    let mut deny = false;
    let mut transfer = false;
    for policy in policies {
        let spec = &policy["spec"];
        ensure!(live(&policy), "planner NetworkPolicy is being deleted");
        match policy["metadata"]["name"].as_str() {
            Some("default-deny") if !deny => {
                let types = &spec["policyTypes"];
                deny = spec["podSelector"] == json!({})
                    && (types == &json!(["Ingress", "Egress"])
                        || types == &json!(["Egress", "Ingress"]))
                    && job::absent(&spec["ingress"])
                    && job::absent(&spec["egress"]);
            }
            Some("transfer") if !transfer => {
                transfer = spec["podSelector"] == json!({"matchLabels": kube.labels()})
                    && spec["policyTypes"] == json!(["Egress"])
                    && spec["egress"] == expected_egress
                    && job::absent(&spec["ingress"]);
            }
            _ => bail!("unexpected planner NetworkPolicy"),
        }
    }
    ensure!(
        deny && transfer,
        "planner egress is not restricted to the transfer endpoint"
    );
    let inbound_spec = &inbound["spec"];
    let expected_ingress = json!([{
        "from": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": config.namespace}},
            "podSelector": {"matchLabels": kube.labels()},
        }],
        "ports": ports,
    }]);
    ensure!(
        live(&inbound)
            && inbound_spec["podSelector"] == json!({"matchLabels": controller_selector})
            && inbound_spec["ingress"] == expected_ingress
            && inbound_spec["policyTypes"]
                .as_array()
                .is_some_and(|types| types.iter().any(|kind| kind == "Ingress")),
        "planner transfer ingress policy is invalid"
    );
    let spec = &service["spec"];
    let port = &spec["ports"][0];
    ensure!(
        live(&service)
            && spec["type"] == "ClusterIP"
            && spec["clusterIP"] == config.transfer_ip.to_string()
            && (spec["clusterIPs"].is_null()
                || spec["clusterIPs"] == json!([config.transfer_ip.to_string()]))
            && job::absent(&spec["externalIPs"])
            && spec["selector"] == controller_selector
            && spec["ports"]
                .as_array()
                .is_some_and(|ports| ports.len() == 1)
            && port["protocol"] == "TCP"
            && port["port"] == PORT
            && (port["targetPort"] == PORT || port["targetPort"] == "transfer"),
        "planner transfer Service is not pinned to the expected controller"
    );
    Ok(())
}

async fn verify_admission(kube: &JobClient) -> Result<()> {
    let config = kube.config();
    let bindings = kube
        .client
        .list(
            &format!("{ADMISSION}/validatingadmissionpolicybindings"),
            &[],
            None,
        )
        .await?;
    for (kind, group, resources) in [
        ("job", "batch", &["jobs"][..]),
        ("pod", "", &["pods", "pods/ephemeralcontainers"][..]),
        ("pvc", "", &["persistentvolumeclaims"][..]),
    ] {
        let name = format!("obsr-planner-{}-{kind}", config.namespace);
        let (policy, binding) = tokio::try_join!(
            kube.client.admission_policy(&name),
            kube.client.admission_binding(&name),
        )?;
        let spec = &policy["spec"];
        let matching = &spec["matchConstraints"];
        let bound = &binding["spec"];
        let narrow = &bound["matchResources"];
        ensure!(
            live(&policy)
                && live(&binding)
                && spec["failurePolicy"] == "Fail"
                && spec["paramKind"].is_null()
                && job::absent(&spec["matchConditions"])
                && spec["validations"]
                    .as_array()
                    .is_some_and(|v| !v.is_empty())
                && job::absent(&policy["status"]["typeChecking"]["expressionWarnings"])
                && job::absent(&matching["namespaceSelector"])
                && job::absent(&matching["objectSelector"])
                && job::absent(&matching["excludeResourceRules"])
                && matching["resourceRules"]
                    == json!([{
                        "apiGroups": [group], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
                        "resources": resources, "scope": "Namespaced",
                    }])
                && bound["policyName"] == name
                && bound["validationActions"] == json!(["Deny"])
                && bound["paramRef"].is_null()
                && job::absent(&narrow["objectSelector"])
                && job::absent(&narrow["resourceRules"])
                && job::absent(&narrow["excludeResourceRules"])
                && narrow["namespaceSelector"]
                    == json!({
                        "matchLabels": {"kubernetes.io/metadata.name": config.namespace},
                    })
                && bindings
                    .iter()
                    .filter(|entry| entry["spec"]["policyName"] == name)
                    .count()
                    == 1,
            "planner {kind} admission policy or its binding is invalid"
        );
    }
    Ok(())
}

async fn verify_permissions(kube: &JobClient) -> Result<()> {
    let namespace = &kube.config().namespace;
    for (group, resource, verbs) in [
        (
            "batch",
            "jobs",
            &["create", "get", "list", "patch", "delete"][..],
        ),
        ("batch", "jobs/finalizers", &["update"][..]),
        ("", "pods", &["create", "get", "list", "delete"][..]),
        ("", "pods/log", &["get"][..]),
        ("", "secrets", &["create", "get"][..]),
        ("", "configmaps", &["create", "get"][..]),
        (
            "",
            "persistentvolumeclaims",
            &["create", "get", "list", "delete"][..],
        ),
        ("networking.k8s.io", "networkpolicies", &["list"][..]),
    ] {
        for verb in verbs {
            ensure!(
                kube.client
                    .access_review(namespace, group, resource, verb)
                    .await?,
                "planner service account cannot {verb} {resource}"
            );
        }
    }
    Ok(())
}

async fn dry_runs(kube: &JobClient) -> Result<()> {
    let executor = kube
        .config()
        .executors
        .first()
        .context("no planner executor")?;
    let id = JobIdentity {
        task_id: i64::MAX,
        attempt: i32::MAX,
        lease_id: i64::MAX,
        domain_id: i64::MAX,
    };
    let mounts = MountPlan {
        layers: vec![],
        bitbake_tree: "a".repeat(64),
        bitbake_subdir: String::new(),
        executor_image: executor.clone(),
        parse_cache: true,
    };
    let suspended = kube.template(id, &mounts, true)?;
    kube.dry_run(&suspended).await?;
    kube.dry_run(&kube.template(id, &mounts, false)?).await?;
    let jobs = kube.jobs();
    for (path, value) in [
        ("/spec/parallelism", json!(2)),
        (
            "/spec/template/spec/runtimeClassName",
            json!("unapproved-runtime"),
        ),
        ("/spec/template/spec/serviceAccountName", json!("default")),
        (
            "/spec/template/spec/automountServiceAccountToken",
            json!(true),
        ),
        (
            "/spec/template/spec/initContainers/2/image",
            json!("invalid.example/executor:latest"),
        ),
        (
            "/spec/template/spec/volumes/0/persistentVolumeClaim/claimName",
            json!("obsr-planner-d1"),
        ),
    ] {
        let mut wrong = suspended.clone();
        *wrong
            .pointer_mut(path)
            .context("missing planner negative probe field")? = value;
        reject(kube, &jobs, &wrong).await?;
    }
    let mut wrong = suspended.clone();
    wrong["spec"]["template"]["spec"]["initContainers"][2]["volumeMounts"]
        .as_array_mut()
        .context("missing BitBake negative probe mounts")?
        .push(job::mount("send-ticket", "/obsr/leaked", true));
    reject(kube, &jobs, &wrong).await?;

    let mut desired = pvc::template(kube, id.domain_id);
    let claims = kube.core("persistentvolumeclaims");
    kube.client.dry_run_create(&claims, &desired).await?;
    desired["spec"]["accessModes"] = json!(["ReadWriteOnce"]);
    reject(kube, &claims, &desired).await?;
    Ok(())
}

async fn reject(kube: &JobClient, path: &str, object: &Value) -> Result<()> {
    match kube.client.dry_run_create(path, object).await {
        Err(Error::Status(StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY)) => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => bail!("Kubernetes accepted a negative planner admission probe"),
    }
}

async fn runtime(
    kube: &JobClient,
    settings: &ProbeConfig,
    executor: &str,
    api: SocketAddr,
    db: &[SocketAddr],
) -> Result<()> {
    let name = format!("{PROBE_PREFIX}{}", Uuid::new_v4().simple());
    let namespace = &kube.config().namespace;
    let mut labels = kube.labels();
    labels[PROBE] = json!("true");
    let mounts = vec![
        job::mount("work", "/obsr/work", false),
        job::mount("sockets", "/obsr/sockets", false),
        job::mount("transfer-ca", "/obsr/tls", true),
    ];
    let mut container = job::container(
        "probe",
        executor,
        json!(["python3", "-c"]),
        mounts,
        "500m",
        "256Mi",
    );
    container["args"] = json!([PROBE_SCRIPT]);
    container["env"] = json!([
        job::env("OBSR_PROBE_KUBE", &probe_addresses(&[api])?),
        job::env("OBSR_PROBE_DATABASE", &probe_addresses(db)?),
        job::env(
            "OBSR_PROBE_EXTERNAL",
            &probe_addresses(&[settings.external])?
        ),
        job::env("OBSR_PLANNER_TRANSFER_URL", &kube.config().transfer_url),
    ]);
    let volumes = json!([
        pvc::work_volume(kube),
        job::empty_dir("sockets", "16Mi", true),
        job::ca_volume(),
    ]);
    let deadline = u32::try_from(settings.timeout.as_secs())
        .context("planner probe timeout exceeds Kubernetes limit")?;
    let desired = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {
            "name": name, "namespace": namespace, "labels": labels,
            "annotations": {(PID): kube.config().pids_limit.to_string()},
        },
        "spec": kube.pod_spec(json!([container]), volumes, Some(deadline)),
    });
    let pods = kube.core("pods");
    let admitted = kube.client.dry_run_create(&pods, &desired).await?;
    verify_probe(&desired, &admitted)?;
    let mut wrong = desired.clone();
    wrong["spec"]["containers"][0]["command"] = json!(["/bin/true"]);
    reject(kube, &pods, &wrong).await?;
    let mut wrong = desired.clone();
    wrong["spec"]["automountServiceAccountToken"] = json!(true);
    reject(kube, &pods, &wrong).await?;
    let created = decode(
        kube.client
            .request(Method::POST, &pods, STRICT_CREATE, Some(&desired), None)
            .await?,
    )
    .await?;
    let uid = job::uid(&created)?;
    let path = format!("{pods}/{name}");
    let result = timeout(settings.timeout, async {
        verify_probe(&desired, &created)?;
        loop {
            let pod = kube.client.get(&path).await?;
            ensure!(
                job::uid(&pod)? == uid && live(&pod),
                "planner runtime probe Pod changed"
            );
            verify_probe(&desired, &pod)?;
            match pod["status"]["phase"].as_str() {
                Some("Succeeded") => {
                    let log = kube.log_tail(&name, "probe", 4096).await?;
                    ensure!(
                        log.trim() == SUCCESS,
                        "planner runtime probe did not verify isolation"
                    );
                    return Ok(());
                }
                Some("Failed") => {
                    if let Ok(log) = kube.log_tail(&name, "probe", 4096).await {
                        for step in [
                            "identity", "work", "sockets", "token", "kube", "database", "external",
                            "transfer",
                        ] {
                            if log
                                .lines()
                                .any(|line| line == format!("obsr-planner-probe: {step} failed"))
                            {
                                bail!("planner runtime probe failed: {step}");
                            }
                        }
                    }
                    bail!("planner runtime probe Pod failed");
                }
                _ => sleep(Duration::from_secs(1)).await,
            }
        }
    })
    .await;
    kube.delete_and_wait(&path, uid)
        .await
        .context("clean up runtime probe Pod")?;
    result.context("planner runtime probe timed out")?
}

fn probe_addresses(addresses: &[SocketAddr]) -> Result<String> {
    let addresses: Vec<_> = addresses
        .iter()
        .map(|address| (address.ip(), address.port()))
        .collect();
    Ok(serde_json::to_string(&addresses)?)
}

fn verify_probe(expected: &Value, actual: &Value) -> Result<()> {
    for field in ["name", "namespace"] {
        ensure!(
            actual["metadata"][field] == expected["metadata"][field],
            "unexpected probe Pod {field}"
        );
    }
    ensure!(
        job::pod_labels_match(&expected["metadata"]["labels"], actual)
            && actual["metadata"]["annotations"][PID] == expected["metadata"]["annotations"][PID]
            && job::absent(&actual["metadata"]["ownerReferences"]),
        "planner runtime probe identity changed"
    );
    job::verify_pod_spec(&expected["spec"], &actual["spec"])
}

fn live(object: &Value) -> bool {
    object["metadata"]["deletionTimestamp"].is_null()
}

// No package or layer inputs reach this fixed script. TCP failures are expected
// only for the three explicitly forbidden endpoints; the positive control uses
// exclusive transfer CA roots and no environment proxies or DNS.
const PROBE_SCRIPT: &str = r#"
import http.client, json, os, socket, ssl, sys
from urllib.parse import urlsplit

def require(step, passed):
    if not passed:
        print(f"obsr-planner-probe: {step} failed", flush=True)
        sys.exit(1)

def filesystem(path):
    with open("/proc/self/mountinfo", encoding="utf-8") as mounts:
        for record in mounts:
            left, _, right = record.partition(" - ")
            if left.split()[4] == path:
                return right.split()[0]

def blocked(name):
    for host, port in json.loads(os.environ[name]):
        try:
            conn = socket.create_connection((host, port), timeout=3)
        except OSError:
            continue
        conn.close()
        return False
    return True

require("identity", os.geteuid() == 1000 and os.getegid() == 1000)
require("work", filesystem("/obsr/work") in ("ext4", "xfs"))
require("sockets", filesystem("/obsr/sockets") == "tmpfs")
require("token", not os.path.lexists("/var/run/secrets/kubernetes.io/serviceaccount/token"))
require("kube", blocked("OBSR_PROBE_KUBE"))
require("database", blocked("OBSR_PROBE_DATABASE"))
require("external", blocked("OBSR_PROBE_EXTERNAL"))
try:
    url = urlsplit(os.environ["OBSR_PLANNER_TRANSFER_URL"])
    ca = ssl.create_default_context(cafile="/obsr/tls/ca.crt")
    conn = http.client.HTTPSConnection(url.hostname, url.port, context=ca, timeout=5)
    conn.request("GET", "/v1/health")
    require("transfer", conn.getresponse().status == 401)
    conn.close()
except (OSError, http.client.HTTPException):
    require("transfer", False)
print("obsr-planner-probe: verified", flush=True)
"#;
