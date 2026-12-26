//! Fail-closed policy and runtime checks before the controller can claim tasks.

use std::{env as process_env, net::SocketAddr, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use obsr_db::yocto::tasks::TaskKind;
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
    job::{
        self, CA, EGRESS_LABEL, EGRESS_PORT, JobClient, JobIdentity, MountPlan, NODE, PID, PORT,
        PROBE, SA,
    },
    pvc,
};

const NETWORKING: &str = "/apis/networking.k8s.io/v1/namespaces";
const ADMISSION: &str = "/apis/admissionregistration.k8s.io/v1";
const SUCCESS: &str = "obsr-planner-probe: verified";
const PROBE_PREFIX: &str = "obsr-planner-probe-";
const EGRESS_CA: &str = "planner-egress-ca";
const EGRESS_CONTROL_PORT: u16 = 8445;
const LEGACY_PROXY_PORT: u16 = 8444;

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
    let control = verify_static(kube).await?;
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
        runtime(kube, settings, executor, api, &db, control, false).await?;
        if control.is_some() {
            runtime(kube, settings, executor, api, &db, control, true).await?;
        }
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

async fn verify_static(kube: &JobClient) -> Result<Option<SocketAddr>> {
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
    let (control, (), ()) = tokio::try_join!(
        verify_network(kube),
        verify_admission(kube),
        verify_permissions(kube)
    )?;
    Ok(control)
}

async fn verify_network(kube: &JobClient) -> Result<Option<SocketAddr>> {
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
    let labels = kube.labels();
    let expected_egress = json!([network_rule(
        "to",
        &config.controller_namespace,
        &controller_selector,
        PORT
    )]);
    let online = config.egress.is_some();
    let online_labels = egress_labels(kube);
    let proxy_selector = proxy_selector(kube);
    let expected_proxy_egress = json!([network_rule(
        "to",
        &config.controller_namespace,
        &proxy_selector,
        EGRESS_PORT
    )]);
    ensure!(
        policies.len() == 2 + usize::from(online),
        "unexpected NetworkPolicy set in planner namespace"
    );
    let mut deny = false;
    let mut transfer = false;
    let mut proxy = false;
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
                transfer = spec["podSelector"] == json!({"matchLabels": labels})
                    && spec["policyTypes"] == json!(["Egress"])
                    && spec["egress"] == expected_egress
                    && job::absent(&spec["ingress"]);
            }
            Some("planner-egress") if online && !proxy => {
                proxy = spec["podSelector"] == json!({"matchLabels": online_labels})
                    && spec["policyTypes"] == json!(["Egress"])
                    && spec["egress"] == expected_proxy_egress
                    && job::absent(&spec["ingress"]);
            }
            _ => bail!("unexpected planner NetworkPolicy"),
        }
    }
    ensure!(
        deny && transfer && proxy == online,
        "planner sandbox NetworkPolicies do not restrict egress to the configured endpoints"
    );
    let inbound_spec = &inbound["spec"];
    let expected_ingress = json!([network_rule("from", &config.namespace, &labels, PORT)]);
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
    if let Some(egress) = &config.egress {
        let services = format!(
            "/api/v1/namespaces/{}/services",
            config.controller_namespace
        );
        let control_url = Url::parse(&required("EGRESS_CONTROL_URL")?)?;
        let service_suffix = format!(".{}.svc", config.controller_namespace);
        let control_name = control_url
            .host_str()
            .and_then(|host| host.strip_suffix(&service_suffix))
            .filter(|name| !name.is_empty() && !name.contains('.'))
            .context("planner control URL must name a Service in the controller namespace")?;
        let policy_path = format!(
            "{NETWORKING}/{}/networkpolicies/{}.egress",
            config.controller_namespace, config.controller_service
        );
        let service_path = format!("{services}/{}", egress.service_name);
        let control_path = format!("{services}/{control_name}");
        let ca_path = kube.core(&format!("configmaps/{EGRESS_CA}"));
        let (policy, service, control, ca) = tokio::try_join!(
            kube.client.get(&policy_path),
            kube.client.get(&service_path),
            kube.client.get(&control_path),
            kube.client.get(&ca_path),
        )?;
        ensure!(
            live(&policy)
                && policy["spec"]["podSelector"] == json!({"matchLabels": proxy_selector})
                && policy["spec"]["policyTypes"] == json!(["Ingress"])
                && job::absent(&policy["spec"]["egress"])
                && policy["spec"]["ingress"]
                    == json!([
                        network_rule("from", &config.namespace, &online_labels, EGRESS_PORT),
                        network_rule(
                            "from",
                            &config.controller_namespace,
                            &controller_selector,
                            EGRESS_CONTROL_PORT
                        ),
                    ]),
            "planner proxy ingress policy is invalid"
        );
        if inbound_spec["policyTypes"]
            .as_array()
            .is_some_and(|types| types.iter().any(|kind| kind == "Egress"))
        {
            let control = network_rule(
                "to",
                &config.controller_namespace,
                &proxy_selector,
                EGRESS_CONTROL_PORT,
            );
            ensure!(
                inbound_spec["egress"]
                    .as_array()
                    .is_some_and(|rules| rules.contains(&control)),
                "planner controller egress policy lacks the proxy control endpoint"
            );
        }
        let ip = egress.service_address.to_string();
        let service_spec = &service["spec"];
        ensure!(
            pinned_service(&service, &proxy_selector, &ip)
                && service_spec["ports"]
                    == json!([
                        {"name": "https", "port": LEGACY_PROXY_PORT, "targetPort": LEGACY_PROXY_PORT, "protocol": "TCP"},
                        {"name": "scm", "port": EGRESS_PORT, "targetPort": EGRESS_PORT, "protocol": "TCP"},
                    ]),
            "planner session Service is not pinned to the expected proxy"
        );
        let control_ip = control["spec"]["clusterIP"]
            .as_str()
            .context("planner proxy control Service has no ClusterIP")?;
        let control_addr = SocketAddr::new(control_ip.parse()?, EGRESS_CONTROL_PORT);
        ensure!(
            usable_ip(control_addr.ip())
                && control_addr.ip() != egress.service_address
                && control_addr.ip() != config.transfer_ip
                && pinned_service(&control, &proxy_selector, control_ip)
                && control["spec"]["ports"]
                    == json!([
                        {"name": "https", "port": EGRESS_CONTROL_PORT, "targetPort": EGRESS_CONTROL_PORT, "protocol": "TCP"},
                    ]),
            "planner control Service is not pinned to the expected proxy"
        );
        ensure!(live(&ca), "planner proxy CA ConfigMap is being deleted");
        ca_certificates(
            ca["data"]["ca.crt"]
                .as_str()
                .context("planner proxy CA is absent")?
                .as_bytes(),
        )?;
        return Ok(Some(control_addr));
    }
    Ok(None)
}

fn pinned_service(service: &Value, selector: &Value, ip: &str) -> bool {
    let spec = &service["spec"];
    live(service)
        && spec["type"] == "ClusterIP"
        && spec["clusterIP"] == ip
        && spec["clusterIPs"] == json!([ip])
        && job::absent(&spec["externalIPs"])
        && spec["selector"] == *selector
}

fn egress_labels(kube: &JobClient) -> Value {
    let mut labels = kube.labels();
    labels[EGRESS_LABEL] = json!("true");
    labels
}

fn proxy_selector(kube: &JobClient) -> Value {
    json!({
        (job::INSTANCE): kube.config().instance,
        "app.kubernetes.io/part-of": "obsr",
        "app.kubernetes.io/component": "service-runner-proxy",
    })
}

fn network_rule(direction: &str, namespace: &str, selector: &Value, port: u16) -> Value {
    json!({
        (direction): [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}},
            "podSelector": {"matchLabels": selector},
        }],
        "ports": [{"protocol": "TCP", "port": port}],
    })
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
    let mut mounts = MountPlan {
        kind: TaskKind::Plan,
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

    let template_labels = "/spec/template/metadata/labels";
    let mut wrong = suspended;
    wrong
        .pointer_mut(template_labels)
        .context("missing planner negative probe labels")?[EGRESS_LABEL] = json!("true");
    reject(kube, &jobs, &wrong).await?;
    if kube.config().egress.is_some() {
        for kind in [TaskKind::Resolve, TaskKind::Fetch] {
            mounts.kind = kind;
            let mut online = kube.template(id, &mounts, false)?;
            kube.dry_run(&online).await?;
            online
                .pointer_mut(template_labels)
                .and_then(Value::as_object_mut)
                .context("missing online planner probe labels")?
                .remove(EGRESS_LABEL);
            reject(kube, &jobs, &online).await?;
        }
    }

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
    control: Option<SocketAddr>,
    online: bool,
) -> Result<()> {
    let name = format!("{PROBE_PREFIX}{}", Uuid::new_v4().simple());
    let namespace = &kube.config().namespace;
    let mut labels = if online {
        egress_labels(kube)
    } else {
        kube.labels()
    };
    labels[PROBE] = json!("true");
    let mut mounts = vec![
        job::mount("work", "/obsr/work", false),
        job::mount("sockets", "/obsr/sockets", false),
        job::mount("transfer-ca", "/obsr/tls", true),
    ];
    let mut volumes = vec![
        pvc::work_volume(kube),
        job::empty_dir("sockets", "16Mi", true),
        job::ca_volume(),
    ];
    if online {
        mounts.push(job::mount("egress-ca", "/obsr/egress-ca", true));
        volumes.push(json!({
            "name": "egress-ca",
            "configMap": {
                "name": EGRESS_CA, "defaultMode": 0o444,
                "items": [{"key": "ca.crt", "path": "ca.crt"}],
            },
        }));
    }
    let mut container = job::container(
        "probe",
        executor,
        json!(["python3", "-c"]),
        mounts,
        "500m",
        "256Mi",
    );
    container["args"] = json!([PROBE_SCRIPT]);
    let mut env = vec![
        job::env("OBSR_PROBE_KUBE", &probe_addresses(&[api])?),
        job::env("OBSR_PROBE_DATABASE", &probe_addresses(db)?),
        job::env(
            "OBSR_PROBE_EXTERNAL",
            &probe_addresses(&[settings.external])?,
        ),
        job::env("OBSR_PLANNER_TRANSFER_URL", &kube.config().transfer_url),
    ];
    if let Some(egress) = &kube.config().egress {
        let control = control.context("missing planner proxy control probe endpoint")?;
        let legacy = SocketAddr::new(egress.service_address, LEGACY_PROXY_PORT);
        let session = SocketAddr::new(egress.service_address, EGRESS_PORT);
        if online {
            env.push(job::env("OBSR_PROBE_PROXY", &probe_addresses(&[session])?));
            env.push(job::env(
                "OBSR_PROBE_PROXY_HOST",
                &format!(
                    "{}.{}.svc",
                    egress.service_name,
                    kube.config().controller_namespace
                ),
            ));
            env.push(job::env(
                "OBSR_PROBE_PROXY_DENY",
                &probe_addresses(&[legacy, control])?,
            ));
        } else {
            env.push(job::env(
                "OBSR_PROBE_PROXY_DENY",
                &probe_addresses(&[legacy, session, control])?,
            ));
        }
    }
    container["env"] = json!(env);
    let deadline = u32::try_from(settings.timeout.as_secs())
        .context("planner probe timeout exceeds Kubernetes limit")?;
    let desired = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {
            "name": name, "namespace": namespace, "labels": labels,
            "annotations": {(PID): kube.config().pids_limit.to_string()},
        },
        "spec": kube.pod_spec(json!([container]), json!(volumes), Some(deadline)),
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
                            "identity",
                            "work",
                            "sockets",
                            "token",
                            "kube",
                            "database",
                            "external",
                            "transfer",
                            "proxy-deny",
                            "proxy",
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
// at the explicitly forbidden endpoints; the positive controls use exclusive
// CA roots without environment proxies.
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
if "OBSR_PROBE_PROXY_DENY" in os.environ:
    require("proxy-deny", blocked("OBSR_PROBE_PROXY_DENY"))
if "OBSR_PROBE_PROXY" in os.environ:
    try:
        endpoint, = json.loads(os.environ["OBSR_PROBE_PROXY"])
        ca = ssl.create_default_context(cafile="/obsr/egress-ca/ca.crt")
        with socket.create_connection(tuple(endpoint), timeout=5) as raw:
            with ca.wrap_socket(raw, server_hostname=os.environ["OBSR_PROBE_PROXY_HOST"]) as conn:
                # Verify that the allowed endpoint speaks CONNECT, but will not
                # open any tunnel for a sandbox with no session token.
                conn.sendall(b"CONNECT probe.invalid:443 HTTP/1.1\r\nHost: probe.invalid:443\r\n\r\n")
                with conn.makefile("rb") as response:
                    require("proxy", response.readline(256).startswith(b"HTTP/1.1 403 "))
    except (OSError, ValueError):
        require("proxy", False)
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
