//! Kubernetes templates for the executor and its credential-free preflight.

use obsr_scratch::{admission::USERNS_RUNTIME, csi::DRIVER_NAME, protocol::Role};
use serde_json::{Value, json};

use super::{Kubernetes, PREFLIGHT_JOB, scratch::CAPABILITY};
use crate::resources::MIB;

const JOB_TTL_SECONDS: u64 = 900;
const PREFLIGHT_DEADLINE_SECONDS: u64 = 120;
const BUILD_CAPABILITIES: &[&str] = &[
    "SYS_ADMIN",
    "SYS_CHROOT",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "SETUID",
    "SETGID",
    "FSETID",
    "SETFCAP",
    "KILL",
    "NET_ADMIN",
];

/// Resource quantities are absolute; disk includes the controller's fixed overhead.
#[derive(Debug)]
pub(super) struct JobSpec<'a> {
    pub name: &'a str,
    pub charged_cpu_millis: u64,
    pub cpu_limit_millis: u64,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    pub deadline_seconds: u64,
    pub excluded_nodes: &'a [String],
}

#[derive(Clone, Copy)]
enum Phase {
    Fetch,
    Build,
    Transfer,
    Preflight,
}

impl Phase {
    fn has_ticket(self) -> bool {
        matches!(self, Self::Fetch | Self::Transfer)
    }

    fn names(self, native: bool) -> (&'static str, &'static str) {
        match self {
            Self::Fetch => ("fetch", "fetch"),
            Self::Build => ("build", "build"),
            Self::Transfer => ("transfer", "transfer"),
            Self::Preflight if native => ("preflight", "preflight"),
            Self::Preflight => ("build", "preflight"),
        }
    }
}

/// Labels shared by the Job, Pod template, and the job's input and ticket objects.
pub(super) fn labels(cfg: &Kubernetes) -> Value {
    json!({
        "app.kubernetes.io/name": "obsr-build",
        "obsr.build/owner": cfg.owner,
    })
}

/// Create a one-attempt Job whose fetch and build init containers precede transfer.
pub(super) fn job(cfg: &Kubernetes, spec: &JobSpec<'_>) -> Value {
    build_job(cfg, spec, None)
}

/// Create the native Job for the node and D/I/A volumes authorized by its reservation.
pub(super) fn native_job(
    cfg: &Kubernetes,
    spec: &JobSpec<'_>,
    reservation_id: &str,
    node_name: &str,
) -> Value {
    build_job(cfg, spec, Some((reservation_id, node_name)))
}

fn build_job(cfg: &Kubernetes, spec: &JobSpec<'_>, reservation: Option<(&str, &str)>) -> Value {
    let runtime = native_runtime(cfg, reservation);
    let mut pod = pod_spec(cfg, spec, runtime, reservation.map(|(_, node)| node));
    pod["initContainers"] = json!([
        container(cfg, spec, Phase::Fetch, runtime),
        container(cfg, spec, Phase::Build, runtime),
    ]);
    pod["containers"] = json!([container(cfg, spec, Phase::Transfer, runtime)]);
    let mut volumes = scratch_volumes(spec, reservation);
    volumes.extend([
        json!({
            "name": "job",
            "configMap": {
                "name": spec.name,
                "defaultMode": 0o444,
                "items": [{"key": "input.gz", "path": "input.gz"}],
            },
        }),
        json!({
            "name": "ticket",
            "secret": {
                "secretName": spec.name,
                "defaultMode": 0o400,
                "items": [{"key": "token", "path": "token"}, {"key": "upload", "path": "upload"}],
            },
        }),
    ]);
    pod["volumes"] = json!(volumes);
    job_template(cfg, spec, pod)
}

/// Exercise the build runtime without input, a ticket, or an OBS build.
pub(super) fn preflight(cfg: &Kubernetes) -> Value {
    preflight_job(cfg, None)
}

/// Exercise only the certified native runtime and its reserved D/I/A volumes.
pub(super) fn native_preflight(cfg: &Kubernetes, reservation_id: &str, node_name: &str) -> Value {
    preflight_job(cfg, Some((reservation_id, node_name)))
}

fn preflight_job(cfg: &Kubernetes, reservation: Option<(&str, &str)>) -> Value {
    let spec = JobSpec {
        name: PREFLIGHT_JOB,
        charged_cpu_millis: 500,
        cpu_limit_millis: 1000,
        memory_bytes: 512 * MIB,
        disk_bytes: 1024 * MIB,
        deadline_seconds: PREFLIGHT_DEADLINE_SECONDS,
        excluded_nodes: &[],
    };
    let runtime = native_runtime(cfg, reservation);
    let mut pod = pod_spec(cfg, &spec, runtime, reservation.map(|(_, node)| node));
    pod["containers"] = json!([container(cfg, &spec, Phase::Preflight, runtime)]);
    pod["volumes"] = json!(scratch_volumes(&spec, reservation));
    job_template(cfg, &spec, pod)
}

fn native_runtime<'a>(cfg: &'a Kubernetes, reservation: Option<(&str, &str)>) -> Option<&'a str> {
    reservation.map(|_| {
        cfg.native
            .as_ref()
            .expect("reserved Job requires a native worker profile")
            .runtime
            .as_str()
    })
}

fn job_template(cfg: &Kubernetes, spec: &JobSpec<'_>, pod: Value) -> Value {
    let labels = labels(cfg);
    json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": spec.name, "namespace": cfg.namespace, "labels": labels},
        "spec": {
            "parallelism": 1,
            "completions": 1,
            "backoffLimit": 0,
            "podReplacementPolicy": "Failed",
            "activeDeadlineSeconds": spec.deadline_seconds,
            "ttlSecondsAfterFinished": JOB_TTL_SECONDS,
            "template": {"metadata": {"labels": labels}, "spec": pod},
        },
    })
}

fn pod_spec(
    cfg: &Kubernetes,
    spec: &JobSpec<'_>,
    native_runtime: Option<&str>,
    reserved_node: Option<&str>,
) -> Value {
    let mut pod = json!({
        "os": {"name": "linux"},
        "restartPolicy": "Never",
        "terminationGracePeriodSeconds": 5,
        "automountServiceAccountToken": false,
        "enableServiceLinks": false,
        "nodeSelector": cfg.node_selector,
        "dnsPolicy": "None",
        "dnsConfig": {"nameservers": ["127.0.0.1"]},
        "hostAliases": [{"ip": cfg.storage_ip.to_string(), "hostnames": [cfg.storage_hostname]}],
        "securityContext": {
            "runAsUser": 0,
            "runAsGroup": 0,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
    });
    if let Some(runtime_class) = native_runtime.or(cfg.runtime_class.as_deref()) {
        pod["runtimeClassName"] = json!(runtime_class);
    }
    if uses_userns(cfg, native_runtime) {
        pod["hostUsers"] = json!(false);
    }
    let fields: Vec<_> = if let Some(name) = reserved_node {
        vec![json!({"key": "metadata.name", "operator": "In", "values": [name]})]
    } else {
        // matchFields requires one value per expression. One term ANDs the exclusions,
        // and metadata.name matches spec.nodeName regardless of kubelet hostname labels.
        spec.excluded_nodes
            .iter()
            .map(|name| json!({"key": "metadata.name", "operator": "NotIn", "values": [name]}))
            .collect()
    };
    if !fields.is_empty() {
        pod["affinity"] = json!({
            "nodeAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [{"matchFields": fields}],
                },
            },
        });
    }
    pod
}

fn scratch_volumes(spec: &JobSpec<'_>, reservation: Option<(&str, &str)>) -> Vec<Value> {
    match reservation {
        Some((id, _)) => [("work", Role::D), ("input", Role::I), ("output", Role::A)]
            .into_iter()
            .map(|(name, role)| {
                json!({"name": name, "csi": {
                    "driver": DRIVER_NAME, "fsType": "ext4", "readOnly": false,
                    "volumeAttributes": {"reservationID": id, "role": role}
                }})
            })
            .collect(),
        None => {
            vec![json!({"name": "work", "emptyDir": {"sizeLimit": spec.disk_bytes.to_string()}})]
        }
    }
}

fn uses_userns(cfg: &Kubernetes, native_runtime: Option<&str>) -> bool {
    native_runtime.map_or(cfg.runtime_class.is_none(), |runtime| {
        runtime == USERNS_RUNTIME
    })
}

fn container(
    cfg: &Kubernetes,
    spec: &JobSpec<'_>,
    phase: Phase,
    native_runtime: Option<&str>,
) -> Value {
    let (name, subcommand) = phase.names(native_runtime.is_some());
    let memory = spec.memory_bytes.to_string();
    let disk = spec.disk_bytes.to_string();
    let userns = uses_userns(cfg, native_runtime);
    let mount = |name: &str, path: &str, read_only| {
        let mut mount = json!({"name": name, "mountPath": path});
        if read_only {
            mount["readOnly"] = json!(true);
        }
        mount
    };
    let work = || mount("work", Role::D.destination(), false);
    let input = |read_only| mount("input", Role::I.destination(), read_only);
    let output = |read_only| mount("output", Role::A.destination(), read_only);
    let mut mounts = if native_runtime.is_some() {
        match phase {
            Phase::Fetch => vec![input(false)],
            Phase::Build => vec![work(), input(true), output(false)],
            Phase::Transfer => vec![output(true)],
            Phase::Preflight => vec![work(), input(!userns), output(false)],
        }
    } else {
        vec![work()]
    };
    let capabilities = if phase.has_ticket() {
        mounts.extend([mount("job", "/job", true), mount("ticket", "/ticket", true)]);
        json!({"drop": ["ALL"]})
    } else {
        json!({"drop": ["ALL"], "add": BUILD_CAPABILITIES})
    };
    let mut container = json!({
        "name": name,
        "image": cfg.image,
        "imagePullPolicy": "IfNotPresent",
        "command": ["/usr/local/bin/obsr-worker"],
        "args": ["pod", subcommand],
        "workingDir": if native_runtime.is_some() && phase.has_ticket() { "/" } else { "/work" },
        "volumeMounts": mounts,
        "securityContext": {
            "privileged": false,
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": capabilities,
        },
        "resources": {
            "requests": {
                "cpu": format!("{}m", spec.charged_cpu_millis),
                "memory": memory,
                "ephemeral-storage": disk,
            },
            "limits": {
                "cpu": format!("{}m", spec.cpu_limit_millis),
                "memory": memory,
                "ephemeral-storage": disk,
            },
        },
    });
    let mut env = Vec::new();
    if !phase.has_ticket() {
        let security = &mut container["securityContext"];
        if userns {
            security["procMount"] = json!("Unmasked");
        }
        if let Some(profile) = &cfg.apparmor_profile {
            security["appArmorProfile"] = json!({"type": "Localhost", "localhostProfile": profile});
        }
        env.push(json!({"name": "LIBMOUNT_FORCE_MOUNT2", "value": "always"}));
    }
    if !userns && (!phase.has_ticket() || native_runtime.is_some()) {
        env.push(json!({"name": "OBSR_POD_ISOLATION", "value": "kata"}));
    }
    if native_runtime.is_some() {
        env.push(json!({"name": "OBSR_POD_ENGINE", "value": CAPABILITY}));
    }
    if !env.is_empty() {
        container["env"] = json!(env);
    }
    container
}

#[cfg(test)]
mod tests {
    use obsr_scratch::admission::KATA_RUNTIME;

    use super::*;

    fn config() -> Kubernetes {
        Kubernetes {
            namespace: "sandbox".into(),
            owner: "worker-01".into(),
            image: "worker:test".into(),
            runtime_class: None,
            apparmor_profile: Some("obsr-pod-build".into()),
            storage_ip: [192, 0, 2, 10].into(),
            storage_hostname: "storage.test".into(),
            node_selector: [("pool".into(), "build".into())].into(),
            disk_overhead_mib: 4096,
            native: None,
        }
    }

    #[test]
    fn resources_and_crash_safe_retry_constraints() {
        let spec = JobSpec {
            name: "obsrb-3-1-2",
            charged_cpu_millis: 750,
            cpu_limit_millis: 2000,
            memory_bytes: 300 * MIB + 1,
            disk_bytes: 5000 * MIB + 3,
            deadline_seconds: 3600,
            excluded_nodes: &["node-3".into(), "node-7".into()],
        };
        let manifest = job(&config(), &spec);
        let job = &manifest["spec"];
        let pod = &job["template"]["spec"];
        assert_eq!(job["backoffLimit"], 0);
        assert_eq!(job["podReplacementPolicy"], "Failed");
        assert_eq!(job["activeDeadlineSeconds"], 3600);
        assert_eq!(
            pod.pointer("/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms"),
            Some(&json!([{"matchFields": [
                {"key": "metadata.name", "operator": "NotIn", "values": ["node-3"]},
                {"key": "metadata.name", "operator": "NotIn", "values": ["node-7"]},
            ]}]))
        );
        assert_eq!(pod["nodeSelector"], json!({"pool": "build"}));
        assert_eq!(
            pod["volumes"][0]["emptyDir"]["sizeLimit"],
            spec.disk_bytes.to_string()
        );
        for container in [
            &pod["initContainers"][0],
            &pod["initContainers"][1],
            &pod["containers"][0],
        ] {
            let resources = &container["resources"];
            assert_eq!(resources["requests"]["cpu"], "750m");
            assert_eq!(resources["limits"]["cpu"], "2000m");
            for (resource, bytes) in [
                ("memory", spec.memory_bytes),
                ("ephemeral-storage", spec.disk_bytes),
            ] {
                assert_eq!(resources["requests"][resource], bytes.to_string());
                assert_eq!(
                    resources["requests"][resource],
                    resources["limits"][resource]
                );
            }
        }
    }

    #[test]
    fn only_trusted_phases_mount_the_job_credentials() {
        let cfg = config();
        let manifest = job(
            &cfg,
            &JobSpec {
                name: "obsrb-1-1-0",
                charged_cpu_millis: 1000,
                cpu_limit_millis: 1000,
                memory_bytes: MIB,
                disk_bytes: MIB,
                deadline_seconds: 60,
                excluded_nodes: &[],
            },
        );
        let template = &manifest["spec"]["template"];
        let pod = &template["spec"];
        assert_eq!(
            manifest["metadata"]["labels"],
            template["metadata"]["labels"]
        );
        assert_eq!(pod["hostUsers"], false);
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert!(pod.get("affinity").is_none());
        assert_eq!(pod["volumes"][1]["configMap"]["name"], "obsrb-1-1-0");
        assert_eq!(pod["volumes"][2]["secret"]["secretName"], "obsrb-1-1-0");
        let fetch = &pod["initContainers"][0];
        let build = &pod["initContainers"][1];
        let transfer = &pod["containers"][0];
        assert_eq!(fetch["args"], json!(["pod", "fetch"]));
        assert_eq!(build["args"], json!(["pod", "build"]));
        assert_eq!(transfer["args"], json!(["pod", "transfer"]));
        assert_eq!(
            build["volumeMounts"],
            json!([{"name": "work", "mountPath": "/work"}])
        );
        assert_eq!(build["securityContext"]["procMount"], "Unmasked");
        assert_eq!(
            build["securityContext"]["appArmorProfile"]["localhostProfile"],
            "obsr-pod-build"
        );
        for trusted in [fetch, transfer] {
            assert_eq!(
                trusted["volumeMounts"],
                json!([
                    {"name": "work", "mountPath": "/work"},
                    {"name": "job", "mountPath": "/job", "readOnly": true},
                    {"name": "ticket", "mountPath": "/ticket", "readOnly": true},
                ]),
            );
            assert!(
                trusted["securityContext"]["capabilities"]
                    .get("add")
                    .is_none()
            );
        }
    }

    #[test]
    fn preflight_uses_the_selected_runtime_without_mounted_credentials() {
        let mut cfg = config();
        cfg.runtime_class = Some("kata-block-plain".into());
        cfg.apparmor_profile = None;
        let manifest = preflight(&cfg);
        let pod = &manifest["spec"]["template"]["spec"];
        assert_eq!(pod["runtimeClassName"], "kata-block-plain");
        assert!(pod.get("hostUsers").is_none());
        assert!(pod.get("initContainers").is_none());
        assert_eq!(pod["volumes"].as_array().expect("volumes").len(), 1);
        let build = &pod["containers"][0];
        assert_eq!(build["args"], json!(["pod", "preflight"]));
        assert_eq!(
            build["env"][1],
            json!({"name": "OBSR_POD_ISOLATION", "value": "kata"})
        );
        assert!(build["securityContext"].get("procMount").is_none());
        assert_eq!(
            build["volumeMounts"],
            json!([{"name": "work", "mountPath": "/work"}])
        );
    }

    #[test]
    fn native_phase_mounts_only_expose_the_approved_roles() {
        let spec = JobSpec {
            name: "obsrb-1-1-0",
            charged_cpu_millis: 1000,
            cpu_limit_millis: 2000,
            memory_bytes: 512 * MIB,
            disk_bytes: 1024 * MIB,
            deadline_seconds: 60,
            excluded_nodes: &["node-2".into()],
        };
        let id = "329586a4289a43ffab7a59bfc9ac191b";
        for runtime in [USERNS_RUNTIME, KATA_RUNTIME] {
            let mut cfg = config();
            cfg.namespace = "obsr-scratch-builds".into();
            cfg.apparmor_profile = (runtime == USERNS_RUNTIME).then(|| "obsr-pod-build".into());
            cfg.native = Some(
                serde_json::from_value(json!({
                    "runtime": runtime,
                    "profile_digest": format!("sha256:{}", "a".repeat(64)),
                    "node_name": "scratch-node",
                    "node_uid": "20bd5c94-d2ae-47ea-a29e-484dbc03dc26",
                    "broker_url": "https://10.10.0.2:9443",
                    "ca": "/etc/obsr/secrets/scratch/ca.crt",
                    "identity": "/etc/obsr/secrets/scratch/identity.pem",
                    "cpu_request_millis": 1000,
                    "cpu_limit_millis": 2000,
                    "memory_bytes": 512 * MIB,
                    "input_bytes": MIB,
                    "output_bytes": MIB,
                    "preflight_bytes": MIB,
                    "geometry": {"1048576": {
                        "length": 2 * MIB, "free_blocks": 250, "inodes": 128, "journal_blocks": 64
                    }}
                }))
                .expect("native profile parses"),
            );
            let job = native_job(&cfg, &spec, id, "scratch-node");
            let preflight = native_preflight(&cfg, id, "scratch-node");
            let job = &job["spec"]["template"]["spec"];
            let preflight = &preflight["spec"]["template"]["spec"];
            for pod in [job, preflight] {
                assert_eq!(pod["runtimeClassName"], runtime);
                assert_eq!(
                    pod.get("hostUsers"),
                    (runtime == USERNS_RUNTIME).then_some(&Value::Bool(false))
                );
                assert!(pod.get("nodeName").is_none());
                assert_eq!(
                    pod.pointer("/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms"),
                    Some(&json!([{"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["scratch-node"]}]}]))
                );
                for (index, (name, role)) in [("work", "D"), ("input", "I"), ("output", "A")]
                    .into_iter()
                    .enumerate()
                {
                    assert_eq!(
                        pod["volumes"][index],
                        json!({"name": name, "csi": {
                            "driver": "scratch.obsr.build", "fsType": "ext4", "readOnly": false,
                            "volumeAttributes": {"role": role, "reservationID": id}
                        }})
                    );
                }
            }
            let fetch = &job["initContainers"][0];
            let build = &job["initContainers"][1];
            let transfer = &job["containers"][0];
            assert_eq!(
                fetch["volumeMounts"],
                json!([
                    {"name":"input","mountPath":"/input"},
                    {"name":"job","mountPath":"/job","readOnly":true},
                    {"name":"ticket","mountPath":"/ticket","readOnly":true}
                ])
            );
            assert_eq!(
                build["volumeMounts"],
                json!([
                    {"name":"work","mountPath":"/work"},
                    {"name":"input","mountPath":"/input","readOnly":true},
                    {"name":"output","mountPath":"/output"}
                ])
            );
            assert_eq!(
                transfer["volumeMounts"],
                json!([
                    {"name":"output","mountPath":"/output","readOnly":true},
                    {"name":"job","mountPath":"/job","readOnly":true},
                    {"name":"ticket","mountPath":"/ticket","readOnly":true}
                ])
            );
            assert_eq!(build["workingDir"], "/work");
            assert!(preflight.get("initContainers").is_none());
            assert_eq!(preflight["volumes"].as_array().expect("volumes").len(), 3);
            let probe = &preflight["containers"][0];
            assert_eq!(probe["name"], "preflight");
            assert_eq!(
                probe["volumeMounts"][1].get("readOnly"),
                (runtime == KATA_RUNTIME).then_some(&Value::Bool(true))
            );
            for phase in [fetch, build, transfer, probe] {
                let env = phase["env"].as_array().expect("phase env");
                assert!(env.contains(&json!({"name": "OBSR_POD_ENGINE", "value": "native-rpm"})));
                assert_eq!(
                    env.contains(&json!({"name": "OBSR_POD_ISOLATION", "value": "kata"})),
                    runtime == KATA_RUNTIME
                );
            }
        }
    }
}
