//! Kubernetes templates for the executor and its credential-free preflight.

use serde_json::{Value, json};

use super::Kubernetes;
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

    fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::Fetch => ("fetch", "fetch"),
            Self::Build => ("build", "build"),
            Self::Transfer => ("transfer", "transfer"),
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
    let mut pod = pod_spec(cfg, spec);
    pod["initContainers"] = json!([
        container(cfg, spec, Phase::Fetch),
        container(cfg, spec, Phase::Build),
    ]);
    pod["containers"] = json!([container(cfg, spec, Phase::Transfer)]);
    pod["volumes"] = json!([
        work_volume(spec),
        {
            "name": "job",
            "configMap": {
                "name": spec.name,
                "defaultMode": 0o444,
                "items": [{"key": "input.gz", "path": "input.gz"}],
            },
        },
        {
            "name": "ticket",
            "secret": {
                "secretName": spec.name,
                "defaultMode": 0o400,
                "items": [{"key": "token", "path": "token"}, {"key": "upload", "path": "upload"}],
            },
        },
    ]);
    job_template(cfg, spec, pod)
}

/// Exercise the build runtime without input, a ticket, or an OBS build.
pub(super) fn preflight(cfg: &Kubernetes) -> Value {
    let spec = JobSpec {
        name: "obsrb-preflight",
        charged_cpu_millis: 500,
        cpu_limit_millis: 1000,
        memory_bytes: 512 * MIB,
        disk_bytes: 1024 * MIB,
        deadline_seconds: PREFLIGHT_DEADLINE_SECONDS,
        excluded_nodes: &[],
    };
    let mut pod = pod_spec(cfg, &spec);
    pod["containers"] = json!([container(cfg, &spec, Phase::Preflight)]);
    pod["volumes"] = json!([work_volume(&spec)]);
    job_template(cfg, &spec, pod)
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

fn pod_spec(cfg: &Kubernetes, spec: &JobSpec<'_>) -> Value {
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
    if let Some(runtime_class) = &cfg.runtime_class {
        pod["runtimeClassName"] = json!(runtime_class);
    } else {
        pod["hostUsers"] = json!(false);
    }
    if !spec.excluded_nodes.is_empty() {
        // matchFields requires one value per expression. One term ANDs the exclusions,
        // and metadata.name matches spec.nodeName regardless of kubelet hostname labels.
        let fields: Vec<_> = spec
            .excluded_nodes
            .iter()
            .map(|name| json!({"key": "metadata.name", "operator": "NotIn", "values": [name]}))
            .collect();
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

fn work_volume(spec: &JobSpec<'_>) -> Value {
    json!({"name": "work", "emptyDir": {"sizeLimit": spec.disk_bytes.to_string()}})
}

fn container(cfg: &Kubernetes, spec: &JobSpec<'_>, phase: Phase) -> Value {
    let (name, subcommand) = phase.names();
    let memory = spec.memory_bytes.to_string();
    let disk = spec.disk_bytes.to_string();
    let (mounts, security) = if phase.has_ticket() {
        (
            json!([
                {"name": "work", "mountPath": "/work"},
                {"name": "job", "mountPath": "/job", "readOnly": true},
                {"name": "ticket", "mountPath": "/ticket", "readOnly": true},
            ]),
            json!({"drop": ["ALL"]}),
        )
    } else {
        (
            json!([{"name": "work", "mountPath": "/work"}]),
            json!({"drop": ["ALL"], "add": BUILD_CAPABILITIES}),
        )
    };
    let mut container = json!({
        "name": name,
        "image": cfg.image,
        "imagePullPolicy": "IfNotPresent",
        "command": ["/usr/local/bin/obsr-worker"],
        "args": ["pod", subcommand],
        "workingDir": "/work",
        "volumeMounts": mounts,
        "securityContext": {
            "privileged": false,
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": security,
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
    if !phase.has_ticket() {
        let security = &mut container["securityContext"];
        if cfg.runtime_class.is_none() {
            security["procMount"] = json!("Unmasked");
        }
        if let Some(profile) = &cfg.apparmor_profile {
            security["appArmorProfile"] = json!({"type": "Localhost", "localhostProfile": profile});
        }
        let mut env = vec![json!({"name": "LIBMOUNT_FORCE_MOUNT2", "value": "always"})];
        if cfg.runtime_class.is_some() {
            env.push(json!({"name": "OBSR_POD_ISOLATION", "value": "kata"}));
        }
        container["env"] = json!(env);
    }
    container
}

#[cfg(test)]
mod tests {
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
}
