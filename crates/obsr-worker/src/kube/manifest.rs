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

    fn name(self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
            Self::Build => "build",
            Self::Transfer => "transfer",
            Self::Preflight => "preflight",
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

/// Create the native Job for the node and D/I/A volumes authorized by its reservation.
pub(super) fn native_job(cfg: &Kubernetes, spec: &JobSpec<'_>, reservation_id: &str) -> Value {
    let mut pod = pod_spec(cfg);
    pod["initContainers"] = json!([
        container(cfg, spec, Phase::Fetch),
        container(cfg, spec, Phase::Build),
    ]);
    pod["containers"] = json!([container(cfg, spec, Phase::Transfer)]);
    let mut volumes = scratch_volumes(reservation_id);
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

/// Exercise only the certified native runtime and its reserved D/I/A volumes.
pub(super) fn native_preflight(cfg: &Kubernetes, reservation_id: &str) -> Value {
    let spec = JobSpec {
        name: PREFLIGHT_JOB,
        charged_cpu_millis: 500,
        cpu_limit_millis: 1000,
        memory_bytes: 512 * MIB,
        disk_bytes: 1024 * MIB,
        deadline_seconds: PREFLIGHT_DEADLINE_SECONDS,
    };
    let mut pod = pod_spec(cfg);
    pod["containers"] = json!([container(cfg, &spec, Phase::Preflight)]);
    pod["volumes"] = json!(scratch_volumes(reservation_id));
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

fn pod_spec(cfg: &Kubernetes) -> Value {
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
        "runtimeClassName": cfg.native.runtime,
        "affinity": {
            "nodeAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [{"matchFields": [
                        {"key": "metadata.name", "operator": "In", "values": [cfg.native.node_name]}
                    ]}],
                },
            },
        },
    });
    if cfg.native.runtime == USERNS_RUNTIME {
        pod["hostUsers"] = json!(false);
    }
    pod
}

fn scratch_volumes(id: &str) -> Vec<Value> {
    [("work", Role::D), ("input", Role::I), ("output", Role::A)]
        .into_iter()
        .map(|(name, role)| {
            json!({"name": name, "csi": {
                "driver": DRIVER_NAME, "fsType": "ext4", "readOnly": false,
                "volumeAttributes": {"reservationID": id, "role": role}
            }})
        })
        .collect()
}

fn container(cfg: &Kubernetes, spec: &JobSpec<'_>, phase: Phase) -> Value {
    let name = phase.name();
    let memory = spec.memory_bytes.to_string();
    let disk = spec.disk_bytes.to_string();
    let userns = cfg.native.runtime == USERNS_RUNTIME;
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
    let mut mounts = match phase {
        Phase::Fetch => vec![input(false)],
        Phase::Build => vec![work(), input(true), output(false)],
        Phase::Transfer => vec![output(true)],
        Phase::Preflight => vec![work(), input(!userns), output(false)],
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
        "args": ["pod", name],
        "workingDir": if phase.has_ticket() { "/" } else { "/work" },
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
    if !userns {
        env.push(json!({"name": "OBSR_POD_ISOLATION", "value": "kata"}));
    }
    env.push(json!({"name": "OBSR_POD_ENGINE", "value": CAPABILITY}));
    container["env"] = json!(env);
    container
}

#[cfg(test)]
mod tests {
    use obsr_scratch::admission::KATA_RUNTIME;

    use super::*;

    fn config() -> Kubernetes {
        Kubernetes {
            namespace: super::super::scratch::NAMESPACE.into(),
            owner: "worker-01".into(),
            image: "worker:test".into(),
            apparmor_profile: Some("obsr-pod-build".into()),
            storage_ip: [192, 0, 2, 10].into(),
            storage_hostname: "storage.test".into(),
            node_selector: [("pool".into(), "build".into())].into(),
            disk_overhead_mib: 4096,
            native: serde_json::from_value(super::super::tests::native_config())
                .expect("native profile parses"),
        }
    }

    #[test]
    fn resources_and_single_pinned_attempt() {
        let spec = JobSpec {
            name: "obsrb-3-1-0",
            charged_cpu_millis: 750,
            cpu_limit_millis: 2000,
            memory_bytes: 300 * MIB + 1,
            disk_bytes: 5000 * MIB + 3,
            deadline_seconds: 3600,
        };
        let manifest = native_job(&config(), &spec, "329586a4289a43ffab7a59bfc9ac191b");
        let job = &manifest["spec"];
        let pod = &job["template"]["spec"];
        assert_eq!(job["backoffLimit"], 0);
        assert_eq!(job["podReplacementPolicy"], "Failed");
        assert_eq!(job["activeDeadlineSeconds"], 3600);
        assert_eq!(
            pod.pointer("/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms"),
            Some(&json!([{"matchFields": [
                {"key": "metadata.name", "operator": "In", "values": ["native-node"]},
            ]}]))
        );
        assert_eq!(pod["nodeSelector"], json!({"pool": "build"}));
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
    fn native_phase_mounts_only_expose_the_approved_roles() {
        let spec = JobSpec {
            name: "obsrb-1-1-0",
            charged_cpu_millis: 1000,
            cpu_limit_millis: 2000,
            memory_bytes: 512 * MIB,
            disk_bytes: 1024 * MIB,
            deadline_seconds: 60,
        };
        let id = "329586a4289a43ffab7a59bfc9ac191b";
        for runtime in [USERNS_RUNTIME, KATA_RUNTIME] {
            let mut cfg = config();
            cfg.apparmor_profile = (runtime == USERNS_RUNTIME).then(|| "obsr-pod-build".into());
            cfg.native.runtime = runtime.into();
            let job = native_job(&cfg, &spec, id);
            let preflight = native_preflight(&cfg, id);
            let template = &job["spec"]["template"];
            assert_eq!(job["metadata"]["labels"], template["metadata"]["labels"]);
            let job = &template["spec"];
            let preflight = &preflight["spec"]["template"]["spec"];
            for pod in [job, preflight] {
                assert_eq!(pod["runtimeClassName"], runtime);
                assert_eq!(pod["automountServiceAccountToken"], false);
                assert_eq!(
                    pod.get("hostUsers"),
                    (runtime == USERNS_RUNTIME).then_some(&Value::Bool(false))
                );
                assert!(pod.get("nodeName").is_none());
                assert_eq!(
                    pod.pointer("/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms"),
                    Some(&json!([{"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["native-node"]}]}]))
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
            assert_eq!(job["volumes"][3]["configMap"]["name"], spec.name);
            assert_eq!(job["volumes"][4]["secret"]["secretName"], spec.name);
            assert_eq!(fetch["args"], json!(["pod", "fetch"]));
            assert_eq!(build["args"], json!(["pod", "build"]));
            assert_eq!(transfer["args"], json!(["pod", "transfer"]));
            for trusted in [fetch, transfer] {
                assert_eq!(
                    trusted["securityContext"]["capabilities"],
                    json!({"drop":["ALL"]})
                );
            }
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
            assert_eq!(probe["args"], json!(["pod", "preflight"]));
            for sandbox in [build, probe] {
                let security = &sandbox["securityContext"];
                if runtime == USERNS_RUNTIME {
                    assert_eq!(security["procMount"], "Unmasked");
                    assert_eq!(
                        security["appArmorProfile"]["localhostProfile"],
                        "obsr-pod-build"
                    );
                } else {
                    assert!(security.get("procMount").is_none());
                    assert!(security.get("appArmorProfile").is_none());
                }
            }
            assert_eq!(
                probe["volumeMounts"][1].get("readOnly"),
                (runtime == KATA_RUNTIME).then_some(&Value::Bool(true))
            );
            for phase in [fetch, build, transfer, probe] {
                let env = phase["env"].as_array().expect("phase env");
                assert!(env.contains(&json!({"name": "OBSR_POD_ENGINE", "value": CAPABILITY})));
                assert_eq!(
                    env.contains(&json!({"name": "OBSR_POD_ISOLATION", "value": "kata"})),
                    runtime == KATA_RUNTIME
                );
            }
        }
    }
}
