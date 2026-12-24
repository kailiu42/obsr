//! Native scratch admission tests. The ignored test uses a deployed Kind API server.
//!
//! With the webhook deployed in a disposable Kind cluster, configure a worker
//! identity and exact profiles for real server-defaulted specs. Prepare two live
//! reservations in that namespace: one unregistered, with the matching Job
//! manifest saved to `OBSR_SCRATCH_KIND_JOB`; another with an existing, registered
//! Job, with a fresh Pod CREATE manifest saved to `OBSR_SCRATCH_KIND_POD`. The
//! latter must carry the live Job owner reference and template labels; strip the
//! Pod UID, resourceVersion, status and scheduler binding if exporting it.
//! Set `OBSR_SCRATCH_KIND_CONTEXT` to the disposable Kind context and
//! `OBSR_SCRATCH_KIND_WORKER` and `OBSR_SCRATCH_KIND_CONTROLLER` to the configured
//! exact usernames. The kubectl user must be permitted to impersonate both.
//!
//! Run:
//! `cargo test --locked -p obsr-scratch --test admission kind_admission -- --ignored --nocapture`
//!
//! All creates use server dry-run. This exercises actual Kubernetes defaulting,
//! identity propagation and webhook rejection, not CSI or filesystem isolation.

use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

use obsr_scratch::{
    admission::{self, Access, Config, KATA_RUNTIME, Reservation, USERNS_RUNTIME},
    csi::DRIVER_NAME,
    protocol::{Bytes, Error, Id, Reserve, Role},
};
use serde_json::{Value, json};

const ID: &str = "00000000000000000000000000000001";
const OTHER_ID: &str = "00000000000000000000000000000002";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const WORKER: &str = "system:serviceaccount:control:worker";
const CONTROLLER: &str = "system:serviceaccount:kube-system:job-controller";
const NS: &str = "native-builds";
const JOB: &str = "native-1";
const JOB_UID: &str = "95b1097e-70dc-43ad-ace4-e7a274145c34";
const NODE_UID: &str = "f3280af4-4006-4b9b-8c88-6830c142adcf";

struct Cluster {
    reservation: Reserve,
    registered_uid: Option<String>,
    lookup_error: Option<Error>,
    job: Value,
    node: Value,
}

impl Cluster {
    fn new() -> Self {
        Self::with_runtime(USERNS_RUNTIME)
    }

    fn with_runtime(runtime: &str) -> Self {
        Self {
            reservation: Reserve {
                namespace: NS.into(),
                owner: "worker-01".into(),
                job_name: JOB.into(),
                attempt_nonce: OTHER_ID.parse().expect("fixture nonce is canonical"),
                node_uid: NODE_UID.into(),
                runtime: runtime.into(),
                profile_digest: DIGEST.into(),
                d: Bytes(1 << 30),
                i: Bytes(1 << 30),
                a: Bytes(1 << 30),
                expiry: Bytes(u64::MAX),
            },
            registered_uid: Some(JOB_UID.into()),
            lookup_error: None,
            job: job(runtime),
            node: json!({"apiVersion":"v1","kind":"Node","metadata":{"name":"build-3","uid":NODE_UID}}),
        }
    }
}

impl Access for Cluster {
    async fn lookup(&self, id: Id) -> Result<Reservation, Error> {
        if let Some(error) = self.lookup_error {
            Err(error)
        } else if id != ID.parse().expect("fixture reservation ID is canonical") {
            Err(Error::Forbidden)
        } else {
            Ok(Reservation {
                request: self.reservation.clone(),
                job_uid: self.registered_uid.clone(),
            })
        }
    }

    async fn get_job(&self, namespace: &str, name: &str) -> Result<Value, Error> {
        assert_eq!((namespace, name), (NS, JOB));
        Ok(self.job.clone())
    }

    async fn get_node(&self, uid: &str) -> Result<Value, Error> {
        assert_eq!(uid, NODE_UID);
        Ok(self.node.clone())
    }
}

fn spec(runtime: &str, preflight: bool) -> Value {
    let mount = |name, path, read_only| {
        if read_only {
            json!({"name":name,"mountPath":path,"readOnly":true})
        } else {
            json!({"name":name,"mountPath":path})
        }
    };
    let container = |name, mounts, build| {
        let mut security = json!({
            "allowPrivilegeEscalation":false, "readOnlyRootFilesystem":true, "privileged":false,
            "capabilities":{"drop":["ALL"]}
        });
        if build {
            if runtime == USERNS_RUNTIME {
                security["procMount"] = json!("Unmasked");
                security["appArmorProfile"] =
                    json!({"type":"Localhost","localhostProfile":"obsr-pod-build"});
            } else {
                security["procMount"] = json!("Default");
                security["appArmorProfile"] = json!({"type":"RuntimeDefault"});
            }
            security["capabilities"]["add"] = json!(["SYS_ADMIN"]);
        }
        json!({
            "name":name, "image":format!("local/build@{DIGEST}"), "command":["/usr/local/bin/runner"],
            "args":[name], "imagePullPolicy":"IfNotPresent", "securityContext":security,
            "volumeMounts":mounts, "terminationMessagePath":"/dev/termination-log",
            "terminationMessagePolicy":"File",
            "resources":{"requests":{"cpu":"1","memory":"1Gi","ephemeral-storage":"128Mi"},
                         "limits":{"cpu":"1","memory":"1Gi","ephemeral-storage":"128Mi"}}
        })
    };
    let volume = |name, role| {
        json!({"name":name, "csi":{
            "driver":DRIVER_NAME, "fsType":"ext4", "readOnly":false, "volumeAttributes":{"role":role}
        }})
    };
    let mut result = json!({
        "os":{"name":"linux"}, "runtimeClassName":runtime,
        "automountServiceAccountToken":false, "enableServiceLinks":false, "restartPolicy":"Never",
        "schedulerName":"default-scheduler", "terminationGracePeriodSeconds":5,
        "dnsPolicy":"None", "dnsConfig":{"nameservers":["127.0.0.1"]},
        "securityContext":{"runAsUser":0,"runAsGroup":0,"seccompProfile":{"type":"RuntimeDefault"}},
        "volumes":[volume("work","D"), volume("input","I"), volume("staging","A")]
    });
    if runtime == USERNS_RUNTIME {
        result["hostUsers"] = json!(false);
    }
    if preflight {
        result["containers"] = json!([container(
            "preflight",
            [
                mount("work", "/work", false),
                mount("input", "/input", runtime == KATA_RUNTIME),
                mount("staging", "/output", false),
            ],
            true
        )]);
    } else {
        result["initContainers"] = json!([
            container(
                "fetch",
                [
                    mount("input", "/input", false),
                    mount("job", "/job", true),
                    mount("ticket", "/ticket", true),
                ],
                false
            ),
            container(
                "build",
                [
                    mount("work", "/work", false),
                    mount("input", "/input", true),
                    mount("staging", "/output", false),
                ],
                true
            ),
        ]);
        result["containers"] = json!([container(
            "transfer",
            [
                mount("staging", "/output", true),
                mount("job", "/job", true),
                mount("ticket", "/ticket", true),
            ],
            false
        )]);
        result["volumes"]
            .as_array_mut()
            .expect("fixture has CSI volumes")
            .extend([
                json!({"name":"job","configMap":{"name":"$jobName","defaultMode":292,
                    "items":[{"key":"input.gz","path":"input.gz"}]
                }}),
                json!({"name":"ticket","secret":{"secretName":"$jobName","defaultMode":256,
                    "items":[{"key":"token","path":"token"},{"key":"upload","path":"upload"}]
                }}),
            ]);
    }
    result
}

fn default_pod_fields(spec: &mut Value) {
    spec["serviceAccountName"] = json!("default");
    spec["serviceAccount"] = json!("default");
    spec["priority"] = json!(0);
    spec["preemptionPolicy"] = json!("PreemptLowerPriority");
    spec["tolerations"] = json!([
        {"effect":"NoExecute","key":"node.kubernetes.io/not-ready","operator":"Exists","tolerationSeconds":300},
        {"effect":"NoExecute","key":"node.kubernetes.io/unreachable","operator":"Exists","tolerationSeconds":300}
    ]);
}

fn config() -> Config {
    config_for(USERNS_RUNTIME)
}

fn config_for(runtime: &str) -> Config {
    let job_pod_spec = spec(runtime, false);
    let mut pod_spec = job_pod_spec.clone();
    default_pod_fields(&mut pod_spec);
    let preflight_job = spec(runtime, true);
    let mut preflight_pod = preflight_job.clone();
    default_pod_fields(&mut preflight_pod);
    serde_json::from_value(json!({
        "workerUsernames":{"worker-01":WORKER}, "jobControllerUsername":CONTROLLER,
        "profiles":{(runtime):{
            "digest":DIGEST,"jobPodSpec":job_pod_spec,"podSpec":pod_spec,
            "preflight":{"jobPodSpec":preflight_job,"podSpec":preflight_pod}
        }}
    }))
    .expect("fixture is a valid admission configuration")
}

fn resolved_spec(runtime: &str, preflight: bool) -> Value {
    let mut spec = spec(runtime, preflight);
    for volume in &mut spec["volumes"]
        .as_array_mut()
        .expect("fixture has CSI volumes")[..3]
    {
        volume["csi"]["volumeAttributes"]["reservationID"] = json!(ID);
    }
    if !preflight {
        spec["volumes"][3]["configMap"]["name"] = json!(JOB);
        spec["volumes"][4]["secret"]["secretName"] = json!(JOB);
    }
    spec["affinity"] = json!({"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{
        "nodeSelectorTerms":[{"matchFields":[{"key":"metadata.name","operator":"In","values":["build-3"]}]}]
    }}});
    spec
}

fn job(runtime: &str) -> Value {
    json!({
        "apiVersion":"batch/v1","kind":"Job",
        "metadata":{"namespace":NS, "name":JOB, "uid":JOB_UID,
                    "labels":{"app.kubernetes.io/name":"obsr-build","obsr.build/owner":"worker-01"}},
        "spec":{
            "parallelism":1,"completions":1,"backoffLimit":0,"podReplacementPolicy":"Failed",
            "activeDeadlineSeconds":600,"ttlSecondsAfterFinished":900,"completionMode":"NonIndexed",
            "manualSelector":false,"suspend":false,
            "selector":{"matchLabels":{"batch.kubernetes.io/controller-uid":JOB_UID}},
            "template":{"metadata":{"labels":{
                "app.kubernetes.io/name":"obsr-build","obsr.build/owner":"worker-01",
                "batch.kubernetes.io/controller-uid":JOB_UID,
                "controller-uid":JOB_UID,"batch.kubernetes.io/job-name":JOB,"job-name":JOB
            }},"spec":resolved_spec(runtime, false)}
        }
    })
}

fn pod(job: &Value) -> Value {
    let mut spec = job["spec"]["template"]["spec"].clone();
    default_pod_fields(&mut spec);
    json!({"apiVersion":"v1","kind":"Pod","metadata":{
        "namespace":NS,"name":"native-1-xwzv",
        "labels":job["spec"]["template"]["metadata"]["labels"],
        "ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","name":JOB,"uid":JOB_UID,
                            "controller":true,"blockOwnerDeletion":true}],
        "finalizers":["batch.kubernetes.io/job-tracking"]
    }, "spec":spec})
}

fn review(object: Value, username: &str) -> Value {
    let (group, resource) = if object["kind"] == "Job" {
        ("batch", "jobs")
    } else {
        ("", "pods")
    };
    json!({
        "apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{
            "uid":"review-uid","operation":"CREATE","dryRun":true,"namespace":NS,
            "kind":{"group":group,"version":"v1","kind":object["kind"]},
            "resource":{"group":group,"version":"v1","resource":resource},
            "object":object,"userInfo":{"username":username}
        }
    })
}

async fn allowed(object: Value, username: &str, config: &Config, cluster: &Cluster) -> bool {
    admission::validate(review(object, username), config, cluster).await["response"]["allowed"]
        == true
}

#[tokio::test]
async fn dry_run_and_registration_are_separate() {
    let mut cluster = Cluster::new();
    let config = config();
    let job = cluster.job.clone();
    let pod = pod(&job);
    cluster.registered_uid = None;
    assert!(allowed(job.clone(), WORKER, &config, &cluster).await);
    assert!(allowed(job.clone(), WORKER, &config, &cluster).await);
    assert!(!allowed(pod.clone(), CONTROLLER, &config, &cluster).await);
    let reservation = cluster.lookup(ID.parse().unwrap()).await.unwrap();
    assert!(
        admission::validate_job_object(
            &config,
            &job,
            &reservation,
            &cluster.node,
            ID.parse().unwrap()
        )
        .is_ok()
    );

    cluster.registered_uid = Some(JOB_UID.into());
    assert!(!allowed(job, WORKER, &config, &cluster).await);
    assert!(allowed(pod, CONTROLLER, &config, &cluster).await);
}

#[tokio::test]
async fn identities_and_current_reservation_are_not_taken_from_the_workload() {
    let mut cluster = Cluster::new();
    let config = config();
    let job = cluster.job.clone();
    let pod = pod(&job);
    cluster.registered_uid = None;
    assert!(!allowed(job, "worker-01", &config, &cluster).await);
    cluster.registered_uid = Some(JOB_UID.into());
    assert!(
        !allowed(
            pod.clone(),
            "system:kube-controller-manager",
            &config,
            &cluster
        )
        .await
    );
    let mut false_owner = pod.clone();
    false_owner["metadata"]["ownerReferences"][0]["controller"] = json!(false);
    assert!(!allowed(false_owner, CONTROLLER, &config, &cluster).await);

    cluster.job["metadata"]["uid"] = json!("another-live-job-uid");
    assert!(!allowed(pod.clone(), CONTROLLER, &config, &cluster).await);
    cluster.job["metadata"]["uid"] = json!(JOB_UID);
    cluster.node["metadata"]["uid"] = json!("replacement-node-with-same-name");
    assert!(!allowed(pod.clone(), CONTROLLER, &config, &cluster).await);
    cluster.node["metadata"]["uid"] = json!(NODE_UID);
    cluster.reservation.profile_digest =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
    assert!(!allowed(pod.clone(), CONTROLLER, &config, &cluster).await);
    cluster.reservation.profile_digest = DIGEST.into();

    for (error, code) in [(Error::Expired, 410), (Error::Unavailable, 503)] {
        cluster.lookup_error = Some(error);
        let response =
            admission::validate(review(pod.clone(), CONTROLLER), &config, &cluster).await;
        assert_eq!(response["response"]["uid"], "review-uid");
        assert_eq!(response["response"]["allowed"], false);
        assert_eq!(response["response"]["status"]["code"], code);
    }
}

#[tokio::test]
async fn pod_profile_rejects_unpinned_shape_and_bypass() {
    let cluster = Cluster::new();
    let config = config();
    let pod = pod(&cluster.job);
    for (pointer, value) in [
        ("/spec/volumes/0/csi/volumeAttributes/role", json!("I")),
        (
            "/spec/volumes/0/csi/volumeAttributes/reservationID",
            json!(OTHER_ID),
        ),
        (
            "/spec/volumes/0/csi/volumeAttributes",
            json!({"role":"D","reservationID":ID,"device":"/dev/vda"}),
        ),
        (
            "/spec/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms/0/matchFields/0/values",
            json!(["build-3", "other-node"]),
        ),
        ("/spec/runtimeClassName", json!("unapproved")),
        (
            "/spec/initContainers/1/securityContext/allowPrivilegeEscalation",
            json!(true),
        ),
        (
            "/spec/initContainers/1/securityContext/appArmorProfile",
            json!({"type":"Unconfined"}),
        ),
        (
            "/spec/securityContext/seccompProfile/type",
            json!("Unconfined"),
        ),
        (
            "/spec/initContainers/1/volumeMounts/1/readOnly",
            json!(false),
        ),
        (
            "/spec/initContainers/1/volumeMounts/0",
            json!({"name":"work","mountPath":"/work","subPath":"root"}),
        ),
        ("/spec/containers/0/args", json!(["anything-else"])),
    ] {
        let mut altered = pod.clone();
        *altered.pointer_mut(pointer).unwrap() = value;
        assert!(
            !allowed(altered, CONTROLLER, &config, &cluster).await,
            "{pointer} must be rejected"
        );
    }
    let mut altered = pod.clone();
    altered["spec"]["nodeName"] = json!("build-3");
    assert!(!allowed(altered, CONTROLLER, &config, &cluster).await);
    let mut altered = pod;
    altered["spec"]["ephemeralContainers"] = json!([{"name":"debug","image":"busybox"}]);
    assert!(!allowed(altered, CONTROLLER, &config, &cluster).await);
}

#[tokio::test]
async fn even_a_profile_cannot_authorize_unconfined_userns_or_credential_mounts_in_build() {
    let cluster = Cluster::new();
    let mut config = config();
    let original = pod(&cluster.job);
    for (index, key, value) in [
        (
            1,
            "securityContext",
            json!({
                "privileged":true,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,
                "procMount":"Unmasked","appArmorProfile":{"type":"Localhost","localhostProfile":"obsr-pod-build"},
                "capabilities":{"drop":["ALL"]}
            }),
        ),
        (
            1,
            "volumeMounts",
            json!([
                {"name":"work","mountPath":"/work"},{"name":"input","mountPath":"/input","readOnly":true},
                {"name":"staging","mountPath":"/output"},{"name":"ticket","mountPath":"/ticket","readOnly":true}
            ]),
        ),
    ] {
        let mut pod = original.clone();
        pod["spec"]["initContainers"][index][key] = value.clone();
        config.profiles.get_mut(USERNS_RUNTIME).unwrap().pod_spec["initContainers"][index][key] =
            value;
        assert!(
            !allowed(pod, CONTROLLER, &config, &cluster).await,
            "{key} must be rejected"
        );
        config.profiles.get_mut(USERNS_RUNTIME).unwrap().pod_spec["initContainers"][index][key] =
            original["spec"]["initContainers"][index][key].clone();
    }
}

#[tokio::test]
async fn metadata_only_updates_do_not_block_teardown_or_allow_shape_changes() {
    let mut cluster = Cluster::new();
    let config = config();
    let mut pod = pod(&cluster.job);
    pod["metadata"]["uid"] = json!("pod-uid");
    let mut updated = pod.clone();
    updated["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("finalizers");
    let mut request = review(updated, CONTROLLER);
    request["request"]["operation"] = json!("UPDATE");
    request["request"]["oldObject"] = pod;
    cluster.lookup_error = Some(Error::Expired);
    let result = admission::validate(request.clone(), &config, &cluster).await;
    assert_eq!(result["response"]["allowed"], true);
    request["request"]["object"]["spec"]["volumes"] = json!([]);
    let result = admission::validate(request.clone(), &config, &cluster).await;
    assert_eq!(result["response"]["allowed"], false);
    request["request"]["object"]["spec"] = request["request"]["oldObject"]["spec"].clone();
    request["request"]["subResource"] = json!("ephemeralcontainers");
    let result = admission::validate(request, &config, &cluster).await;
    assert_eq!(result["response"]["allowed"], false);
}

#[tokio::test]
async fn publication_requires_actual_binding_and_exact_role_volume() {
    let cluster = Cluster::new();
    let config = config();
    let mut pod = pod(&cluster.job);
    pod["metadata"]["uid"] = json!("pod-uid");
    let id = ID.parse().unwrap();
    assert!(
        admission::validate_published(&cluster, &config, &pod, id, Role::D, "work")
            .await
            .is_err()
    );
    pod["spec"]["nodeName"] = json!("other-node");
    assert!(
        admission::validate_published(&cluster, &config, &pod, id, Role::D, "work")
            .await
            .is_err()
    );
    pod["spec"]["nodeName"] = json!("build-3");
    assert!(
        admission::validate_published(&cluster, &config, &pod, id, Role::D, "input")
            .await
            .is_err()
    );
    let verified = admission::validate_published(&cluster, &config, &pod, id, Role::D, "work")
        .await
        .unwrap();
    assert_eq!(verified.job_uid.as_deref(), Some(JOB_UID));
}

#[tokio::test]
async fn independent_preflight_profile_has_no_job_or_ticket() {
    let mut cluster = Cluster::new();
    let mut config = config();
    cluster.job["spec"]["activeDeadlineSeconds"] = json!(120);
    cluster.job["spec"]["template"]["spec"] = resolved_spec(USERNS_RUNTIME, true);
    let pod = pod(&cluster.job);
    assert!(allowed(pod.clone(), CONTROLLER, &config, &cluster).await);
    config.profiles.get_mut(USERNS_RUNTIME).unwrap().preflight = None;
    assert!(!allowed(pod, CONTROLLER, &config, &cluster).await);
}

#[tokio::test]
async fn kata_accepts_certified_build_and_preflight_jobs_and_pods() {
    for preflight in [false, true] {
        let mut cluster = Cluster::with_runtime(KATA_RUNTIME);
        let mut config = config_for(KATA_RUNTIME);
        if preflight {
            let profile = config
                .profiles
                .get_mut(KATA_RUNTIME)
                .unwrap()
                .preflight
                .as_mut()
                .unwrap();
            profile.job_pod_spec["hostUsers"] = json!(true);
            profile.pod_spec["hostUsers"] = json!(true);
            let mut spec = resolved_spec(KATA_RUNTIME, true);
            spec["hostUsers"] = json!(true);
            cluster.job["spec"]["template"]["spec"] = spec;
            cluster.job["spec"]["activeDeadlineSeconds"] = json!(120);
        }
        cluster.registered_uid = None;
        assert!(
            allowed(cluster.job.clone(), WORKER, &config, &cluster).await,
            "Kata Job must be admitted (preflight={preflight})"
        );
        cluster.registered_uid = Some(JOB_UID.into());
        assert!(
            allowed(pod(&cluster.job), CONTROLLER, &config, &cluster).await,
            "Kata Pod must be admitted (preflight={preflight})"
        );
    }
}

#[tokio::test]
async fn a_generic_runtime_is_rejected_even_if_certified_in_the_profile() {
    let runtime = "kata";
    let mut cluster = Cluster::with_runtime(runtime);
    let config = config_for(runtime);
    cluster.registered_uid = None;
    assert!(!allowed(cluster.job.clone(), WORKER, &config, &cluster).await);
}

#[tokio::test]
async fn kata_cannot_reuse_a_userns_profile() {
    let mut cluster = Cluster::new();
    cluster.reservation.runtime = KATA_RUNTIME.into();
    cluster.job["spec"]["template"]["spec"]["runtimeClassName"] = json!(KATA_RUNTIME);
    cluster.registered_uid = None;
    let mut config = config();
    let mut profile = config.profiles.remove(USERNS_RUNTIME).unwrap();
    profile.job_pod_spec["runtimeClassName"] = json!(KATA_RUNTIME);
    config.profiles.insert(KATA_RUNTIME.into(), profile);
    assert!(!allowed(cluster.job.clone(), WORKER, &config, &cluster).await);
}

#[tokio::test]
async fn kata_preflight_rejects_a_writable_input_mount_even_if_pinned() {
    let mut cluster = Cluster::with_runtime(KATA_RUNTIME);
    cluster.job["spec"]["activeDeadlineSeconds"] = json!(120);
    cluster.job["spec"]["template"]["spec"] = resolved_spec(KATA_RUNTIME, true);
    let mut pod = pod(&cluster.job);
    let mut config = config_for(KATA_RUNTIME);
    let profile = config
        .profiles
        .get_mut(KATA_RUNTIME)
        .unwrap()
        .preflight
        .as_mut()
        .unwrap();
    profile.pod_spec["containers"][0]["volumeMounts"][1]["readOnly"] = json!(false);
    pod["spec"]["containers"][0]["volumeMounts"][1]["readOnly"] = json!(false);
    assert!(!allowed(pod, CONTROLLER, &config, &cluster).await);
}

#[tokio::test]
async fn even_a_kata_profile_cannot_override_runtime_or_pod_security() {
    let cluster = Cluster::with_runtime(KATA_RUNTIME);
    let original = pod(&cluster.job);
    for (path, value) in [
        ("/runtimeClassName", json!(USERNS_RUNTIME)),
        ("/runtimeClassName", Value::Null),
        ("/hostUsers", json!(false)),
        ("/hostNetwork", json!(true)),
        ("/automountServiceAccountToken", json!(true)),
        (
            "/securityContext/seccompProfile",
            json!({"type":"Unconfined"}),
        ),
        (
            "/securityContext/appArmorProfile",
            json!({"type":"Localhost","localhostProfile":"obsr-pod-build"}),
        ),
        (
            "/initContainers/1/securityContext/procMount",
            json!("Unmasked"),
        ),
        (
            "/initContainers/1/securityContext/appArmorProfile",
            json!({"type":"Localhost","localhostProfile":"obsr-pod-build"}),
        ),
        ("/initContainers/1/securityContext/privileged", json!(true)),
        ("/initContainers/1/volumeMounts/1/readOnly", json!(false)),
    ] {
        let mut config = config_for(KATA_RUNTIME);
        let mut pod = original.clone();
        let (parent, field) = path.rsplit_once('/').unwrap();
        let pinned = &mut config.profiles.get_mut(KATA_RUNTIME).unwrap().pod_spec;
        pinned.pointer_mut(parent).unwrap()[field] = value.clone();
        pod["spec"].pointer_mut(parent).unwrap()[field] = value;
        assert!(
            !allowed(pod, CONTROLLER, &config, &cluster).await,
            "{path} must be rejected even when pinned by the Kata profile"
        );
    }
}

fn dry_run(context: &str, username: &str, object: &Value) -> Output {
    let mut command = Command::new("kubectl")
        .args([
            "--context",
            context,
            "--as",
            username,
            "create",
            "--dry-run=server",
            "-f",
            "-",
            "-o",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("kubectl must be installed with access to the experimental Kind cluster");
    let mut stdin = command.stdin.take().expect("kubectl stdin");
    serde_json::to_writer(&mut stdin, object).expect("serializable workload");
    stdin.write_all(b"\n").expect("send workload to kubectl");
    drop(stdin);
    command
        .wait_with_output()
        .expect("wait for kubectl dry-run")
}

#[test]
#[ignore = "requires a disposable Kind cluster, deployed webhook and live fixture reservations"]
fn kind_admission() {
    let context = std::env::var("OBSR_SCRATCH_KIND_CONTEXT").unwrap();
    assert!(
        context.starts_with("kind-"),
        "must use a disposable Kind context"
    );
    let worker = std::env::var("OBSR_SCRATCH_KIND_WORKER").unwrap();
    let controller = std::env::var("OBSR_SCRATCH_KIND_CONTROLLER").unwrap();
    let load = |key| {
        serde_json::from_slice::<Value>(&std::fs::read(std::env::var(key).unwrap()).unwrap())
            .unwrap()
    };
    let mut job = load("OBSR_SCRATCH_KIND_JOB");
    let mut pod = load("OBSR_SCRATCH_KIND_POD");
    for (username, object) in [(&worker, &job), (&worker, &job), (&controller, &pod)] {
        let output = dry_run(&context, username, object);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let scratch = job["spec"]["template"]["spec"]["volumes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|volume| volume["csi"]["driver"] == DRIVER_NAME)
        .unwrap();
    scratch["csi"]["volumeAttributes"]["role"] = json!("X");
    pod["metadata"]["ownerReferences"][0]["uid"] = json!("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
    for (username, object) in [(&worker, &job), (&controller, &pod)] {
        let output = dry_run(&context, username, object);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && error.contains("scratch workload is not authorized"),
            "{error}"
        );
    }
}
