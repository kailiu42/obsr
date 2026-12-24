//! Fail-closed admission and post-scheduling authorization for native scratch.

use std::{collections::BTreeMap, future::Future};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    csi::DRIVER_NAME as DRIVER,
    protocol::{Error, Id, Reserve, Role, valid_digest},
};

/// RuntimeClass for scratch workloads isolated by Linux user namespaces.
pub const USERNS_RUNTIME: &str = "obsr-scratch-userns";
/// RuntimeClass for scratch workloads isolated by Kata.
pub const KATA_RUNTIME: &str = "obsr-scratch-kata";

const OWNER: &str = "/metadata/labels/obsr.build~1owner";
const APP_LABEL: &str = "app.kubernetes.io/name";
const TRACKING_FINALIZER: &str = "batch.kubernetes.io/job-tracking";
const REVIEW_VERSION: &str = "admission.k8s.io/v1";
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

/// Read-only access to the authoritative reservation and Kubernetes API.
pub trait Access: Sync {
    /// Return a current, non-revoking reservation, including a registered Job UID if any.
    fn lookup(&self, id: Id) -> impl Future<Output = Result<Reservation, Error>> + Send;

    /// Fetch the actual Job from Kubernetes, not from admission or kubelet claims.
    fn get_job(
        &self,
        namespace: &str,
        name: &str,
    ) -> impl Future<Output = Result<Value, Error>> + Send;

    /// Resolve the reserved UID to a current Kubernetes Node.
    fn get_node(&self, uid: &str) -> impl Future<Output = Result<Value, Error>> + Send;
}

/// Authoritative view shared by admission and the publishing service.
#[derive(Debug)]
pub struct Reservation {
    /// Original immutable reservation request.
    pub request: Reserve,
    /// UID confirmed during worker registration; absent on initial Job creation.
    pub job_uid: Option<String>,
}

/// Operator-provisioned admission policy; no implicit identities or runtime profiles.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// Exact Kubernetes usernames, indexed by reservation owner.
    pub worker_usernames: BTreeMap<String, String>,
    /// Exact username used by the trusted Kubernetes Job controller.
    pub job_controller_username: String,
    /// Enabled profiles indexed by the reservation's runtime.
    pub profiles: BTreeMap<String, Profile>,
}

/// Complete API-defaulted PodSpecs, with dynamic affinity and node binding omitted.
///
/// A scratch volume pins all fields but includes only `role` in its `volumeAttributes`;
/// the webhook supplies the expected reservation ID for comparison. The required
/// same-Job ConfigMap and Secret use `$jobName` in `name` and `secretName`, respectively.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PodSpecs {
    /// Shape of the embedded Job template after Job API defaults.
    pub job_pod_spec: Value,
    /// Shape of the actual Pod after Pod API defaults and RuntimeClass admission.
    pub pod_spec: Value,
}

/// Certified runtime profile and its exact API-defaulted build and preflight shapes.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    /// Digest of the certified runtime profile used in the reservation.
    pub digest: String,
    /// Shape of the embedded build Job template after Job API defaults.
    pub job_pod_spec: Value,
    /// Shape of the actual build Pod after Pod API defaults and RuntimeClass admission.
    pub pod_spec: Value,
    /// Optional independent ticket-free preflight profile.
    pub preflight: Option<PodSpecs>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workload {
    Job,
    Pod,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Build,
    Preflight,
}

/// Validate an AdmissionReview without reserving, binding, or publishing anything.
///
/// The caller must accept reviews only from the trusted Kubernetes API server.
/// Legacy requests must be excluded by the webhook's match conditions. Dry-run
/// performs the same reads and checks as a real creation.
pub async fn validate(review: Value, config: &Config, access: &impl Access) -> Value {
    let request = &review["request"];
    let uid = request["uid"].as_str().unwrap_or_default();
    let result = if review["apiVersion"] == REVIEW_VERSION
        && review["kind"] == "AdmissionReview"
        && !uid.is_empty()
    {
        validate_request(request, config, access).await
    } else {
        Err(Error::Invalid)
    };
    let mut response = json!({"uid": uid, "allowed": result.is_ok()});
    if let Err(error) = result {
        let (code, reason, message) = match error {
            Error::Unavailable => (
                503,
                "ServiceUnavailable",
                "scratch authorization unavailable",
            ),
            Error::Expired => (410, "Expired", "scratch reservation expired"),
            Error::Conflict => (
                409,
                "Conflict",
                "scratch reservation conflicts with workload",
            ),
            Error::Invalid => (400, "BadRequest", "invalid scratch admission request"),
            _ => (403, "Forbidden", "scratch workload is not authorized"),
        };
        response["status"] =
            json!({"status": "Failure", "code": code, "reason": reason, "message": message});
    }
    json!({"apiVersion": REVIEW_VERSION, "kind": "AdmissionReview", "response": response})
}

async fn validate_request(
    admission: &Value,
    config: &Config,
    access: &impl Access,
) -> Result<(), Error> {
    if admission.get("subResource").is_some_and(|v| v != "")
        || admission.get("requestSubResource").is_some_and(|v| v != "")
    {
        return Err(Error::Forbidden);
    }
    let kind = &admission["kind"];
    let resource = &admission["resource"];
    let object = &admission["object"];
    let workload = match (
        kind["group"].as_str(),
        kind["kind"].as_str(),
        resource["resource"].as_str(),
    ) {
        (Some("batch"), Some("Job"), Some("jobs")) if object["apiVersion"] == "batch/v1" => {
            Workload::Job
        }
        (Some(""), Some("Pod"), Some("pods")) if object["apiVersion"] == "v1" => Workload::Pod,
        _ => return Err(Error::Invalid),
    };
    if kind["version"] != "v1"
        || resource["version"] != "v1"
        || kind["group"] != resource["group"]
        || object["kind"] != kind["kind"]
    {
        return Err(Error::Invalid);
    }
    let namespace = required_str(&admission["namespace"])?;
    let username = required_str(&admission["userInfo"]["username"])?;
    if object["metadata"]["namespace"] != namespace
        || admission
            .get("name")
            .is_some_and(|name| name != "" && name != &object["metadata"]["name"])
    {
        return Err(Error::Forbidden);
    }
    if admission["operation"] == "UPDATE" {
        return unchanged_workload(object, &admission["oldObject"]);
    }
    if admission["operation"] != "CREATE" || !admission["oldObject"].is_null() {
        return Err(Error::Invalid);
    }
    match workload {
        Workload::Job => {
            let owner = required_str(object.pointer(OWNER).unwrap_or(&Value::Null))?;
            if config.worker_usernames.get(owner).map(String::as_str) != Some(username) {
                return Err(Error::Forbidden);
            }
            let id = reservation_id(&object["spec"]["template"]["spec"])?;
            let reservation = access.lookup(id).await?;
            if reservation.job_uid.is_some() {
                return Err(Error::Conflict);
            }
            let node = access.get_node(&reservation.request.node_uid).await?;
            let name = node_name(&node, &reservation.request)?;
            check_job(object, id, &reservation.request, name, config)
        }
        Workload::Pod => {
            if username != config.job_controller_username {
                return Err(Error::Forbidden);
            }
            let id = reservation_id(&object["spec"])?;
            let reservation = access.lookup(id).await?;
            check_owned_pod(access, config, object, id, &reservation, Binding::Pending).await
        }
    }
}

fn unchanged_workload(object: &Value, old: &Value) -> Result<(), Error> {
    // Status and binding are separate API subresources. A normal UPDATE must
    // not change workload shape or ownership, even after the reservation expires.
    // Permit lifecycle metadata (including Job tracking and GC finalizers).
    if old["metadata"]["uid"].as_str().is_none_or(str::is_empty)
        || ["apiVersion", "kind", "spec"]
            .iter()
            .any(|key| old[*key] != object[*key])
        || [
            "name",
            "namespace",
            "uid",
            "labels",
            "annotations",
            "ownerReferences",
        ]
        .iter()
        .any(|key| old["metadata"][*key] != object["metadata"][*key])
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Authorize a CSI publication against the actual scheduled Pod, Job and Node.
///
/// The caller must obtain the Pod from Kubernetes and verify its UID against the
/// kubelet identity before invoking this function. This performs no binding:
/// the caller must atomically enforce first-Pod binding in the reservation ledger.
///
/// # Errors
///
/// Denies stale reservations, mismatched volume claims or workloads, and unavailable reads.
pub async fn validate_published(
    access: &impl Access,
    config: &Config,
    pod: &Value,
    id: Id,
    role: Role,
    volume_name: &str,
) -> Result<Reservation, Error> {
    required_str(&pod["metadata"]["uid"])?;
    let reservation = access.lookup(id).await?;
    if volume_names(&pod["spec"], id)?[role_index(role)] != volume_name {
        return Err(Error::Forbidden);
    }
    check_owned_pod(access, config, pod, id, &reservation, Binding::Scheduled).await?;
    Ok(reservation)
}

/// Check that an actual Job still matches the reservation before UID registration.
///
/// # Errors
///
/// Denies a missing or mismatched Job UID, Node or certified workload shape.
pub fn validate_job_object(
    config: &Config,
    job: &Value,
    reservation: &Reservation,
    node: &Value,
    id: Id,
) -> Result<(), Error> {
    let uid = required_str(&job["metadata"]["uid"])?;
    if reservation
        .job_uid
        .as_deref()
        .is_some_and(|pinned| pinned != uid)
    {
        return Err(Error::Conflict);
    }
    let request = &reservation.request;
    check_job(job, id, request, node_name(node, request)?, config)
}

#[derive(Clone, Copy)]
enum Binding {
    Pending,
    Scheduled,
}

async fn check_owned_pod(
    access: &impl Access,
    config: &Config,
    pod: &Value,
    id: Id,
    reservation: &Reservation,
    binding: Binding,
) -> Result<(), Error> {
    let request = &reservation.request;
    let uid = reservation.job_uid.as_deref().ok_or(Error::Conflict)?;
    check_metadata(pod, request)?;
    if pod["apiVersion"] != "v1" || pod["kind"] != "Pod" {
        return Err(Error::Forbidden);
    }
    let pod_meta = &pod["metadata"];
    let refs = array(&pod_meta["ownerReferences"])?;
    let [owner] = refs else {
        return Err(Error::Forbidden);
    };
    if owner["apiVersion"] != "batch/v1"
        || owner["kind"] != "Job"
        || owner["controller"] != true
        || owner["name"] != request.job_name
        || owner["uid"] != uid
    {
        return Err(Error::Forbidden);
    }
    if !empty_array(&pod_meta["finalizers"])
        && array(&pod_meta["finalizers"])? != [TRACKING_FINALIZER]
    {
        return Err(Error::Forbidden);
    }

    let job = access
        .get_job(&request.namespace, &request.job_name)
        .await?;
    let template = &job["spec"]["template"];
    if job["metadata"]["uid"] != uid || pod_meta["labels"] != template["metadata"]["labels"] {
        return Err(Error::Forbidden);
    }
    let node = access.get_node(&request.node_uid).await?;
    let node_name = node_name(&node, request)?;
    check_job(&job, id, request, node_name, config)?;
    let spec = &pod["spec"];
    check_spec(
        spec,
        expected_spec(config, request, Workload::Pod, mode(&template["spec"]))?,
        request,
        id,
        node_name,
        match binding {
            Binding::Pending => None,
            Binding::Scheduled => Some(node_name),
        },
    )
}

fn check_job(
    job: &Value,
    id: Id,
    request: &Reserve,
    node_name: &str,
    config: &Config,
) -> Result<(), Error> {
    check_metadata(job, request)?;
    if job["apiVersion"] != "batch/v1"
        || job["kind"] != "Job"
        || job["metadata"]["name"] != request.job_name
        || !empty_array(&job["metadata"]["ownerReferences"])
        || !check_labels(&job["metadata"]["labels"], request, None)
    {
        return Err(Error::Forbidden);
    }
    let spec = &job["spec"];
    let fields = spec.as_object().ok_or(Error::Forbidden)?;
    if fields.keys().any(|key| {
        !matches!(
            key.as_str(),
            "parallelism"
                | "completions"
                | "backoffLimit"
                | "podReplacementPolicy"
                | "activeDeadlineSeconds"
                | "ttlSecondsAfterFinished"
                | "template"
                | "selector"
                | "suspend"
                | "manualSelector"
                | "completionMode"
        )
    }) || spec["parallelism"] != 1
        || spec["completions"] != 1
        || spec["backoffLimit"] != 0
        || spec["podReplacementPolicy"] != "Failed"
        || spec["ttlSecondsAfterFinished"] != 900
        || spec["activeDeadlineSeconds"]
            .as_u64()
            .is_none_or(|seconds| seconds == 0)
        || !unset_or_false(&spec["suspend"])
        || !unset_or_false(&spec["manualSelector"])
        || (!spec["completionMode"].is_null() && spec["completionMode"] != "NonIndexed")
    {
        return Err(Error::Forbidden);
    }
    let template = &spec["template"];
    let meta = template["metadata"].as_object().ok_or(Error::Forbidden)?;
    if meta
        .keys()
        .any(|key| !matches!(key.as_str(), "labels" | "annotations" | "creationTimestamp"))
        || !template["metadata"]["creationTimestamp"].is_null()
        || !empty_object(&template["metadata"]["annotations"])
    {
        return Err(Error::Forbidden);
    }
    let labels = &template["metadata"]["labels"];
    let uid = &job["metadata"]["uid"];
    // Job strategies generate a selector and four template labels using the API-assigned UID.
    let uid = if !uid.is_null() || !spec["selector"].is_null() {
        let uid = required_str(uid)?;
        if spec["selector"] != json!({"matchLabels": {"batch.kubernetes.io/controller-uid": uid}}) {
            return Err(Error::Forbidden);
        }
        Some(uid)
    } else {
        None
    };
    if !check_labels(labels, request, uid) {
        return Err(Error::Forbidden);
    }
    let pod = &template["spec"];
    let mode = mode(pod);
    if mode == Mode::Preflight && spec["activeDeadlineSeconds"] != 120 {
        return Err(Error::Forbidden);
    }
    check_spec(
        pod,
        expected_spec(config, request, Workload::Job, mode)?,
        request,
        id,
        node_name,
        None,
    )
}

fn check_labels(labels: &Value, request: &Reserve, uid: Option<&str>) -> bool {
    let Some(fields) = labels.as_object() else {
        return false;
    };
    labels[APP_LABEL] == "obsr-build"
        && labels["obsr.build/owner"] == request.owner
        && match uid {
            Some(uid) => {
                fields.len() == 6
                    && labels["batch.kubernetes.io/controller-uid"] == uid
                    && labels["controller-uid"] == uid
                    && labels["batch.kubernetes.io/job-name"] == request.job_name
                    && labels["job-name"] == request.job_name
            }
            None => fields.len() == 2,
        }
}

fn check_metadata(object: &Value, request: &Reserve) -> Result<(), Error> {
    let meta = &object["metadata"];
    if meta["namespace"] != request.namespace
        || object.pointer(OWNER).and_then(Value::as_str) != Some(request.owner.as_str())
        || !meta["deletionTimestamp"].is_null()
        || !empty_object(&meta["annotations"])
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn node_name<'a>(node: &'a Value, request: &Reserve) -> Result<&'a str, Error> {
    let meta = &node["metadata"];
    if node["apiVersion"] != "v1"
        || node["kind"] != "Node"
        || meta["uid"] != request.node_uid
        || !meta["deletionTimestamp"].is_null()
    {
        return Err(Error::Forbidden);
    }
    required_str(&meta["name"])
}

fn expected_spec<'a>(
    config: &'a Config,
    request: &Reserve,
    workload: Workload,
    mode: Mode,
) -> Result<&'a Value, Error> {
    let profile = config
        .profiles
        .get(&request.runtime)
        .ok_or(Error::Forbidden)?;
    if profile.digest != request.profile_digest || !valid_digest(&profile.digest) {
        return Err(Error::Forbidden);
    }
    match (mode, workload) {
        (Mode::Build, Workload::Job) => Ok(&profile.job_pod_spec),
        (Mode::Build, Workload::Pod) => Ok(&profile.pod_spec),
        (Mode::Preflight, workload) => {
            let preflight = profile.preflight.as_ref().ok_or(Error::Forbidden)?;
            Ok(match workload {
                Workload::Job => &preflight.job_pod_spec,
                Workload::Pod => &preflight.pod_spec,
            })
        }
    }
}

fn mode(spec: &Value) -> Mode {
    if spec.pointer("/containers/0/name").and_then(Value::as_str) == Some("preflight") {
        Mode::Preflight
    } else {
        Mode::Build
    }
}

fn check_spec(
    spec: &Value,
    expected: &Value,
    request: &Reserve,
    id: Id,
    node_name: &str,
    binding: Option<&str>,
) -> Result<(), Error> {
    let actual = spec.as_object().ok_or(Error::Forbidden)?;
    let pinned = expected.as_object().ok_or(Error::Forbidden)?;
    // Check both directions: unprofiled API fields are never allowed by default.
    if pinned
        .keys()
        .any(|key| key == "affinity" || key == "nodeName")
        || actual.iter().any(|(key, value)| {
            !matches!(key.as_str(), "affinity" | "nodeName" | "volumes")
                && pinned.get(key) != Some(value)
        })
        || pinned.keys().any(|key| !actual.contains_key(key))
        || spec["affinity"]
            != json!({
                "nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [{"matchFields": [
                        {"key":"metadata.name","operator":"In","values":[node_name]}
                    ]}]
                }}
            })
        || match binding {
            Some(name) => spec["nodeName"] != name,
            None => spec.get("nodeName").is_some(),
        }
    {
        return Err(Error::Forbidden);
    }
    let names = volume_names(spec, id)?;
    check_volumes(spec, expected, &request.job_name)?;
    check_isolation_and_mounts(spec, &request.runtime, &names)
}

fn check_volumes(spec: &Value, expected: &Value, job_name: &str) -> Result<(), Error> {
    let volumes = array(&spec["volumes"])?;
    let pinned = array(&expected["volumes"])?;
    if pinned.len() != volumes.len()
        || volumes.len()
            != match mode(spec) {
                Mode::Build => 5,
                Mode::Preflight => 3,
            }
    {
        return Err(Error::Forbidden);
    }
    for (volume, template) in volumes.iter().zip(pinned) {
        if volume["name"] != template["name"] {
            return Err(Error::Forbidden);
        }
        match volume["name"].as_str() {
            Some("job") if mode(spec) == Mode::Build => {
                if volume != &job_input(job_name) || template != &job_input("$jobName") {
                    return Err(Error::Forbidden);
                }
            }
            Some("ticket") if mode(spec) == Mode::Build => {
                if volume != &job_ticket(job_name) || template != &job_ticket("$jobName") {
                    return Err(Error::Forbidden);
                }
            }
            _ => {
                let csi = &volume["csi"];
                if volume.as_object().is_none_or(|obj| obj.len() != 2)
                    || template
                        != &json!({"name": volume["name"], "csi": {
                            "driver": DRIVER,
                            "fsType": "ext4",
                            "readOnly": false,
                            "volumeAttributes": {"role": csi["volumeAttributes"]["role"]}
                        }})
                {
                    return Err(Error::Forbidden);
                }
            }
        }
    }
    if mode(spec) == Mode::Build
        && (!volumes.iter().any(|volume| volume["name"] == "job")
            || !volumes.iter().any(|volume| volume["name"] == "ticket"))
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn job_input(name: &str) -> Value {
    json!({"name":"job","configMap":{
        "name":name,"defaultMode":0o444,"items":[{"key":"input.gz","path":"input.gz"}]
    }})
}

fn job_ticket(name: &str) -> Value {
    json!({"name":"ticket","secret":{
        "secretName":name,"defaultMode":0o400,
        "items":[{"key":"token","path":"token"},{"key":"upload","path":"upload"}]
    }})
}

fn reservation_id(spec: &Value) -> Result<Id, Error> {
    array(&spec["volumes"])?
        .iter()
        .find(|volume| volume["csi"]["driver"] == DRIVER)
        .and_then(|volume| volume.pointer("/csi/volumeAttributes/reservationID"))
        .and_then(Value::as_str)
        .ok_or(Error::Forbidden)?
        .parse()
}

fn volume_names(spec: &Value, id: Id) -> Result<[&str; 3], Error> {
    let id = id.to_string();
    let mut names = [""; 3];
    let volumes = array(&spec["volumes"])?;
    for (index, volume) in volumes.iter().enumerate() {
        let name = required_str(&volume["name"])?;
        if volumes[..index].iter().any(|prior| prior["name"] == name) {
            return Err(Error::Forbidden);
        }
        let csi = &volume["csi"];
        if csi.is_null() {
            continue;
        }
        let role = match csi["volumeAttributes"]["role"].as_str() {
            Some("D") => Role::D,
            Some("I") => Role::I,
            Some("A") => Role::A,
            _ => return Err(Error::Forbidden),
        };
        let slot = &mut names[role_index(role)];
        if !slot.is_empty()
            || volume.as_object().is_none_or(|obj| obj.len() != 2)
            || csi
                != &json!({
                    "driver": DRIVER, "fsType": "ext4", "readOnly": false,
                    "volumeAttributes": {"reservationID": id, "role": csi["volumeAttributes"]["role"]}
                })
        {
            return Err(Error::Forbidden);
        }
        *slot = name;
    }
    if names.contains(&"") {
        return Err(Error::Forbidden);
    }
    Ok(names)
}

const fn role_index(role: Role) -> usize {
    match role {
        Role::D => 0,
        Role::I => 1,
        Role::A => 2,
    }
}

fn check_isolation_and_mounts(spec: &Value, runtime: &str, names: &[&str; 3]) -> Result<(), Error> {
    let userns = match runtime {
        USERNS_RUNTIME if spec["hostUsers"] == false => true,
        KATA_RUNTIME if spec["hostUsers"].is_null() || spec["hostUsers"] == true => false,
        _ => return Err(Error::Forbidden),
    };
    let security = &spec["securityContext"];
    if spec["runtimeClassName"] != runtime
        || spec["os"]["name"] != "linux"
        || ["hostNetwork", "hostIPC", "hostPID", "shareProcessNamespace"]
            .iter()
            .any(|key| !unset_or_false(&spec[*key]))
        || ["ephemeralContainers", "imagePullSecrets", "resourceClaims"]
            .iter()
            .any(|key| !empty_array(&spec[*key]))
        || ["sysctls", "supplementalGroups"]
            .iter()
            .any(|key| !empty_array(&security[*key]))
        || ["fsGroup", "seLinuxOptions", "windowsOptions"]
            .iter()
            .any(|key| !security[*key].is_null())
        || spec["automountServiceAccountToken"] != false
        || spec["enableServiceLinks"] != false
        || spec["schedulerName"] != "default-scheduler"
        || ["serviceAccountName", "serviceAccount"].iter().any(|key| {
            let account = &spec[*key];
            !account.is_null() && account != "" && account != "default"
        })
        || spec["restartPolicy"] != "Never"
        || spec["dnsPolicy"] != "None"
        || spec["dnsConfig"]["nameservers"] != json!(["127.0.0.1"])
        || security["seccompProfile"] != json!({"type":"RuntimeDefault"})
        || (!security["appArmorProfile"].is_null()
            && security["appArmorProfile"] != json!({"type":"RuntimeDefault"}))
    {
        return Err(Error::Forbidden);
    }

    let containers = array(&spec["containers"])?;
    let [main] = containers else {
        return Err(Error::Forbidden);
    };
    let [d, i, a] = *names;
    if mode(spec) == Mode::Preflight {
        if !empty_array(&spec["initContainers"]) {
            return Err(Error::Forbidden);
        }
        return check_container(
            main,
            userns,
            true,
            &[
                (d, Role::D.destination(), false),
                (i, Role::I.destination(), runtime == KATA_RUNTIME),
                (a, Role::A.destination(), false),
            ],
        );
    }
    let init = array(&spec["initContainers"])?;
    let [fetch, build] = init else {
        return Err(Error::Forbidden);
    };
    if fetch["name"] != "fetch" || build["name"] != "build" || main["name"] != "transfer" {
        return Err(Error::Forbidden);
    }
    check_container(
        fetch,
        userns,
        false,
        &[
            (i, Role::I.destination(), false),
            ("job", "/job", true),
            ("ticket", "/ticket", true),
        ],
    )?;
    check_container(
        build,
        userns,
        true,
        &[
            (d, Role::D.destination(), false),
            (i, Role::I.destination(), true),
            (a, Role::A.destination(), false),
        ],
    )?;
    check_container(
        main,
        userns,
        false,
        &[
            (a, Role::A.destination(), true),
            ("job", "/job", true),
            ("ticket", "/ticket", true),
        ],
    )
}

fn check_container(
    container: &Value,
    userns: bool,
    build: bool,
    mounts: &[(&str, &str, bool)],
) -> Result<(), Error> {
    let security = &container["securityContext"];
    let caps = &security["capabilities"];
    let apparmor = &security["appArmorProfile"];
    let proc_mount = &security["procMount"];
    if !pinned_image(&container["image"])
        || container["command"].as_array().is_none_or(Vec::is_empty)
        || !container["restartPolicy"].is_null()
        || !empty_array(&container["volumeDevices"])
        || !empty_array(&container["envFrom"])
        || (!container["env"].is_null()
            && array(&container["env"])?
                .iter()
                .any(|env| !env["valueFrom"].is_null()))
        || ["requests", "limits"].iter().any(|key| {
            container["resources"][*key]
                .as_object()
                .is_some_and(|resources| {
                    resources.keys().any(|kind| {
                        !matches!(kind.as_str(), "cpu" | "memory" | "ephemeral-storage")
                    })
                })
        })
        || security["allowPrivilegeEscalation"] != false
        || security["readOnlyRootFilesystem"] != true
        || !unset_or_false(&security["privileged"])
        || !security["seLinuxOptions"].is_null()
        || !security["windowsOptions"].is_null()
        || (!security["seccompProfile"].is_null()
            && security["seccompProfile"] != json!({"type":"RuntimeDefault"}))
        || caps["drop"] != json!(["ALL"])
        || if build {
            !caps["add"].is_null()
                && !array(&caps["add"])?.iter().all(|cap| {
                    cap.as_str()
                        .is_some_and(|cap| BUILD_CAPABILITIES.contains(&cap))
                })
        } else {
            !empty_array(&caps["add"])
        }
        || if userns && build {
            proc_mount != "Unmasked"
                || apparmor
                    != &json!({
                        "type":"Localhost", "localhostProfile":"obsr-pod-build"
                    })
        } else {
            (!proc_mount.is_null() && proc_mount != "Default")
                || (!apparmor.is_null() && apparmor != &json!({"type":"RuntimeDefault"}))
        }
    {
        return Err(Error::Forbidden);
    }
    let actual = array(&container["volumeMounts"])?;
    if actual.len() != mounts.len()
        || !mounts.iter().all(|(name, path, read_only)| {
            actual.iter().any(|mount| {
                let Some(fields) = mount.as_object() else {
                    return false;
                };
                fields
                    .keys()
                    .all(|key| matches!(key.as_str(), "name" | "mountPath" | "readOnly"))
                    && mount["name"] == *name
                    && mount["mountPath"] == *path
                    && if *read_only {
                        mount["readOnly"] == true
                    } else {
                        unset_or_false(&mount["readOnly"])
                    }
            })
        })
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn pinned_image(image: &Value) -> bool {
    let Some((name, digest)) = image
        .as_str()
        .and_then(|image| image.split_once("@sha256:"))
    else {
        return false;
    };
    !name.is_empty()
        && digest.len() == 64
        && digest
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn required_str(value: &Value) -> Result<&str, Error> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Error::Forbidden)
}

fn array(value: &Value) -> Result<&[Value], Error> {
    value.as_array().map(Vec::as_slice).ok_or(Error::Forbidden)
}

fn empty_array(value: &Value) -> bool {
    value.is_null() || value.as_array().is_some_and(Vec::is_empty)
}

fn empty_object(value: &Value) -> bool {
    value.is_null() || value.as_object().is_some_and(serde_json::Map::is_empty)
}

fn unset_or_false(value: &Value) -> bool {
    value.is_null() || value == false
}
