//! Classify Kubernetes observations without deriving job results from log text.

use serde_json::Value;

use crate::pod::{
    NATIVE_PREFLIGHT_EXIT_CODE, PHASE_FAILED_EXIT_CODE, PHASE_FENCED_EXIT_CODE, PREFLIGHT_EXIT_CODE,
};

/// A controller observation. Transfer start must be retained across later snapshots.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PodState<'a> {
    pub node: Option<&'a str>,
    pub scheduled: bool,
    pub transfer_started: bool,
    pub build_terminated: bool,
    pub outcome: Outcome,
}

/// What Kubernetes knows about the Pod, independent of controller grace periods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Running,
    Succeeded,
    Unschedulable,
    ImagePull,
    OomKilled,
    DiskLimit,
    NodeFailure,
    NativePreflightFailed,
    PhaseFailed,
    Badhost,
    Fenced,
    DeadlineExceeded,
}

/// Report scheduling, the retry boundary, and the strongest available failure evidence.
pub(super) fn classify(pod: &Value) -> PodState<'_> {
    let node = pod["spec"]["nodeName"]
        .as_str()
        .filter(|name| !name.is_empty());
    let status = &pod["status"];
    let scheduled = node.is_some() || condition(status, "PodScheduled", "True").is_some();
    let transfer = container_status(status, "containerStatuses", "transfer");
    let transfer_started = transfer.is_some_and(container_started);
    let build = container_statuses(status).find(|container| container["name"] == "build");
    PodState {
        node,
        scheduled,
        transfer_started,
        build_terminated: transfer_started || build.and_then(current_termination).is_some(),
        outcome: outcome(status, scheduled, build, transfer),
    }
}

/// The Job controller can exceed its deadline before the Pod becomes terminal.
pub(super) fn deadline_exceeded(job: &Value) -> bool {
    let status = &job["status"];
    ["Failed", "FailureTarget"].into_iter().any(|kind| {
        condition(status, kind, "True")
            .is_some_and(|condition| condition["reason"] == "DeadlineExceeded")
    })
}

fn outcome(
    status: &Value,
    scheduled: bool,
    build: Option<&Value>,
    transfer: Option<&Value>,
) -> Outcome {
    let phase = status["phase"].as_str();
    if phase == Some("Succeeded") {
        return Outcome::Succeeded;
    }
    let fetch = container_status(status, "initContainerStatuses", "fetch");
    let fetch_outcome = fetch.and_then(storage_outcome);
    let transfer_outcome = transfer.and_then(storage_outcome);
    // A storage fence must not become a node retry even when the Pod is also
    // being terminated by Kubernetes.
    if fetch_outcome == Some(Outcome::Fenced) || transfer_outcome == Some(Outcome::Fenced) {
        return Outcome::Fenced;
    }
    if fetch_outcome == Some(Outcome::NativePreflightFailed)
        || transfer_outcome == Some(Outcome::NativePreflightFailed)
        || build
            .and_then(current_termination)
            .is_some_and(|termination| {
                !synthetic_termination(termination)
                    && termination["reason"] != "OOMKilled"
                    && termination["signal"].as_i64().unwrap_or(0) == 0
                    && exit_code(termination) == Some(NATIVE_PREFLIGHT_EXIT_CODE)
            })
    {
        return Outcome::NativePreflightFailed;
    }
    match status["reason"].as_str() {
        Some("DeadlineExceeded") => return Outcome::DeadlineExceeded,
        Some("Evicted") => {
            return if disk_limit_message(status["message"].as_str().unwrap_or_default()) {
                Outcome::DiskLimit
            } else {
                Outcome::NodeFailure
            };
        }
        Some("NodeLost" | "Shutdown" | "Preempted" | "TerminationByKubelet") => {
            return Outcome::NodeFailure;
        }
        _ => {}
    }

    if let Some(build) = build {
        for termination in terminations(build) {
            if termination["reason"] == "OOMKilled" {
                return Outcome::OomKilled;
            }
            if termination["exitCode"]
                .as_i64()
                .is_some_and(|code| code == 1 || code == i64::from(PREFLIGHT_EXIT_CODE))
            {
                return Outcome::NodeFailure;
            }
        }
    }

    // Eviction, taint, and preemption can interrupt a Pod without any process
    // exit to inspect. A nonterminal DisruptionTarget can still be withdrawn.
    if phase == Some("Unknown")
        || (phase == Some("Failed")
            && (condition(status, "DisruptionTarget", "True").is_some()
                || container_statuses(status).any(|container| {
                    terminations(container).any(|state| state["reason"] == "ContainerStatusUnknown")
                })))
    {
        return Outcome::NodeFailure;
    }
    if let Some(outcome) = fetch_outcome.or(transfer_outcome) {
        return outcome;
    }
    if phase == Some("Failed")
        || build
            .and_then(current_termination)
            .and_then(exit_code)
            .is_some_and(|code| code != 0)
    {
        // Package outcomes travel through the handoff; an unexplained Pod or
        // build process failure has no valid package result.
        return Outcome::Badhost;
    }

    if !scheduled
        && condition(status, "PodScheduled", "False")
            .is_some_and(|condition| condition["reason"] == "Unschedulable")
    {
        return Outcome::Unschedulable;
    }

    if container_statuses(status).any(|container| {
        matches!(
            container["state"]["waiting"]["reason"].as_str(),
            Some(
                "ErrImagePull"
                    | "ImagePullBackOff"
                    | "ErrImageNeverPull"
                    | "InvalidImageName"
                    | "ImageInspectError"
                    | "RegistryUnavailable"
            )
        )
    }) {
        return Outcome::ImagePull;
    }
    Outcome::Running
}

fn disk_limit_message(message: &str) -> bool {
    // Match kubelet's own per-workload limit messages, not generic
    // mentions of ephemeral-storage in a node-pressure eviction.
    message.starts_with("Pod ephemeral local storage usage exceeds the total limit of containers ")
        || message
            .strip_prefix("Container ")
            .is_some_and(|message| message.contains(" exceeded its local ephemeral storage limit "))
        || message
            .strip_prefix("Usage of EmptyDir volume ")
            .is_some_and(|message| message.contains(" exceeds the limit "))
}

fn condition<'a>(status: &'a Value, kind: &str, state: &str) -> Option<&'a Value> {
    status["conditions"]
        .as_array()?
        .iter()
        .find(|condition| condition["type"] == kind && condition["status"] == state)
}

fn container_statuses(status: &Value) -> impl Iterator<Item = &Value> {
    ["initContainerStatuses", "containerStatuses"]
        .into_iter()
        .flat_map(move |key| status[key].as_array().into_iter().flatten())
}

fn container_status<'a>(status: &'a Value, group: &str, name: &str) -> Option<&'a Value> {
    status[group]
        .as_array()?
        .iter()
        .find(|container| container["name"] == name)
}

fn current_termination(container: &Value) -> Option<&Value> {
    container["state"]
        .get("terminated")
        .filter(|termination| termination.is_object())
}

fn exit_code(termination: &Value) -> Option<i32> {
    i32::try_from(termination["exitCode"].as_i64()?).ok()
}

fn storage_outcome(container: &Value) -> Option<Outcome> {
    let termination = current_termination(container)?;
    if synthetic_termination(termination) {
        return None;
    }
    let code = exit_code(termination)?;
    if termination["reason"] == "OOMKilled"
        || termination["signal"]
            .as_i64()
            .is_some_and(|signal| signal != 0)
    {
        return Some(Outcome::Badhost);
    }
    match code {
        0 => None,
        PHASE_FAILED_EXIT_CODE => Some(Outcome::PhaseFailed),
        PHASE_FENCED_EXIT_CODE => Some(Outcome::Fenced),
        NATIVE_PREFLIGHT_EXIT_CODE => Some(Outcome::NativePreflightFailed),
        // The explicit infrastructure exit and unexplained exits are both BADHOST.
        _ => Some(Outcome::Badhost),
    }
}

fn synthetic_termination(termination: &Value) -> bool {
    matches!(
        termination["reason"].as_str(),
        Some("ContainerStatusUnknown" | "ContainerCannotRun" | "StartError")
    )
}

fn terminations(container: &Value) -> impl Iterator<Item = &Value> {
    ["state", "lastState"]
        .into_iter()
        .filter_map(move |key| container[key].get("terminated"))
        .filter(|termination| termination.is_object())
}

fn container_started(container: &Value) -> bool {
    if container["started"] == true || container["state"]["running"].is_object() {
        return true;
    }
    terminations(container).any(|termination| {
        if let Some(started) = termination["startedAt"].as_str()
            && !started.is_empty()
            && started != "0001-01-01T00:00:00Z"
        {
            return true;
        }
        // A very short transfer can finish before the first poll. Kubelet
        // may also synthesize a termination for a container that never ran.
        !synthetic_termination(termination) && termination["exitCode"].is_i64()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn marks_unschedulable_only_until_the_scheduler_binds_the_pod() {
        let mut pod = json!({
            "status": {
                "phase": "Pending",
                "conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]
            }
        });
        assert_eq!(classify(&pod).outcome, Outcome::Unschedulable);
        pod["spec"] = json!({"nodeName": "node-1"});
        let bound = classify(&pod);
        assert_eq!(bound.node, Some("node-1"));
        assert!(bound.scheduled);
        assert_eq!(bound.outcome, Outcome::Running);
    }

    #[test]
    fn distinguishes_pod_disk_limits_from_node_disk_pressure() {
        for message in [
            "Container build exceeded its local ephemeral storage limit \"16Mi\". ",
            "Pod ephemeral local storage usage exceeds the total limit of containers 16Mi. ",
            "Usage of EmptyDir volume \"work\" exceeds the limit \"16Mi\". ",
        ] {
            let pod =
                json!({"status": {"phase": "Failed", "reason": "Evicted", "message": message}});
            assert_eq!(classify(&pod).outcome, Outcome::DiskLimit, "{message}");
        }
        for message in [
            "The node was low on resource: ephemeral-storage. Container build was using 4Gi, request is 2Gi, has larger consumption of ephemeral-storage. ",
            "The node had condition: [DiskPressure]. ",
            "Evicted by cluster maintenance",
        ] {
            let pod =
                json!({"status": {"phase": "Failed", "reason": "Evicted", "message": message}});
            assert_eq!(classify(&pod).outcome, Outcome::NodeFailure, "{message}");
        }
    }

    #[test]
    fn build_oom_requires_runtime_evidence_not_exit_137() {
        let mut pod = json!({
            "status": {
                "phase": "Failed",
                "initContainerStatuses": [
                    {"name": "fetch", "state": {"terminated": {"reason": "Completed", "exitCode": 0}}},
                    {"name": "build", "state": {"terminated": {"reason": "Error", "exitCode": 137}}}
                ]
            }
        });
        assert_eq!(classify(&pod).outcome, Outcome::Badhost);
        pod["status"]["initContainerStatuses"][1]["state"]["terminated"]["reason"] =
            json!("OOMKilled");
        assert_eq!(classify(&pod).outcome, Outcome::OomKilled);
        pod["status"]["initContainerStatuses"][1]["name"] = json!("fetch");
        assert_eq!(classify(&pod).outcome, Outcome::Badhost);
    }

    #[test]
    fn uses_reserved_exits_only_for_current_fetch_and_transfer_processes() {
        let init = "initContainerStatuses";
        let app = "containerStatuses";
        for (group, name, reason, state, code, expected) in [
            (init, "fetch", "Error", "state", 71, Outcome::PhaseFailed),
            (init, "fetch", "Error", "state", 72, Outcome::Badhost),
            (app, "transfer", "Error", "state", 73, Outcome::Fenced),
            (app, "transfer", "Error", "state", 1, Outcome::Badhost),
            (init, "build", "Error", "state", 73, Outcome::Badhost),
            (app, "fetch", "Error", "state", 73, Outcome::Badhost),
            (init, "transfer", "Error", "state", 73, Outcome::Badhost),
            (app, "transfer", "Error", "lastState", 73, Outcome::Badhost),
            (app, "transfer", "StartError", "state", 73, Outcome::Badhost),
            (app, "transfer", "OOMKilled", "state", 73, Outcome::Badhost),
        ] {
            let mut pod = json!({"status": {"phase": "Failed"}});
            let mut container = json!({"name": name});
            container[state] = json!({"terminated": {"reason": reason, "exitCode": code}});
            pod["status"][group] = json!([container]);
            assert_eq!(classify(&pod).outcome, expected, "{pod}");
        }
    }

    #[test]
    fn a_confirmed_storage_fence_prevents_node_replacement() {
        let pod = json!({"status": {
            "phase": "Failed",
            "reason": "NodeLost",
            "initContainerStatuses": [
                {"name": "fetch", "state": {"terminated": {"reason": "Error", "exitCode": 73}}}
            ],
        }});
        assert_eq!(classify(&pod).outcome, Outcome::Fenced);
    }

    #[test]
    fn build_termination_requires_current_status_or_transfer_start() {
        let mut pod = json!({"status": {
            "initContainerStatuses": [{
                "name": "build",
                "state": {"running": {}},
                "lastState": {"terminated": {"exitCode": 0}},
            }],
        }});
        assert!(!classify(&pod).build_terminated);
        pod["status"]["initContainerStatuses"][0]["state"] = json!({"terminated": {"exitCode": 0}});
        let built = classify(&pod);
        assert!(built.build_terminated);
        assert!(!built.transfer_started);
        pod["status"]["initContainerStatuses"] = json!([]);
        pod["status"]["containerStatuses"] =
            json!([{"name": "transfer", "state": {"running": {}}}]);
        let transferring = classify(&pod);
        assert!(transferring.build_terminated);
        assert!(transferring.transfer_started);
    }

    #[test]
    fn classifies_image_pull_while_pending_but_not_after_terminal_failure() {
        let mut pod = json!({
            "spec": {"nodeName": "node-1"},
            "status": {
                "phase": "Pending",
                "initContainerStatuses": [
                    {"name": "fetch", "state": {"waiting": {"reason": "ImagePullBackOff"}}}
                ]
            }
        });
        assert_eq!(classify(&pod).outcome, Outcome::ImagePull);
        pod["status"]["phase"] = json!("Failed");
        pod["status"]["reason"] = json!("NodeLost");
        assert_eq!(classify(&pod).outcome, Outcome::NodeFailure);
    }

    #[test]
    fn disruption_and_build_preflight_failure_are_node_failures() {
        let mut pod = json!({
            "status": {
                "phase": "Running",
                "conditions": [{"type": "DisruptionTarget", "status": "True", "reason": "PreemptionByScheduler"}]
            }
        });
        assert_eq!(classify(&pod).outcome, Outcome::Running);
        pod["status"]["phase"] = json!("Failed");
        assert_eq!(classify(&pod).outcome, Outcome::NodeFailure);
        pod["status"]["conditions"] = json!([]);
        pod["status"]["initContainerStatuses"] = json!([
            {"name": "build", "state": {"terminated": {"reason": "Error", "exitCode": PREFLIGHT_EXIT_CODE}}}
        ]);
        assert_eq!(classify(&pod).outcome, Outcome::NodeFailure);
    }

    #[test]
    fn only_current_native_preflight_process_exits_can_quarantine_execution() {
        for (group, name) in [
            ("initContainerStatuses", "fetch"),
            ("initContainerStatuses", "build"),
            ("containerStatuses", "transfer"),
        ] {
            let oom = if name == "build" {
                Outcome::OomKilled
            } else {
                Outcome::Badhost
            };
            for (state, reason, signal, expected) in [
                ("state", "Error", 0, Outcome::NativePreflightFailed),
                ("state", "StartError", 0, Outcome::Badhost),
                ("state", "Error", 9, Outcome::Badhost),
                ("lastState", "Error", 0, Outcome::Badhost),
                ("state", "OOMKilled", 0, oom),
            ] {
                let mut container = json!({"name": name});
                container[state] = json!({
                    "terminated": {
                        "reason": reason,
                        "exitCode": NATIVE_PREFLIGHT_EXIT_CODE,
                        "signal": signal,
                    }
                });
                let mut pod = json!({"status": {"phase": "Failed"}});
                pod["status"][group] = json!([container]);
                assert_eq!(classify(&pod).outcome, expected, "{pod}");
                if expected == Outcome::NativePreflightFailed {
                    pod["status"]["reason"] = json!("NodeLost");
                    assert_eq!(classify(&pod).outcome, expected, "{pod}");
                }
            }
        }
    }

    #[test]
    fn transfer_retry_boundary_uses_evidence_the_container_ran() {
        for (state, started) in [
            (json!({"waiting": {"reason": "PodInitializing"}}), false),
            (json!({"running": {}}), true),
            (
                json!({"terminated": {"reason": "Completed", "exitCode": 0}}),
                true,
            ),
            (
                json!({"terminated": {"reason": "ContainerStatusUnknown", "exitCode": 137}}),
                false,
            ),
        ] {
            let pod = json!({
                "status": {"containerStatuses": [{"name": "transfer", "state": state}]}
            });
            assert_eq!(classify(&pod).transfer_started, started, "{state}");
        }
    }

    #[test]
    fn job_failure_target_reports_deadline_before_pod_shutdown_finishes() {
        let mut job = json!({
            "status": {
                "conditions": [{"type": "FailureTarget", "status": "True", "reason": "DeadlineExceeded"}]
            }
        });
        assert!(deadline_exceeded(&job));
        job["status"]["conditions"][0]["reason"] = json!("BackoffLimitExceeded");
        assert!(!deadline_exceeded(&job));
    }
}
