//! Classify Kubernetes observations without deriving job results from log text.

use serde_json::Value;

use crate::pod::PREFLIGHT_EXIT_CODE;

/// A controller observation. Transfer start must be retained across later snapshots.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PodState<'a> {
    pub node: Option<&'a str>,
    pub scheduled: bool,
    pub transfer_started: bool,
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
    PhaseFailed,
    DeadlineExceeded,
}

/// Report scheduling, the retry boundary, and the strongest available failure evidence.
pub(super) fn classify(pod: &Value) -> PodState<'_> {
    let node = pod["spec"]["nodeName"]
        .as_str()
        .filter(|name| !name.is_empty());
    let status = &pod["status"];
    let scheduled = node.is_some() || condition(status, "PodScheduled", "True").is_some();
    let transfer_started = container_statuses(status)
        .find(|container| container["name"] == "transfer")
        .is_some_and(container_started);
    PodState {
        node,
        scheduled,
        transfer_started,
        outcome: outcome(status, scheduled),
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

fn outcome(status: &Value, scheduled: bool) -> Outcome {
    let phase = status["phase"].as_str();
    if phase == Some("Succeeded") {
        return Outcome::Succeeded;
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

    if let Some(build) = container_statuses(status).find(|container| container["name"] == "build") {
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
    if phase == Some("Failed") {
        return Outcome::PhaseFailed;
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
        !matches!(
            termination["reason"].as_str(),
            Some("ContainerStatusUnknown" | "ContainerCannotRun" | "StartError")
        ) && termination["exitCode"].is_i64()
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
        assert_eq!(classify(&pod).outcome, Outcome::PhaseFailed);
        pod["status"]["initContainerStatuses"][1]["state"]["terminated"]["reason"] =
            json!("OOMKilled");
        assert_eq!(classify(&pod).outcome, Outcome::OomKilled);
        pod["status"]["initContainerStatuses"][1]["name"] = json!("fetch");
        assert_eq!(classify(&pod).outcome, Outcome::PhaseFailed);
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
