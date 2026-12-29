//! Reduce a continuous Pod watch to workload identities, limits, and native outcomes.

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};

use super::isolation;

#[derive(Debug, Clone, Copy)]
pub(super) enum Scenario {
    Oom,
    Disk,
    Restart,
    Cancel,
    Success(usize),
}

#[derive(Debug)]
pub(super) struct Evidence {
    namespace: String,
    owner: String,
    pods: Vec<Pod>,
    ordinal: usize,
    lost: bool,
    restart_started: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Attempt {
    job: u64,
    number: u32,
    round: u8,
}

impl Attempt {
    fn parse(job_name: &str) -> Option<Self> {
        let mut parts = job_name.strip_prefix("obsrb-")?.split('-');
        let job = u64::from_str_radix(parts.next()?, 16).ok()?;
        let number = u32::from_str_radix(parts.next()?, 16).ok()?;
        let round = parts.next()?.parse().ok()?;
        (parts.next().is_none() && job != 0 && number != 0).then_some(Self { job, number, round })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    memory: u64,
    ephemeral_storage: u64,
}

impl Limits {
    fn from_pod(pod: &Value) -> Result<Self> {
        let resources = &named(&pod["spec"]["initContainers"], "build")["resources"]["limits"];
        let memory = resources["memory"].as_str().and_then(quantity);
        let disk = resources["ephemeral-storage"].as_str().and_then(quantity);
        match (memory, disk) {
            (Some(memory), Some(ephemeral_storage)) => Ok(Self {
                memory,
                ephemeral_storage,
            }),
            _ => bail!("Pod build memory or ephemeral storage limit is missing"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Terminal {
    Succeeded,
    OtherSuccess,
    Oom,
    OtherFailure,
}

impl Terminal {
    fn refine(self, observed: Self) -> Result<Self> {
        match (self, observed) {
            (Self::OtherSuccess, Self::Succeeded) | (Self::OtherFailure, Self::Oom) => Ok(observed),
            (Self::Succeeded, Self::OtherSuccess) | (Self::Oom, Self::OtherFailure) => Ok(self),
            (first, next) if first == next => Ok(first),
            _ => bail!("Pod watch contains contradictory terminal outcomes"),
        }
    }
}

#[derive(Debug)]
struct Pod {
    uid: String,
    name: String,
    job_uid: String,
    job_name: String,
    reservation_id: String,
    disk: Option<u64>,
    exhausted: bool,
    reclaimed: bool,
    attempt: Attempt,
    limits: Limits,
    added_at: usize,
    terminal: Option<(Terminal, usize)>,
    running_build: bool,
    build_finished: bool,
    deleting: bool,
    deleted: bool,
}

impl Pod {
    fn has_running_build(&self) -> bool {
        self.running_build && !self.build_finished && !self.deleting && self.terminal.is_none()
    }

    fn handed_off(&self) -> bool {
        self.terminal
            .is_some_and(|(result, _)| result == Terminal::Succeeded)
    }
}

impl Evidence {
    pub(super) fn new(namespace: &str, owner: &str) -> Self {
        Self {
            namespace: namespace.into(),
            owner: owner.into(),
            pods: Vec::new(),
            ordinal: 0,
            lost: false,
            restart_started: false,
        }
    }

    /// Append a watch event in delivery order. Do not retry or relist after a watch error.
    pub(super) fn append(&mut self, event: &Value) -> Result<()> {
        let result = self.observe(event);
        self.lost |= result.is_err();
        result
    }

    fn observe(&mut self, event: &Value) -> Result<()> {
        let event_type = match event["type"].as_str() {
            Some("BOOKMARK") => return Ok(()),
            Some(event_type @ ("ADDED" | "MODIFIED" | "DELETED")) => event_type,
            _ => bail!("Pod watch lost continuity or delivered an invalid event"),
        };
        let object = &event["object"];
        ensure!(
            object["kind"] == "Pod",
            "Pod watch delivered an invalid object"
        );
        let meta = &object["metadata"];
        let namespace = required(&meta["namespace"])?;
        if namespace != self.namespace
            || meta["labels"]["app.kubernetes.io/name"] != "obsr-build"
            || meta["labels"]["obsr.build/owner"] != self.owner.as_str()
        {
            return Ok(());
        }

        let owner = job_owner(meta)?;
        let job_name = required(&owner["name"])?;
        if job_name == "obsrb-preflight" {
            return Ok(());
        }
        let attempt = Attempt::parse(job_name)
            .ok_or_else(|| anyhow::anyhow!("Pod watch delivered an invalid build Job name"))?;
        let uid = required(&meta["uid"])?;
        let name = required(&meta["name"])?;
        let job_uid = required(&owner["uid"])?;
        let reservation_id = isolation::reservation(object)?;
        let limits = Limits::from_pod(object)?;
        let deleted = event_type == "DELETED";
        let deleting = deleted || !meta["deletionTimestamp"].is_null();
        let status = &object["status"];
        let build = &named(&status["initContainerStatuses"], "build")["state"];
        let running_build = build["running"].is_object();
        let build_finished = build["terminated"].is_object();
        let terminal = classify(status, &build["terminated"]);
        self.ordinal += 1;
        if let Some(pod) = self.pods.iter_mut().find(|pod| pod.uid == uid) {
            ensure!(
                pod.job_uid == job_uid
                    && pod.job_name == job_name
                    && pod.name == name
                    && pod.limits == limits
                    && pod.reservation_id == reservation_id,
                "Pod watch changed the Job identity or resource limits of an observed Pod"
            );
            if !pod.deleted && event_type != "ADDED" {
                if let Some(observed) = terminal {
                    let previous = pod.terminal;
                    let terminal = match previous {
                        Some((first, _)) => first.refine(observed)?,
                        None => observed,
                    };
                    if previous.is_none_or(|(first, _)| first != terminal) {
                        pod.terminal = Some((terminal, self.ordinal));
                    }
                }
                pod.running_build = running_build;
                pod.build_finished |= build_finished;
                pod.deleting |= deleting;
                pod.deleted = deleted;
            }
            return Ok(());
        }
        ensure!(
            event_type == "ADDED",
            "Pod watch did not observe an original Pod add"
        );
        ensure!(
            self.pods
                .iter()
                .all(|pod| pod.reservation_id != reservation_id),
            "two Pods reference the same one-shot scratch reservation"
        );
        self.pods.push(Pod {
            uid: uid.into(),
            name: name.into(),
            job_uid: job_uid.into(),
            job_name: job_name.into(),
            reservation_id: reservation_id.into(),
            disk: None,
            exhausted: false,
            reclaimed: false,
            attempt,
            limits,
            added_at: self.ordinal,
            terminal: terminal.map(|result| (result, self.ordinal)),
            running_build,
            build_finished,
            deleting,
            deleted,
        });
        Ok(())
    }

    pub(super) fn pod_count(&self) -> usize {
        self.pods.len()
    }

    pub(super) fn has_running_build(&self) -> bool {
        self.pods.iter().any(Pod::has_running_build)
    }

    pub(super) fn only_job_name(&self) -> Option<&str> {
        match self.pods.as_slice() {
            [pod] => Some(&pod.job_name),
            _ => None,
        }
    }

    /// Numeric dispatcher identities for matching successful native evidence to OBS.
    pub(super) fn attempts(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.pods
            .iter()
            .map(|pod| (pod.attempt.job, pod.attempt.number))
    }

    pub(super) fn job_owners(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.pods
            .iter()
            .map(|pod| (pod.job_name.as_str(), pod.job_uid.as_str()))
    }

    pub(super) fn reservations(&self) -> impl Iterator<Item = Reservation<'_>> + '_ {
        self.pods
            .iter()
            .filter(|pod| !pod.reclaimed)
            .map(|pod| Reservation {
                name: &pod.name,
                pod_uid: &pod.uid,
                job_uid: &pod.job_uid,
                id: &pod.reservation_id,
                probe_seen: pod.exhausted,
            })
    }

    pub(super) fn released(&mut self, id: &str, disk: u64) -> Result<()> {
        let pod = self.by_reservation(id)?;
        ensure!(
            pod.disk.is_none_or(|prior| prior == disk),
            "scratch D grant changed"
        );
        pod.disk = Some(disk);
        Ok(())
    }

    pub(super) fn exhausted(&mut self, id: &str, disk: u64) -> Result<()> {
        let pod = self.by_reservation(id)?;
        ensure!(
            pod.disk == Some(disk),
            "D exhaustion probe disagrees with the mounted grant"
        );
        pod.exhausted = true;
        Ok(())
    }

    pub(super) fn reclaimed(&mut self, id: &str) -> Result<()> {
        let pod = self.by_reservation(id)?;
        ensure!(
            pod.disk.is_some(),
            "scratch was reclaimed before observing its released mounts"
        );
        pod.reclaimed = true;
        Ok(())
    }

    fn by_reservation(&mut self, id: &str) -> Result<&mut Pod> {
        self.pods
            .iter_mut()
            .find(|pod| pod.reservation_id == id)
            .ok_or_else(|| anyhow::anyhow!("unexpected scratch reservation"))
    }

    /// Admitted build memory and mounted D (not ephemeral storage), in attempt order.
    pub(super) fn attempt_limits(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.pods
            .iter()
            .filter_map(|pod| pod.disk.map(|disk| (pod.limits.memory, disk)))
    }

    pub(super) fn all_deleted(&self) -> bool {
        !self.pods.is_empty() && self.pods.iter().all(|pod| pod.deleted && pod.reclaimed)
    }

    pub(super) fn restart_boundary(&mut self) -> Result<()> {
        ensure!(
            !self.lost
                && !self.restart_started
                && matches!(self.pods.as_slice(), [pod] if pod.has_running_build()),
            "controller restart requires one original running build in the continuous Pod watch"
        );
        self.restart_started = true;
        Ok(())
    }

    /// Validate the completed scenario and return only aggregate, allowlisted evidence.
    pub(super) fn validate(&self, scenario: Scenario, ephemeral_bytes: u64) -> Result<Value> {
        ensure!(!self.lost, "Pod watch evidence was lost");
        ensure!(
            self.all_deleted()
                && self.pods.iter().all(|pod| {
                    pod.attempt.round == 0 && pod.limits.ephemeral_storage == ephemeral_bytes
                }),
            "expected original native Pods, exact ephemeral limits and reclaimed scratch"
        );
        let summary: Result<Value> = match scenario {
            Scenario::Oom => {
                ensure!(
                    matches!(self.pods.as_slice(), [pod] if matches!(pod.terminal, Some((Terminal::Oom, _)))),
                    "fixed memory profile requires a native OOM and no replacement build"
                );
                Ok(json!({"pod_count": 1, "native_failure": "OOMKilled", "retry_started": false}))
            }
            Scenario::Disk => self.validate_disk_retry(),
            Scenario::Restart => {
                ensure!(
                    self.restart_started
                        && matches!(self.pods.as_slice(), [pod] if pod.handed_off()),
                    "controller restart did not retain one original Job/Pod through native success"
                );
                Ok(json!({
                    "pod_count": self.pod_count(),
                    "original_pod_succeeded": true,
                }))
            }
            Scenario::Cancel => {
                ensure!(
                    matches!(self.pods.as_slice(), [pod] if pod.deleted
                        && !matches!(pod.terminal, Some((Terminal::Succeeded | Terminal::OtherSuccess, _)))),
                    "cancellation did not delete exactly the original Pod without success"
                );
                Ok(json!({
                    "pod_count": self.pod_count(),
                    "original_pod_deleted": true,
                }))
            }
            Scenario::Success(count) => {
                ensure!(
                    count > 0 && self.pods.len() == count && self.pods.iter().all(Pod::handed_off),
                    "Pod watch did not observe the expected successful builds and transfers"
                );
                for (index, pod) in self.pods.iter().enumerate() {
                    ensure!(
                        self.pods[..index].iter().all(|prior| {
                            prior.attempt.job != pod.attempt.job && prior.job_uid != pod.job_uid
                        }),
                        "successful workload repeated an OBS job or Kubernetes Job"
                    );
                }
                Ok(json!({
                    "pod_count": self.pod_count(),
                    "successful_transfers": count,
                }))
            }
        };
        let mut summary = summary?;
        summary["scratch_reclaimed"] = json!(true);
        summary["ephemeral_storage_limit_bytes"] = json!(ephemeral_bytes);
        summary["scratch_work_grants_bytes"] = json!(
            self.attempt_limits()
                .map(|(_, disk)| disk)
                .collect::<Vec<_>>()
        );
        Ok(summary)
    }

    fn validate_disk_retry(&self) -> Result<Value> {
        let [first, retry] = self.pods.as_slice() else {
            bail!("resource retry requires exactly two distinct Pods");
        };
        ensure!(
            first.exhausted
                && !retry.exhausted
                && first.terminal.is_some_and(
                    |(terminal, at)| terminal == Terminal::Succeeded && at < retry.added_at
                )
                && retry.handed_off(),
            "did not observe D exhaustion and delivery of its package failure before the retry"
        );
        ensure!(
            first.job_uid != retry.job_uid
                && first.attempt.job == retry.attempt.job
                && first.attempt.number.checked_add(1) == Some(retry.attempt.number),
            "resource retry must create a new Kubernetes Job for the next OBS attempt"
        );
        let first_disk = first
            .disk
            .ok_or_else(|| anyhow::anyhow!("first D grant is absent"))?;
        let retry_disk = retry
            .disk
            .ok_or_else(|| anyhow::anyhow!("retry D grant is absent"))?;
        ensure!(
            first_disk
                .checked_mul(2)
                .is_some_and(|floor| retry_disk >= floor),
            "retry native D grant did not reach the 2x floor"
        );
        Ok(json!({
            "pod_count": self.pod_count(),
            "native_failure": "WorkScratchEnospc",
            "retry_phase": "Succeeded",
            "first_memory_limit_bytes": first.limits.memory,
            "retry_memory_limit_bytes": retry.limits.memory,
            "first_disk_limit_bytes": first_disk,
            "retry_disk_limit_bytes": retry_disk,
        }))
    }
}

pub(super) struct Reservation<'a> {
    pub(super) name: &'a str,
    pub(super) pod_uid: &'a str,
    pub(super) job_uid: &'a str,
    pub(super) id: &'a str,
    pub(super) probe_seen: bool,
}

fn required(field: &Value) -> Result<&str> {
    field
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Pod watch is missing required identity metadata"))
}

fn job_owner(meta: &Value) -> Result<&Value> {
    let mut owners = meta["ownerReferences"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|owner| owner["controller"] == true);
    match (owners.next(), owners.next()) {
        (Some(owner), None) if owner["apiVersion"] == "batch/v1" && owner["kind"] == "Job" => {
            Ok(owner)
        }
        _ => bail!("Pod watch did not identify a single controlling Job"),
    }
}

fn named<'a>(group: &'a Value, name: &str) -> &'a Value {
    group
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry["name"] == name)
        .unwrap_or(&Value::Null)
}

fn quantity(raw: &str) -> Option<u64> {
    // The controller submits integer byte quantities; the API can canonicalize
    // these to an integral SI suffix.
    let end = raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len());
    let amount: u64 = raw[..end].parse().ok()?;
    let multiplier = match &raw[end..] {
        "" => 1,
        "k" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        "P" => 1_000_000_000_000_000,
        "E" => 1_000_000_000_000_000_000,
        "Ki" => 1 << 10,
        "Mi" => 1 << 20,
        "Gi" => 1 << 30,
        "Ti" => 1 << 40,
        "Pi" => 1 << 50,
        "Ei" => 1 << 60,
        _ => return None,
    };
    amount.checked_mul(multiplier).filter(|bytes| *bytes > 0)
}

fn classify(status: &Value, build: &Value) -> Option<Terminal> {
    match status["phase"].as_str()? {
        "Succeeded" => {
            let transfer = &named(&status["containerStatuses"], "transfer")["state"]["terminated"];
            if build["exitCode"] == 0 && transfer["exitCode"] == 0 {
                Some(Terminal::Succeeded)
            } else {
                Some(Terminal::OtherSuccess)
            }
        }
        "Failed"
            if matches!(status["reason"].as_str(), None | Some("" | "Error"))
                && build["reason"] == "OOMKilled" =>
        {
            Some(Terminal::Oom)
        }
        "Failed" => Some(Terminal::OtherFailure),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Evidence, Scenario};
    use serde_json::{Value, json};

    fn pod(uid: &str, job: &str, job_uid: &str, memory: &str, disk: &str) -> Value {
        let id = if uid == "pod-retry" { "2" } else { "1" }.repeat(32);
        let volumes: Vec<_> = [("work", "D"), ("input", "I"), ("output", "A")]
            .into_iter()
            .map(|(name, role)| {
                json!({
                    "name": name, "csi": {
                        "driver": "scratch.obsr.build", "fsType": "ext4", "readOnly": false,
                        "volumeAttributes": {"reservationID": id, "role": role}
                    }
                })
            })
            .collect();
        json!({
            "kind": "Pod",
            "metadata": {
                "uid": uid,
                "name": uid,
                "namespace": "qa-builds",
                "labels": {"app.kubernetes.io/name": "obsr-build", "obsr.build/owner": "qa-controller"},
                "ownerReferences": [
                    {"controller": true, "apiVersion": "batch/v1", "kind": "Job", "uid": job_uid, "name": job}
                ]
            },
            "spec": {
                "initContainers": [
                    {"name": "build", "resources": {"limits": {"memory": memory, "ephemeral-storage": disk}}}
                ],
                "volumes": volumes
            },
            "status": {
                "phase": "Pending",
                "initContainerStatuses": [{"name": "build", "state": {"running": {}}}]
            }
        })
    }

    fn success() -> Value {
        json!({
            "phase": "Succeeded",
            "initContainerStatuses": [{"name": "build", "state": {"terminated": {"exitCode": 0}}}],
            "containerStatuses": [{"name": "transfer", "state": {"terminated": {"exitCode": 0}}}]
        })
    }

    fn build_failure(reason: &str) -> Value {
        json!({
            "phase": "Failed",
            "initContainerStatuses": [
                {"name": "build", "state": {"terminated": {"reason": reason, "exitCode": 137}}}
            ]
        })
    }

    fn append(trace: &mut Evidence, kind: &str, pod: &Value) {
        trace
            .append(&json!({"type": kind, "object": pod}))
            .expect("valid Pod watch event");
    }

    fn finish(trace: &mut Evidence, pod: &Value, disk: u64, exhausted: bool) {
        append(trace, "MODIFIED", pod);
        append(trace, "DELETED", pod);
        let id = super::isolation::reservation(pod)
            .expect("reservation")
            .to_owned();
        trace.released(&id, disk).expect("mount release");
        if exhausted {
            trace.exhausted(&id, disk).expect("native D limit");
        }
        trace.reclaimed(&id).expect("scratch reclaim");
    }

    const EPHEMERAL: u64 = 1 << 30;

    #[test]
    fn exit_137_and_previous_state_do_not_substitute_for_native_build_oom() {
        let mut historical = build_failure("Error");
        historical["initContainerStatuses"][0]["lastState"]["terminated"]["reason"] =
            json!("OOMKilled");
        for (state, native) in [
            (build_failure("Error"), false),
            (historical, false),
            (build_failure("OOMKilled"), true),
        ] {
            let mut trace = Evidence::new("qa-builds", "qa-controller");
            let mut first = pod("pod-first", "obsrb-29-1-0", "job-first", "101", "1Gi");
            append(&mut trace, "ADDED", &first);
            first["status"] = state;
            finish(&mut trace, &first, EPHEMERAL, false);
            assert_eq!(trace.validate(Scenario::Oom, EPHEMERAL).is_ok(), native);
        }
    }

    #[test]
    fn disk_retry_requires_native_exhaustion_and_twice_the_measured_work_grant() {
        for (status, exhausted, retry_job, retry_disk, expected) in [
            (
                json!({"phase": "Failed", "reason": "Evicted"}),
                false,
                "obsrb-29-2-0",
                2 * EPHEMERAL,
                false,
            ),
            (success(), false, "obsrb-29-2-0", 2 * EPHEMERAL, false),
            (success(), true, "obsrb-29-2-0", 2 * EPHEMERAL - 4096, false),
            (success(), true, "obsrb-29-3-0", 2 * EPHEMERAL, false),
            (success(), true, "obsrb-29-2-0", 2 * EPHEMERAL, true),
        ] {
            let mut trace = Evidence::new("qa-builds", "qa-controller");
            let mut first = pod("pod-first", "obsrb-29-1-0", "job-first", "101", "1Gi");
            append(&mut trace, "ADDED", &first);
            first["status"] = status;
            finish(&mut trace, &first, EPHEMERAL, exhausted);
            let mut retry = pod("pod-retry", retry_job, "job-retry", "101", "1Gi");
            append(&mut trace, "ADDED", &retry);
            retry["status"] = success();
            finish(&mut trace, &retry, retry_disk, false);
            assert_eq!(trace.validate(Scenario::Disk, EPHEMERAL).is_ok(), expected);
        }
    }

    #[test]
    fn retry_before_native_failure_does_not_validate() {
        let mut trace = Evidence::new("qa-builds", "qa-controller");
        let mut first = pod("pod-first", "obsrb-29-1-0", "job-first", "101", "1Gi");
        let mut retry = pod("pod-retry", "obsrb-29-2-0", "job-retry", "101", "1Gi");
        append(&mut trace, "ADDED", &first);
        append(&mut trace, "ADDED", &retry);
        first["status"] = success();
        finish(&mut trace, &first, EPHEMERAL, true);
        retry["status"] = success();
        finish(&mut trace, &retry, 2 * EPHEMERAL, false);
        assert!(trace.validate(Scenario::Disk, EPHEMERAL).is_err());
    }

    #[test]
    fn restart_keeps_one_identity_despite_duplicates_but_not_replacement() {
        let mut trace = Evidence::new("qa-builds", "qa-controller");
        let mut original = pod("pod-original", "obsrb-29-1-0", "job-original", "1Gi", "1Gi");
        append(&mut trace, "ADDED", &original);
        append(&mut trace, "ADDED", &original);
        trace.restart_boundary().expect("original build is running");
        original["status"] = success();
        append(&mut trace, "MODIFIED", &original);
        append(&mut trace, "MODIFIED", &original);
        assert!(
            trace.validate(Scenario::Restart, EPHEMERAL).is_err(),
            "missing reclaim"
        );
        finish(&mut trace, &original, EPHEMERAL, false);
        assert_eq!(
            trace
                .validate(Scenario::Restart, EPHEMERAL)
                .expect("original success")["pod_count"],
            1
        );
        original["metadata"]["uid"] = json!("replacement");
        assert!(
            trace
                .append(&json!({"type":"ADDED", "object":original}))
                .is_err()
        );
        assert!(trace.validate(Scenario::Restart, EPHEMERAL).is_err());
    }

    #[test]
    fn cancel_requires_deletion_and_a_continuous_watch() {
        let mut trace = Evidence::new("qa-builds", "qa-controller");
        let mut original = pod(
            "pod-original",
            "obsrb-29-1-0",
            "job-original",
            "1Gi",
            "12Gi",
        );
        append(&mut trace, "ADDED", &original);
        original["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        append(&mut trace, "MODIFIED", &original);
        assert!(trace.validate(Scenario::Cancel, 0).is_err());
        assert!(
            trace
                .append(&json!({
                    "type": "ERROR",
                    "object": {"reason": "Expired", "message": "private"},
                }))
                .is_err()
        );
        append(&mut trace, "DELETED", &original);
        assert!(
            trace.validate(Scenario::Cancel, 0).is_err(),
            "later deletion cannot repair watch loss"
        );
    }

    #[test]
    fn a_missing_pod_add_cannot_be_repaired_by_relisting() {
        let mut trace = Evidence::new("qa-builds", "qa-controller");
        let mut original = pod(
            "pod-original",
            "obsrb-29-1-0",
            "job-original",
            "1Gi",
            "12Gi",
        );
        original["status"] = success();
        assert!(
            trace
                .append(&json!({"type": "MODIFIED", "object": &original}))
                .is_err()
        );
        append(&mut trace, "ADDED", &original);
        assert!(trace.validate(Scenario::Success(1), 0).is_err());
    }
}
