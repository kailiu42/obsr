//! Control-plane-only observations from an explicitly disposable Kind cluster.

use std::collections::BTreeSet;

use anyhow::{Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

use crate::{Lock, Runtime, uuid};

use super::lifecycle::{self, check_workload_ids, hex_id};

const WEBHOOK: &str = "native.scratch.obsr.build";
const FORBIDDEN: &str = "scratch workload is not authorized";
const EXPIRED: &str = "scratch reservation expired";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Mutation {
    WrongOwner,
    WrongJobUid,
    WrongNode,
    WrongRole,
    Expired,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    owner: String,
    job_uid: String,
    node: String,
    role: String,
    expired: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    uid: String,
    webhook: String,
    admitted: bool,
    code: u16,
    diagnostic: String,
    inputs: Inputs,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    mutation: Mutation,
    baseline: Review,
    rejected: Review,
}

impl Sample {
    fn check(&self) -> Result<()> {
        let Self {
            mutation,
            baseline,
            rejected,
        } = self;
        ensure!(
            baseline.webhook == WEBHOOK
                && rejected.webhook == WEBHOOK
                && baseline.admitted
                && baseline.code == 200
                && !baseline.inputs.expired
                && !rejected.admitted,
            "{mutation:?} needs an admitted live baseline and a denial by the native webhook"
        );
        let (code, diagnostic) = match mutation {
            Mutation::Expired => (410, EXPIRED),
            _ => (403, FORBIDDEN),
        };
        ensure!(
            rejected.code == code && rejected.diagnostic == diagnostic,
            "{mutation:?}: wrong native webhook denial code or diagnostic"
        );
        let a = &baseline.inputs;
        let b = &rejected.inputs;
        ensure!(
            !a.owner.is_empty()
                && !a.job_uid.is_empty()
                && !a.node.is_empty()
                && matches!(a.role.as_str(), "D" | "I" | "A")
                && (a.owner != b.owner) == (*mutation == Mutation::WrongOwner)
                && (a.job_uid != b.job_uid) == (*mutation == Mutation::WrongJobUid)
                && (a.node != b.node) == (*mutation == Mutation::WrongNode)
                && (a.role != b.role) == (*mutation == Mutation::WrongRole)
                && (a.expired != b.expired) == (*mutation == Mutation::Expired),
            "{mutation:?}: rejection did not isolate the intended changed input"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    pod_uid: String,
    job_uid: String,
    reservation: String,
    csi_reservation: String,
    csi_pod_uid: String,
    reserved_node_uid: String,
    bound_node_uid: String,
    bind_accepted: bool,
    csi_code: String,
    diagnostic: String,
    published_roles: u32,
    release_usable: bool,
    workload_starts: u32,
}

impl Binding {
    fn check(&self, lock: &Lock) -> Result<()> {
        check_workload_ids(&self.job_uid, &self.pod_uid)?;
        ensure!(
            self.bind_accepted
                && hex_id(&self.reservation)
                && self.csi_reservation == self.reservation
                && self.csi_pod_uid == self.pod_uid
                && self.reserved_node_uid == lock.node_uid
                && uuid(&self.bound_node_uid)
                && self.bound_node_uid != self.reserved_node_uid,
            "expected a live Pod bound to a different Node than its reservation"
        );
        ensure!(
            self.csi_code == "PermissionDenied"
                && self.diagnostic == "scratch volume binding not authorized"
                && self.published_roles == 0
                && !self.release_usable
                && self.workload_starts == 0,
            "wrong-node Pod was not refused by native publication or obtained a start"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    context: String,
    samples: Vec<Sample>,
    binding: Binding,
}

impl Admission {
    fn check(&self, lock: &Lock) -> Result<()> {
        check_context(&self.context)?;
        let mut mutations = BTreeSet::new();
        let mut reviews = BTreeSet::new();
        for sample in &self.samples {
            ensure!(
                mutations.insert(sample.mutation),
                "duplicate {:?}",
                sample.mutation
            );
            for review in [&sample.baseline, &sample.rejected] {
                ensure!(
                    uuid(&review.uid) && reviews.insert(&review.uid),
                    "missing or reused admission review UID"
                );
            }
            sample.check()?;
        }
        ensure!(mutations.len() == 5, "missing admission mutation sample");
        self.binding.check(lock)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Scenario {
    MissingEvidence,
    StaleEvidence,
    DuplicateRelease,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    status: u16,
    code: Option<String>,
}

impl Reply {
    fn conflict(&self) -> bool {
        self.status == 409 && self.code.as_deref() == Some("conflict")
    }

    fn accepted(&self) -> bool {
        self.status == 204 && self.code.is_none()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseRequest {
    reservation: String,
    job_uid: String,
    pod_uid: String,
    attempt_nonce: String,
    evidence_revision: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GateSample {
    scenario: Scenario,
    reservation: String,
    job_uid: String,
    pod_uid: String,
    attempt_nonce: String,
    requested_revision: String,
    current_revision: Option<String>,
    stale_revision: Option<String>,
    pending_before_release: bool,
    first_reply: Reply,
    replay_request: Option<ReleaseRequest>,
    replay_reply: Option<Reply>,
    consumed_before_replay: bool,
    gate_consumes: u32,
    workload_starts: u32,
}

impl GateSample {
    fn check(&self) -> Result<()> {
        check_workload_ids(&self.job_uid, &self.pod_uid)?;
        ensure!(
            hex_id(&self.reservation)
                && hex_id(&self.attempt_nonce)
                && hex_id(&self.requested_revision)
                && self.current_revision.as_deref().is_none_or(hex_id)
                && self.pending_before_release,
            "{:?}: invalid gate identities or workload already ran",
            self.scenario
        );
        let current = self.current_revision.as_deref();
        let request = Some(self.requested_revision.as_str());
        match self.scenario {
            Scenario::MissingEvidence => ensure!(
                current.is_none() && self.stale_revision.is_none(),
                "missing-evidence sample already had a revision or substituted stale evidence"
            ),
            Scenario::StaleEvidence => ensure!(
                current.is_some()
                    && current != request
                    && self.stale_revision.as_deref() == request,
                "stale-evidence sample requires a retired revision distinct from current"
            ),
            Scenario::DuplicateRelease => {
                ensure!(
                    current == request
                        && self.stale_revision.is_none()
                        && self.first_reply.accepted()
                        && self.consumed_before_replay
                        && self.replay_request.as_ref().is_some_and(|replay| {
                            replay.reservation == self.reservation
                                && replay.job_uid == self.job_uid
                                && replay.pod_uid == self.pod_uid
                                && replay.attempt_nonce == self.attempt_nonce
                                && replay.evidence_revision == self.requested_revision
                        })
                        && self
                            .replay_reply
                            .as_ref()
                            .is_some_and(|reply| reply.accepted() || reply.conflict())
                        && self.gate_consumes == 1
                        && self.workload_starts == 1,
                    "duplicate release must replay one consumed revision without a second permit or start"
                );
                return Ok(());
            }
        }
        ensure!(
            self.first_reply.conflict()
                && self.replay_request.is_none()
                && self.replay_reply.is_none()
                && !self.consumed_before_replay
                && self.gate_consumes == 0
                && self.workload_starts == 0,
            "{:?}: refused release produced a permit or a workload start",
            self.scenario
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Gate {
    context: String,
    samples: Vec<GateSample>,
}

impl Gate {
    fn check(&self) -> Result<()> {
        check_context(&self.context)?;
        let mut scenarios = BTreeSet::new();
        let mut identities = BTreeSet::new();
        for sample in &self.samples {
            ensure!(
                scenarios.insert(sample.scenario),
                "duplicate {:?}",
                sample.scenario
            );
            for id in [
                &sample.reservation,
                &sample.job_uid,
                &sample.pod_uid,
                &sample.attempt_nonce,
            ] {
                ensure!(identities.insert(id), "reused gate sample identity");
            }
            sample.check()?;
        }
        ensure!(scenarios.len() == 3, "missing startup gate scenario");
        Ok(())
    }
}

fn check_context(context: &str) -> Result<()> {
    ensure!(
        context
            .strip_prefix("kind-")
            .is_some_and(|name| !name.trim().is_empty()),
        "disposable Kind context required"
    );
    Ok(())
}

/// Check the Kind admission, startup gate and attempt settlement cases.
pub(super) fn check(case: &str, lock: &Lock, observation: Value) -> Result<()> {
    ensure!(
        lock.runtime == Runtime::Kind,
        "Kind control-plane evidence required"
    );
    match case {
        "admission" => serde_json::from_value::<Admission>(observation)?.check(lock),
        "start_gate" => serde_json::from_value::<Gate>(observation)?.check(),
        "cancel" | "evict" | "restart" | "commit" => lifecycle::check_kind(case, lock, observation),
        _ => bail!("unknown Kind control case {case}"),
    }
}

#[cfg(test)]
mod tests {
    use super::GateSample;
    use serde_json::json;

    #[test]
    fn rejected_stale_release_cannot_pass_after_a_workload_starts() -> anyhow::Result<()> {
        let mut sample: GateSample = serde_json::from_value(json!({
            "scenario": "stale_evidence",
            "reservation": "00000000000000000000000000000001",
            "job_uid": "11111111-1111-4111-8111-111111111111",
            "pod_uid": "22222222-2222-4222-8222-222222222222",
            "attempt_nonce": "00000000000000000000000000000004",
            "requested_revision": "00000000000000000000000000000002",
            "stale_revision": "00000000000000000000000000000002",
            "current_revision": "00000000000000000000000000000003",
            "pending_before_release": true,
            "first_reply": {"status": 409, "code": "conflict"},
            "consumed_before_replay": false,
            "gate_consumes": 0,
            "workload_starts": 0
        }))?;
        sample.check()?;
        sample.workload_starts = 1;
        assert!(
            sample.check().is_err(),
            "refusal with workload execution was accepted"
        );
        Ok(())
    }

    #[test]
    fn a_conflict_for_a_different_request_is_not_a_duplicate_release() -> anyhow::Result<()> {
        let mut sample: GateSample = serde_json::from_value(json!({
            "scenario": "duplicate_release",
            "reservation": "00000000000000000000000000000001",
            "job_uid": "11111111-1111-4111-8111-111111111111",
            "pod_uid": "22222222-2222-4222-8222-222222222222",
            "attempt_nonce": "00000000000000000000000000000004",
            "requested_revision": "00000000000000000000000000000003",
            "current_revision": "00000000000000000000000000000003",
            "pending_before_release": true,
            "first_reply": {"status": 204},
            "replay_request": {
                "reservation": "00000000000000000000000000000001",
                "job_uid": "11111111-1111-4111-8111-111111111111",
                "pod_uid": "22222222-2222-4222-8222-222222222222",
                "attempt_nonce": "00000000000000000000000000000004",
                "evidence_revision": "00000000000000000000000000000003"
            },
            "replay_reply": {"status": 204},
            "consumed_before_replay": true,
            "gate_consumes": 1,
            "workload_starts": 1
        }))?;
        sample.check()?;
        let replay = sample
            .replay_request
            .as_mut()
            .expect("fixture has a replay request");
        replay.attempt_nonce = "00000000000000000000000000000005".into();
        let reply = sample
            .replay_reply
            .as_mut()
            .expect("fixture has a replay response");
        reply.status = 409;
        reply.code = Some("conflict".into());
        assert!(
            sample.check().is_err(),
            "replaying a different nonce was accepted"
        );
        Ok(())
    }
}
