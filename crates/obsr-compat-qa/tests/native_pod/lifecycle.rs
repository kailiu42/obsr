//! Attempt-scoped control-plane and real-node lifecycle observations.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

use crate::{Lock, Runtime, uuid};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    node_uid: String,
    boot_id: String,
    profile: String,
    image: String,
}

impl Identity {
    fn check(&self, lock: &Lock) -> Result<()> {
        let (profile, image) = match lock.runtime {
            Runtime::Kind => (lock.profile.as_str(), lock.image.as_str()),
            Runtime::Userns | Runtime::Kata => (
                lock.worker_profile
                    .as_deref()
                    .context("real lifecycle needs a locked worker profile")?,
                lock.worker_image
                    .as_deref()
                    .context("real lifecycle needs a locked worker image")?,
            ),
        };
        ensure!(
            self.node_uid == lock.node_uid
                && self.boot_id == lock.boot_id
                && self.profile == profile
                && self.image == image,
            "attempt identity differs from the locked node, boot, profile or image"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
enum Role {
    D,
    I,
    A,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Volume {
    lv_uuid: String,
    fs_uuid: String,
    grant: u64,
    length: u64,
    free_blocks: u64,
    inodes: u64,
    journal_blocks: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scratch {
    reservation: String,
    nonce: String,
    charged_bytes: u64,
    volumes: BTreeMap<Role, Volume>,
}

impl Scratch {
    fn check(&self, lock: &Lock) -> Result<()> {
        ensure!(
            hex_id(&self.reservation) && hex_id(&self.nonce),
            "invalid reservation or attempt nonce"
        );
        ensure!(self.volumes.len() == 3, "expected distinct D/I/A volumes");
        let mut length = 0_u64;
        for (role, volume) in &self.volumes {
            let geometry = lock.geometry.get(&volume.grant).with_context(|| {
                format!(
                    "{role:?} grant {} is not in the locked geometry",
                    volume.grant
                )
            })?;
            ensure!(
                !volume.lv_uuid.is_empty()
                    && !volume.fs_uuid.is_empty()
                    && volume.length == geometry.length
                    && volume.free_blocks == geometry.free_blocks
                    && volume.inodes == geometry.inodes
                    && volume.journal_blocks == geometry.journal_blocks,
                "{role:?} volume identity or geometry differs from the lock"
            );
            length = length
                .checked_add(volume.length)
                .context("volume length overflow")?;
        }
        ensure!(
            distinct(self.volumes.values().map(|v| v.lv_uuid.as_str()), 3)
                && distinct(self.volumes.values().map(|v| v.fs_uuid.as_str()), 3)
                && self.charged_bytes >= length,
            "D/I/A reuse device identities or lack a full extent charge"
        );
        Ok(())
    }

    fn check_renewed(&self, old: &Self) -> Result<()> {
        ensure!(
            self.reservation != old.reservation
                && self.nonce != old.nonce
                && self.volumes.values().all(|new| old
                    .volumes
                    .values()
                    .all(|old| { new.lv_uuid != old.lv_uuid && new.fs_uuid != old.fs_uuid })),
            "retry reused a reservation, nonce, LV or filesystem identity"
        );
        Ok(())
    }
}

/// Validate a redacted broker identity encoded as 32 lower-hex digits.
pub(super) fn hex_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(crate::lower_hex)
}

fn distinct<'a>(values: impl Iterator<Item = &'a str>, count: usize) -> bool {
    values.collect::<BTreeSet<_>>().len() == count
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum MountMode {
    UsernsIdmapped,
    KataVirtioBlk,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ContainerKind {
    Init,
    Regular,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Access {
    Ro,
    Rw,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
enum MountSource {
    D,
    I,
    A,
    #[serde(rename = "job_input")]
    JobInput,
    #[serde(rename = "ticket")]
    Ticket,
}

impl MountSource {
    fn role(self) -> Option<Role> {
        match self {
            Self::D => Some(Role::D),
            Self::I => Some(Role::I),
            Self::A => Some(Role::A),
            Self::JobInput | Self::Ticket => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mount {
    source: MountSource,
    access: Access,
    lv_uuid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase {
    kind: ContainerKind,
    mounts: BTreeMap<String, Mount>,
}

impl Phase {
    fn check(
        &self,
        name: &str,
        kind: ContainerKind,
        expected: &[(&str, MountSource, Access)],
        scratch: &Scratch,
    ) -> Result<()> {
        ensure!(
            self.kind == kind
                && self.mounts.len() == expected.len()
                && expected.iter().all(|(path, source, access)| {
                    self.mounts.get(*path).is_some_and(|mount| {
                        mount.source == *source
                            && mount.access == *access
                            && mount.lv_uuid.as_deref()
                                == source
                                    .role()
                                    .map(|role| scratch.volumes[&role].lv_uuid.as_str())
                    })
                }),
            "{name} container kind or effective mounts differ from the native role layout"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Roles {
    identity: Identity,
    job_uid: String,
    pod_uid: String,
    scratch: Scratch,
    mount_mode: MountMode,
    fetch: Phase,
    build: Phase,
    transfer: Phase,
    extra_containers: Vec<String>,
    build_credential_paths_absent: bool,
}

impl Roles {
    fn check(&self, lock: &Lock) -> Result<()> {
        self.identity.check(lock)?;
        self.scratch.check(lock)?;
        check_workload_ids(&self.job_uid, &self.pod_uid)?;
        ensure!(
            matches!(
                (lock.runtime, &self.mount_mode),
                (Runtime::Userns, MountMode::UsernsIdmapped)
                    | (Runtime::Kata, MountMode::KataVirtioBlk)
            ) && self.extra_containers.is_empty()
                && self.build_credential_paths_absent,
            "native roles require the locked runtime's effective mounts and no extra containers or build credentials"
        );
        self.fetch.check(
            "fetch",
            ContainerKind::Init,
            &[
                ("/input", MountSource::I, Access::Rw),
                ("/job", MountSource::JobInput, Access::Ro),
                ("/ticket", MountSource::Ticket, Access::Ro),
            ],
            &self.scratch,
        )?;
        self.build.check(
            "build",
            ContainerKind::Init,
            &[
                ("/work", MountSource::D, Access::Rw),
                ("/input", MountSource::I, Access::Ro),
                ("/output", MountSource::A, Access::Rw),
            ],
            &self.scratch,
        )?;
        self.transfer.check(
            "transfer",
            ContainerKind::Regular,
            &[
                ("/output", MountSource::A, Access::Ro),
                ("/job", MountSource::JobInput, Access::Ro),
                ("/ticket", MountSource::Ticket, Access::Ro),
            ],
            &self.scratch,
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    incoming_writes: u64,
    other_writes: u64,
    commit_requests: u64,
}

impl Transfer {
    fn check(&self) -> Result<()> {
        ensure!(
            self.incoming_writes > 0 && self.other_writes == 0 && self.commit_requests == 0,
            "Pod transfer is not incoming-only or attempted a commit"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Succeeded,
    Failed,
    Discarded,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    number: u32,
    job_uid: String,
    pod_uid: String,
    outcome: Outcome,
    scratch: Option<Scratch>,
    transfer: Option<Transfer>,
}

impl Attempt {
    fn check(&self, lock: &Lock) -> Result<()> {
        check_workload_ids(&self.job_uid, &self.pod_uid)?;
        match (lock.runtime, &self.scratch) {
            (Runtime::Kind, None) => {}
            (Runtime::Userns | Runtime::Kata, Some(scratch)) => scratch.check(lock)?,
            _ => bail!("attempt scratch evidence does not match the runtime"),
        }
        if let Some(transfer) = &self.transfer {
            transfer.check()?;
        }
        Ok(())
    }
}

/// Require distinct, API-issued Job and Pod identity shapes.
pub(super) fn check_workload_ids(job_uid: &str, pod_uid: &str) -> Result<()> {
    ensure!(
        uuid(job_uid) && uuid(pod_uid) && job_uid != pod_uid,
        "attempt needs distinct live Job and Pod UIDs"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Step {
    Assigned,
    Started,
    Cancelled,
    Evicted,
    Restarted,
    Disconnected,
    Frozen,
    Reconnected,
    CapabilityWithdrawn,
    QualificationRevoked,
    TicketRevoked,
    ReleaseRevoked,
    JobDeleted,
    Stopped,
    Fenced,
    Detached,
    Erased,
    Refunded,
    IncomingStaged,
    PodSucceeded,
    WorkerCommitted,
    Settled,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    attempt: u32,
    step: Step,
}

struct Timeline(BTreeMap<(u32, Step), usize>);

impl Timeline {
    fn new(events: &[Event]) -> Result<Self> {
        let mut positions = BTreeMap::new();
        for (index, event) in events.iter().enumerate() {
            ensure!(
                positions
                    .insert((event.attempt, event.step), index)
                    .is_none(),
                "attempt {} has duplicate {:?}",
                event.attempt,
                event.step
            );
        }
        Ok(Self(positions))
    }

    fn take(&mut self, attempt: u32, step: Step) -> Result<usize> {
        self.0
            .remove(&(attempt, step))
            .with_context(|| format!("attempt {attempt} is missing {step:?}"))
    }

    fn take_optional(&mut self, attempt: u32, step: Step) -> Option<usize> {
        self.0.remove(&(attempt, step))
    }

    fn finish(self) -> Result<()> {
        ensure!(self.0.is_empty(), "unexpected events {:?}", self.0.keys());
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Freeze {
    charged_bytes: u64,
    refunded_bytes: u64,
    new_reservations: u64,
    new_assignments: u64,
    ticket_renewals: u64,
    usable_release: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Withdrawal {
    capability_advertised_before: bool,
    capability_advertised_after: bool,
    failure_diagnostic: String,
    queued_job_id: u64,
    pending_at_end: bool,
    new_assignments: u64,
    new_reservations: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settlement {
    job_id: u64,
    identity: Identity,
    old: Attempt,
    retry: Option<Attempt>,
    events: Vec<Event>,
    freeze: Option<Freeze>,
    withdrawal: Option<Withdrawal>,
    // Net positive capacity credit by dispatcher attempt, in extent-rounded bytes.
    refunds: BTreeMap<u32, u64>,
}

#[derive(Debug)]
struct Cleanup {
    erased: usize,
    refunded: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    Cancel,
    Evict,
    Restart,
    Disconnect,
    Withdraw,
}

impl Fault {
    fn step(self) -> Step {
        match self {
            Self::Cancel => Step::Cancelled,
            Self::Evict => Step::Evicted,
            Self::Restart => Step::Restarted,
            Self::Disconnect => Step::Disconnected,
            Self::Withdraw => Step::CapabilityWithdrawn,
        }
    }
}

impl Settlement {
    fn check(&self, lock: &Lock, fault: Option<Fault>) -> Result<()> {
        ensure!(self.job_id > 0, "missing dispatcher job ID");
        self.identity.check(lock)?;
        self.old.check(lock)?;
        let mut trace = Timeline::new(&self.events)?;
        let old = &self.old;
        let assigned = trace.take(old.number, Step::Assigned)?;
        let started = trace.take(old.number, Step::Started)?;
        ensure!(assigned < started, "old workload started before assignment");
        let settled = trace.take(old.number, Step::Settled)?;

        let Some(fault) = fault else {
            ensure!(
                old.outcome == Outcome::Succeeded
                    && self.retry.is_none()
                    && self.freeze.is_none()
                    && self.withdrawal.is_none()
                    && self.refunds.is_empty(),
                "commit case needs one successful attempt without faults or retries"
            );
            let deleted = check_revocation(&mut trace, old.number, started)?;
            ensure!(
                deleted < settled,
                "successful Job was not deleted before settlement"
            );
            check_result(&mut trace, old, started, settled)?;
            return trace.finish();
        };

        ensure!(
            old.outcome != Outcome::Succeeded,
            "faulted attempt succeeded"
        );
        let triggered = trace.take(old.number, fault.step())?;
        ensure!(
            started < triggered,
            "fault did not affect a running attempt"
        );
        let deleted = check_revocation(&mut trace, old.number, triggered)?;
        ensure!(deleted < settled, "attempt settled before Job deletion");
        check_result(&mut trace, old, started, settled)?;
        let cleanup = self.check_cleanup(&mut trace, old, triggered)?;
        let mut earliest_retry = settled;
        match (fault, &self.freeze) {
            (Fault::Disconnect, Some(freeze)) => {
                let scratch = old
                    .scratch
                    .as_ref()
                    .context("disconnect needs a scratch charge")?;
                let cleanup = cleanup.context("disconnect requires reconciliation and a refund")?;
                let frozen = trace.take(old.number, Step::Frozen)?;
                let reconnected = trace.take(old.number, Step::Reconnected)?;
                ensure!(
                    triggered < frozen
                        && frozen < reconnected
                        && reconnected < cleanup.erased
                        && freeze.charged_bytes == scratch.charged_bytes
                        && freeze.refunded_bytes == 0
                        && freeze.new_reservations == 0
                        && freeze.new_assignments == 0
                        && freeze.ticket_renewals == 0
                        && !freeze.usable_release,
                    "disconnected attempt was not frozen until confirmed recovery"
                );
                earliest_retry = earliest_retry.max(cleanup.refunded);
                ensure!(
                    self.retry.is_some(),
                    "disconnect did not exercise a fresh retry"
                );
            }
            (Fault::Disconnect, None) | (_, Some(_)) => bail!("unexpected disconnect evidence"),
            (_, None) => {}
        }
        match (fault, &self.withdrawal) {
            (Fault::Withdraw, Some(withdrawal)) => ensure!(
                withdrawal.capability_advertised_before
                    && !withdrawal.capability_advertised_after
                    && !withdrawal.failure_diagnostic.trim().is_empty()
                    && withdrawal.queued_job_id > 0
                    && withdrawal.queued_job_id != self.job_id
                    && withdrawal.pending_at_end
                    && withdrawal.new_assignments == 0
                    && withdrawal.new_reservations == 0
                    && self.retry.is_none(),
                "failure did not withdraw native capability or admitted more work"
            ),
            (Fault::Withdraw, None) | (_, Some(_)) => {
                bail!("unexpected capability withdrawal evidence")
            }
            (_, None) => {}
        }
        if fault == Fault::Restart {
            ensure!(
                self.retry.is_some(),
                "restart did not exercise a fresh retry"
            );
        }
        if let Some(retry) = &self.retry {
            retry.check(lock)?;
            ensure!(
                retry.number > old.number
                    && retry.job_uid != old.job_uid
                    && retry.pod_uid != old.pod_uid,
                "retry did not renew dispatcher, Job and Pod identities"
            );
            if let (Some(new), Some(old)) = (&retry.scratch, &old.scratch) {
                new.check_renewed(old)?;
            }
            let assigned = trace.take(retry.number, Step::Assigned)?;
            let started = trace.take(retry.number, Step::Started)?;
            let settled = trace.take(retry.number, Step::Settled)?;
            ensure!(
                earliest_retry < assigned && assigned < started && started < settled,
                "retry began before old attempt settled or is out of order"
            );
            let deleted = check_revocation(&mut trace, retry.number, started)?;
            let cleanup = self.check_cleanup(&mut trace, retry, started)?;
            ensure!(
                deleted < settled && cleanup.is_none_or(|cleanup| deleted < cleanup.refunded),
                "retry deletion followed refund or settlement"
            );
            check_result(&mut trace, retry, started, settled)?;
        }
        let charged_attempts = std::iter::once(old)
            .chain(self.retry.as_ref())
            .filter(|attempt| attempt.scratch.is_some())
            .count();
        ensure!(
            charged_attempts == self.refunds.len(),
            "refunds include an unrelated attempt"
        );
        trace.finish()
    }

    fn check_cleanup(
        &self,
        trace: &mut Timeline,
        attempt: &Attempt,
        after: usize,
    ) -> Result<Option<Cleanup>> {
        let Some(scratch) = &attempt.scratch else {
            return Ok(None);
        };
        let cleanup = check_cleanup(trace, attempt.number, after)?;
        ensure!(
            self.refunds.get(&attempt.number) == Some(&scratch.charged_bytes),
            "refund does not match the reservation's extent charge"
        );
        Ok(Some(cleanup))
    }
}

fn check_revocation(trace: &mut Timeline, attempt: u32, triggered: usize) -> Result<usize> {
    let deleted = trace.take(attempt, Step::JobDeleted)?;
    for step in [
        Step::QualificationRevoked,
        Step::TicketRevoked,
        Step::ReleaseRevoked,
    ] {
        let revoked = trace.take(attempt, step)?;
        ensure!(
            triggered < revoked && revoked < deleted,
            "attempt {attempt}: {step:?} must follow the trigger and precede Job deletion"
        );
    }
    Ok(deleted)
}

fn check_cleanup(trace: &mut Timeline, attempt: u32, after: usize) -> Result<Cleanup> {
    let stopped = trace.take_optional(attempt, Step::Stopped);
    let fenced = trace.take_optional(attempt, Step::Fenced);
    let detached = trace.take(attempt, Step::Detached)?;
    let erased = trace.take(attempt, Step::Erased)?;
    let refunded = trace.take(attempt, Step::Refunded)?;
    let stop_or_fence = stopped.into_iter().chain(fenced).min();
    ensure!(
        stop_or_fence.is_some_and(|step| after < step && step < erased)
            && after < detached
            && detached < erased
            && erased < refunded,
        "attempt {attempt}: erasure requires stop/fence and detach before a single refund"
    );
    Ok(Cleanup { erased, refunded })
}

fn check_result(
    trace: &mut Timeline,
    attempt: &Attempt,
    started: usize,
    settled: usize,
) -> Result<()> {
    let staged = if attempt.transfer.is_some() {
        let staged = trace.take(attempt.number, Step::IncomingStaged)?;
        ensure!(
            started < staged && staged < settled,
            "incoming staging outside the attempt"
        );
        Some(staged)
    } else {
        None
    };
    if attempt.outcome == Outcome::Succeeded {
        let staged = staged.context("success has no incoming-only Pod transfer")?;
        let pod = trace.take(attempt.number, Step::PodSucceeded)?;
        let committed = trace.take(attempt.number, Step::WorkerCommitted)?;
        ensure!(
            staged < pod && pod < committed && committed < settled,
            "worker committed before transfer/Pod success or after settlement"
        );
    } else if let Some(pod) = trace.take_optional(attempt.number, Step::PodSucceeded) {
        ensure!(
            staged.is_some_and(|staged| staged < pod) && pod < settled,
            "late Pod success is not backed by an incoming transfer"
        );
    }
    Ok(())
}

/// Check one case from a real native runtime without invoking product code.
pub(super) fn check(case: &str, lock: &Lock, observation: Value) -> Result<()> {
    ensure!(
        lock.runtime != Runtime::Kind,
        "real runtime lifecycle evidence required"
    );
    let fault = match case {
        "roles" => return serde_json::from_value::<Roles>(observation)?.check(lock),
        "cancel" => Fault::Cancel,
        "evict" => Fault::Evict,
        "disconnect" => Fault::Disconnect,
        "capability_withdrawal" => Fault::Withdraw,
        _ => bail!("unknown native lifecycle case {case}"),
    };
    serde_json::from_value::<Settlement>(observation)?.check(lock, Some(fault))
}

/// Share settlement semantics with control-plane-only Kind cases.
pub(super) fn check_kind(case: &str, lock: &Lock, observation: Value) -> Result<()> {
    let fault = match case {
        "cancel" => Some(Fault::Cancel),
        "evict" => Some(Fault::Evict),
        "restart" => Some(Fault::Restart),
        "commit" => None,
        _ => bail!("unknown Kind settlement case {case}"),
    };
    serde_json::from_value::<Settlement>(observation)?.check(lock, fault)
}

#[cfg(test)]
mod tests {
    use super::{Attempt, Event, Outcome, Step, Timeline, check_cleanup, check_result};

    #[test]
    fn early_refund_does_not_become_valid_when_erase_is_observed_later() -> anyhow::Result<()> {
        let steps = [
            Step::Started,
            Step::Stopped,
            Step::Detached,
            Step::Erased,
            Step::Refunded,
        ];
        let mut events = steps.map(|step| Event { attempt: 1, step });
        check_cleanup(&mut Timeline::new(&events)?, 1, 0)?;
        events.swap(3, 4);
        let mut trace = Timeline::new(&events)?;
        let error = check_cleanup(&mut trace, 1, 0)
            .expect_err("refund while the reservation is still live must be rejected");
        assert!(
            error
                .to_string()
                .contains("erasure requires stop/fence and detach")
        );
        Ok(())
    }

    #[test]
    fn two_successful_worker_commits_are_not_collapsed_into_one() {
        let events = [
            Step::IncomingStaged,
            Step::PodSucceeded,
            Step::WorkerCommitted,
            Step::WorkerCommitted,
        ]
        .map(|step| Event { attempt: 2, step });
        assert!(
            Timeline::new(&events).is_err(),
            "duplicate commit was accepted"
        );
    }

    #[test]
    fn late_worker_commit_of_discarded_attempt_survives_as_an_unexpected_event()
    -> anyhow::Result<()> {
        let mut trace = Timeline::new(&[Event {
            attempt: 1,
            step: Step::WorkerCommitted,
        }])?;
        let old = Attempt {
            number: 1,
            job_uid: "old-job".into(),
            pod_uid: "old-pod".into(),
            outcome: Outcome::Discarded,
            scratch: None,
            transfer: None,
        };
        check_result(&mut trace, &old, 0, 2)?;
        assert!(trace.finish().is_err(), "discarded attempt committed late");
        Ok(())
    }
}
