use obsr_db::build::{jobs::WaitingJob, workers::WorkerHello};
use obsr_model::types::{EffectivePolicy, ExecutionClass, ResourceVector, SizingMode, WaitReason};

use crate::{Gateway, lease};

pub(crate) fn execution_class(worker: &WorkerHello) -> ExecutionClass {
    if worker.protocol_revision == 1 && worker.sandbox == "kvm" {
        ExecutionClass::Kvm
    } else {
        worker.execution_class.unwrap_or(ExecutionClass::Container)
    }
}

fn checks(policy: &EffectivePolicy, worker: &WorkerHello) -> (bool, bool, bool) {
    (
        policy.isolation_policy.admits(execution_class(worker)),
        policy
            .worker_pool
            .as_ref()
            .is_none_or(|pool| pool == &worker.pool),
        policy.capabilities.is_subset(&worker.capabilities),
    )
}

pub(crate) fn admit(policy: &EffectivePolicy, worker: &WorkerHello) -> Result<(), WaitReason> {
    match checks(policy, worker) {
        (false, _, _) => Err(WaitReason::Isolation),
        (_, false, _) => Err(WaitReason::WorkerPool),
        (_, _, false) => Err(WaitReason::Capabilities),
        _ => Ok(()),
    }
}

/// Clips retry floors only to policy ceilings, never to the capacity of a worker.
pub(crate) fn retry_floor(policy: &EffectivePolicy, floor: ResourceVector) -> ResourceVector {
    ResourceVector {
        cpu_millis: floor.cpu_millis.min(policy.cap_cpu.unwrap_or(u64::MAX)),
        memory_bytes: floor
            .memory_bytes
            .min(policy.cap_memory.unwrap_or(u64::MAX)),
        disk_bytes: floor.disk_bytes.min(policy.cap_disk.unwrap_or(u64::MAX)),
    }
}

pub(crate) fn has_retry_capacity(worker: &WorkerHello, floor: ResourceVector) -> bool {
    worker
        .effective_capacity()
        .is_some_and(|capacity| lease::fits(floor, capacity))
}

pub(crate) fn wait_reason(
    job: &WaitingJob,
    workers: &[WorkerHello],
    g: &Gateway,
) -> Option<WaitReason> {
    let mut arch = false;
    let mut isolation = false;
    let mut pool = false;
    let mut capabilities = false;
    let mut capacity_blocked = false;
    let floor = job
        .resource_floor
        .map(|floor| retry_floor(&job.policy, floor));
    for worker in workers
        .iter()
        .filter(|worker| worker.build_arches.contains(&job.arch))
    {
        arch = true;
        let (i, p, c) = checks(&job.policy, worker);
        if i && p && c {
            if floor.is_none_or(|floor| {
                if worker.protocol_revision == 1 {
                    g.0.sizing.legacy_retry_fits(worker, floor)
                } else {
                    g.0.sizing
                        .mode(&g.0.settings.sizing, &worker.pool, worker.protocol_revision)
                        != SizingMode::Enforce
                        || has_retry_capacity(worker, floor)
                }
            }) {
                return None;
            }
            capacity_blocked = true;
        }
        isolation |= i;
        pool |= p;
        capabilities |= c;
    }
    if capacity_blocked {
        return Some(WaitReason::Capacity);
    }
    Some(match (arch, isolation, pool, capabilities) {
        (false, _, _, _) => WaitReason::NoWorker,
        (_, false, _, _) => WaitReason::Isolation,
        (_, _, false, _) => WaitReason::WorkerPool,
        (_, _, _, false) => WaitReason::Capabilities,
        _ => WaitReason::Combined,
    })
}
