use obsr_db::build::{jobs::WaitingJob, workers::WorkerHello};
use obsr_model::types::{EffectivePolicy, ExecutionClass, WaitReason};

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

pub(crate) fn wait_reason(job: &WaitingJob, workers: &[WorkerHello]) -> Option<WaitReason> {
    let mut arch = false;
    let mut isolation = false;
    let mut pool = false;
    let mut capabilities = false;
    for worker in workers
        .iter()
        .filter(|worker| worker.build_arches.contains(&job.arch))
    {
        arch = true;
        let (i, p, c) = checks(&job.policy, worker);
        if i && p && c {
            return None;
        }
        isolation |= i;
        pool |= p;
        capabilities |= c;
    }
    Some(match (arch, isolation, pool, capabilities) {
        (false, _, _, _) => WaitReason::NoWorker,
        (_, false, _, _) => WaitReason::Isolation,
        (_, _, false, _) => WaitReason::WorkerPool,
        (_, _, _, false) => WaitReason::Capabilities,
        _ => WaitReason::Combined,
    })
}
