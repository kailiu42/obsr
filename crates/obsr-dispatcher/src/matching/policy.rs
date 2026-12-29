use std::collections::BTreeMap;

use obsr_db::build::{
    jobs::{CheckFormat, FrozenCheck, WaitingJob, WaitingYoctoJob},
    scheduling::WaitDiagnostic,
    workers::WorkerHello,
};
use obsr_model::types::{
    Arch, EffectivePolicy, ExecutionClass, ResourceVector, SizingMode, WaitReason,
};
use obsr_proto::YOCTO_CAPABILITY;
use obsr_proto::recipe_check::{RecipeCheckFormat, supports_ordinary, supports_yocto};

use crate::{Gateway, lease};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum JobLane {
    Package,
    Yocto,
}

impl JobLane {
    pub(crate) fn for_worker(worker: &WorkerHello) -> Self {
        if worker.capabilities.contains(YOCTO_CAPABILITY) {
            Self::Yocto
        } else {
            Self::Package
        }
    }

    pub(crate) fn admit(
        self,
        policy: &EffectivePolicy,
        worker: &WorkerHello,
    ) -> Result<(), WaitReason> {
        if !self.supports(worker) {
            return Err(WaitReason::Capabilities);
        }
        admit(policy, worker)
    }

    fn supports(self, worker: &WorkerHello) -> bool {
        self == Self::for_worker(worker) && (self != Self::Yocto || super::supports_yocto(worker))
    }
}

pub(crate) fn supports_check(check: FrozenCheck, worker: &WorkerHello) -> bool {
    let has_capability = |cap: &str| worker.capabilities.contains(cap);
    let format = match check {
        FrozenCheck::Enabled => return true,
        FrozenCheck::Invalid => return false,
        FrozenCheck::Disabled(CheckFormat::Yocto) => {
            return supports_yocto(worker.protocol_revision, true, has_capability);
        }
        FrozenCheck::Disabled(CheckFormat::Rpm) => RecipeCheckFormat::Rpm,
        FrozenCheck::Disabled(CheckFormat::Debian) => RecipeCheckFormat::Debian,
        FrozenCheck::Disabled(CheckFormat::Arch) => RecipeCheckFormat::Arch,
        FrozenCheck::Disabled(CheckFormat::Alpine) => RecipeCheckFormat::Alpine,
    };
    supports_ordinary(format, Some(false), has_capability)
}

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

pub(super) fn admit(policy: &EffectivePolicy, worker: &WorkerHello) -> Result<(), WaitReason> {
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
) -> Option<WaitDiagnostic> {
    classify_wait(
        (JobLane::Package, job.check),
        &job.arch,
        &job.policy,
        false,
        &job.active_badhosts,
        workers,
        retry_capacity(g, &job.policy, job.resource_floor),
    )
}

pub(crate) fn yocto_wait_reason(
    job: &WaitingYoctoJob,
    workers: &[WorkerHello],
    g: &Gateway,
) -> Option<WaitDiagnostic> {
    job.domain.as_ref()?;
    classify_wait(
        (JobLane::Yocto, job.check),
        &job.arch,
        &job.policy,
        job.domain_full,
        &job.active_badhosts,
        workers,
        retry_capacity(g, &job.policy, job.resource_floor),
    )
}

fn retry_capacity<'a>(
    g: &'a Gateway,
    policy: &EffectivePolicy,
    floor: Option<ResourceVector>,
) -> impl Fn(&WorkerHello) -> bool + 'a {
    let floor = floor.map(|floor| retry_floor(policy, floor));
    move |worker| {
        floor.is_none_or(|floor| {
            if worker.protocol_revision == 1 {
                g.0.sizing.legacy_retry_fits(worker, floor)
            } else {
                g.0.sizing
                    .mode(&g.0.settings.sizing, &worker.pool, worker.protocol_revision)
                    != SizingMode::Enforce
                    || has_retry_capacity(worker, floor)
            }
        })
    }
}

pub(super) fn classify_wait(
    (lane, check): (JobLane, FrozenCheck),
    target: &Arch,
    policy: &EffectivePolicy,
    domain_full: bool,
    active_badhosts: &BTreeMap<String, i64>,
    workers: &[WorkerHello],
    fits: impl Fn(&WorkerHello) -> bool,
) -> Option<WaitDiagnostic> {
    let mut arch = false;
    let mut isolation = false;
    let mut pool = false;
    let mut capabilities = false;
    let mut capacity_blocked = false;
    let mut excluded = BTreeMap::new();
    for worker in workers
        .iter()
        .filter(|worker| worker.build_arches.contains(target))
    {
        arch = true;
        let (i, p, c) = checks(policy, worker);
        let c = c && lane.supports(worker) && supports_check(check, worker);
        if i && p && c {
            if domain_full {
                return Some(WaitReason::Capacity.into());
            }
            if fits(worker) {
                let generation = active_badhosts.get(&worker.worker_id)?;
                excluded.insert(worker.worker_id.clone(), *generation);
            } else {
                capacity_blocked = true;
            }
        }
        isolation |= i;
        pool |= p;
        capabilities |= c;
    }
    if !excluded.is_empty() {
        return Some(WaitDiagnostic::Badhost(excluded));
    }
    if capacity_blocked {
        return Some(WaitReason::Capacity.into());
    }
    let reason = match (arch, isolation, pool, capabilities) {
        (false, _, _, _) => WaitReason::NoWorker,
        (_, false, _, _) => WaitReason::Isolation,
        (_, _, false, _) => WaitReason::WorkerPool,
        (_, _, _, false) => WaitReason::Capabilities,
        _ => WaitReason::Combined,
    };
    Some(reason.into())
}
