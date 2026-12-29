use std::collections::BTreeMap;

use obsr_buildrecipe::{prjconf::RepositoryFormat, recipe::RecipeType};
use obsr_db::build::{
    jobs::{CheckFormat, FrozenCheck, WaitingJob, WaitingYoctoJob},
    scheduling::WaitDiagnostic,
    workers::WorkerHello,
};
use obsr_model::types::{
    Arch, EffectivePolicy, ExecutionClass, IsolationPolicy, ResourceVector, SizingMode, WaitReason,
};
use obsr_model::xml::BuildInfo;
use obsr_proto::recipe_check::{RecipeCheckFormat, supports_ordinary, supports_yocto};
use obsr_proto::{PROJECT_BOOT_PROTOCOL_REVISION, YOCTO_CAPABILITY};

use crate::{Gateway, capability, inputs, lease};

const NATIVE_KVM_FORMATS: [(RepositoryFormat, &str); 4] = [
    (RepositoryFormat::Rpm, "native-kvm-rpm-v1"),
    (RepositoryFormat::Debian, "native-kvm-deb-v1"),
    (RepositoryFormat::Arch, "native-kvm-arch-v1"),
    (RepositoryFormat::Apk, "native-kvm-apk-v1"),
];

fn advertises_native_kvm(worker: &WorkerHello) -> bool {
    NATIVE_KVM_FORMATS
        .iter()
        .any(|(_, cap)| worker.capabilities.contains(*cap))
}

fn supports_native_kvm(format: RepositoryFormat, target: &Arch, worker: &WorkerHello) -> bool {
    worker.protocol_revision >= PROJECT_BOOT_PROTOCOL_REVISION
        && worker.execution_class == Some(ExecutionClass::Kvm)
        && worker.host_arch == *target
        && worker.build_arches.contains(target)
        && (target.as_str() == "x86_64"
            || (format == RepositoryFormat::Rpm && target.as_str() == "aarch64"))
        && NATIVE_KVM_FORMATS
            .iter()
            .any(|(f, cap)| *f == format && worker.capabilities.contains(*cap))
}

/// The pricing view exposes only the recipe, not the frozen repository
/// config or VM-install inputs. The offer checks those before delivery.
pub(crate) fn supports_package_candidate(
    recipe: Option<&str>,
    target: &Arch,
    policy: &EffectivePolicy,
    worker: &WorkerHello,
) -> bool {
    if execution_class(worker) != ExecutionClass::Kvm {
        return true;
    }
    let strict = policy.isolation_policy == IsolationPolicy::Kvm || advertises_native_kvm(worker);
    let Some(recipe) = recipe else {
        return true;
    };
    let format = NATIVE_KVM_FORMATS
        .iter()
        .map(|(format, _)| *format)
        .find(|format| format.recipe() == recipe);
    match format {
        Some(format) if strict || format != RepositoryFormat::Rpm => {
            supports_native_kvm(format, target, worker)
        }
        _ => !strict,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteError {
    Unsupported,
    UnfrozenBootstrap,
}

/// Frozen routing evidence shared by offer, resume, and wait diagnostics.
pub(crate) struct PackageRoute {
    format: Option<RepositoryFormat>,
    recipe_matches: bool,
    declares_bootstrap: bool,
    pinned_bootstrap: bool,
    unfrozen_rebuild: bool,
}

impl PackageRoute {
    pub(crate) fn from_info(info: &BuildInfo, target: &Arch) -> Self {
        let evidence = capability::build_arch(info)
            .ok()
            .filter(|arch| *arch == target)
            .and_then(|arch| inputs::bootstrap_evidence(info, arch).ok());
        let format = evidence.map(|(format, _, _)| format);
        let recipe = info
            .file
            .as_deref()
            .filter(|name| !name.is_empty())
            .or(info.specfile.as_deref())
            .and_then(|name| RecipeType::from_recipe_name(name.as_bytes()));
        let recipe_matches = matches!(
            (format, recipe),
            (Some(RepositoryFormat::Rpm), Some(RecipeType::Spec))
                | (Some(RepositoryFormat::Debian), Some(RecipeType::Dsc))
                | (Some(RepositoryFormat::Arch), Some(RecipeType::Arch))
                | (Some(RepositoryFormat::Apk), Some(RecipeType::Apk))
        );
        Self {
            format,
            recipe_matches,
            declares_bootstrap: evidence.is_some_and(|(_, declared, _)| declared),
            pinned_bootstrap: evidence.is_some_and(|(_, _, pinned)| pinned),
            unfrozen_rebuild: inputs::missing_rebuild_pins(info, target),
        }
    }

    pub(crate) fn needs_native_grant(&self) -> bool {
        self.format != Some(RepositoryFormat::Rpm) || self.declares_bootstrap
    }

    /// Returns whether this assignment needs native bootstrap input handling.
    pub(crate) fn native_boot(
        &self,
        target: &Arch,
        requires_kvm: bool,
        worker: &WorkerHello,
    ) -> Result<bool, RouteError> {
        if self.unfrozen_rebuild {
            return Err(RouteError::UnfrozenBootstrap);
        }
        if execution_class(worker) != ExecutionClass::Kvm {
            return if requires_kvm {
                Err(RouteError::Unsupported)
            } else if self.declares_bootstrap && !self.pinned_bootstrap {
                Err(RouteError::UnfrozenBootstrap)
            } else {
                Ok(false)
            };
        }
        let format = self.format.ok_or(RouteError::Unsupported)?;
        if !self.needs_native_grant() && !requires_kvm && !advertises_native_kvm(worker) {
            return Ok(false);
        }
        if !self.recipe_matches || !supports_native_kvm(format, target, worker) {
            return Err(RouteError::Unsupported);
        }
        if !self.pinned_bootstrap {
            return Err(RouteError::UnfrozenBootstrap);
        }
        Ok(true)
    }
}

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
    route: Option<&PackageRoute>,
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
        (
            |worker: &WorkerHello| {
                route.is_none_or(|route| {
                    route
                        .native_boot(
                            &job.arch,
                            job.policy.isolation_policy == IsolationPolicy::Kvm,
                            worker,
                        )
                        .is_ok()
                })
            },
            retry_capacity(g, &job.policy, job.resource_floor),
        ),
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
        (
            |_: &WorkerHello| true,
            retry_capacity(g, &job.policy, job.resource_floor),
        ),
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
    supports_and_fits: (impl Fn(&WorkerHello) -> bool, impl Fn(&WorkerHello) -> bool),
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
        let c = c
            && lane.supports(worker)
            && supports_check(check, worker)
            && supports_and_fits.0(worker);
        if i && p && c {
            if domain_full {
                return Some(WaitReason::Capacity.into());
            }
            if supports_and_fits.1(worker) {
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
