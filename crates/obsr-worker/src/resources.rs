//! Host capacity and resource accounting for worker slot assignments.

pub(crate) mod disk;

use std::{fs, io, os::unix::fs::MetadataExt, path::Path};

use anyhow::{Context, Result, anyhow, ensure};
use obsr_proto::worker::v1::{AssignJob, RejectReason, ResourceGrant, ResourceVector};
use rustix::fs::statvfs;
use rustix::thread::{self, CpuSet};

use crate::{
    cgroup,
    config::WorkerConfig,
    executor::VmType,
    hostinfo,
    rollout::{Comparison, Rollout, Route, shadow},
};

pub(crate) const MIB: u64 = 1024 * 1024;
const SUPERVISOR_MEMORY: u64 = 1024 * MIB;
const YOCTO_OVERHEAD: ResourceVector = ResourceVector {
    cpu_millis: 0,
    memory_bytes: 128 * MIB,
    disk_bytes: 256 * MIB,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Execution {
    Legacy,
    NativeKvm,
    Yocto,
}

pub(crate) struct Resources {
    capacity: ResourceVector,
    overhead: ResourceVector,
    static_charge: ResourceVector,
    native: Option<NativeCharge>,
    native_pod: Option<crate::kube::NativePod>,
    vm: VmType,
    delegated: bool,
    rollout: Option<Rollout>,
}

struct NativeCharge {
    disk_overhead: u64,
    memory_overhead: u64,
    root_overcommit_ratio: u8,
    static_budget: ResourceVector,
}

impl NativeCharge {
    fn disk_charge(&self, root: u64, capacity: u64) -> Option<u64> {
        let full = root.checked_add(self.disk_overhead)?;
        if full > capacity {
            return None;
        }
        disk::disk_cost(full, root, self.root_overcommit_ratio)
    }

    fn static_charge(&self, capacity: u64) -> Result<ResourceVector, RejectReason> {
        let disk_bytes = self
            .disk_charge(self.static_budget.disk_bytes, capacity)
            .ok_or(RejectReason::ExceedsCapacity)?;
        Ok(ResourceVector {
            disk_bytes,
            ..self.static_budget
        })
    }

    fn advertised_disk(&self, remaining: u64, capacity: u64) -> u64 {
        // The next root must fit at full size on an idle host, and its charge
        // (including real input, output and filesystem space) must fit now.
        capacity.saturating_sub(self.disk_overhead).min(
            remaining
                .saturating_sub(self.disk_overhead)
                .saturating_mul(u64::from(self.root_overcommit_ratio)),
        )
    }
}

impl Resources {
    pub(crate) fn discover(
        config: &WorkerConfig,
        cache_growth: u64,
        delegated: bool,
    ) -> Result<Self> {
        if let Some(kube) = &config.kubernetes {
            let explicit = config
                .capacity
                .as_ref()
                .context("missing Kubernetes capacity")?;
            let capacity = ResourceVector {
                cpu_millis: explicit
                    .cpu_millis
                    .context("missing Kubernetes CPU capacity")?,
                memory_bytes: explicit
                    .memory
                    .context("missing Kubernetes memory capacity")?
                    * MIB,
                disk_bytes: explicit.disk.context("missing Kubernetes disk capacity")? * MIB,
            };
            return Ok(Self {
                capacity,
                overhead: ResourceVector {
                    disk_bytes: kube.disk_overhead_mib * MIB,
                    ..Default::default()
                },
                static_charge: capacity,
                native: None,
                native_pod: kube.native.clone(),
                vm: VmType::Kube,
                delegated: false,
                rollout: None,
            });
        }
        let build = &config.build;
        let (memory, _) = hostinfo::physical_memory()?;
        let limits = match cgroup::current_path() {
            Ok(path) => cgroup_limits(&path)?,
            Err(_) if !delegated => Limits::default(),
            Err(error) => return Err(error).context("reading worker cgroup capacity"),
        };
        // available_parallelism folds in the cgroup quota at whole-CPU precision.
        let affinity = thread::sched_getaffinity(None).context("reading worker CPU affinity")?;
        let memory_budget = memory.min(limits.memory_bytes);
        let default_memory = memory
            .saturating_sub(SUPERVISOR_MEMORY.max(memory / 20))
            .min(limits.memory_bytes.saturating_sub(SUPERVISOR_MEMORY));
        let disk_path = config
            .yocto
            .as_ref()
            .map_or(build.root_dir.as_path(), |settings| {
                settings.workspace_dir.as_path()
            });
        let disk = statvfs(disk_path).context("reading available build disk space")?;
        let available = disk.f_bavail.saturating_mul(disk.f_frsize);
        let cache_growth =
            if fs::metadata(disk_path)?.dev() == fs::metadata(&config.cache.dir)?.dev() {
                cache_growth
            } else {
                0
            };
        let capture_reserve = config
            .rollout
            .as_ref()
            .map_or(0, |rollout| rollout.capture_reserve(config));
        let disk_budget = available
            .saturating_sub(cache_growth)
            .saturating_sub(
                config
                    .yocto
                    .as_ref()
                    .map_or(0, |settings| settings.disk_reserve_bytes),
            )
            .saturating_sub(capture_reserve);
        let explicit = config.capacity.as_ref();
        let capacity = ResourceVector {
            cpu_millis: cpu_capacity(
                &affinity,
                limits.cpu_millis,
                explicit.and_then(|cfg| cfg.cpu_millis),
            )?,
            memory_bytes: configured(
                "memory",
                explicit.and_then(|cfg| cfg.memory),
                MIB,
                memory_budget,
                default_memory,
            )?,
            disk_bytes: configured(
                "disk",
                explicit.and_then(|cfg| cfg.disk),
                MIB,
                disk_budget,
                disk_budget.saturating_sub(available / 20),
            )?,
        };
        let mut static_charge = ResourceVector {
            cpu_millis: u64::from(config.worker.jobs.max(config.worker.threads)) * 1000,
            // Podman has no enforceable legacy memory or disk limit. Don't offer
            // that capacity to new grants while an unbounded build is present.
            memory_bytes: capacity.memory_bytes,
            disk_bytes: capacity.disk_bytes,
        };
        let mut overhead = ResourceVector::default();
        if build.vm_type == VmType::Kvm {
            overhead.memory_bytes = u64::from(build.vm.overhead) * MIB;
            overhead.disk_bytes = 2 * u64::from(build.vm.swap) * MIB;
            static_charge.memory_bytes = u64::from(build.vm.memory) * MIB + overhead.memory_bytes;
            static_charge.disk_bytes = u64::from(build.vm.disk) * MIB + overhead.disk_bytes;
        }
        let native = build
            .native_kvm
            .as_ref()
            .map(|profile| -> Result<_> {
                let disk_overhead = (u64::from(profile.input_mib)
                    + u64::from(profile.output_mib)
                    + u64::from(profile.filesystem_mib))
                    * MIB;
                let memory_overhead = crate::executor::native::memory_overhead(config, profile);
                Ok(NativeCharge {
                    disk_overhead,
                    memory_overhead,
                    root_overcommit_ratio: profile.root_overcommit_ratio,
                    static_budget: ResourceVector {
                        disk_bytes: u64::from(build.vm.disk) * MIB,
                        memory_bytes: (u64::from(build.vm.memory) * MIB)
                            .checked_add(memory_overhead)
                            .context("native static KVM memory exceeds accounting")?,
                        ..static_charge
                    },
                })
            })
            .transpose()?;
        let slots = u128::from(config.worker.slots);
        let native_static = native
            .as_ref()
            .map(|native| native.static_charge(capacity.disk_bytes));
        let worst = native_static
            .and_then(Result::ok)
            .map_or(static_charge, |native| {
                if config.native_only() {
                    native
                } else {
                    ResourceVector {
                        disk_bytes: native.disk_bytes.max(static_charge.disk_bytes),
                        memory_bytes: native.memory_bytes.max(static_charge.memory_bytes),
                        ..static_charge
                    }
                }
            });
        if config.yocto.is_none()
            && (native_static.is_some_and(|charge| charge.is_err())
                || slots * u128::from(static_charge.cpu_millis) > u128::from(capacity.cpu_millis)
                || slots * u128::from(worst.memory_bytes) > u128::from(capacity.memory_bytes)
                || slots * u128::from(worst.disk_bytes) > u128::from(capacity.disk_bytes))
        {
            tracing::warn!(
                slots,
                ?capacity,
                ?worst,
                "configured slots at static sizing exceed the resource budget; grants may reduce usable concurrency"
            );
        }
        Ok(Self {
            capacity,
            overhead: if config.yocto.is_some() {
                ResourceVector {
                    memory_bytes: if build.vm_type == VmType::Kvm {
                        crate::yocto::KVM_MEMORY_OVERHEAD
                    } else {
                        YOCTO_OVERHEAD.memory_bytes
                    },
                    ..YOCTO_OVERHEAD
                }
            } else {
                overhead
            },
            static_charge,
            native,
            native_pod: None,
            vm: build.vm_type,
            delegated,
            rollout: Rollout::load(config)?,
        })
    }

    pub(crate) fn admit<T>(
        &self,
        assign: AssignJob,
        decide: impl FnOnce(AssignJob, Route, usize, &mut dyn FnMut() -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        match &self.rollout {
            Some(rollout) => rollout.admit(assign, decide),
            None => {
                let route = if self.native.is_some() {
                    Route::Native
                } else {
                    Route::Legacy
                };
                decide(assign, route, 0, &mut || Ok(()))
            }
        }
    }

    pub(crate) fn with_pool_fence<T>(
        &self,
        act: impl FnOnce(bool, usize) -> Result<T>,
    ) -> Result<T> {
        match &self.rollout {
            Some(rollout) => rollout.with_pool_fence(act),
            None => act(false, 0),
        }
    }

    pub(crate) fn stopped(&self) -> bool {
        self.rollout.as_ref().is_some_and(|rollout| {
            rollout.stopped().unwrap_or_else(|error| {
                tracing::error!(%error, "cannot read shared rollout state");
                true
            })
        })
    }

    pub(crate) fn native_active(&self) -> Result<bool> {
        self.rollout
            .as_ref()
            .map_or(Ok(self.native.is_some()), Rollout::native_active)
    }

    pub(crate) fn check_route(&self, assign: &AssignJob) -> Option<crate::rollout::CheckRoute> {
        self.rollout.as_ref()?.check_route(assign)
    }

    pub(crate) fn check_route_available(&self, route: &crate::rollout::CheckRoute) -> bool {
        self.rollout.as_ref().is_some_and(|rollout| {
            rollout
                .check_route_available(route)
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "cannot confirm recipe check route");
                    false
                })
        })
    }

    pub(crate) fn check_native_launch(
        &self,
        info: &obsr_model::xml::BuildInfo,
        grant: Option<&ResourceGrant>,
    ) -> Result<bool> {
        self.rollout
            .as_ref()
            .map_or(Ok(false), |rollout| rollout.check_launch(info, grant))
    }

    pub(crate) fn stop_rollout(&self) -> Result<()> {
        self.rollout.as_ref().map_or(Ok(()), Rollout::stop)
    }

    #[cfg(test)]
    pub(crate) fn resume_rollout(&self) -> Result<()> {
        self.rollout
            .as_ref()
            .context("missing fixture rollout")?
            .resume()
    }

    pub(crate) fn capture(
        &self,
        comparison: &Comparison,
        id: (u64, u32),
        evidence: &shadow::Evidence,
    ) -> Result<()> {
        self.rollout
            .as_ref()
            .context("missing comparison capture configuration")?
            .capture(comparison, id, evidence)
    }

    pub(crate) fn shadow_charge(
        &self,
        grant: &ResourceGrant,
        primary: ResourceVector,
        remaining: ResourceVector,
    ) -> Option<ResourceVector> {
        let rollout = self.rollout.as_ref()?;
        if !rollout.capture_available() {
            return None;
        }
        let shadow = self.charge(grant, Execution::NativeKvm).ok()?;
        (fits(shadow, rollout.shadow_budget) && fits(shadow, subtract(remaining, primary)))
            .then_some(shadow)
    }

    pub(crate) fn check_assignment(
        &self,
        assign: &AssignJob,
        arch: &str,
        pesign_admitted: bool,
    ) -> Result<(), RejectReason> {
        let native_only = self.native.is_some() && self.rollout.is_none();
        if (self.native_pod.is_some() || native_only)
            && !crate::executor::native::supports(
                &assign.buildinfo,
                arch,
                native_only && pesign_admitted,
            )
        {
            return Err(RejectReason::InvalidGrant);
        }
        Ok(())
    }

    pub(crate) fn enforces_static_budget(&self) -> bool {
        self.native.is_some()
    }

    pub(crate) fn yocto_grant(&self, config: &WorkerConfig) -> ResourceGrant {
        self.yocto_static_grant(config.worker.slots, config.worker.jobs)
    }

    fn yocto_static_grant(&self, slots: u32, jobs: u32) -> ResourceGrant {
        let slots = u64::from(slots);
        let cpu_share = self.capacity.cpu_millis / slots;
        let jobs = jobs.min(u32::try_from((cpu_share / 1000).max(1)).unwrap_or(u32::MAX));
        let cpu_limit_millis = cpu_share.min(u64::from(jobs) * 1000);
        ResourceGrant {
            charged: Some(subtract(
                ResourceVector {
                    cpu_millis: cpu_limit_millis,
                    memory_bytes: self.capacity.memory_bytes / slots,
                    disk_bytes: self.capacity.disk_bytes / slots,
                },
                self.overhead,
            )),
            jobs,
            cpu_limit_millis,
        }
    }

    pub(crate) fn static_charge(
        &self,
        execution: Execution,
    ) -> Result<ResourceVector, RejectReason> {
        match execution {
            Execution::Legacy => Ok(self.static_charge),
            Execution::NativeKvm => self
                .native
                .as_ref()
                .ok_or(RejectReason::ExceedsCapacity)?
                .static_charge(self.capacity.disk_bytes),
            Execution::Yocto => unreachable!("Yocto uses an explicit or generated grant"),
        }
    }

    pub(crate) fn charge(
        &self,
        grant: &ResourceGrant,
        execution: Execution,
    ) -> Result<ResourceVector, RejectReason> {
        let Some(mut charge) = grant.charged else {
            return Err(RejectReason::InvalidGrant);
        };
        let minimum_bytes = if self.vm == VmType::Kvm { MIB } else { 1 };
        if grant.jobs == 0
            || grant.cpu_limit_millis == 0
            || grant.cpu_limit_millis > u64::MAX / 1000
            || charge.cpu_millis == 0
            || charge.memory_bytes < minimum_bytes
            || charge.disk_bytes < minimum_bytes
            || (self.vm == VmType::Kube
                && (charge.cpu_millis > grant.cpu_limit_millis
                    || charge.memory_bytes > i64::MAX as u64
                    || charge.disk_bytes > i64::MAX as u64 - self.overhead.disk_bytes))
        {
            return Err(RejectReason::InvalidGrant);
        }
        if self.vm == VmType::Kvm
            && !self.delegated
            && grant.cpu_limit_millis < u64::from(grant.jobs) * 1000
        {
            // Without CPU delegation --jobs is the only enforceable CPU cap.
            return Err(RejectReason::ExceedsCapacity);
        }
        if self
            .native_pod
            .as_ref()
            .is_some_and(|native| !native.accepts(grant))
        {
            return Err(RejectReason::InvalidGrant);
        }
        let overhead = match execution {
            Execution::Legacy => ResourceVector {
                disk_bytes: self.overhead.disk_bytes
                    + self
                        .native_pod
                        .as_ref()
                        .map_or(0, |native| native.disk_overhead(Some(charge.disk_bytes))),
                ..self.overhead
            },
            Execution::NativeKvm => {
                let native = self.native.as_ref().ok_or(RejectReason::ExceedsCapacity)?;
                charge.cpu_millis = charge.cpu_millis.max(grant.cpu_limit_millis);
                charge.disk_bytes = native
                    .disk_charge(charge.disk_bytes, self.capacity.disk_bytes)
                    .ok_or(RejectReason::ExceedsCapacity)?;
                ResourceVector {
                    disk_bytes: 0,
                    memory_bytes: native.memory_overhead,
                    ..self.overhead
                }
            }
            Execution::Yocto => {
                // Reserve the enforced burst limit, not just the requested share.
                charge.cpu_millis = charge.cpu_millis.max(grant.cpu_limit_millis);
                self.overhead
            }
        };
        let available = subtract(self.capacity, overhead);
        if !fits(charge, available)
            || (self.vm == VmType::Kube && grant.cpu_limit_millis > available.cpu_millis)
        {
            return Err(RejectReason::ExceedsCapacity);
        }
        charge.cpu_millis += overhead.cpu_millis;
        charge.memory_bytes += overhead.memory_bytes;
        charge.disk_bytes += overhead.disk_bytes;
        Ok(charge)
    }

    pub(crate) fn remaining(
        &self,
        used: impl IntoIterator<Item = ResourceVector>,
    ) -> ResourceVector {
        used.into_iter().fold(self.capacity, subtract)
    }

    pub(crate) fn advertised(&self, remaining: ResourceVector) -> ResourceVector {
        // Wire quantities are the largest grant we can still accept, excluding overhead.
        let mut available = subtract(remaining, self.overhead);
        if let Some(native) = &self.native {
            let native_disk =
                native.advertised_disk(remaining.disk_bytes, self.capacity.disk_bytes);
            available.memory_bytes = remaining
                .memory_bytes
                .saturating_sub(native.memory_overhead);
            available.disk_bytes = if self.rollout.is_some() {
                available.disk_bytes.min(native_disk)
            } else {
                native_disk
            };
        }
        if let Some(native) = &self.native_pod {
            available.disk_bytes = native.advertised_disk(available.disk_bytes);
        }
        available
    }

    pub(crate) fn metrics(&self, available: ResourceVector) {
        let used = subtract(self.capacity, available);
        for (dimension, capacity, occupied) in [
            ("cpu_millis", self.capacity.cpu_millis, used.cpu_millis),
            (
                "memory_bytes",
                self.capacity.memory_bytes,
                used.memory_bytes,
            ),
            ("disk_bytes", self.capacity.disk_bytes, used.disk_bytes),
        ] {
            metrics::gauge!("obsr_worker_resource_capacity", "dimension" => dimension)
                .set(capacity as f64);
            metrics::gauge!("obsr_worker_resource_occupied", "dimension" => dimension)
                .set(occupied as f64);
        }
    }

    pub(crate) fn include_runtime_overhead(&mut self, overhead: ResourceVector) -> Result<()> {
        self.overhead.cpu_millis = overhead.cpu_millis;
        self.overhead.memory_bytes = overhead.memory_bytes;
        ensure!(
            fits(self.overhead, self.capacity),
            "Kubernetes overhead exceeds worker capacity"
        );
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fixture(capacity: ResourceVector, static_charge: ResourceVector) -> Self {
        Self {
            capacity,
            overhead: ResourceVector::default(),
            static_charge,
            native: None,
            native_pod: None,
            vm: VmType::Podman,
            delegated: true,
            rollout: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn rollout_fixture(
        capacity: ResourceVector,
        static_charge: ResourceVector,
        state_dir: &Path,
    ) -> Result<Self> {
        Ok(Self {
            rollout: Some(Rollout::fixture(state_dir)?),
            ..Self::fixture(capacity, static_charge)
        })
    }
}

pub(crate) const fn fits(charge: ResourceVector, available: ResourceVector) -> bool {
    charge.cpu_millis <= available.cpu_millis
        && charge.memory_bytes <= available.memory_bytes
        && charge.disk_bytes <= available.disk_bytes
}

fn subtract(start: ResourceVector, used: ResourceVector) -> ResourceVector {
    ResourceVector {
        cpu_millis: start.cpu_millis.saturating_sub(used.cpu_millis),
        memory_bytes: start.memory_bytes.saturating_sub(used.memory_bytes),
        disk_bytes: start.disk_bytes.saturating_sub(used.disk_bytes),
    }
}

fn configured(name: &str, value: Option<u64>, unit: u64, limit: u64, default: u64) -> Result<u64> {
    let Some(value) = value else {
        return Ok(default);
    };
    ensure!(
        value <= limit / unit,
        "capacity.{name}={value} exceeds available capacity ({})",
        limit / unit,
    );
    Ok(value * unit)
}

fn cpu_capacity(affinity: &CpuSet, quota_millis: u64, explicit: Option<u64>) -> Result<u64> {
    let limit = (u64::from(affinity.count()) * 1000).min(quota_millis);
    configured("cpu_millis", explicit, 1, limit, limit)
}

struct Limits {
    cpu_millis: u64,
    memory_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            cpu_millis: u64::MAX,
            memory_bytes: u64::MAX,
        }
    }
}

fn cgroup_limits(worker: &Path) -> Result<Limits> {
    let mut limits = Limits::default();
    for group in worker
        .ancestors()
        .take_while(|dir| dir.starts_with("/sys/fs/cgroup"))
    {
        if let Some(value) = controller(&group.join("cpu.max"))? {
            limits.cpu_millis = limits.cpu_millis.min(cpu_limit(&value)?);
        }
        if let Some(value) = controller(&group.join("memory.max"))?
            && value.trim() != "max"
        {
            limits.memory_bytes = limits
                .memory_bytes
                .min(value.trim().parse().context("invalid cgroup memory.max")?);
        }
    }
    Ok(limits)
}

fn controller(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

fn cpu_limit(value: &str) -> Result<u64> {
    let mut words = value.split_ascii_whitespace();
    match (words.next(), words.next()) {
        (Some("max"), Some(_)) => Ok(u64::MAX),
        (Some(quota), Some(period)) => {
            let quota = quota
                .parse::<u64>()
                .context("invalid cgroup cpu.max quota")?;
            let period = period
                .parse::<u64>()
                .context("invalid cgroup cpu.max period")?;
            ensure!(period > 0, "cgroup cpu.max period must be positive");
            Ok(u64::try_from(u128::from(quota) * 1000 / u128::from(period)).unwrap_or(u64::MAX))
        }
        _ => Err(anyhow!("invalid cgroup cpu.max")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn vector(cpu_millis: u64, memory_bytes: u64, disk_bytes: u64) -> ResourceVector {
        ResourceVector {
            cpu_millis,
            memory_bytes,
            disk_bytes,
        }
    }

    fn native_resources(capacity: ResourceVector) -> Resources {
        Resources {
            vm: VmType::Kvm,
            overhead: vector(0, MIB, 4 * MIB),
            native: Some(NativeCharge {
                disk_overhead: 7 * MIB,
                memory_overhead: MIB,
                root_overcommit_ratio: 2,
                static_budget: vector(1000, 2 * MIB, 12 * MIB),
            }),
            ..Resources::fixture(capacity, vector(1000, 2 * MIB, 16 * MIB))
        }
    }

    fn root_grant(root: u64) -> ResourceGrant {
        ResourceGrant {
            charged: Some(vector(1000, MIB, root)),
            jobs: 1,
            cpu_limit_millis: 1000,
        }
    }

    #[test]
    fn yocto_static_grants_fit_the_slot_share_including_executor_overhead() {
        let capacity = vector(3500, 4096 * MIB, 8192 * MIB);
        let resources = Resources {
            overhead: YOCTO_OVERHEAD,
            ..Resources::fixture(capacity, ResourceVector::default())
        };
        let grant = resources.yocto_static_grant(2, 8);
        assert_eq!(
            grant,
            ResourceGrant {
                charged: Some(vector(1000, 1920 * MIB, 3840 * MIB)),
                jobs: 1,
                cpu_limit_millis: 1000,
            }
        );
        let charge = resources.charge(&grant, Execution::Yocto).unwrap();
        assert_eq!(charge, vector(1000, 2048 * MIB, 4096 * MIB));
        assert!(fits(charge, resources.remaining([charge])));
        assert!(!fits(charge, resources.remaining([charge, charge])));
    }

    #[test]
    fn yocto_cpu_burst_limit_must_fit_even_if_its_nominal_charge_fits() {
        let capacity = vector(1500, 4096 * MIB, 8192 * MIB);
        let resources = Resources {
            overhead: YOCTO_OVERHEAD,
            ..Resources::fixture(capacity, ResourceVector::default())
        };
        let grant = ResourceGrant {
            charged: Some(vector(1000, MIB, MIB)),
            jobs: 2,
            cpu_limit_millis: 2000,
        };
        assert_eq!(
            resources.charge(&grant, Execution::Yocto),
            Err(RejectReason::ExceedsCapacity)
        );
    }

    #[test]
    fn kvm_accounts_for_guest_memory_overhead_and_both_swap_copies() {
        let capacity = vector(8000, 2048 * MIB, 4096 * MIB);
        let overhead = vector(0, 512 * MIB, 2048 * MIB);
        let resources = Resources {
            overhead,
            native: None,
            vm: VmType::Kvm,
            ..Resources::fixture(capacity, ResourceVector::default())
        };
        let advertised = resources.advertised(capacity);
        assert_eq!(advertised, vector(8000, 1536 * MIB, 2048 * MIB));
        let mut grant = ResourceGrant {
            charged: Some(advertised),
            jobs: 8,
            cpu_limit_millis: 8000,
        };
        assert_eq!(resources.charge(&grant, Execution::Legacy), Ok(capacity));
        grant.charged = Some(vector(1, u64::MAX, 2048 * MIB));
        assert_eq!(
            resources.charge(&grant, Execution::Legacy),
            Err(RejectReason::ExceedsCapacity)
        );
        grant.charged = Some(vector(1, MIB, MIB - 1));
        assert_eq!(
            resources.charge(&grant, Execution::Legacy),
            Err(RejectReason::InvalidGrant)
        );
    }

    #[test]
    fn kvm_without_delegation_does_not_admit_unenforceable_cpu_cap() {
        let resources = Resources {
            delegated: false,
            native: None,
            vm: VmType::Kvm,
            ..Resources::fixture(vector(2000, 2 * MIB, 2 * MIB), ResourceVector::default())
        };
        let mut grant = ResourceGrant {
            charged: Some(vector(1000, MIB, MIB)),
            jobs: 2,
            cpu_limit_millis: 1500,
        };
        assert_eq!(
            resources.charge(&grant, Execution::Legacy),
            Err(RejectReason::ExceedsCapacity)
        );
        grant.cpu_limit_millis = 2000;
        assert_eq!(
            resources.charge(&grant, Execution::Legacy),
            Ok(vector(1000, MIB, MIB))
        );
    }

    #[test]
    fn native_and_legacy_share_capacity_without_charging_native_for_swap() {
        let capacity = vector(4000, 8192 * MIB, 30 * MIB);
        let static_native = vector(1000, 2304 * MIB, 19 * MIB);
        let resources = Resources {
            vm: VmType::Kvm,
            overhead: vector(0, 512 * MIB, 10 * MIB),
            native: Some(NativeCharge {
                disk_overhead: 7 * MIB,
                memory_overhead: 768 * MIB,
                root_overcommit_ratio: 1,
                static_budget: vector(1000, 2304 * MIB, 12 * MIB),
            }),
            ..Resources::fixture(capacity, vector(1000, 2048 * MIB, 22 * MIB))
        };
        let grant = ResourceGrant {
            charged: Some(vector(1000, 1536 * MIB, 12 * MIB)),
            jobs: 1,
            cpu_limit_millis: 1000,
        };
        assert_eq!(
            resources.charge(&grant, Execution::NativeKvm),
            Ok(static_native)
        );
        assert_eq!(
            resources.static_charge(Execution::NativeKvm),
            Ok(static_native)
        );
        let legacy = resources
            .charge(&grant, Execution::Legacy)
            .expect("fits an idle host");
        assert_eq!(legacy.disk_bytes, 22 * MIB);
        assert!(!fits(legacy, resources.remaining([static_native])));
        assert_eq!(resources.advertised(capacity).disk_bytes, 23 * MIB);
        assert_eq!(resources.advertised(capacity).memory_bytes, 7424 * MIB);
        let oversized = ResourceGrant {
            charged: Some(vector(1000, 7424 * MIB + 1, MIB)),
            ..grant
        };
        assert_eq!(
            resources.charge(&oversized, Execution::NativeKvm),
            Err(RejectReason::ExceedsCapacity)
        );
        assert_eq!(resources.remaining([]), capacity);
    }

    #[test]
    fn native_overcommit_allows_the_last_of_24_slots_and_releases_the_same_charge() {
        let capacity = vector(24_000, 48 * MIB, 315 * MIB);
        let resources = native_resources(capacity);
        let static_charge = resources.static_charge(Execution::NativeKvm).unwrap();
        let grant = root_grant(12 * MIB);
        assert_eq!(static_charge, vector(1000, 2 * MIB, 13 * MIB));
        assert_eq!(
            resources.charge(&grant, Execution::NativeKvm),
            Ok(static_charge)
        );
        let remaining = resources.remaining([static_charge; 23]);
        assert_eq!(resources.advertised(remaining).disk_bytes, 18 * MIB);
        assert!(fits(static_charge, remaining));
        assert_eq!(
            resources.remaining([static_charge; 24]),
            vector(0, 0, 3 * MIB)
        );
        assert!(!fits(
            static_charge,
            resources.remaining([static_charge; 24])
        ));
        let mut live = [Some(static_charge); 24];
        live[7] = None;
        assert_eq!(resources.remaining(live.into_iter().flatten()), remaining);
    }

    #[test]
    fn native_grants_round_up_only_the_root_and_check_the_full_per_job_requirement() {
        let mut resources = native_resources(vector(2000, 4 * MIB, 19 * MIB));
        let grant = root_grant(12 * MIB);
        assert_eq!(
            resources.charge(&grant, Execution::NativeKvm),
            Ok(vector(1000, 2 * MIB, 13 * MIB))
        );
        assert_eq!(
            resources.charge(&root_grant(MIB + 1), Execution::NativeKvm),
            Ok(vector(1000, 2 * MIB, 7 * MIB + MIB / 2 + 1))
        );
        resources.capacity.disk_bytes -= 1;
        assert_eq!(
            resources.charge(&grant, Execution::NativeKvm),
            Err(RejectReason::ExceedsCapacity)
        );
        assert_eq!(
            resources.static_charge(Execution::NativeKvm),
            Err(RejectReason::ExceedsCapacity)
        );
        assert_eq!(
            resources.charge(&grant, Execution::Legacy),
            Ok(vector(1000, 2 * MIB, 16 * MIB))
        );
    }

    #[test]
    fn shadow_replay_reserves_the_native_charge_alongside_undiscounted_legacy() -> Result<()> {
        let state = tempfile::tempdir()?;
        let capacity = vector(2500, 4 * MIB, 29 * MIB);
        let mut rollout = Rollout::fixture(&state.path().join("pool"))?;
        let expected = vector(1500, 2 * MIB, 13 * MIB);
        rollout.shadow_budget = expected;
        let resources = Resources {
            rollout: Some(rollout),
            ..native_resources(capacity)
        };
        let grant = ResourceGrant {
            cpu_limit_millis: 1500,
            ..root_grant(12 * MIB)
        };
        let primary = resources.charge(&grant, Execution::Legacy).unwrap();
        assert_eq!(primary.disk_bytes, 16 * MIB);
        assert_eq!(
            resources.shadow_charge(&grant, primary, capacity),
            Some(expected)
        );
        let remaining = resources.remaining([vector(0, 0, 1)]);
        assert_eq!(resources.shadow_charge(&grant, primary, remaining), None);
        assert_eq!(resources.remaining([primary, expected]), vector(0, 0, 0));
        Ok(())
    }

    #[test]
    fn mixed_advertising_accepts_the_same_full_grant_on_either_route() -> Result<()> {
        let state = tempfile::tempdir()?;
        let resources = Resources {
            rollout: Some(Rollout::fixture(&state.path().join("pool"))?),
            ..native_resources(vector(8000, 16 * MIB, 100 * MIB))
        };
        for (disk_left, advertised_disk, limiting_route) in
            [(20, 16, Execution::Legacy), (8, 2, Execution::NativeKvm)]
        {
            let remaining = resources.remaining([vector(0, 0, (100 - disk_left) * MIB)]);
            assert_eq!(
                resources.advertised(remaining).disk_bytes,
                advertised_disk * MIB
            );
            for route in [Execution::Legacy, Execution::NativeKvm] {
                let charge = resources
                    .charge(&root_grant(advertised_disk * MIB), route)
                    .unwrap();
                assert!(fits(charge, remaining));
            }
            let too_large = resources
                .charge(&root_grant(advertised_disk * MIB + 1), limiting_route)
                .unwrap();
            assert!(!fits(too_large, remaining));
        }
        Ok(())
    }

    #[test]
    fn native_only_rejects_other_recipes_and_routes_rpms_without_rollout() -> Result<()> {
        let resources = native_resources(vector(4000, 16 * MIB, 100 * MIB));
        let mut assign = AssignJob {
            buildinfo: b"<buildinfo><arch>x86_64</arch><file>example.dsc</file><config>Type: dsc</config></buildinfo>".to_vec(),
            ..AssignJob::default()
        };
        assert_eq!(
            resources.check_assignment(&assign, "x86_64", false),
            Err(RejectReason::InvalidGrant)
        );
        assign.buildinfo = b"<buildinfo><arch>x86_64</arch><file>example.spec</file><config>Type: spec</config></buildinfo>".to_vec();
        assert_eq!(resources.check_assignment(&assign, "x86_64", false), Ok(()));
        let route = resources.admit(assign, |_, route, _, accept| {
            accept()?;
            Ok(route)
        })?;
        assert_eq!(route, Route::Native);
        let burst = ResourceGrant {
            cpu_limit_millis: 1500,
            ..root_grant(12 * MIB)
        };
        assert_eq!(
            resources
                .charge(&burst, Execution::NativeKvm)
                .unwrap()
                .cpu_millis,
            1500
        );
        Ok(())
    }

    #[test]
    fn native_only_routes_pesign_followup_only_after_capability_admission() -> Result<()> {
        let assign = AssignJob {
            buildinfo: b"<buildinfo><arch>x86_64</arch><file>example.spec</file><config>Type: spec</config><followupfile>pesign-repackage.spec</followupfile><followupsteps>1</followupsteps></buildinfo>".to_vec(),
            grant: Some(root_grant(12 * MIB)),
            ..AssignJob::default()
        };
        let resources = native_resources(vector(4000, 16 * MIB, 100 * MIB));
        assert_eq!(
            resources.check_assignment(&assign, "x86_64", false),
            Err(RejectReason::InvalidGrant)
        );
        assert_eq!(resources.check_assignment(&assign, "x86_64", true), Ok(()));
        let route = resources.admit(assign, |_, route, _, accept| {
            accept()?;
            Ok(route)
        })?;
        assert_eq!(route, Route::Native);
        Ok(())
    }

    #[test]
    fn native_full_disk_overflow_is_rejected_without_inflating_advertised_capacity() {
        let capacity = vector(2000, 4 * MIB, u64::MAX);
        let resources = native_resources(capacity);
        let advertised = resources.advertised(capacity);
        assert_eq!(advertised.disk_bytes, u64::MAX - 7 * MIB);
        assert_eq!(
            resources.charge(&root_grant(u64::MAX), Execution::NativeKvm),
            Err(RejectReason::ExceedsCapacity)
        );
        assert_eq!(
            resources.charge(&root_grant(advertised.disk_bytes), Execution::NativeKvm),
            Ok(vector(
                1000,
                2 * MIB,
                7 * MIB + advertised.disk_bytes.div_ceil(2)
            ))
        );
    }

    #[test]
    fn kube_charges_pod_overhead_and_checks_the_cpu_limit_against_capacity() -> Result<()> {
        let capacity = vector(2000, 4 * MIB, 8 * MIB);
        let mut resources = Resources {
            vm: VmType::Kube,
            overhead: vector(0, 0, MIB),
            ..Resources::fixture(capacity, capacity)
        };
        resources.include_runtime_overhead(vector(250, MIB, 0))?;
        let available = resources.advertised(capacity);
        assert_eq!(available, vector(1750, 3 * MIB, 7 * MIB));
        let mut grant = ResourceGrant {
            charged: Some(available),
            jobs: 1,
            cpu_limit_millis: 1750,
        };
        assert_eq!(resources.charge(&grant, Execution::Legacy), Ok(capacity));
        grant.cpu_limit_millis = 1751;
        assert_eq!(
            resources.charge(&grant, Execution::Legacy),
            Err(RejectReason::ExceedsCapacity)
        );
        Ok(())
    }

    #[test]
    fn native_pod_advertises_only_certified_workspace_that_fits_physical_budget() -> Result<()> {
        let native_pod = serde_json::from_value(serde_json::json!({
            "runtime": "obsr-scratch-userns",
            "profile_digest": format!("sha256:{}", "a".repeat(64)),
            "node_name": "scratch",
            "node_uid": "20bd5c94-d2ae-47ea-a29e-484dbc03dc26",
            "broker_url": "https://10.10.0.2:9443",
            "ca": "/ca.pem",
            "identity": "/identity.pem",
            "cpu_request_millis": 1000,
            "cpu_limit_millis": 2000,
            "memory_bytes": 2 * MIB,
            "input_bytes": 4 * MIB,
            "output_bytes": 8 * MIB,
            "preflight_bytes": 4 * MIB,
            "geometry": {
                ((4 * MIB).to_string()): {
                    "length": 5 * MIB, "free_blocks": 1000, "inodes": 256, "journal_blocks": 128
                },
                ((8 * MIB).to_string()): {
                    "length": 20 * MIB, "free_blocks": 2000, "inodes": 256, "journal_blocks": 128
                }
            }
        }))?;
        let capacity = vector(3000, 6 * MIB, 77 * MIB - 1);
        let mut resources = Resources {
            vm: VmType::Kube,
            overhead: vector(0, 0, MIB),
            native_pod: Some(native_pod),
            ..Resources::fixture(capacity, capacity)
        };
        let runtime_overhead = vector(250, MIB, 0);
        // I, A and E cost 5 + 20 + 1 MiB before accounting for either D.
        for (disk_budget, advertised_disk) in [
            (31 * MIB - 1, 0),
            (31 * MIB, 4 * MIB),
            (46 * MIB - 1, 4 * MIB),
            (46 * MIB, 8 * MIB),
        ] {
            resources.capacity.disk_bytes = disk_budget;
            resources.include_runtime_overhead(runtime_overhead)?;
            assert_eq!(
                resources.advertised(resources.remaining([])),
                vector(2750, 5 * MIB, advertised_disk),
                "disk budget {disk_budget}"
            );
        }

        resources.capacity = capacity;
        for (workspace, physical_disk, next_workspace) in
            [(4 * MIB, 31 * MIB, 4 * MIB), (8 * MIB, 46 * MIB, 0)]
        {
            let grant = ResourceGrant {
                charged: Some(vector(1000, 2 * MIB, workspace)),
                jobs: 1,
                cpu_limit_millis: 2000,
            };
            let charge = resources.charge(&grant, Execution::Legacy).unwrap();
            assert_eq!(charge, vector(1250, 3 * MIB, physical_disk));
            assert_eq!(
                resources.advertised(resources.remaining([charge])),
                vector(1500, 2 * MIB, next_workspace),
                "after admitting workspace {workspace}"
            );
        }
        Ok(())
    }

    #[test]
    fn fractional_cpu_limits_and_explicit_capacity_bound() -> Result<()> {
        let mut affinity = CpuSet::new();
        for cpu in [0, 2, 4, 6] {
            affinity.set(cpu);
        }
        let quota = cpu_limit("350000 100000\n")?;
        assert_eq!(cpu_capacity(&affinity, quota, None)?, 3500);
        assert_eq!(cpu_capacity(&affinity, quota, Some(3500))?, 3500);
        assert_eq!(
            cpu_capacity(&affinity, quota, Some(3501))
                .unwrap_err()
                .to_string(),
            "capacity.cpu_millis=3501 exceeds available capacity (3500)"
        );
        assert_eq!(
            cpu_capacity(&affinity, cpu_limit("max 100000\n")?, None)?,
            4000
        );
        affinity.unset(6);
        assert_eq!(cpu_capacity(&affinity, quota, None)?, 3000);
        assert_eq!(cpu_limit("55000 100000\n")?, 550);
        Ok(())
    }

    #[test]
    fn explicit_memory_cannot_overflow_bytes() {
        assert!(configured("memory", Some(u64::MAX), MIB, u64::MAX, 0).is_err());
    }

    proptest! {
        #[test]
        fn resource_ledger_reduces_only_for_live_assignments(
            events in prop::collection::vec((0u8..5, 0usize..8, any::<u64>(), 1u64..200, 1u64..200), 0..128)
        ) {
            let capacity = vector(200, 200, 200);
            let resources = Resources::fixture(capacity, vector(200, 200, 200));
            let mut live = [None; 8];
            for (event, slot, cpu, memory, disk) in events {
                match event {
                    0 if live[slot].is_none() => {
                        let grant = ResourceGrant {
                            charged: Some(vector(cpu % 210, memory, disk)),
                            jobs: 1,
                            cpu_limit_millis: 1000,
                        };
                        let free = resources.remaining(live.iter().copied().flatten());
                        if let Ok(charge) = resources.charge(&grant, Execution::Legacy)
                            && fits(charge, free)
                        {
                            live[slot] = Some(charge);
                        }
                    }
                    1 => live[slot] = None, // Completion or cancellation acknowledged.
                    4 => live.fill(None), // Process restart after cleanup.
                    _ => {} // Disconnect, renewal or duplicate assignment retain the charge.
                }
                let mut occupied = vector(0, 0, 0);
                for charge in live.iter().flatten() {
                    occupied.cpu_millis += charge.cpu_millis;
                    occupied.memory_bytes += charge.memory_bytes;
                    occupied.disk_bytes += charge.disk_bytes;
                }
                prop_assert!(fits(occupied, capacity));
                prop_assert_eq!(
                    resources.remaining(live.iter().copied().flatten()),
                    vector(200 - occupied.cpu_millis, 200 - occupied.memory_bytes, 200 - occupied.disk_bytes),
                );
            }
        }
    }
}
