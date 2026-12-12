use std::cmp::Ordering;

use obsr_buildrecipe::version::{VersionMode, rpm};
use obsr_db::build::workers::{WorkerHardware, WorkerLinux};
use obsr_model::{
    types::Arch,
    xml::constraints::{
        Constraint, ConstraintConditions, ConstraintSize, ConstraintText, Constraints,
        HardwareConstraint, HardwareConstraints, LinuxConstraint, Sandbox,
    },
};

use super::{
    profile::WorkerProfile,
    size::{minimum_bytes, minimum_count},
};

pub(super) fn matches(
    constraints: &Constraints,
    worker: &WorkerProfile<'_>,
    arch: &Arch,
    package: &str,
    secure_sandboxes: &[String],
) -> bool {
    let mut rules = Requirements::default();
    rules.overlay(&constraints.rules);
    let short_package = package.split_once('.').map_or(package, |(short, _)| short);
    for overwrite in &constraints.overwrites {
        if applies(&overwrite.conditions, arch, package, short_package) {
            rules.overlay(&overwrite.rules);
        }
    }
    rules.matches(worker, secure_sandboxes)
}

fn applies(conditions: &ConstraintConditions, arch: &Arch, package: &str, short: &str) -> bool {
    (conditions.arches.is_empty() || conditions.arches.contains(arch))
        && (conditions.packages.is_empty()
            || conditions
                .packages
                .iter()
                .any(|name| name == package || name == short))
}

#[derive(Default)]
struct Requirements<'rules> {
    labels: &'rules [Constraint],
    sandboxes: &'rules [Constraint],
    linux: Option<LinuxRequirements<'rules>>,
    hardware: Option<HardwareRequirements<'rules>>,
}

impl<'rules> Requirements<'rules> {
    // OBS replaces whole lists, but recursively overlays fields of nested
    // sections. Keep references to their winning layers without cloning them.
    fn overlay(&mut self, rules: &'rules [Constraint]) {
        for rule in rules {
            match rule {
                Constraint::HostLabel(_) => self.labels = rules,
                Constraint::Sandbox(_) => self.sandboxes = rules,
                Constraint::Linux(linux) => self.linux.get_or_insert_default().overlay(linux),
                Constraint::Hardware(hardware) => {
                    self.hardware.get_or_insert_default().overlay(hardware);
                }
                _ => {}
            }
        }
    }

    fn matches(&self, worker: &WorkerProfile<'_>, secure_sandboxes: &[String]) -> bool {
        self.labels.iter().all(|rule| match rule {
            Constraint::HostLabel(label) => text_matches(label, worker.labels),
            _ => true,
        }) && self.sandboxes.iter().all(|rule| match rule {
            Constraint::Sandbox(sandbox) => sandbox_matches(
                sandbox.kind,
                sandbox.exclude == Some(true),
                worker.sandbox,
                secure_sandboxes,
            ),
            _ => true,
        }) && self
            .linux
            .as_ref()
            .is_none_or(|rules| worker.linux.is_some_and(|linux| rules.matches(linux)))
            && self.hardware.as_ref().is_none_or(|rules| {
                worker
                    .hardware
                    .is_some_and(|hardware| rules.matches(hardware))
            })
    }
}

fn text_matches(requirement: &ConstraintText, worker_values: &[String]) -> bool {
    worker_values.contains(&requirement.name) != (requirement.exclude == Some(true))
}

pub(super) fn sandbox_matches(
    kind: Sandbox,
    exclude: bool,
    worker: &str,
    secure_sandboxes: &[impl AsRef<str>],
) -> bool {
    // The oracle expands `secure` only for a positive requirement. In an
    // exclusion it compares the worker's literal sandbox name, like any other.
    if kind == Sandbox::Secure && !exclude {
        return secure_sandboxes.iter().any(|name| name.as_ref() == worker);
    }
    let expected = match kind {
        Sandbox::Chroot => "chroot",
        Sandbox::Lxc => "lxc",
        Sandbox::Kvm => "kvm",
        Sandbox::Xen => "xen",
        Sandbox::Secure => "secure",
        _ => return false,
    };
    (worker == expected) != exclude
}

#[derive(Default)]
struct LinuxRequirements<'rules> {
    flavor: Option<&'rules str>,
    version: Option<VersionBounds<'rules>>,
}

impl<'rules> LinuxRequirements<'rules> {
    fn overlay(&mut self, linux: &'rules LinuxConstraint) {
        if let Some(flavor) = linux.flavor.as_deref() {
            self.flavor = Some(flavor);
        }
        if let Some(version) = &linux.version {
            let bounds = self.version.get_or_insert_default();
            if let Some(min) = version.min.as_deref() {
                bounds.min = Some(min);
            }
            if let Some(max) = version.max.as_deref() {
                bounds.max = Some(max);
            }
        }
    }

    fn matches(&self, linux: &WorkerLinux) -> bool {
        self.flavor
            .filter(|value| meaningful_linux_text(value))
            .is_none_or(|flavor| flavor == linux.flavor)
            && self
                .version
                .as_ref()
                .is_none_or(|bounds| !linux.version.is_empty() && bounds.contains(&linux.version))
    }
}

#[derive(Default)]
struct VersionBounds<'rules> {
    min: Option<&'rules str>,
    max: Option<&'rules str>,
}

impl VersionBounds<'_> {
    fn contains(&self, version: &str) -> bool {
        let compare = |bound: &str| rpm(version.as_bytes(), bound.as_bytes(), VersionMode::Full);
        self.min
            .filter(|value| meaningful_linux_text(value))
            .is_none_or(|min| compare(min) != Ordering::Less)
            && self
                .max
                .filter(|value| meaningful_linux_text(value))
                .is_none_or(|max| compare(max) != Ordering::Greater)
    }
}

fn meaningful_linux_text(value: &str) -> bool {
    // Perl treats these two spellings as false in the oracle.
    !value.is_empty() && value != "0"
}

#[derive(Default)]
struct HardwareRequirements<'rules> {
    flags: &'rules [ConstraintText],
    processors: Option<&'rules str>,
    jobs: Option<&'rules str>,
    disk: Option<&'rules ConstraintSize>,
    memory: Option<&'rules ConstraintSize>,
    memory_per_job: Option<&'rules ConstraintSize>,
    physical_memory: Option<&'rules ConstraintSize>,
}

impl<'rules> HardwareRequirements<'rules> {
    fn overlay(&mut self, hardware: &'rules HardwareConstraints) {
        for rule in &hardware.rules {
            match rule {
                HardwareConstraint::Cpu(cpu) if !cpu.flags.is_empty() => self.flags = &cpu.flags,
                HardwareConstraint::Processors(count) => self.processors = Some(count),
                HardwareConstraint::Jobs(count) => self.jobs = Some(count),
                HardwareConstraint::Disk(resource) => self.disk = Some(&resource.size),
                HardwareConstraint::Memory(resource) => self.memory = Some(&resource.size),
                HardwareConstraint::MemoryPerJob(resource) => {
                    self.memory_per_job = Some(&resource.size);
                }
                HardwareConstraint::PhysicalMemory(resource) => {
                    self.physical_memory = Some(&resource.size);
                }
                _ => {}
            }
        }
    }

    fn matches(&self, hardware: &WorkerHardware) -> bool {
        let count_ok = |req: Option<&str>, count| {
            req.is_none_or(|req| minimum_count(req).is_some_and(|min| min <= u64::from(count)))
        };
        let size_ok = |req: Option<&ConstraintSize>, jobs, capacity| {
            req.is_none_or(|req| minimum_bytes(req, jobs).is_some_and(|min| min <= capacity))
        };
        let memory = hardware.memory.saturating_add(hardware.swap);
        count_ok(self.processors, hardware.processors)
            && count_ok(self.jobs, hardware.jobs)
            && size_ok(self.disk, 1, hardware.disk)
            && size_ok(self.memory, 1, memory)
            && size_ok(self.memory_per_job, hardware.jobs, memory)
            && size_ok(self.physical_memory, 1, hardware.memory)
            && self
                .flags
                .iter()
                .all(|flag| text_matches(flag, &hardware.cpu_flags))
    }
}
