use std::collections::HashSet;

use obsr_db::build::workers::{WorkerHardware, WorkerHello, WorkerLinux};
use obsr_model::types::{Arch, ExecutionClass, ResourceVector};
use obsr_proto::worker::v1::{self as wire, Hello};
use obsr_proto::{MAX_WORKER_ID_BYTES, YOCTO_CAPABILITY, YOCTO_PROTOCOL_REVISION};

use crate::telemetry::MAX_BYTES;

const MAX_JOBS: u32 = 65_536;

/// Validates a worker's hello and converts its durable matching capabilities.
///
/// The native architecture is first if advertised, followed by the remaining
/// advertised architectures in order, without duplicates.
#[must_use]
pub fn profile(hello: &Hello) -> Option<WorkerHello> {
    if !valid_worker_id(&hello.worker_id)
        || hello.buildarch.is_empty()
        || hello.slots == 0
        || hello.protocol_revision == 0
    {
        return None;
    }
    let host_arch: Arch = hello.hostarch.parse().ok()?;
    let mut build_arches = Vec::new();
    let mut seen = HashSet::new();
    for value in &hello.buildarch {
        if seen.insert(value.as_str()) {
            build_arches.push(value.parse().ok()?);
        }
    }
    if let Some(native) = build_arches.iter().position(|arch| arch == &host_arch) {
        build_arches[..=native].rotate_right(1);
    }
    // The worker has already accounted for nativeonly when advertising its
    // build arches; a non-host arch can still run without a personality helper.
    let revision_two = hello.protocol_revision >= 2;
    let execution_class = revision_two
        .then(
            || match wire::ExecutionClass::try_from(hello.execution_class) {
                Ok(wire::ExecutionClass::Kvm) => Some(ExecutionClass::Kvm),
                Ok(wire::ExecutionClass::Kata) => Some(ExecutionClass::Kata),
                Ok(wire::ExecutionClass::Container) => Some(ExecutionClass::Container),
                _ => None,
            },
        )
        .flatten();
    Some(WorkerHello {
        capacity: hello
            .capacity
            .as_ref()
            .filter(|_| revision_two)
            .map(|raw| ResourceVector {
                cpu_millis: raw.cpu_millis,
                memory_bytes: known_bytes(raw.memory_bytes),
                disk_bytes: known_bytes(raw.disk_bytes),
            }),
        execution_class,
        // Even an older peer that advertises `yocto` is excluded from the
        // ordinary lane; it cannot negotiate the typed one.
        capabilities: hello
            .capabilities
            .iter()
            .filter(|capability| revision_two || capability.as_str() == YOCTO_CAPABILITY)
            .cloned()
            .collect(),
        worker_id: hello.worker_id.clone(),
        pool: hello.pool.clone(),
        host_arch,
        build_arches,
        hardware: hello.hardware.as_ref().map(|hardware| WorkerHardware {
            cpu_flags: hardware.cpu_flags.clone(),
            processors: hardware.processors,
            jobs: if hardware.jobs <= MAX_JOBS {
                hardware.jobs
            } else {
                0
            },
            memory: known_bytes(hardware.memory),
            swap: known_bytes(hardware.swap),
            disk: known_bytes(hardware.disk),
            nativeonly: hardware.nativeonly,
        }),
        sandbox: hello.sandbox.clone(),
        host_labels: hello.hostlabels.clone(),
        linux: hello.linux.as_ref().map(|linux| WorkerLinux {
            version: linux.version.clone(),
            flavor: linux.flavor.clone(),
        }),
        worker_version: hello.worker_version.clone(),
        protocol_revision: hello.protocol_revision,
        slots: hello.slots,
    })
}

pub(crate) fn supports_yocto(worker: &WorkerHello) -> bool {
    worker.protocol_revision >= YOCTO_PROTOCOL_REVISION
        && worker.capabilities.contains(YOCTO_CAPABILITY)
}

// Sizing treats zero as unknown; don't turn implausible reports into real capacity.
fn known_bytes(bytes: u64) -> u64 {
    if bytes <= MAX_BYTES { bytes } else { 0 }
}

fn valid_worker_id(id: &str) -> bool {
    // Same byte-level grammar as the workers_id_check PostgreSQL constraint.
    let mut bytes = id.bytes();
    id.len() <= MAX_WORKER_ID_BYTES
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(&byte))
}
