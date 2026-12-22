use obsr_model::types::{EffectivePolicy, ResourceVector};

/// Returns a usable profile coefficient. Nonfinite coefficients are treated as missing.
pub(crate) fn nonnegative(value: f64) -> f64 {
    if value.is_finite() {
        value.max(0.0)
    } else {
        0.0
    }
}

/// Rounds a computed requirement up. Rust's float cast saturates, with NaN becoming zero.
pub(crate) fn ceil_bytes(value: f64) -> u64 {
    value.ceil() as u64
}

pub(crate) fn limits(policy: &EffectivePolicy, worker: ResourceVector) -> ResourceVector {
    ResourceVector {
        cpu_millis: worker.cpu_millis.min(policy.cap_cpu.unwrap_or(u64::MAX)),
        memory_bytes: worker
            .memory_bytes
            .min(policy.cap_memory.unwrap_or(u64::MAX)),
        disk_bytes: worker.disk_bytes.min(policy.cap_disk.unwrap_or(u64::MAX)),
    }
}

#[cfg(kani)]
mod verification;
