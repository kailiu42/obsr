use obsr_model::types::{EffectivePolicy, ResourceVector};

/// Treats nonfinite profile coefficients as missing.
pub(crate) fn coefficient(value: Option<f64>) -> Option<f64> {
    value.filter(|n| n.is_finite()).map(nonnegative)
}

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

/// Preserve an integer floor when a profile stores its bound as a float.
pub(crate) fn bytes_as_upper_bound(value: u64) -> f64 {
    let rounded = value as f64;
    if (rounded as u64) < value {
        rounded.next_up()
    } else {
        rounded
    }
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
