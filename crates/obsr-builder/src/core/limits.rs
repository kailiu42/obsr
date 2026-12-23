// SPDX-License-Identifier: GPL-2.0-or-later

use obsr_proto::builder::{
    MAX_CHUNK_BYTES,
    v1::{self, build_limits},
};

use super::ValidationError;

/// Explicit runtime ceilings and effective build parallelism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Hard CPU ceiling, in thousandths of a core.
    pub cpu_limit_millis: u64,
    /// Hard memory ceiling in bytes.
    pub memory_bytes: u64,
    /// Hard writable root ceiling in bytes.
    pub disk_bytes: u64,
    /// Number of jobs after applying the project cap.
    pub jobs: u32,
}

/// Compute the exclusive end of a span only if it fits within the limit.
#[must_use]
pub fn checked_span(offset: u64, size: u64, limit: u64) -> Option<u64> {
    offset.checked_add(size).filter(|end| *end <= limit)
}

/// Bound a contiguous file or log chunk before copying it into staging.
#[must_use]
pub fn checked_chunk_end(next: u64, offset: u64, len: usize, limit: u64) -> Option<u64> {
    if next != offset || len > MAX_CHUNK_BYTES {
        return None;
    }
    checked_span(offset, len as u64, limit)
}

pub(super) fn validate_budget(
    limits: &v1::BuildLimits,
    options: Option<&v1::BuildOptions>,
) -> Result<Budget, ValidationError> {
    type InputBudget = build_limits::Budget;
    let (cpu, memory, disk, jobs) = match limits.budget.as_ref() {
        Some(InputBudget::Grant(grant)) => {
            let charged = grant
                .charged
                .as_ref()
                .ok_or(ValidationError::Limit("charged resources"))?;
            if charged.cpu_millis == 0 || charged.cpu_millis > grant.cpu_limit_millis {
                return Err(ValidationError::Limit("CPU charge"));
            }
            (
                grant.cpu_limit_millis,
                charged.memory_bytes,
                charged.disk_bytes,
                grant.jobs,
            )
        }
        Some(InputBudget::StaticBudget(budget)) => (
            budget.cpu_limit_millis,
            budget.memory_bytes,
            budget.disk_bytes,
            budget.jobs,
        ),
        None => return Err(ValidationError::Limit("budget")),
    };
    for (value, field) in [
        (cpu, "CPU"),
        (memory, "memory"),
        (disk, "disk"),
        (u64::from(jobs), "jobs"),
        (limits.max_log_bytes, "log bytes"),
        (limits.max_output_bytes, "output bytes"),
        (u64::from(limits.max_output_files), "output files"),
        (limits.wall_timeout_ms, "wall timeout"),
        (limits.log_idle_timeout_ms, "log idle timeout"),
        (limits.handshake_timeout_ms, "handshake timeout"),
        (limits.heartbeat_timeout_ms, "heartbeat timeout"),
    ] {
        if value == 0 {
            return Err(ValidationError::Limit(field));
        }
    }
    if checked_span(disk, limits.max_output_bytes, u64::MAX).is_none() {
        return Err(ValidationError::Limit("disk and output bytes"));
    }

    let max_jobs = options
        .and_then(|options| options.tools.as_ref())
        .and_then(|tools| tools.max_jobs);
    if max_jobs == Some(0) {
        return Err(ValidationError::Limit("project jobs"));
    }
    Ok(Budget {
        cpu_limit_millis: cpu,
        memory_bytes: memory,
        disk_bytes: disk,
        jobs: max_jobs.map_or(jobs, |cap| jobs.min(cap)),
    })
}
