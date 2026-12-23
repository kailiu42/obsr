use std::{error::Error, fmt};

use obsr_model::types::{EffectivePolicy, FailureClass, ResourceGrant, ResourceVector, RetryState};

use crate::{
    SizingParams, bounds,
    jobs::{self, MILLICORES_PER_CORE},
};

/// Resource dimensions that retry decisions are allowed to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryDimensions {
    /// Allow a memory quota increase.
    pub memory: bool,
    /// Allow a disk quota increase.
    pub disk: bool,
    /// Allow a lower job count and CPU limit.
    pub jobs: bool,
}

impl RetryDimensions {
    /// Allow adjustment of all resource dimensions.
    pub const ALL: Self = Self {
        memory: true,
        disk: true,
        jobs: true,
    };
}

/// Inputs to quota escalation for an already classified failed attempt.
#[derive(Debug, Clone, Copy)]
pub struct RetryInput<'a> {
    /// Grant actually used by the failed attempt.
    pub previous: ResourceGrant,
    /// Failure class chosen by the caller; this kernel does not evaluate evidence.
    pub failure: FailureClass,
    /// Current project/package policy.
    pub policy: &'a EffectivePolicy,
    /// Largest eligible worker's capacity, or a target worker's cap.
    pub worker_capacity: ResourceVector,
    /// Adaptive dimensions; disabled dimensions retain their previous bounds.
    pub dimensions: RetryDimensions,
    /// Prior retries of this job across attempts.
    pub state: RetryState,
    /// One-based number of the failed attempt.
    pub attempt: i32,
    /// Overall attempt limit, including non-resource retries.
    pub max_attempts: i32,
}

/// Escalated grant and consumed retry budget to persist before requeueing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryGrant {
    /// Charged memory and disk are retry floors; jobs is the retry's upper bound.
    pub grant: ResourceGrant,
    /// Budget including this retry.
    pub state: RetryState,
}

/// Why a failed build should not be retried with an adjusted quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetryStop {
    /// No resource or parallelism-related failure was identified.
    NotResourceFailure,
    /// Overall attempt limit reached.
    AttemptLimit,
    /// Resource retry budget exhausted.
    ResourceRetryLimit,
    /// A retry based on weak evidence was already attempted.
    WeakRetryUsed,
    /// A retry based on suspected race was already attempted.
    RaceRetryUsed,
    /// Parallelism is fixed or the same job already failed with one build thread.
    CannotReduceJobs,
    /// Neither memory nor parallelism can be adjusted after memory exhaustion.
    MemoryCeiling {
        /// Memory granted to the failing build, in bytes.
        previous_bytes: u64,
        /// Maximum grant allowed for the retry, in bytes.
        limit_bytes: u64,
    },
    /// The failed build cannot be retried with more disk.
    DiskCeiling {
        /// Disk granted to the failing build, in bytes.
        previous_bytes: u64,
        /// Maximum grant allowed for the retry, in bytes.
        limit_bytes: u64,
    },
    /// The current limits cannot host a build.
    NoCapacity,
}

impl fmt::Display for RetryStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotResourceFailure => f.write_str("no retryable resource failure"),
            Self::AttemptLimit => f.write_str("build attempt limit reached"),
            Self::ResourceRetryLimit => f.write_str("resource retry limit reached"),
            Self::WeakRetryUsed => f.write_str("weak-evidence retry already used"),
            Self::RaceRetryUsed => f.write_str("parallelism retry already used"),
            Self::CannotReduceJobs => f.write_str("cannot reduce parallelism"),
            Self::MemoryCeiling {
                previous_bytes,
                limit_bytes,
            } => write!(
                f,
                "insufficient memory: needs more than {previous_bytes} bytes, limit {limit_bytes} bytes"
            ),
            Self::DiskCeiling {
                previous_bytes,
                limit_bytes,
            } => write!(
                f,
                "insufficient disk: needs more than {previous_bytes} bytes, limit {limit_bytes} bytes"
            ),
            Self::NoCapacity => f.write_str("no eligible capacity for a retry"),
        }
    }
}

impl Error for RetryStop {}

/// Calculates the next grant without changing attempt state or evaluating failure evidence.
///
/// Each successful decision either increases the dimension that failed or strictly lowers
/// parallelism. Memory and disk grow at most to the effective cap; exhaustion at the
/// cap or in a fixed dimension is final unless fewer jobs can address memory exhaustion.
/// Disabled dimensions are retained even if their hard limits change; the caller must
/// apply current hard limits at dispatch.
///
/// # Errors
///
/// Returns a [`RetryStop`] when no adjustment is eligible or the retry budget is exhausted.
pub fn retry(input: RetryInput<'_>, params: &SizingParams) -> Result<RetryGrant, RetryStop> {
    let RetryInput {
        previous,
        failure,
        policy,
        worker_capacity,
        dimensions,
        mut state,
        attempt,
        max_attempts,
    } = input;
    if failure == FailureClass::Other {
        return Err(RetryStop::NotResourceFailure);
    }
    if attempt < 1 || attempt >= max_attempts {
        return Err(RetryStop::AttemptLimit);
    }
    let weak = matches!(failure, FailureClass::MemoryWeak | FailureClass::DiskWeak);
    let race = failure == FailureClass::SuspectedRace;
    if race {
        if state.race_used {
            return Err(RetryStop::RaceRetryUsed);
        }
    } else {
        if state.resource_retries >= params.retry_limit {
            return Err(RetryStop::ResourceRetryLimit);
        }
        if weak && state.weak_used {
            return Err(RetryStop::WeakRetryUsed);
        }
    }

    let cap = bounds::limits(policy, worker_capacity);
    let cpu_limit = previous.cpu_limit_millis.min(cap.cpu_millis);
    let job_ceiling = jobs::jobs_cap(cpu_limit, &[policy.max_jobs]);
    if previous.jobs == 0 || job_ceiling == 0 || cap.memory_bytes == 0 || cap.disk_bytes == 0 {
        return Err(RetryStop::NoCapacity);
    }
    let mut jobs = previous.jobs;
    let mut charged = previous.charged;
    if dimensions.jobs {
        jobs = jobs.min(job_ceiling);
    }
    if dimensions.memory {
        charged.memory_bytes = charged.memory_bytes.min(cap.memory_bytes);
    }
    if dimensions.disk {
        charged.disk_bytes = charged.disk_bytes.min(cap.disk_bytes);
    }
    let reduce_jobs = || {
        if dimensions.jobs {
            lower_jobs(previous.jobs, job_ceiling)
        } else {
            None
        }
    };
    match failure {
        FailureClass::MemoryStrong | FailureClass::MemoryWeak => {
            if dimensions.memory && previous.charged.memory_bytes < cap.memory_bytes {
                let percent = if weak {
                    params.weak_memory_retry_percent
                } else {
                    params.strong_memory_retry_percent
                };
                charged.memory_bytes = grow(charged.memory_bytes, percent, cap.memory_bytes);
            } else if let Some(lower) = reduce_jobs() {
                jobs = lower;
            } else {
                return Err(RetryStop::MemoryCeiling {
                    previous_bytes: previous.charged.memory_bytes,
                    limit_bytes: previous.charged.memory_bytes.min(cap.memory_bytes),
                });
            }
        }
        FailureClass::DiskStrong | FailureClass::DiskWeak => {
            if !dimensions.disk || previous.charged.disk_bytes >= cap.disk_bytes {
                return Err(RetryStop::DiskCeiling {
                    previous_bytes: previous.charged.disk_bytes,
                    limit_bytes: previous.charged.disk_bytes.min(cap.disk_bytes),
                });
            }
            charged.disk_bytes = grow(
                charged.disk_bytes,
                params.disk_retry_percent,
                cap.disk_bytes,
            );
        }
        FailureClass::SuspectedRace => {
            jobs = reduce_jobs().ok_or(RetryStop::CannotReduceJobs)?;
        }
        FailureClass::Other => return Err(RetryStop::NotResourceFailure),
    }
    if race {
        state.race_used = true;
    } else {
        state.resource_retries += 1;
        state.weak_used |= weak;
    }

    let cpu_limit_millis = if dimensions.jobs {
        let cpu_limit = cpu_limit.min(u64::from(jobs) * MILLICORES_PER_CORE);
        charged.cpu_millis = charged.cpu_millis.min(cpu_limit);
        cpu_limit
    } else {
        previous.cpu_limit_millis
    };
    Ok(RetryGrant {
        grant: ResourceGrant {
            jobs,
            cpu_limit_millis,
            charged,
        },
        state,
    })
}

fn lower_jobs(previous: u32, cap: u32) -> Option<u32> {
    (previous > 1).then(|| (previous / 2).max(1).min(cap))
}

pub(crate) fn grow(current: u64, percent: u32, cap: u64) -> u64 {
    let scaled = (u128::from(current) * u128::from(percent)).div_ceil(100);
    scaled.max(u128::from(current) + 1).min(u128::from(cap)) as u64
}

#[cfg(kani)]
mod verification;
