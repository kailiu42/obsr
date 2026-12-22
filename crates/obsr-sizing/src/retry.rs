use std::{error::Error, fmt};

use obsr_model::types::{EffectivePolicy, FailureClass, ResourceGrant, ResourceVector};

use crate::{SizingParams, bounds};

/// Retry budget consumed by earlier attempts of the same job.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RetryState {
    /// Resource retries already taken (not including a race retry).
    pub resource_retries: u8,
    /// Whether a weak memory or disk classification already caused a retry.
    pub weak_used: bool,
    /// Whether a suspected race already caused a retry.
    pub race_used: bool,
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
    /// The same job already failed with one build thread.
    CannotReduceJobs,
    /// Even a one-thread build was short of memory at the ceiling.
    MemoryCeiling {
        /// Memory granted to the failing build, in bytes.
        previous_bytes: u64,
        /// Maximum grant under current policy and worker capacity, in bytes.
        limit_bytes: u64,
    },
    /// The failed build cannot be retried with more disk.
    DiskCeiling {
        /// Disk granted to the failing build, in bytes.
        previous_bytes: u64,
        /// Maximum grant under current policy and worker capacity, in bytes.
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
            Self::CannotReduceJobs => f.write_str("cannot reduce parallelism below one job"),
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
/// parallelism. Memory and disk grow at most to the effective cap; if a build exhausted
/// memory at the cap, retry with half the parallelism. Disk exhaustion at the cap is final.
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
    let mut jobs = previous
        .jobs
        .min(policy.max_jobs.unwrap_or(u32::MAX))
        .min(u32::try_from((cpu_limit / 1000).max(1)).unwrap_or(u32::MAX));
    if jobs == 0 || cpu_limit == 0 || cap.memory_bytes == 0 || cap.disk_bytes == 0 {
        return Err(RetryStop::NoCapacity);
    }
    let mut memory = previous.charged.memory_bytes.min(cap.memory_bytes);
    let mut disk = previous.charged.disk_bytes.min(cap.disk_bytes);
    match failure {
        FailureClass::MemoryStrong | FailureClass::MemoryWeak => {
            if previous.charged.memory_bytes < cap.memory_bytes {
                let percent = if weak {
                    params.weak_memory_retry_percent
                } else {
                    params.strong_memory_retry_percent
                };
                memory = grow(memory, percent, cap.memory_bytes);
            } else if let Some(lower) = lower_jobs(previous.jobs, jobs) {
                jobs = lower;
            } else {
                return Err(RetryStop::MemoryCeiling {
                    previous_bytes: previous.charged.memory_bytes,
                    limit_bytes: cap.memory_bytes,
                });
            }
        }
        FailureClass::DiskStrong | FailureClass::DiskWeak => {
            if previous.charged.disk_bytes >= cap.disk_bytes {
                return Err(RetryStop::DiskCeiling {
                    previous_bytes: previous.charged.disk_bytes,
                    limit_bytes: cap.disk_bytes,
                });
            }
            disk = grow(disk, params.disk_retry_percent, cap.disk_bytes);
        }
        FailureClass::SuspectedRace => {
            jobs = lower_jobs(previous.jobs, jobs).ok_or(RetryStop::CannotReduceJobs)?;
        }
        FailureClass::Other => return Err(RetryStop::NotResourceFailure),
    }
    if race {
        state.race_used = true;
    } else {
        state.resource_retries += 1;
        state.weak_used |= weak;
    }

    let cpu_limit_millis = cpu_limit.min(u64::from(jobs) * 1000);
    Ok(RetryGrant {
        grant: ResourceGrant {
            jobs,
            cpu_limit_millis,
            charged: ResourceVector {
                cpu_millis: previous.charged.cpu_millis.min(cpu_limit_millis),
                memory_bytes: memory,
                disk_bytes: disk,
            },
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
