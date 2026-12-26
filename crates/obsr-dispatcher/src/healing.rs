//! Server-side failure attribution and bounded retry decisions.

use std::{fmt::Write as _, num::NonZeroU32};

use obsr_db::build::{
    BuildError,
    jobs::{JobAttempt, PgBuildJobs, RetryContext},
    workers::{PgWorkers, WorkerHello, WorkerRepository},
};
use obsr_model::types::{
    BuildOutcome, ExecutionClass, FailureClass, FailureResolution, GrantRecord, ResourceTelemetry,
    ResourceVector, SizingMode,
};
use obsr_sizing::{ClassifyInput, RetryGrant, RetryInput, RetryStop, classify, retry};

use crate::matching::JobLane;
use crate::{Gateway, maintenance, sizing};

pub(crate) fn attribute(
    grant: &GrantRecord,
    outcome: &BuildOutcome,
    sample: &mut ResourceTelemetry,
    disk_evictions: Option<u32>,
) {
    let verified_jobs = grant
        .decision
        .as_ref()
        .and_then(|decision| decision.inputs["verified_jobs"].as_u64())
        .and_then(|jobs| u32::try_from(jobs).ok());
    // First-generation KVM supplies only guest log evidence on failure.
    // Host counters are not evidence that the guest exhausted a grant.
    let kvm = grant.execution_class == ExecutionClass::Kvm;
    let oom_kills = if kvm { sample.oom_kills.take() } else { None };
    let disk_peak = if kvm { sample.disk_peak.take() } else { None };
    sample.failure_class = classify(ClassifyInput {
        outcome,
        actual: grant.actual,
        telemetry: sample,
        disk_evictions: if kvm { None } else { disk_evictions },
        verified_jobs,
    });
    if kvm {
        sample.oom_kills = oom_kills;
        sample.disk_peak = disk_peak;
    }
}

pub(crate) async fn resolution(
    g: &Gateway,
    job: JobAttempt,
    lane: JobLane,
    grant: &GrantRecord,
    sample: &ResourceTelemetry,
) -> Result<Option<FailureResolution>, BuildError> {
    let settings = &g.0.settings.sizing;
    if grant.mode != SizingMode::Enforce
        || g.0.sizing.mode(settings, &grant.pool, 2) != SizingMode::Enforce
    {
        return Ok(None);
    }
    let dimensions = sizing::dimensions(settings, &grant.pool);
    let failure = match sample.failure_class {
        None => return Ok(None),
        Some(FailureClass::Other) => {
            let race_signal = sample
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.log_features)
                .is_some_and(|features| features.suspected_race == Some(true));
            if dimensions.jobs && grant.actual.jobs == 1 && race_signal {
                return Ok(Some(stop(RetryStop::CannotReduceJobs)));
            }
            return Ok(None);
        }
        Some(failure) => failure,
    };
    let context = {
        let mut conn = g.0.db.pool().acquire().await?;
        PgBuildJobs.retry_context(&mut conn, job).await?
    };
    let Some(context) = context else {
        return Ok(None);
    };
    let input = RetryInput {
        previous: grant.actual,
        failure,
        policy: &context.policy,
        worker_capacity: ResourceVector::default(),
        state: context.state,
        attempt: i32::try_from(job.attempt.get()).map_err(|_| BuildError::InvalidInput)?,
        max_attempts: context.max_attempts,
        dimensions,
    };
    let allowed = |worker: &WorkerHello| {
        worker.build_arches.contains(&context.arch)
            && !context.badhosts.contains(&worker.worker_id)
            && lane.admit(&context.policy, worker).is_ok()
    };
    // A worker may register after the last load sample. In that case, read
    // liveness once instead of using a snapshot that predates this attempt.
    let cached = g.0.sizing.online_workers().filter(|workers| {
        workers
            .iter()
            .any(|worker| worker.worker_id == context.worker_id)
    });
    let selected = if let Some(workers) = cached {
        select(g, input, workers.iter().filter(|w| allowed(w)))
    } else if let Some(workers) = maintenance::online_workers(g).await? {
        select(g, input, workers.iter().filter(|w| allowed(w)))
    } else {
        let reporter = reporter(g, &context).await?;
        select(g, input, reporter.iter().filter(|w| allowed(w)))
    };
    Ok(Some(match selected {
        Ok(next) => {
            let Some(jobs_cap) = NonZeroU32::new(next.grant.jobs) else {
                return Ok(Some(stop(RetryStop::NoCapacity)));
            };
            // A disabled dimension uses the destination worker's static quota.
            let floor = ResourceVector {
                cpu_millis: 0,
                memory_bytes: if dimensions.memory {
                    next.grant.charged.memory_bytes
                } else {
                    0
                },
                disk_bytes: if dimensions.disk {
                    next.grant.charged.disk_bytes
                } else {
                    0
                },
            };
            let mut reason = format!("{}: retry with up to -j{jobs_cap}", failure.as_str());
            if dimensions.memory {
                let _ = write!(reason, ", at least {} bytes of memory", floor.memory_bytes);
            }
            if dimensions.disk {
                let _ = write!(reason, ", at least {} bytes of disk", floor.disk_bytes);
            }
            FailureResolution::Retry {
                state: next.state,
                floor,
                jobs_cap,
                reason,
            }
        }
        Err(reason) => stop(reason),
    }))
}

async fn reporter(g: &Gateway, context: &RetryContext) -> Result<Option<WorkerHello>, BuildError> {
    let mut conn = g.0.db.pool().acquire().await?;
    Ok(PgWorkers
        .get(&mut conn, &context.worker_id)
        .await?
        .filter(|worker| worker.disabled_at.is_none())
        .map(|worker| worker.hello))
}

fn select<'a>(
    g: &Gateway,
    input: RetryInput<'_>,
    workers: impl Iterator<Item = &'a WorkerHello>,
) -> Result<RetryGrant, RetryStop> {
    let quota = |charge: ResourceVector| match input.failure {
        FailureClass::MemoryStrong | FailureClass::MemoryWeak => charge.memory_bytes,
        FailureClass::DiskStrong | FailureClass::DiskWeak => charge.disk_bytes,
        _ => 0,
    };
    let previous = quota(input.previous.charged);
    let rank = |grant: RetryGrant| {
        let bytes = quota(grant.grant.charged);
        (bytes > previous, grant.grant.jobs, bytes)
    };
    let stop_limit = |reason| match reason {
        RetryStop::MemoryCeiling { limit_bytes, .. }
        | RetryStop::DiskCeiling { limit_bytes, .. } => limit_bytes,
        _ => 0,
    };
    let mut best: Option<RetryGrant> = None;
    let mut failure = RetryStop::NoCapacity;
    for capacity in workers.filter_map(WorkerHello::effective_capacity) {
        match retry(
            RetryInput {
                worker_capacity: capacity,
                ..input
            },
            &g.0.sizing.params,
        ) {
            Ok(next) if best.is_none_or(|best| rank(next) > rank(best)) => best = Some(next),
            Err(reason)
                if failure == RetryStop::NoCapacity || stop_limit(reason) > stop_limit(failure) =>
            {
                failure = reason;
            }
            _ => {}
        }
    }
    best.ok_or(failure)
}

fn stop(reason: RetryStop) -> FailureResolution {
    FailureResolution::Stop {
        reason: reason.to_string(),
    }
}
