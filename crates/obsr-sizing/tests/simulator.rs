use obsr_model::types::{
    EffectivePolicy, ExecutionClass, FailureClass, ResourceGrant, ResourceVector,
};
use obsr_sizing::{
    SizingParams,
    sim::{BuildCurve, Comparison, Job, JobFailure, Run, Worker, Workload, replay},
};

const GIB: u64 = 1 << 30;

fn resources(cores: u64, memory_gib: u64, disk_gib: u64) -> ResourceVector {
    ResourceVector {
        cpu_millis: cores * 1000,
        memory_bytes: memory_gib * GIB,
        disk_bytes: disk_gib * GIB,
    }
}

fn worker(cores: u64, memory_gib: u64, disk_gib: u64) -> Worker {
    Worker {
        capacity: resources(cores, memory_gib, disk_gib),
        execution_class: ExecutionClass::Kvm,
        capabilities: Default::default(),
    }
}

fn job(job_id: i64, arrival_ms: u64, memory_gib: u64) -> Job {
    Job {
        job_id,
        package: format!("pkg-{job_id}"),
        recipe_type: "spec".to_owned(),
        versrel: None,
        arrival_ms,
        tier: 0,
        tail_seconds: 0,
        static_grant: ResourceGrant {
            charged: resources(1, 4, 4),
            jobs: 1,
            cpu_limit_millis: 1000,
        },
        policy: EffectivePolicy {
            max_jobs: Some(1),
            ..EffectivePolicy::default()
        },
        maxjobs: None,
        curve: BuildCurve {
            memory_base_bytes: memory_gib * GIB,
            memory_per_job_bytes: 0,
            disk_base_bytes: GIB,
            disk_per_job_bytes: 0,
            serial_ms: 100,
            parallel_ms: 0,
            race_above_jobs: None,
        },
    }
}

fn assert_capacity(workload: &Workload, run: &Run) {
    let mut events = Vec::with_capacity(2 * run.attempts.len());
    for (i, attempt) in run.attempts.iter().enumerate() {
        assert!(attempt.started_ms < attempt.finished_ms);
        assert!(attempt.started_ms >= u128::from(workload.jobs[attempt.job].arrival_ms));
        events.push((attempt.started_ms, true, i));
        events.push((attempt.finished_ms, false, i));
    }
    // A release at the same instant precedes a reservation.
    events.sort_unstable();
    let mut used = vec![[0u128; 3]; workload.workers.len()];
    for (_, start, i) in events {
        let attempt = run.attempts[i];
        let amount = attempt.grant.charged;
        let capacity = workload.workers[attempt.worker].capacity;
        let charged = [amount.cpu_millis, amount.memory_bytes, amount.disk_bytes];
        let limits = [
            capacity.cpu_millis,
            capacity.memory_bytes,
            capacity.disk_bytes,
        ];
        for ((used, charge), limit) in used[attempt.worker].iter_mut().zip(charged).zip(limits) {
            if start {
                *used += u128::from(charge);
                assert!(
                    *used <= u128::from(limit),
                    "worker {} oversubscribed at {attempt:?}",
                    attempt.worker,
                );
            } else {
                *used -= u128::from(charge);
            }
        }
    }
}

#[test]
fn synthetic_replay_improves_throughput_within_worker_capacity() {
    let workload: Workload = serde_json::from_str(include_str!("../examples/replay.json"))
        .expect("fixed synthetic workload must be valid JSON");
    let params = SizingParams::default();
    let comparison = replay(&workload, &params);
    assert_eq!(comparison, replay(&workload, &params));
    assert_eq!(comparison.baseline.metrics.makespan_ms, Some(6000));
    assert_eq!(comparison.adaptive.metrics.succeeded_jobs, 5);
    assert_eq!(comparison.adaptive.metrics.memory_coverage, Some(1.0));
    assert!(
        comparison
            .makespan_improvement
            .is_some_and(|gain| gain >= 0.15)
    );

    for run in [&comparison.baseline, &comparison.adaptive] {
        assert_capacity(&workload, run);
        assert_eq!(
            run.attempts
                .iter()
                .map(|attempt| workload.jobs[attempt.job].job_id)
                .collect::<Vec<_>>(),
            [1, 2, 3, 4, 5],
            "ties use build ID, not order in the input",
        );
        assert_eq!(
            run.jobs
                .iter()
                .map(|result| result.job_id)
                .collect::<Vec<_>>(),
            [1, 5, 4, 3, 2],
            "terminal results remain in input order",
        );
    }
}

#[test]
fn first_attempt_metrics_use_true_memory_and_exclude_zero_from_ratio() {
    let mut blocked = job(4, 150, 1);
    blocked.policy.worker_pool = Some("other-pool".to_owned());
    let workload = Workload {
        pool: None,
        workers: vec![worker(1, 8, 20)],
        jobs: vec![job(2, 100, 8), job(1, 100, 2), job(3, 250, 0), blocked],
        max_attempts: 4,
    };
    let result = replay(&workload, &SizingParams::default()).baseline;
    let measured = &result.metrics;
    assert_eq!(measured.total_jobs, 4);
    assert_eq!(measured.succeeded_jobs, 2);
    assert_eq!(measured.sampled_builds, 3);
    assert_eq!(measured.sample_span_ms, Some(200));
    assert_eq!(measured.makespan_ms, Some(300));
    assert_eq!(measured.longest_queued_ms, 100);
    assert_eq!(measured.memory_samples, 3);
    assert_eq!(measured.memory_covered, 2);
    assert_eq!(measured.memory_coverage, Some(2.0 / 3.0));
    assert_eq!(measured.memory_ratio_samples, 2);
    assert_eq!(measured.median_memory_ratio, Some(1.25));
    assert_eq!(measured.first_attempt_ooms, 1);
    assert_eq!(measured.first_attempt_oom_rate, Some(1.0 / 3.0));
    assert_eq!(
        result.jobs[0].failure,
        Some(JobFailure::AttemptFailed(FailureClass::MemoryStrong)),
    );
    assert_eq!(result.jobs[3].failure, Some(JobFailure::Unplaceable));
    assert_eq!(result.jobs[3].finished_ms, 150);
    assert_capacity(&workload, &result);
}

#[test]
fn free_cpu_does_not_override_memory_or_disk_reservations() {
    let mut first = job(1, 0, 1);
    first.static_grant.charged = resources(1, 6, 11);
    let mut memory = job(2, 0, 1);
    memory.static_grant.charged = resources(1, 3, 1);
    let mut disk = job(3, 0, 1);
    disk.static_grant.charged = resources(1, 1, 10);
    let workload = Workload {
        pool: None,
        workers: vec![worker(4, 8, 20)],
        jobs: vec![first, memory, disk],
        max_attempts: 1,
    };
    let baseline = replay(&workload, &SizingParams::default()).baseline;
    assert_capacity(&workload, &baseline);
    assert_eq!(baseline.metrics.succeeded_jobs, 3);
    assert_eq!(
        baseline
            .attempts
            .iter()
            .map(|attempt| attempt.started_ms)
            .collect::<Vec<_>>(),
        [0, 100, 100],
    );
}

#[test]
fn adaptive_retries_use_new_capacity_and_preserve_first_attempt_denominator() {
    let workload = Workload {
        pool: None,
        workers: vec![worker(4, 16, 40)],
        jobs: vec![job(1, 0, 9)],
        max_attempts: 2,
    };
    let comparison = replay(&workload, &SizingParams::default());
    let adaptive = comparison.adaptive;
    assert_eq!(adaptive.jobs.len(), 1);
    assert_eq!(adaptive.jobs[0].failure, None);
    assert_eq!(adaptive.metrics.succeeded_jobs, 1);
    assert_eq!(adaptive.metrics.sampled_builds, 1);
    assert_eq!(adaptive.metrics.first_attempt_oom_rate, Some(1.0));
    assert_eq!(adaptive.metrics.memory_coverage, Some(0.0));
    assert_eq!(adaptive.attempts.len(), 2);
    let first = adaptive.attempts[0];
    let retry = adaptive.attempts[1];
    assert_eq!(first.failure, Some(FailureClass::MemoryStrong));
    assert_eq!(retry.failure, None);
    assert_eq!(retry.attempt, 2);
    assert_eq!(retry.started_ms, first.finished_ms);
    assert!(retry.grant.charged.memory_bytes > first.grant.charged.memory_bytes);
    assert_eq!(comparison.makespan_improvement, None);
    assert_capacity(&workload, &adaptive);
}

#[test]
fn no_placement_or_retry_at_limit_yields_an_explicit_terminal_outcome() {
    let mut no_grant = job(1, 100, 1);
    no_grant.policy.cap_cpu = Some(0);
    let mut capped = job(2, 100, 9);
    capped.policy.cap_memory = Some(8 * GIB);
    let workload = Workload {
        pool: None,
        workers: vec![worker(4, 16, 40)],
        jobs: vec![no_grant, capped],
        max_attempts: i32::MAX,
    };
    let adaptive = replay(&workload, &SizingParams::default()).adaptive;
    assert_eq!(adaptive.metrics.sampled_builds, 1);
    assert_eq!(adaptive.attempts.len(), 1, "neither job can retry");
    assert_eq!(adaptive.jobs[0].failure, Some(JobFailure::Unplaceable));
    assert_eq!(
        adaptive.jobs[1].failure,
        Some(JobFailure::AttemptFailed(FailureClass::MemoryStrong)),
    );
    assert_capacity(&workload, &adaptive);

    let mut no_workers = workload;
    no_workers.workers.clear();
    let unknown = replay(&no_workers, &SizingParams::default()).adaptive;
    assert_eq!(unknown.metrics.total_jobs, 2);
    assert_eq!(unknown.metrics.sampled_builds, 0);
    assert_eq!(unknown.metrics.sample_span_ms, None);
    assert_eq!(unknown.metrics.memory_coverage, None);
    assert_eq!(unknown.metrics.median_memory_ratio, None);
    assert_eq!(unknown.metrics.first_attempt_oom_rate, None);
    assert!(
        unknown
            .jobs
            .iter()
            .all(|job| job.failure == Some(JobFailure::Unplaceable))
    );
}

#[test]
fn virtual_completion_time_can_exceed_u64_without_wrapping() {
    let mut long = job(1, u64::MAX, 1);
    long.curve.serial_ms = u64::MAX;
    long.curve.parallel_ms = u64::MAX;
    let workload = Workload {
        pool: None,
        workers: vec![worker(1, 8, 20)],
        jobs: vec![long],
        max_attempts: 1,
    };
    let comparison = replay(&workload, &SizingParams::default());
    for run in [&comparison.baseline, &comparison.adaptive] {
        assert_eq!(run.metrics.makespan_ms, Some(2 * u128::from(u64::MAX)));
        assert_eq!(run.jobs[0].finished_ms, 3 * u128::from(u64::MAX));
        assert_capacity(&workload, run);
    }
    let encoded = serde_json::to_string(&comparison).expect("serialize large virtual times");
    let decoded: Comparison =
        serde_json::from_str(&encoded).expect("deserialize large virtual times");
    assert_eq!(comparison, decoded);
}

#[test]
fn reserved_job_runs_first_and_only_known_early_jobs_backfill() {
    let workload: Workload = serde_json::from_str(include_str!("../examples/packing.json"))
        .expect("packing workload must be valid JSON");
    let comparison = replay(&workload, &SizingParams::default());
    let start = |job_id| {
        comparison
            .adaptive
            .attempts
            .iter()
            .find(|attempt| workload.jobs[attempt.job].job_id == job_id)
            .expect("fixture job must be dispatched")
            .started_ms
    };
    assert_eq!(start(5), 351_000, "learned short job should backfill");
    assert_eq!(start(3), 1_300_000, "hold waits for actual free capacity");
    for (job_id, reason) in [
        (4, "unknown duration"),
        (6, "predicted finish equals reservation start"),
        (7, "higher-tier arrival cannot displace a reserved job"),
    ] {
        assert!(start(job_id) > start(3), "job {job_id}: {reason}");
    }
    assert_eq!(comparison.adaptive.metrics.longest_queued_ms, 1_299_999);
    assert_capacity(&workload, &comparison.adaptive);
}

#[test]
fn reserved_job_has_priority_only_on_its_held_worker() {
    let params: SizingParams = serde_json::from_str(r#"{"starvation_wait_seconds":1}"#)
        .expect("short starvation wait is valid");
    let mut worker_a = worker(2, 16, 40);
    worker_a.capabilities.insert("a".to_owned());
    let mut worker_b = worker(2, 16, 40);
    worker_b.capabilities.insert("b".to_owned());

    let mut blocker_a = job(1, 0, 1);
    blocker_a.policy.capabilities.insert("a".to_owned());
    blocker_a.curve.serial_ms = 5000;
    let mut blocker_b = job(2, 0, 1);
    blocker_b.policy.capabilities.insert("b".to_owned());
    blocker_b.curve.serial_ms = 2000;

    let mut large = job(3, 1, 1);
    large.policy.max_jobs = Some(2);
    large.static_grant.charged = resources(2, 4, 4);
    large.static_grant.jobs = 2;
    large.static_grant.cpu_limit_millis = 2000;
    let mut high = job(4, 2000, 1);
    high.tier = 1;
    let mut other = job(5, 2500, 1);
    other.policy.capabilities.insert("a".to_owned());
    let mut workload = Workload {
        pool: None,
        workers: vec![worker_a, worker_b],
        jobs: vec![blocker_a, blocker_b, large, high, other],
        max_attempts: 1,
    };

    // The blockers have identical estimates, so the hold goes to A by worker order.
    // B frees first in both runs; only the high-tier job's duration changes.
    for (high_duration, large_placement, other_start) in
        [(4000, (0, 5000), 5100), (100, (1, 2100), 2500)]
    {
        workload.jobs[3].curve.serial_ms = high_duration;
        let adaptive = replay(&workload, &params).adaptive;
        let placement = |job| {
            let attempt = adaptive
                .attempts
                .iter()
                .find(|attempt| attempt.job == job)
                .expect("queued job should dispatch");
            (attempt.worker, attempt.started_ms)
        };
        assert_eq!(placement(3), (1, 2000), "B follows normal tier order");
        assert_eq!(
            placement(2),
            large_placement,
            "high duration {high_duration}"
        );
        assert_eq!(
            placement(4),
            (0, other_start),
            "A stays fenced only until the large job dispatches",
        );
        assert_eq!(adaptive.metrics.succeeded_jobs, workload.jobs.len());
        assert_capacity(&workload, &adaptive);
    }
}

#[test]
fn queue_tier_and_tail_control_overtaking_only_in_adaptive_mode() {
    let mut head = job(1, 0, 1);
    head.tail_seconds = 100;
    let mut wider = job(2, 0, 1);
    wider.policy.max_jobs = Some(2);
    let mut workload = Workload {
        pool: None,
        workers: vec![worker(4, 16, 40)],
        jobs: vec![head, wider],
        max_attempts: 1,
    };
    let params = SizingParams::default();
    for (tier, tail, expected) in [(0, 49, 0), (0, 50, 1), (1, 0, 1)] {
        workload.jobs[1].tier = tier;
        workload.jobs[1].tail_seconds = tail;
        let comparison = replay(&workload, &params);
        assert_eq!(comparison.baseline.attempts[0].job, 0);
        assert_eq!(
            comparison.adaptive.attempts[0].job, expected,
            "tier={tier}, tail={tail}",
        );
    }
}

#[test]
fn expired_hold_releases_unknown_backfill() {
    let params: SizingParams = serde_json::from_str(
        r#"{"starvation_wait_seconds":1,"reservation_grace_seconds":1,"default_duration_seconds":4}"#,
    )
    .expect("short replay timings are valid");
    let mut blocker = job(1, 0, 1);
    blocker.curve.serial_ms = 10_000;
    let mut reserved = job(2, 1, 1);
    reserved.policy.max_jobs = Some(2);
    let workload = Workload {
        pool: None,
        workers: vec![worker(2, 16, 40)],
        jobs: vec![blocker, reserved, job(3, 1500, 1)],
        max_attempts: 1,
    };
    let adaptive = replay(&workload, &params).adaptive;
    let backfill = adaptive
        .attempts
        .iter()
        .find(|attempt| attempt.job == 2)
        .expect("the small job fits after the hold expires");
    assert_eq!(backfill.started_ms, 6_999);
    assert_capacity(&workload, &adaptive);
}

#[test]
fn reservation_bounds_wait_under_randomized_staggered_load() {
    let params: SizingParams = serde_json::from_str(r#"{"starvation_wait_seconds":1}"#)
        .expect("short starvation wait is valid");
    let mut seed = 0x7bb2_ef93_08c4_21ddu64;
    let mut jitter = |upper| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % upper
    };
    for case in 0..16 {
        let mut first = job(1, 0, 1);
        first.curve.serial_ms = 4000 + jitter(1000);
        let mut second = job(2, 1000, 1);
        second.curve.serial_ms = 4000 + jitter(1000);
        let both_finish = first
            .curve
            .serial_ms
            .max(second.arrival_ms + second.curve.serial_ms);

        let mut large = job(3, 1500, 1);
        large.static_grant.charged.cpu_millis = 2000;
        large.static_grant.cpu_limit_millis = 2000;
        large.static_grant.jobs = 2;
        large.policy.max_jobs = Some(2);
        large.tail_seconds = 100;

        let mut jobs = vec![first, second, large];
        let mut arrival = 2000;
        for id in 4..84 {
            let mut small = job(id, arrival, 1);
            small.curve.serial_ms = 4000 + jitter(1000);
            small.tail_seconds = jitter(200);
            jobs.push(small);
            arrival += 100 + jitter(500);
        }
        let workload = Workload {
            pool: None,
            workers: vec![worker(2, 16, 40)],
            jobs,
            max_attempts: 1,
        };
        let Comparison {
            baseline, adaptive, ..
        } = replay(&workload, &params);
        let large_start = |run: &Run| {
            run.attempts
                .iter()
                .find(|attempt| attempt.job == 2)
                .expect("large job fits the idle worker")
                .started_ms
        };
        assert_eq!(
            large_start(&adaptive),
            u128::from(both_finish),
            "case {case}: the reservation drains both staggered slots",
        );
        assert!(
            large_start(&baseline) > large_start(&adaptive),
            "case {case}: unrestricted backfill keeps the static job waiting",
        );
        assert_eq!(adaptive.metrics.succeeded_jobs, workload.jobs.len());
        assert_capacity(&workload, &adaptive);
    }
}
