use obsr_model::types::{
    BuildOutcome, EffectivePolicy, ExecutionClass, FailureClass, ProfileSample, ResourceGrant,
    ResourceVector, RetryState,
};
use obsr_sizing::{RetryDimensions, RetryInput, SizingParams, fit, packing_score, retry};
use proptest::prelude::*;

fn vector() -> impl Strategy<Value = ResourceVector> {
    let dim = || prop_oneof![Just(0), Just(1), Just(u64::MAX), any::<u64>()];
    (dim(), dim(), dim()).prop_map(|(cpu_millis, memory_bytes, disk_bytes)| ResourceVector {
        cpu_millis,
        memory_bytes,
        disk_bytes,
    })
}

fn failure() -> impl Strategy<Value = FailureClass> {
    const FAILURES: &[FailureClass] = &[
        FailureClass::MemoryStrong,
        FailureClass::MemoryWeak,
        FailureClass::DiskStrong,
        FailureClass::DiskWeak,
        FailureClass::SuspectedRace,
        FailureClass::Other,
    ];
    prop::sample::select(FAILURES)
}

fn sample() -> impl Strategy<Value = ProfileSample> {
    let measurement = || prop::option::of(prop_oneof![Just(0), Just(u64::MAX), any::<u64>()]);
    (
        any::<i64>(),
        prop_oneof![Just(BuildOutcome::Succeeded), Just(BuildOutcome::Failed)],
        prop::option::of(failure()),
        prop::option::of((prop_oneof![Just(0), any::<u32>()], vector())),
        measurement(),
        measurement(),
        measurement(),
        measurement(),
    )
        .prop_map(
            |(job_id, outcome, failure_class, grant, wall, cpu, memory, disk)| ProfileSample {
                job_id,
                attempt: 1,
                recipe_type: String::new(),
                execution_class: ExecutionClass::Container,
                versrel: None,
                outcome,
                failure_class,
                grant: grant.map(|(jobs, charged)| ResourceGrant {
                    jobs,
                    charged,
                    cpu_limit_millis: charged.cpu_millis,
                }),
                main_wall_ms: wall,
                main_cpu_ms: cpu,
                setup_ms: None,
                post_ms: None,
                working_set_peak: memory,
                memory_peak: None,
                disk_peak: disk,
                oom_kills: None,
                quality: None,
            },
        )
}

proptest! {
    #[test]
    fn fit_is_finite_and_deterministic_for_missing_or_extreme_samples(
        samples in prop::collection::vec(sample(), 0..30),
    ) {
        let profile = fit(&samples);
        for value in [
            profile.serial_ms, profile.parallel_ms, profile.mem_base, profile.mem_per_job,
            profile.disk_bound, profile.confidence,
        ].into_iter().flatten() {
            prop_assert!(value.is_finite() && value >= 0.0);
        }
        prop_assert_eq!(profile, fit(&samples));
    }

    #[test]
    fn retries_progress_and_terminate(
        charged in vector(),
        capacity in vector(),
        caps in vector(),
        cpu_limit_millis in any::<u64>(),
        max_jobs in any::<u32>(),
        jobs in any::<u32>(),
        failures in prop::collection::vec(failure(), 5..12),
    ) {
        let policy = EffectivePolicy {
            cap_cpu: Some(caps.cpu_millis),
            cap_memory: Some(caps.memory_bytes),
            cap_disk: Some(caps.disk_bytes),
            max_jobs: Some(max_jobs),
            ..EffectivePolicy::default()
        };
        let mut grant = ResourceGrant { charged, jobs, cpu_limit_millis };
        let mut state = RetryState::default();
        let mut count = 0;
        let params = SizingParams::default();
        for failure in failures {
            let input = RetryInput { previous: grant, failure, policy: &policy,
                worker_capacity: capacity, dimensions: RetryDimensions::ALL,
                state, attempt: count + 1, max_attempts: i32::MAX };
            let result = retry(input, &params);
            prop_assert_eq!(result, retry(input, &params));
            let Ok(result) = result else { continue };
            let next = result.grant;
            prop_assert!(next.jobs > 0 && next.jobs <= max_jobs);
            prop_assert!(next.cpu_limit_millis <= caps.cpu_millis.min(capacity.cpu_millis));
            prop_assert!(next.charged.cpu_millis <= next.cpu_limit_millis);
            prop_assert!(next.charged.memory_bytes <= caps.memory_bytes.min(capacity.memory_bytes));
            prop_assert!(next.charged.disk_bytes <= caps.disk_bytes.min(capacity.disk_bytes));
            match failure {
                FailureClass::MemoryStrong | FailureClass::MemoryWeak => {
                    prop_assert!(next.charged.memory_bytes > grant.charged.memory_bytes || next.jobs < grant.jobs);
                }
                FailureClass::DiskStrong | FailureClass::DiskWeak => {
                    prop_assert!(next.charged.disk_bytes > grant.charged.disk_bytes);
                }
                FailureClass::SuspectedRace => {
                    prop_assert!(next.jobs < grant.jobs);
                    prop_assert!(!state.race_used && result.state.race_used);
                }
                FailureClass::Other => prop_assert!(false, "ordinary failures cannot retry"),
            }
            if matches!(failure, FailureClass::MemoryWeak | FailureClass::DiskWeak) {
                prop_assert!(!state.weak_used && result.state.weak_used);
            }
            prop_assert!(result.state.resource_retries <= 3);
            grant = next;
            state = result.state;
            count += 1;
        }
        prop_assert!(count <= 4);
    }

    #[test]
    fn packing_checks_every_dimension(demand in vector(), free in vector(), capacity in vector()) {
        let score = packing_score(demand, free, capacity);
        let fits = demand.cpu_millis <= free.cpu_millis.min(capacity.cpu_millis)
            && demand.memory_bytes <= free.memory_bytes.min(capacity.memory_bytes)
            && demand.disk_bytes <= free.disk_bytes.min(capacity.disk_bytes);
        prop_assert_eq!(score.is_some(), fits);
        if let Some(score) = score {
            prop_assert!(score <= 3_000_000_000_000);
        }
    }
}
