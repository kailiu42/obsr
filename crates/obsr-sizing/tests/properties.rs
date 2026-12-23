use obsr_model::types::{
    BuildOutcome, EffectivePolicy, ExecutionClass, FailureClass, ProfileSample, ResourceGrant,
    ResourceVector, RetryState,
};
use obsr_sizing::packing::{Candidate, Selection, Window, earliest_start, fairness_tier, select};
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

fn candidate(cpu_millis: u64) -> Candidate {
    Candidate {
        tier: 2,
        ready_ms: 1_000,
        tail_seconds: 0,
        demand: ResourceVector {
            cpu_millis,
            ..ResourceVector::default()
        },
        duration_ms: Some(1),
    }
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

    #[test]
    fn fairness_tier_ignores_tail_and_wait(
        tier in 0..(1_u64 << 25),
        tail in 0..(1_u64 << 10),
        wait in 0..(1_u64 << 17),
    ) {
        let score = (((tier << 10) | tail) << 17) | wait;
        prop_assert_eq!(fairness_tier(score as f64), tier);
    }

    #[test]
    fn packing_overtake_preserves_tier_tail_age_and_queue_order(
        half_tail in 1..1_500_u64,
        tail_delta in -1..=1_i64,
        age_delta in -1..=1_i64,
    ) {
        let first = Candidate {
            tail_seconds: 2 * half_tail,
            ..candidate(1)
        };
        let better = Candidate {
            tail_seconds: half_tail.saturating_add_signed(tail_delta),
            ready_ms: (first.ready_ms + 300_000).saturating_add_signed(age_delta),
            ..candidate(3)
        };
        let lower = Candidate {
            tier: first.tier - 1,
            tail_seconds: first.tail_seconds,
            ..candidate(4)
        };
        let capacity = candidate(4).demand;
        let decision = select(
            &[first, better, better, lower],
            capacity,
            capacity,
            500_000,
            Window::Open,
            &SizingParams::default(),
        );
        let expected = usize::from(tail_delta >= 0 && age_delta <= 0);
        prop_assert_eq!(decision, Selection::Dispatch(expected));
    }

    #[test]
    fn earliest_start_matches_cumulative_releases(
        free in vector(),
        demand in vector(),
        capacity in vector(),
        releases in prop::collection::vec((0..6_u64, vector()), 0..12),
    ) {
        let dims = |v: ResourceVector| [v.cpu_millis, v.memory_bytes, v.disk_bytes].map(u128::from);
        let initial = dims(free);
        let limits = dims(capacity);
        let needed = dims(demand);
        // Linear time search over the small timestamp domain, independent of event order.
        let expected = (0..6).find(|&time| {
            let mut available = initial;
            for &(_, released) in releases.iter().filter(|(at, _)| *at <= time) {
                for (amount, delta) in available.iter_mut().zip(dims(released)) {
                    *amount += delta;
                }
            }
            (0..3).all(|dim| needed[dim] <= available[dim].min(limits[dim]))
        });
        let mut completions = releases;
        prop_assert_eq!(earliest_start(free, demand, capacity, &mut completions), expected);
    }
}

#[test]
fn only_the_first_physically_feasible_queue_head_can_reserve() {
    let params = SizingParams::default();
    let capacity = candidate(4).demand;
    let free = candidate(2).demand;
    let impossible = candidate(5);
    let head = candidate(4);
    let older = Candidate {
        ready_ms: 0,
        ..candidate(3)
    };
    let fitting = Candidate {
        tier: 1,
        ..candidate(2)
    };
    let queue = [impossible, head, older, fitting];
    let at_threshold = head.ready_ms + params.starvation_wait_seconds * 1_000;
    assert_eq!(
        select(
            &queue,
            free,
            capacity,
            at_threshold - 1,
            Window::Open,
            &params,
        ),
        Selection::Dispatch(3),
    );
    assert_eq!(
        select(&queue, free, capacity, at_threshold, Window::Open, &params),
        Selection::Reserve(1),
    );
    assert_eq!(
        select(
            &queue,
            free,
            capacity,
            at_threshold,
            Window::NoReservation,
            &params,
        ),
        Selection::Dispatch(3),
    );
}

#[test]
fn backfill_rejects_unknown_exact_and_overflowing_finish_times() {
    let candidate = candidate(4);
    let queue = [
        Candidate {
            duration_ms: None,
            ..candidate
        },
        Candidate {
            duration_ms: Some(2),
            ..candidate
        },
        Candidate {
            duration_ms: Some(3),
            ..candidate
        },
        candidate,
    ];
    assert_eq!(
        select(
            &queue,
            candidate.demand,
            candidate.demand,
            u64::MAX - 2,
            Window::BackfillUntil(u64::MAX),
            &SizingParams::default(),
        ),
        Selection::Dispatch(3),
    );
}
