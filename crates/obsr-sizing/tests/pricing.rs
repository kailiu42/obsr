use std::time::Duration;

use obsr_model::types::{
    BuildOutcome, EffectivePolicy, ExecutionClass, FailureClass, ProfileSample, ResourceGrant,
    ResourceProfile, ResourceVector, RetryState,
};
use obsr_sizing::{
    BindingCondition, ClusterLoad, ColdStart, PriceInput, RetryDimensions, RetryInput,
    SizingParams, expected_duration, fit, price, retry,
};
use proptest::prelude::*;

const GIB: u64 = 1 << 30;

fn resources(cpu_millis: u64, memory_gib: u64, disk_gib: u64) -> ResourceVector {
    ResourceVector {
        cpu_millis,
        memory_bytes: memory_gib * GIB,
        disk_bytes: disk_gib * GIB,
    }
}

fn input(policy: &EffectivePolicy) -> PriceInput<'_> {
    PriceInput {
        job_id: 0,
        profile: None,
        cold_start: ColdStart::default(),
        versrel: None,
        load: ClusterLoad {
            cpu_pressure: 1.0,
            memory_pressure: 1.0,
            capacity: resources(64_000, 256, 1000),
        },
        worker_capacity: resources(32_000, 128, 250),
        policy,
        maxjobs: None,
        fixed_jobs: None,
        tail_seconds: 0,
        max_tail_seconds: 100,
        critical: false,
        resource_floor: ResourceVector::default(),
        retry_jobs_cap: None,
    }
}

fn sample(job_id: i64, jobs: u32, wall_ms: u64, cpu_ms: u64) -> ProfileSample {
    ProfileSample {
        job_id,
        attempt: 1,
        recipe_type: "spec".into(),
        execution_class: ExecutionClass::Kvm,
        versrel: Some("2.0-1".into()),
        outcome: BuildOutcome::Succeeded,
        failure_class: None,
        grant: Some(ResourceGrant {
            charged: resources(u64::from(jobs) * 1000, 16, 20),
            jobs,
            cpu_limit_millis: u64::from(jobs) * 1000,
        }),
        main_wall_ms: Some(wall_ms),
        main_cpu_ms: Some(cpu_ms),
        setup_ms: Some(100_000),
        post_ms: Some(20_000),
        working_set_peak: None,
        memory_peak: None,
        disk_peak: None,
        oom_kills: None,
        quality: None,
    }
}

fn rfc_profile(extra: &[ProfileSample]) -> ResourceProfile {
    let mut samples = vec![sample(1, 8, 600_000, 3_300_000)];
    samples.extend_from_slice(extra);
    let mut profile = fit(&samples);
    profile.mem_base = Some(0.6 * GIB as f64);
    profile.mem_per_job = Some(0.7 * GIB as f64);
    profile
}

#[test]
fn expected_duration_uses_observed_parallelism_and_fixed_stages() {
    let params = SizingParams::default();
    let serial = fit(&[sample(1, 1, 600_000, 600_000)]);
    assert_eq!(
        expected_duration(&serial, &params),
        Some(Duration::from_secs(720))
    );

    let first = sample(1, 8, 600_000, 1_600_000);
    let profile = fit(std::slice::from_ref(&first));
    assert_eq!(
        expected_duration(&profile, &params),
        Some(Duration::from_secs(720))
    );

    let mut failed = sample(3, 1, 30_000, 30_000);
    failed.outcome = BuildOutcome::Failed;
    failed.setup_ms = Some(1_000);
    failed.post_ms = Some(2_000);
    let profile = fit(&[first, sample(2, 2, 900_000, 1_600_000), failed]);
    assert_eq!(
        expected_duration(&profile, &params),
        Some(Duration::from_secs(1_020))
    );
}

#[test]
fn expected_duration_without_cpu_time_requires_distinct_wall_observations() {
    let params = SizingParams::default();
    let [mut first, mut second] = [sample(1, 8, 600_000, 0), sample(2, 2, 900_000, 0)];
    first.main_cpu_ms = None;
    second.main_cpu_ms = None;
    assert_eq!(
        expected_duration(&fit(std::slice::from_ref(&first)), &params),
        None
    );
    assert_eq!(
        expected_duration(&fit(&[first, second]), &params),
        Some(Duration::from_secs(1_020))
    );
}

#[test]
fn failures_do_not_supply_timing_evidence_or_parallelism() {
    let params: SizingParams =
        serde_json::from_str(r#"{"default_jobs": 8}"#).expect("configure fallback parallelism");
    let mut failed = sample(1, 2, 600_000, 3_300_000);
    failed.outcome = BuildOutcome::Failed;
    let mut profile = fit(&[failed]);
    assert_eq!(expected_duration(&profile, &params), None);

    // A stored curve can still be used when none of the stored attempts succeeded.
    profile.serial_ms = Some(100_000.0);
    profile.parallel_ms = Some(800_000.0);
    assert_eq!(
        expected_duration(&profile, &params),
        Some(Duration::from_secs(200))
    );
}

#[test]
fn nonfinite_or_overflowing_timing_cannot_yield_a_duration() {
    let params = SizingParams::default();
    let mut profile = fit(&[]);
    for (serial, parallel) in [
        (f64::NAN, 1.0),
        (1.0, f64::INFINITY),
        (f64::NEG_INFINITY, 1.0),
        (f64::MAX, f64::MAX),
        (f64::MAX, 0.0),
    ] {
        profile.serial_ms = Some(serial);
        profile.parallel_ms = Some(parallel);
        assert_eq!(
            expected_duration(&profile, &params),
            None,
            "serial={serial}, parallel={parallel}"
        );
    }
}

#[test]
fn fallback_duration_is_configurable_but_must_be_positive() {
    let params: SizingParams = serde_json::from_str(r#"{"default_duration_seconds":45}"#)
        .expect("configure fallback duration");
    assert_eq!(params.default_duration_seconds(), 45);
    let invalid = serde_json::from_str::<SizingParams>(r#"{"default_duration_seconds":0}"#)
        .expect_err("zero fallback duration must be rejected");
    assert!(invalid.to_string().contains("default_duration_seconds"));
}

#[test]
fn rfc_worked_examples_and_verified_range() {
    let params = SizingParams::default();
    let policy = EffectivePolicy::default();
    let profile = rfc_profile(&[sample(2, 16, 407_143, 3_300_000)]);
    for (pressure, noncritical, critical_expected) in
        [(0.1, 16, 32), (0.5, 8, 24), (1.0, 6, 16), (2.0, 4, 12)]
    {
        for (critical, expected) in [(false, noncritical), (true, critical_expected)] {
            let mut request = input(&policy);
            request.profile = Some(&profile);
            request.load.cpu_pressure = pressure;
            request.load.memory_pressure = pressure;
            request.critical = critical;
            request.tail_seconds = if critical { 100 } else { 0 };
            let quote = price(request, &params);
            assert_eq!(
                quote.grant.jobs, expected,
                "pressure={pressure}, critical={critical}"
            );
            if expected == 32 {
                let duration = quote
                    .prediction
                    .duration_ms
                    .expect("there are timing samples");
                assert!(
                    (430_000..=432_000).contains(&duration),
                    "duration={duration}"
                );
                // Charging by total time rather than the main stage would be about 7.6 cores.
                assert!((10_600..10_650).contains(&quote.grant.charged.cpu_millis));
                assert_eq!(quote.grant.cpu_limit_millis, 32_000);
            }
        }
    }

    let verified_8 = rfc_profile(&[]);
    let verified_24 = rfc_profile(&[
        sample(2, 16, 407_143, 3_300_000),
        sample(3, 24, 342_857, 3_300_000),
    ]);
    let mut request = input(&policy);
    request.critical = true;
    request.tail_seconds = 100;
    request.load.cpu_pressure = 0.1;
    request.load.memory_pressure = 0.1;
    request.worker_capacity.cpu_millis = 64_000;
    let constrained = price(
        PriceInput {
            profile: Some(&verified_8),
            ..request
        },
        &params,
    );
    assert_eq!(constrained.grant.jobs, 16);
    assert!(
        constrained
            .conditions
            .contains(&BindingCondition::VerifiedJobsCap)
    );
    let cold = price(
        PriceInput {
            cold_start: ColdStart {
                same_package: Some(&verified_8),
                ..ColdStart::default()
            },
            ..request
        },
        &params,
    );
    assert_eq!(cold.grant.jobs, 16);
    assert!(cold.conditions.contains(&BindingCondition::VerifiedJobsCap));
    assert_eq!(
        price(
            PriceInput {
                profile: Some(&verified_24),
                ..request
            },
            &params
        )
        .grant
        .jobs,
        48
    );
}

#[test]
fn weak_disk_failures_without_peaks_increase_the_next_builds_grant() {
    let params = SizingParams::default();
    let policy = EffectivePolicy::default();
    let failure = |attempt, gib| {
        let mut result = sample(1, 4, 0, 0);
        result.attempt = attempt;
        result.outcome = BuildOutcome::Failed;
        result.failure_class = Some(FailureClass::DiskWeak);
        result
            .grant
            .as_mut()
            .expect("recorded failed grant")
            .charged
            .disk_bytes = gib * GIB;
        result
    };
    let profile = fit(&[failure(1, 20), failure(2, 40)]);
    let quote = price(
        PriceInput {
            profile: Some(&profile),
            ..input(&policy)
        },
        &params,
    );
    assert_eq!(quote.grant.charged.disk_bytes, 80 * GIB);
}

#[test]
fn capped_oom_retry_preserves_halved_parallelism_and_allows_later_parallel_builds() {
    let params = SizingParams::default();
    let policy = EffectivePolicy {
        cap_memory: Some(16 * GIB),
        ..EffectivePolicy::default()
    };
    let mut request = input(&policy);
    request.critical = true;
    request.tail_seconds = 100;
    let mut oom = sample(2, 8, 0, 0);
    oom.outcome = BuildOutcome::Failed;
    oom.failure_class = Some(FailureClass::MemoryStrong);
    let next = retry(
        RetryInput {
            previous: oom.grant.expect("actual failed grant"),
            failure: FailureClass::MemoryStrong,
            policy: &policy,
            worker_capacity: request.worker_capacity,
            dimensions: RetryDimensions::ALL,
            state: RetryState::default(),
            attempt: 1,
            max_attempts: 4,
        },
        &params,
    )
    .expect("parallelism can be halved at the ceiling");
    let mut history = vec![sample(1, 8, 600_000, 3_300_000), oom];
    let profile = fit(&history);
    assert_eq!(profile.mem_floor, Some(16 * GIB + 1));
    let retried = price(
        PriceInput {
            profile: Some(&profile),
            resource_floor: next.grant.charged,
            retry_jobs_cap: Some(next.grant.jobs),
            ..request.clone()
        },
        &params,
    );
    assert_eq!(retried.grant.jobs, 4);
    assert_eq!(retried.grant.charged.memory_bytes, 16 * GIB);
    let mut success = sample(2, 4, 985_714, 3_300_000);
    success.attempt = 2;
    success.grant = Some(retried.grant);
    success.working_set_peak = Some(9 * GIB);
    history.push(success);
    let profile = fit(&history);
    let rebuilt = price(
        PriceInput {
            profile: Some(&profile),
            ..request
        },
        &params,
    );
    assert_eq!(rebuilt.grant.jobs, 6);
    assert_eq!(rebuilt.grant.charged.memory_bytes, 16 * GIB);
    assert!(
        rebuilt
            .conditions
            .contains(&BindingCondition::MemoryFailureJobsCap)
    );
}

#[test]
fn wall_time_without_cpu_at_one_rung_does_not_invent_serial_work() {
    let policy = EffectivePolicy::default();
    let params = SizingParams::default();
    let mut wall_only = sample(1, 8, 600_000, 3_300_000);
    wall_only.main_cpu_ms = None;
    let profile = fit(&[wall_only]);
    let quote = price(
        PriceInput {
            profile: Some(&profile),
            ..input(&policy)
        },
        &params,
    );
    assert_eq!(quote.grant.jobs, 4);
    assert_eq!(quote.prediction.duration_ms, None);
    assert!(quote.conditions.contains(&BindingCondition::StaticTiming));
}

#[test]
fn pricing_recovers_parallelism_after_a_busy_serial_build() {
    let policy = EffectivePolicy::default();
    let params = SizingParams::default();
    let mut history = vec![sample(1, 4, 175_000, 400_000)];
    let profile = fit(&history);
    let mut request = input(&policy);
    request.critical = true;
    request.tail_seconds = 100;
    request.load.capacity.cpu_millis = 8_000;
    request.load.cpu_pressure = 4.0;
    request.load.memory_pressure = 4.0;
    let busy = price(
        PriceInput {
            profile: Some(&profile),
            ..request.clone()
        },
        &params,
    );
    assert_eq!(busy.grant.jobs, 1);
    let mut serial = sample(2, 1, 400_000, 400_000);
    serial.grant = Some(busy.grant);
    history.push(serial);
    let profile = fit(&history);
    request.load.cpu_pressure = 0.05;
    request.load.memory_pressure = 0.05;
    let idle = price(
        PriceInput {
            profile: Some(&profile),
            ..request
        },
        &params,
    );
    assert!(idle.grant.jobs > 1);
}

#[test]
fn memory_feasibility_precedes_objective_and_default_parallelism() {
    let policy = EffectivePolicy {
        max_jobs: Some(5),
        cap_memory: Some(4 * GIB),
        ..EffectivePolicy::default()
    };
    let mut profile = rfc_profile(&[]);
    profile.mem_base = Some(0.0);
    profile.mem_per_job = Some(GIB as f64);
    let request = PriceInput {
        profile: Some(&profile),
        critical: true,
        tail_seconds: 100,
        ..input(&policy)
    };
    let quote = price(request, &SizingParams::default());
    assert_eq!(quote.grant.jobs, 3);
    assert!(quote.conditions.contains(&BindingCondition::MemoryLimit));
    assert!(quote.grant.charged.memory_bytes < 4 * GIB);

    let fallback = price(input(&policy), &SizingParams::default());
    assert_eq!(fallback.grant.jobs, 1);
    assert_eq!(fallback.grant.charged.memory_bytes, 4 * GIB);
    assert_eq!(fallback.prediction.memory_bytes, 8 * GIB);
    assert!(fallback.conditions.contains(&BindingCondition::MemoryLimit));
}

#[test]
fn lone_memory_anchor_never_reduces_downwards_and_adds_prior_upwards() {
    let policy = EffectivePolicy::default();
    let mut observed = sample(1, 8, 600_000, 3_300_000);
    observed.working_set_peak = Some(8 * GIB);
    let profile = fit(&[observed]);
    let request = PriceInput {
        profile: Some(&profile),
        ..input(&policy)
    };
    let params = SizingParams::default();
    let down = price(
        PriceInput {
            maxjobs: Some(4),
            ..request
        },
        &params,
    );
    let anchor = price(
        PriceInput {
            maxjobs: Some(8),
            resource_floor: resources(8000, 0, 0),
            ..request
        },
        &params,
    );
    let up = price(
        PriceInput {
            maxjobs: Some(12),
            resource_floor: resources(12_000, 0, 0),
            ..request
        },
        &params,
    );
    assert_eq!(
        (down.grant.jobs, anchor.grant.jobs, up.grant.jobs),
        (4, 8, 12)
    );
    assert_eq!(down.prediction.memory_bytes, 8 * GIB);
    assert_eq!(
        down.grant.charged.memory_bytes,
        anchor.grant.charged.memory_bytes
    );
    assert_eq!(up.prediction.memory_bytes, 12 * GIB);
    assert!(up.grant.charged.memory_bytes > anchor.grant.charged.memory_bytes);
}

#[test]
fn cold_start_is_dimension_specific_and_public_reasons_hide_inputs() {
    let params = SizingParams::default();
    let policy = EffectivePolicy::default();
    let mut own = fit(&[]);
    own.disk_bound = Some((3 * GIB) as f64);
    let mut sibling = fit(&[]);
    sibling.mem_base = Some((2 * GIB) as f64);
    sibling.mem_per_job = Some(0.0);
    let mut source = rfc_profile(&[]);
    source.disk_bound = Some((9 * GIB) as f64);
    let mut median = rfc_profile(&[]);
    median.mem_base = Some((12 * GIB) as f64);
    let request = PriceInput {
        profile: Some(&own),
        cold_start: ColdStart {
            same_package: Some(&sibling),
            readable_source: Some(&source),
            recipe_median: Some(&median),
        },
        versrel: Some("private-version-release"),
        ..input(&policy)
    };
    let quote = price(request, &params);
    assert_eq!(quote.prediction.memory_bytes, 2 * GIB);
    assert_eq!(quote.prediction.disk_bytes, 3 * GIB);
    assert!(quote.prediction.duration_ms.is_some());
    assert_eq!(
        quote.decision.inputs["sources"]["timing"],
        "readable_source"
    );
    assert_eq!(quote.decision.inputs["sources"]["memory"], "same_package");
    assert_eq!(quote.decision.inputs["sources"]["disk"], "current");
    let reasons = quote.decision.reasons.join(" ");
    for private in [
        "private-version",
        "readable_source",
        "same_package",
        "recipe_median",
    ] {
        assert!(!reasons.contains(private));
    }

    let static_quote = price(input(&policy), &params);
    assert_eq!(static_quote.grant.charged, resources(4000, 8, 20));
    assert_eq!(static_quote.grant.jobs, 4);
    assert_eq!(static_quote.prediction.duration_ms, None);
    assert!(
        static_quote
            .conditions
            .contains(&BindingCondition::StaticMemory)
    );
}

#[test]
fn version_change_bumps_margin_but_release_changes_do_not() {
    let params = SizingParams::default();
    let policy = EffectivePolicy::default();
    let profile = rfc_profile(&[]);
    let request = PriceInput {
        profile: Some(&profile),
        maxjobs: Some(8),
        resource_floor: resources(8000, 0, 0),
        ..input(&policy)
    };
    let original = price(
        PriceInput {
            versrel: Some("2.0-1"),
            ..request
        },
        &params,
    );
    let release = price(
        PriceInput {
            versrel: Some("2.0-2"),
            ..request
        },
        &params,
    );
    let version = price(
        PriceInput {
            versrel: Some("3.0-1"),
            ..request
        },
        &params,
    );
    assert_eq!(original.grant, release.grant);
    assert!(
        !release
            .conditions
            .contains(&BindingCondition::VersionChange)
    );
    assert_eq!(
        version.prediction.memory_bytes,
        original.prediction.memory_bytes
    );
    assert!(version.grant.charged.memory_bytes > original.grant.charged.memory_bytes);
    assert!(
        version
            .conditions
            .contains(&BindingCondition::VersionChange)
    );
}

#[test]
fn respects_in_between_zero_and_fractional_caps() {
    let params = SizingParams::default();
    let profile = rfc_profile(&[]);
    let policy = EffectivePolicy {
        max_jobs: Some(5),
        ..EffectivePolicy::default()
    };
    let request = PriceInput {
        profile: Some(&profile),
        critical: true,
        tail_seconds: 100,
        ..input(&policy)
    };
    let quote = price(request.clone(), &params);
    assert_eq!(quote.grant.jobs, 4);
    assert!(quote.conditions.contains(&BindingCondition::PolicyJobsCap));

    let quote = price(
        PriceInput {
            retry_jobs_cap: Some(0),
            ..request
        },
        &params,
    );
    assert_eq!(quote.grant.jobs, 0);
    assert!(quote.conditions.contains(&BindingCondition::RetryJobsCap));
    assert!(!quote.is_dispatchable());

    let policy = EffectivePolicy {
        cap_cpu: Some(450),
        cap_disk: Some(GIB),
        ..EffectivePolicy::default()
    };
    let quote = price(input(&policy), &params);
    assert!(quote.is_dispatchable());
    assert_eq!(quote.grant.jobs, 1);
    assert_eq!(quote.grant.cpu_limit_millis, 450);
    assert_eq!(quote.grant.charged.cpu_millis, 450);
    assert_eq!(quote.grant.charged.disk_bytes, GIB);
    assert!(quote.conditions.contains(&BindingCondition::CpuLimit));
    assert!(quote.conditions.contains(&BindingCondition::DiskLimit));
}

#[test]
fn fixed_jobs_predicts_at_the_selected_level_instead_of_an_adaptive_rung() {
    let policy = EffectivePolicy::default();
    let params: SizingParams = serde_json::from_str(r#"{"exploration_fraction":1.0}"#)
        .expect("configure sampling of every eligible adaptive job");
    let mut profile = fit(&[sample(1, 2, 230_000, 440_000)]);
    profile.serial_ms = Some(20_000.0);
    profile.parallel_ms = Some(420_000.0);
    profile.mem_base = Some(0.0);
    profile.mem_per_job = Some(GIB as f64);

    for (jobs, duration_ms) in [(1, 560_000), (5, 224_000), (7, 200_000)] {
        let mut request = input(&policy);
        request.profile = Some(&profile);
        request.fixed_jobs = Some(jobs);
        request.load.cpu_pressure = 0.1;
        request.load.memory_pressure = 0.1;
        let quote = price(request, &params);
        assert_eq!(quote.grant.jobs, jobs);
        assert_eq!(quote.grant.cpu_limit_millis, u64::from(jobs) * 1000);
        assert_eq!(quote.prediction.memory_bytes, u64::from(jobs) * GIB);
        assert_eq!(quote.prediction.duration_ms, Some(duration_ms));
        assert!(quote.conditions.contains(&BindingCondition::FixedJobs));
        assert!(!quote.conditions.contains(&BindingCondition::OptimizedCost));
        assert!(!quote.conditions.contains(&BindingCondition::Exploration));
        assert!(
            !quote
                .conditions
                .contains(&BindingCondition::VerifiedJobsCap)
        );
    }
}

#[test]
fn fixed_jobs_ignores_learned_limits_but_respects_hard_ceilings() {
    use BindingCondition as Bind;

    let mut oom = sample(3, 4, 0, 0);
    oom.outcome = BuildOutcome::Failed;
    oom.failure_class = Some(FailureClass::MemoryStrong);
    let mut profile = fit(&[
        sample(1, 1, 600_000, 570_000),
        sample(2, 2, 600_000, 570_000),
        oom,
    ]);
    profile.race_cap = Some(2);
    profile.mem_base = Some(0.0);
    profile.mem_per_job = Some(GIB as f64);
    profile.disk_bound = Some((30 * GIB) as f64);

    for (policy_jobs, cpu_millis, recipe_jobs, retry_jobs, expected, binding) in [
        (None, 16_000, None, None, 11, None),
        (Some(9), 16_000, None, None, 9, Some(Bind::PolicyJobsCap)),
        (None, 16_000, Some(7), None, 7, Some(Bind::RecipeJobsCap)),
        (None, 16_000, None, Some(5), 5, Some(Bind::RetryJobsCap)),
        (None, 16_000, None, Some(0), 0, Some(Bind::RetryJobsCap)),
        (None, 3_500, None, None, 3, Some(Bind::CpuLimit)),
        (None, 450, None, None, 1, Some(Bind::CpuLimit)),
        (None, 0, None, None, 0, Some(Bind::CpuLimit)),
    ] {
        let policy = EffectivePolicy {
            max_jobs: policy_jobs,
            cap_memory: Some(GIB),
            ..EffectivePolicy::default()
        };
        let quote = price(
            PriceInput {
                profile: Some(&profile),
                worker_capacity: resources(cpu_millis, 128, 10),
                maxjobs: recipe_jobs,
                retry_jobs_cap: retry_jobs,
                fixed_jobs: Some(11),
                ..input(&policy)
            },
            &SizingParams::default(),
        );
        assert_eq!(quote.grant.jobs, expected);
        assert_eq!(
            quote.grant.cpu_limit_millis,
            (u64::from(expected) * 1000).min(cpu_millis)
        );
        assert_eq!(quote.is_dispatchable(), expected > 0);
        assert_eq!(quote.grant.charged.memory_bytes, GIB);
        assert_eq!(quote.grant.charged.disk_bytes, 10 * GIB);
        if expected > 0 {
            assert_eq!(quote.prediction.memory_bytes, u64::from(expected) * GIB);
        }
        for ignored in [
            Bind::RaceCap,
            Bind::MemoryFailureJobsCap,
            Bind::TimingPlateau,
            Bind::VerifiedJobsCap,
        ] {
            assert!(!quote.conditions.contains(&ignored));
        }
        if let Some(binding) = binding {
            assert!(quote.conditions.contains(&binding), "{binding:?}");
        }
    }
}

#[test]
fn exploration_is_reproducible_one_step_and_guarded() {
    let params: SizingParams = serde_json::from_str(r#"{"exploration_fraction":1.0}"#)
        .expect("full exploration is valid for this test");
    let policy = EffectivePolicy::default();
    let profile = rfc_profile(&[sample(2, 16, 407_143, 3_300_000)]);
    let mut request = PriceInput {
        profile: Some(&profile),
        ..input(&policy)
    };
    request.load.cpu_pressure = 0.1;
    request.load.memory_pressure = 0.1;
    let explored = price(request.clone(), &params);
    assert_eq!(explored, price(request.clone(), &params));
    assert!([12, 24].contains(&explored.grant.jobs));
    assert!(explored.conditions.contains(&BindingCondition::Exploration));
    let critical = price(
        PriceInput {
            critical: true,
            ..request
        },
        &params,
    );
    assert_eq!(critical.grant.jobs, 16);
    assert!(!critical.conditions.contains(&BindingCondition::Exploration));

    request.load.memory_pressure = 0.5;
    let busy = price(request.clone(), &params);
    assert!(!busy.conditions.contains(&BindingCondition::Exploration));
    request.load.memory_pressure = 0.1;

    let race_profile = ResourceProfile {
        race_cap: Some(3),
        ..profile.clone()
    };
    let race = price(
        PriceInput {
            profile: Some(&race_profile),
            ..request
        },
        &params,
    );
    assert_eq!(race.grant.jobs, 3);
    assert!(!race.conditions.contains(&BindingCondition::Exploration));

    let plateau = fit(&[
        sample(1, 1, 600_000, 570_000),
        sample(2, 2, 600_000, 570_000),
    ]);
    let flat = price(
        PriceInput {
            profile: Some(&plateau),
            ..request
        },
        &params,
    );
    assert_eq!(flat.grant.jobs, 1);
    assert!(flat.conditions.contains(&BindingCondition::TimingPlateau));
    assert!(!flat.conditions.contains(&BindingCondition::Exploration));
}

#[test]
fn closed_loop_converges_when_the_build_does_not_scale_with_jobs() {
    let params = SizingParams::default();
    let policy = EffectivePolicy::default();
    for (effective_jobs, steady_jobs) in [(1.0_f64, 1), (5.5, 6)] {
        let mut profile = fit(&[]);
        let mut chosen = Vec::new();
        for job_id in 1_i64..=200 {
            let mut request = PriceInput {
                job_id,
                profile: Some(&profile),
                ..input(&policy)
            };
            request.load.cpu_pressure = 0.4;
            request.load.memory_pressure = 0.4;
            let jobs = price(request, &params).grant.jobs;
            let cpu_ms = 1_500_000 * (95 + job_id as u64 % 11) / 100;
            let wall_ms = (cpu_ms as f64 / effective_jobs.min(f64::from(jobs))).ceil() as u64;
            let mut observed = sample(job_id, jobs, wall_ms, cpu_ms);
            observed.setup_ms = Some(300_000);
            profile.samples.push(observed);
            profile = fit(&profile.samples);
            chosen.push(jobs);
        }
        for window in chosen[60..].windows(20) {
            let deviations = window.iter().filter(|&&jobs| jobs != steady_jobs).count();
            assert!(deviations <= 2, "expected -j{steady_jobs}, got {window:?}");
        }
    }
}

fn coefficient() -> impl Strategy<Value = Option<f64>> {
    prop_oneof![
        Just(None),
        Just(Some(f64::NAN)),
        Just(Some(f64::INFINITY)),
        Just(Some(f64::NEG_INFINITY)),
        Just(Some(f64::MAX)),
        any::<i64>().prop_map(|value| Some(value as f64)),
    ]
}

fn limit() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0), Just(250), Just(u64::MAX), any::<u64>()]
}

proptest! {
    #[test]
    fn unusual_inputs_are_bounded_and_exactly_deterministic(
        (serial, parallel, base, slope, disk) in
            (coefficient(), coefficient(), coefficient(), coefficient(), coefficient()),
        (cpu, memory, disk_capacity, cpu_cap, memory_cap, disk_cap) in
            (limit(), limit(), limit(), limit(), limit(), limit()),
        (policy_jobs, recipe_jobs, race_jobs, retry_jobs) in
            any::<(Option<u8>, Option<u8>, Option<u8>, Option<u8>)>(),
        (job_id, profile_present, critical) in any::<(i64, bool, bool)>(),
    ) {
        let policy = EffectivePolicy {
            max_jobs: policy_jobs.map(u32::from),
            cap_cpu: Some(cpu_cap),
            cap_memory: Some(memory_cap),
            cap_disk: Some(disk_cap),
            ..EffectivePolicy::default()
        };
        let mut profile = fit(&[]);
        profile.serial_ms = serial;
        profile.parallel_ms = parallel;
        profile.mem_base = base;
        profile.mem_per_job = slope;
        profile.disk_bound = disk;
        profile.race_cap = race_jobs.map(u32::from);
        let request = PriceInput {
            job_id,
            critical,
            profile: profile_present.then_some(&profile),
            worker_capacity: ResourceVector {
                cpu_millis: cpu,
                memory_bytes: memory,
                disk_bytes: disk_capacity,
            },
            maxjobs: recipe_jobs.map(u32::from),
            retry_jobs_cap: retry_jobs.map(u32::from),
            load: ClusterLoad {
                cpu_pressure: serial.unwrap_or(f64::NAN),
                memory_pressure: parallel.unwrap_or(f64::NEG_INFINITY),
                capacity: ResourceVector::default(),
            },
            ..input(&policy)
        };
        let params = SizingParams::default();
        let quote = price(request.clone(), &params);
        prop_assert_eq!(&quote, &price(request, &params));

        let grant = quote.grant;
        prop_assert!(grant.cpu_limit_millis <= cpu.min(cpu_cap));
        prop_assert!(grant.charged.cpu_millis <= grant.cpu_limit_millis);
        prop_assert!(grant.charged.memory_bytes <= memory.min(memory_cap));
        prop_assert!(grant.charged.disk_bytes <= disk_capacity.min(disk_cap));
        for cap in [policy_jobs, recipe_jobs, if profile_present { race_jobs } else { None }, retry_jobs]
            .into_iter().flatten()
        {
            prop_assert!(grant.jobs <= u32::from(cap));
        }
        if grant.jobs > 1 {
            prop_assert!(u64::from(grant.jobs) * 1000 <= cpu.min(cpu_cap));
        }
        if [cpu, cpu_cap, memory, memory_cap, disk_capacity, disk_cap].contains(&0) {
            prop_assert!(!quote.is_dispatchable());
        }
    }
}
