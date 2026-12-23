use obsr_model::types::{EffectivePolicy, FailureClass, ResourceGrant, ResourceVector, RetryState};
use obsr_sizing::{RetryDimensions, RetryInput, RetryStop, SizingParams, packing_score, retry};

const WORKER: ResourceVector = ResourceVector {
    cpu_millis: 8000,
    memory_bytes: 100,
    disk_bytes: 1000,
};

fn input(policy: &EffectivePolicy) -> RetryInput<'_> {
    RetryInput {
        previous: ResourceGrant {
            charged: ResourceVector {
                cpu_millis: 3000,
                memory_bytes: 60,
                disk_bytes: 700,
            },
            jobs: 8,
            cpu_limit_millis: 8000,
        },
        failure: FailureClass::MemoryStrong,
        policy,
        worker_capacity: WORKER,
        dimensions: RetryDimensions::ALL,
        state: RetryState::default(),
        attempt: 1,
        max_attempts: 10,
    }
}

#[test]
fn retry_memory_grows_then_reduces_parallelism_at_the_ceiling() {
    let policy = EffectivePolicy {
        cap_memory: Some(75),
        ..EffectivePolicy::default()
    };
    let params = SizingParams::default();
    let mut input = input(&policy);
    let grown = retry(input, &params).expect("memory can grow to policy cap");
    assert_eq!(grown.grant.charged.memory_bytes, 75);
    assert_eq!(grown.grant.jobs, 8);

    input.previous = grown.grant;
    input.state = grown.state;
    input.attempt += 1;
    assert_eq!(
        retry(
            RetryInput {
                dimensions: RetryDimensions {
                    jobs: false,
                    ..RetryDimensions::ALL
                },
                ..input
            },
            &params,
        ),
        Err(RetryStop::MemoryCeiling {
            previous_bytes: 75,
            limit_bytes: 75,
        })
    );
    let reduced = retry(input, &params).expect("can use fewer threads at the memory cap");
    assert_eq!(reduced.grant.charged.memory_bytes, 75);
    assert_eq!(reduced.grant.cpu_limit_millis, 4000);
    assert_eq!(reduced.grant.jobs, 4);

    input.previous = ResourceGrant {
        jobs: 1,
        ..reduced.grant
    };
    input.state = reduced.state;
    input.attempt += 1;
    assert_eq!(
        retry(input, &params),
        Err(RetryStop::MemoryCeiling {
            previous_bytes: 75,
            limit_bytes: 75
        })
    );
}

#[test]
fn weak_disk_retry_shares_the_weak_memory_budget() {
    let policy = EffectivePolicy::default();
    let params = SizingParams::default();
    let mut input = input(&policy);
    input.failure = FailureClass::DiskWeak;
    let grown = retry(input, &params).expect("can increase disk on first weak evidence");
    assert_eq!(grown.grant.charged.disk_bytes, WORKER.disk_bytes);
    input.previous = grown.grant;
    input.state = grown.state;
    input.attempt += 1;
    input.failure = FailureClass::MemoryWeak;
    assert_eq!(retry(input, &params), Err(RetryStop::WeakRetryUsed));

    input.failure = FailureClass::DiskStrong;
    assert_eq!(
        retry(input, &params),
        Err(RetryStop::DiskCeiling {
            previous_bytes: 1000,
            limit_bytes: 1000
        })
    );

    input.failure = FailureClass::MemoryStrong;
    input.max_attempts = input.attempt;
    assert_eq!(retry(input, &params), Err(RetryStop::AttemptLimit));
}

#[test]
fn each_retry_dimension_combination_limits_eligible_recovery() {
    let policy = EffectivePolicy::default();
    let params = SizingParams::default();
    for memory in [false, true] {
        for disk in [false, true] {
            for jobs in [false, true] {
                let dimensions = RetryDimensions { memory, disk, jobs };
                let mut input = RetryInput {
                    dimensions,
                    ..input(&policy)
                };

                let result = retry(input, &params);
                if memory || jobs {
                    let grant = result.expect("memory can grow or jobs can fall").grant;
                    assert_eq!(grant.charged.memory_bytes, if memory { 90 } else { 60 });
                    assert_eq!(grant.charged.disk_bytes, 700);
                    assert_eq!(grant.jobs, if memory { 8 } else { 4 });
                } else {
                    assert_eq!(
                        result,
                        Err(RetryStop::MemoryCeiling {
                            previous_bytes: 60,
                            limit_bytes: 60,
                        })
                    );
                }

                input.failure = FailureClass::DiskStrong;
                let result = retry(input, &params);
                if disk {
                    let grant = result.expect("disk can grow").grant;
                    assert_eq!(grant.charged.disk_bytes, 1000);
                    assert_eq!(grant.charged.memory_bytes, 60);
                    assert_eq!(grant.jobs, 8);
                } else {
                    assert_eq!(
                        result,
                        Err(RetryStop::DiskCeiling {
                            previous_bytes: 700,
                            limit_bytes: 700,
                        })
                    );
                }

                input.failure = FailureClass::SuspectedRace;
                let result = retry(input, &params);
                if jobs {
                    let retried = result.expect("jobs can fall");
                    assert_eq!(retried.grant.jobs, 4);
                    assert_eq!(retried.grant.cpu_limit_millis, 4000);
                    assert_eq!(retried.grant.charged, input.previous.charged);
                    assert_eq!(retried.state.resource_retries, 0);
                    assert!(retried.state.race_used);
                } else {
                    assert_eq!(result, Err(RetryStop::CannotReduceJobs));
                }
            }
        }
    }
}

#[test]
fn retry_preserves_disabled_dimensions_when_hard_bounds_have_changed() {
    let policy = EffectivePolicy {
        max_jobs: Some(2),
        cap_cpu: Some(2000),
        cap_memory: Some(50),
        cap_disk: Some(650),
        ..EffectivePolicy::default()
    };
    let params = SizingParams::default();
    let input = input(&policy);
    let job_only = retry(
        RetryInput {
            dimensions: RetryDimensions {
                memory: false,
                disk: false,
                jobs: true,
            },
            ..input
        },
        &params,
    )
    .expect("jobs can fall even with memory held fixed");
    assert_eq!(job_only.grant.jobs, 2);
    assert_eq!(job_only.grant.cpu_limit_millis, 2000);
    assert_eq!(job_only.grant.charged.memory_bytes, 60);
    assert_eq!(job_only.grant.charged.disk_bytes, 700);

    let disk_only = retry(
        RetryInput {
            failure: FailureClass::DiskWeak,
            dimensions: RetryDimensions {
                memory: false,
                disk: true,
                jobs: false,
            },
            previous: ResourceGrant {
                charged: ResourceVector {
                    disk_bytes: 400,
                    ..input.previous.charged
                },
                ..input.previous
            },
            ..input
        },
        &params,
    )
    .expect("disk can grow without changing the disabled dimensions");
    assert_eq!(disk_only.grant.jobs, 8);
    assert_eq!(disk_only.grant.cpu_limit_millis, 8000);
    assert_eq!(disk_only.grant.charged.cpu_millis, 3000);
    assert_eq!(disk_only.grant.charged.memory_bytes, 60);
    assert_eq!(disk_only.grant.charged.disk_bytes, 650);
    assert_eq!(disk_only.state.resource_retries, 1);
    assert!(disk_only.state.weak_used);
}

#[test]
fn packing_prefers_demand_that_uses_the_most_available_dimension() {
    let free = ResourceVector {
        cpu_millis: 6000,
        memory_bytes: 25,
        disk_bytes: 1000,
    };
    let cpu_heavy = ResourceVector {
        cpu_millis: 2000,
        memory_bytes: 1,
        disk_bytes: 1,
    };
    let memory_heavy = ResourceVector {
        cpu_millis: 80,
        memory_bytes: 25,
        disk_bytes: 1,
    };
    assert!(
        packing_score(cpu_heavy, free, WORKER).expect("cpu-heavy job fits")
            > packing_score(memory_heavy, free, WORKER).expect("memory-heavy job fits")
    );
    let over_disk = ResourceVector {
        disk_bytes: 1001,
        ..cpu_heavy
    };
    assert_eq!(packing_score(over_disk, free, WORKER), None);
}

#[test]
fn config_overrides_retry_factor_and_rejects_invalid_input() {
    let params: SizingParams = serde_json::from_str(r#"{"strong_memory_retry_percent":125}"#)
        .expect("a partial configuration uses defaults for the other fields");
    let policy = EffectivePolicy::default();
    let grown = retry(input(&policy), &params).expect("one retry is allowed");
    assert_eq!(grown.grant.charged.memory_bytes, 75);
    for raw in [
        r#"{"strong_memory_retry_percent":100}"#,
        r#"{"retry_limit":4}"#,
        r#"{"pressure_min":5.0}"#,
        r#"{"sample_decay":0.0}"#,
        r#"{"typo":3}"#,
    ] {
        assert!(serde_json::from_str::<SizingParams>(raw).is_err(), "{raw}");
    }
}

#[test]
fn suspension_parameters_have_validated_defaults_and_overrides() {
    let defaults: SizingParams = serde_json::from_str("{}").expect("use suspension defaults");
    assert_eq!(defaults.suspension_window_seconds, 604_800);
    assert_eq!(defaults.suspension_min_oom_attempts, 5);
    assert_eq!(defaults.suspension_oom_percent, 3);

    for percent in [1, 100] {
        let params: SizingParams = serde_json::from_value(serde_json::json!({
            "suspension_window_seconds": 3600,
            "suspension_min_oom_attempts": 2,
            "suspension_oom_percent": percent,
        }))
        .expect("override the suspension thresholds");
        assert_eq!(params.suspension_window_seconds, 3600);
        assert_eq!(params.suspension_min_oom_attempts, 2);
        assert_eq!(params.suspension_oom_percent, percent);
    }

    for (field, value) in [
        ("suspension_window_seconds", 0),
        ("suspension_window_seconds", -1),
        ("suspension_min_oom_attempts", 0),
        ("suspension_min_oom_attempts", -1),
        ("suspension_oom_percent", 0),
        ("suspension_oom_percent", 101),
    ] {
        let invalid = serde_json::from_str::<SizingParams>(&format!(r#"{{"{field}":{value}}}"#))
            .expect_err("reject invalid suspension thresholds");
        assert!(invalid.to_string().contains(field));
    }
}
