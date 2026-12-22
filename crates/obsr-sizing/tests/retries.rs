use obsr_model::types::{EffectivePolicy, FailureClass, ResourceGrant, ResourceVector};
use obsr_sizing::{RetryInput, RetryState, RetryStop, SizingParams, packing_score, retry};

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
