use super::{Candidate, SCALE, Selection, Window, packing_score, select};
use crate::SizingParams;
use obsr_model::types::ResourceVector;

#[kani::proof]
fn score_respects_all_three_free_limits() {
    let cpu: u64 = kani::any();
    let memory: u64 = kani::any();
    let disk: u64 = kani::any();
    let demand = ResourceVector {
        cpu_millis: cpu,
        memory_bytes: memory,
        disk_bytes: disk,
    };
    let capacity = ResourceVector {
        cpu_millis: 16,
        memory_bytes: 32,
        disk_bytes: 64,
    };
    let free = ResourceVector {
        cpu_millis: 8,
        memory_bytes: 16,
        disk_bytes: 32,
    };
    let score = packing_score(demand, free, capacity);
    assert_eq!(score.is_some(), cpu <= 8 && memory <= 16 && disk <= 32);
    if let Some(score) = score {
        assert!(u128::from(score) <= 3 * SCALE * SCALE);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn backfill_requires_fit_and_a_known_finish_before_the_hold() {
    let capacity = ResourceVector {
        cpu_millis: 16,
        memory_bytes: 16,
        disk_bytes: 16,
    };
    let free = ResourceVector {
        cpu_millis: 8,
        memory_bytes: 8,
        disk_bytes: 8,
    };
    let cpu: u8 = kani::any();
    let memory: u8 = kani::any();
    let disk: u8 = kani::any();
    let duration: Option<u8> = kani::any();
    let head = Candidate {
        tier: 1,
        ready_ms: 0,
        tail_seconds: 0,
        demand: free,
        duration_ms: None,
    };
    let candidates = [
        head,
        Candidate {
            demand: ResourceVector {
                cpu_millis: u64::from(cpu),
                memory_bytes: u64::from(memory),
                disk_bytes: u64::from(disk),
            },
            duration_ms: duration.map(u64::from),
            ..head
        },
        Candidate {
            tier: 0,
            duration_ms: Some(1),
            ..head
        },
    ];
    let now = 300_000;
    let decision = select(
        &candidates,
        free,
        capacity,
        now,
        Window::BackfillUntil(now + 8),
        &SizingParams::default(),
    );
    let expected = if cpu <= 8 && memory <= 8 && disk <= 8 && duration.is_some_and(|ms| ms < 8) {
        1
    } else {
        2
    };
    assert_eq!(decision, Selection::Dispatch(expected));
}
