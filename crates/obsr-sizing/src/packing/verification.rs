use super::{SCALE, packing_score};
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
