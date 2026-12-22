use super::{grow, lower_jobs};

#[kani::proof]
fn quota_growth_is_strict_and_capped() {
    let current: u64 = kani::any();
    let cap: u64 = kani::any_where(|cap: &u64| *cap > current);
    let percent = if kani::any() { 150 } else { 200 };
    let result = grow(current, percent, cap);
    assert!(result > current);
    assert!(result <= cap);
}

#[kani::proof]
fn parallelism_reduction_is_strict_and_capped() {
    let previous: u32 = kani::any();
    let cap: u32 = kani::any_where(|cap: &u32| *cap > 0);
    if let Some(jobs) = lower_jobs(previous, cap) {
        assert!(jobs > 0 && jobs < previous && jobs <= cap);
    } else {
        assert!(previous <= 1);
    }
}
