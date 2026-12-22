//! Bounded proofs for the CPU/job cap intersection and parallelism ladder.

use super::{cpu_jobs_cap, jobs_cap, rungs};

#[kani::proof]
#[kani::unwind(18)]
fn ladder_intersects_every_cap_without_rounding_up() {
    let cpu_millis = u64::from(kani::any::<u8>()) * 500;
    let caps: [Option<u8>; 2] = kani::any();
    let caps = caps.map(|cap| cap.map(u32::from));
    let cap = jobs_cap(cpu_millis, &caps);
    let mut last = 0;

    for jobs in rungs(cap) {
        assert!(jobs > last);
        assert!(jobs <= cpu_jobs_cap(cpu_millis));
        assert!(caps[0].is_none_or(|cap| jobs <= cap));
        assert!(caps[1].is_none_or(|cap| jobs <= cap));
        assert!(
            jobs == 3 || jobs.is_power_of_two() || (jobs / 3).is_power_of_two() && jobs % 3 == 0
        );
        last = jobs;
    }

    // Independently check completeness: every legal rung up to the cap was reachable.
    let expected = [1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96]
        .into_iter()
        .rev()
        .find(|&jobs| jobs <= cap)
        .unwrap_or(0);
    assert_eq!(last, expected);
}
