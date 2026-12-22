//! Single-observation Amdahl inversion at the feasible and censored boundaries.

use super::invert;

#[kani::proof]
fn inversion_keeps_the_observed_wall_time_and_respects_bounds() {
    let jobs = match kani::any::<u8>() % 4 {
        0 => 1,
        1 => 2,
        2 => 8,
        _ => u32::MAX,
    };
    let (wall, cpu) = match kani::any::<u8>() % 8 {
        0 => (0.0, 0.0),
        1 => (1.0, 0.0),
        2 => (600.0, 300.0),
        3 => (600.0, 600.0),
        4 => (600.0, 3_300.0),
        5 => (600.0, 4_800.0),
        6 => (600.0, 6_000.0),
        _ => (u64::MAX as f64, u64::MAX as f64),
    };
    let model = invert(jobs, wall, cpu);
    let jobs_f64 = f64::from(jobs);
    assert!(model.intercept >= 0.0 && model.intercept <= wall);
    assert!(model.slope >= 0.0 && model.slope <= wall * jobs_f64);
    assert!((model.at(1.0 / jobs_f64) - wall).abs() <= wall * 1e-12);
    if jobs > 1 && (wall..=wall * jobs_f64).contains(&cpu) {
        assert!((model.at(1.0) - cpu).abs() <= cpu * 1e-12);
    }
}
