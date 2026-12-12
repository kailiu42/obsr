use super::*;

#[kani::proof]
fn ordered_and_exact() {
    let (a, b, x, y): (i8, i8, u16, u16) = kani::any();
    let (changed, count, age): (bool, u64, u64) = kani::any();
    let score = |p, l| dispatch_score(p, l, changed, count, age);
    let s = score(a, x);
    assert!(s.is_finite() && s.abs() < (1_u64 << 52) as f64);
    assert!(s <= score(a.max(b), x));
    assert!(s >= score(a, x.max(y)));
}
