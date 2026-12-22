use super::*;

#[kani::proof]
fn priority_load_and_source_dominate_all_lower_fields() {
    let (p, q, load, other_load): (i8, i8, u16, u16) = kani::any();
    assert!(
        p <= q
            || dispatch_score(p, u16::MAX, false, 0, 0)
                > dispatch_score(q, 0, true, u64::MAX, u64::MAX)
    );
    assert!(
        load >= other_load
            || dispatch_score(p, load, false, 0, 0)
                > dispatch_score(p, other_load, true, u64::MAX, u64::MAX)
    );
    assert!(
        dispatch_score(p, load, true, 0, 0) > dispatch_score(p, load, false, u64::MAX, u64::MAX)
    );
}

#[kani::proof]
fn buckets_are_monotone_and_dominate_wait() {
    let (a, b, wait, other_wait): (u64, u64, u64, u64) = kani::any();
    let score = |tail, age| dispatch_score(0, 0, false, tail, age);
    assert!(a > b || bucket(a) <= bucket(b));
    assert!(bucket(a) <= bucket(b) || score(a, 0) > score(b, u64::MAX));
    assert!(wait > other_wait || score(a, wait) <= score(a, other_wait));
}

#[kani::proof]
fn packed_score_is_exact_and_tail_replacement_preserves_other_fields() {
    let (priority, load, changed, tail, wait, replacement): (i8, u16, bool, u64, u64, u64) =
        kani::any();
    let score = dispatch_score(priority, load, changed, tail, wait);
    let packed = score as u64;
    assert!(score.is_finite() && score >= 0.0 && score < (1_u64 << 52) as f64);
    assert_eq!(packed >> 44, u64::from(priority.cast_unsigned() ^ 0x80));
    assert_eq!((packed >> 28) & u64::from(u16::MAX), u64::from(!load));
    assert_eq!((packed >> 27) & 1, u64::from(changed));
    assert_eq!(tail_bucket(score), bucket(tail));
    assert_eq!(packed & WAIT_MAX, wait.min(WAIT_MAX));
    assert_eq!(
        with_tail(score, replacement),
        dispatch_score(priority, load, changed, replacement, wait)
    );
}
