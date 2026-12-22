use super::{MAX_TAIL, add_duration};

#[kani::proof]
fn paths_sum_without_overflow_or_order_dependence() {
    let (a, b, c): (u64, u64, u64) = kani::any();
    let exact = (u128::from(a) + u128::from(b) + u128::from(c)).min(u128::from(MAX_TAIL));
    let folded = add_duration(add_duration(a, b), c);
    assert_eq!(u128::from(folded), exact);
    assert_eq!(folded, add_duration(a, add_duration(c, b)));
    assert!(folded >= add_duration(a, b));
}
