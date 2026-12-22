use super::ceil_bytes;

#[kani::proof]
fn conversion_saturates_at_both_ends() {
    let value: f64 = kani::any();
    let result = ceil_bytes(value);
    if value.is_nan() || value <= 0.0 {
        assert_eq!(result, 0);
    } else if value >= u64::MAX as f64 {
        assert_eq!(result, u64::MAX);
    } else {
        assert!(result > 0);
    }
}
