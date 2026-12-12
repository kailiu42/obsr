/// Computes bounded exponential backoff in milliseconds with up to 25% downward jitter.
///
/// `failures` is zero for the first retry. Supply a random `jitter` byte for
/// each retry; for fixed jitter the delay never decreases as failures accumulate.
#[must_use]
pub fn backoff(base_ms: u64, limit_ms: u64, failures: u32, jitter: u8) -> u64 {
    let capped = if base_ms == 0 {
        0
    } else if failures >= u64::BITS || base_ms > (limit_ms >> failures) {
        limit_ms
    } else {
        base_ms << failures
    };
    // Use four equiprobable downward adjustments: 0, 1/16, 1/8 or 1/4.
    let spread = match jitter & 3 {
        0 => 0,
        1 => capped / 16,
        2 => capped / 8,
        _ => capped / 4,
    };
    capped - spread
}
