//! Lexicographic ordering within the exact integer range of PostgreSQL float8.

const WAIT_BITS: u32 = 17;
const TAIL_BITS: u32 = 10;
const _: () = assert!(WAIT_BITS + TAIL_BITS == obsr_sizing::packing::FAIRNESS_SHIFT);
const FRACTION_BITS: u32 = 4;
const TAIL_MAX: u64 = (1 << TAIL_BITS) - 1;
const WAIT_MAX: u64 = (1 << WAIT_BITS) - 1;
const TAIL_MASK: u64 = TAIL_MAX << WAIT_BITS;

fn bucket(seconds: u64) -> u64 {
    if seconds == 0 {
        return 0;
    }
    let leading = seconds.leading_zeros();
    let exponent = u64::BITS - 1 - leading;
    // Normalize around the highest set bit and keep the next four bits.
    let normalized = seconds << leading;
    let fraction = (normalized >> (u64::BITS - 1 - FRACTION_BITS)) & ((1 << FRACTION_BITS) - 1);
    (u64::from(exponent) << FRACTION_BITS) | fraction
}

/// 8 bits of signed priority, 16 inverse load, one source-change bit,
/// ten logarithmic critical-path bits and seventeen seconds-of-waiting bits.
pub fn dispatch_score(
    priority: i8,
    load: u16,
    source_change: bool,
    tail_seconds: u64,
    wait: u64,
) -> f64 {
    dispatch_score_with_bucket(priority, load, source_change, bucket(tail_seconds), wait)
}

pub(crate) fn dispatch_score_with_bucket(
    priority: i8,
    load: u16,
    source_change: bool,
    tail_bucket: u64,
    wait: u64,
) -> f64 {
    let rank = u64::from(priority.cast_unsigned() ^ 0x80);
    let rank = (rank << 16) | u64::from(!load);
    let rank = (rank << 1) | u64::from(source_change);
    let rank = (rank << TAIL_BITS) | tail_bucket;
    ((rank << WAIT_BITS) | wait.min(WAIT_MAX)) as f64
}

/// Reads the stored critical-path bucket without quantizing it again.
pub fn tail_bucket(score: f64) -> u64 {
    ((score as u64) & TAIL_MASK) >> WAIT_BITS
}

/// Updates only the critical-path bucket in an existing dispatch score.
pub fn with_tail(score: f64, tail_seconds: u64) -> f64 {
    (((score as u64) & !TAIL_MASK) | (bucket(tail_seconds) << WAIT_BITS)) as f64
}

#[cfg(kani)]
mod verification;
