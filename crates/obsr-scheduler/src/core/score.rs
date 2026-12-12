//! Lexicographic ordering within the exact integer range of PostgreSQL float8.

const WAIT_BITS: u32 = 17;
const NEEDED_BITS: u32 = 10;
const NEEDED_MAX: u64 = (1 << NEEDED_BITS) - 1;

/// 8 bits of signed priority, 16 inverse load, one source-change bit,
/// ten reverse-dependency bits and seventeen seconds-of-waiting bits.
pub fn dispatch_score(priority: i8, load: u16, source_change: bool, needed: u64, wait: u64) -> f64 {
    let rank = u64::from(priority.cast_unsigned() ^ 0x80);
    let rank = (rank << 16) | u64::from(!load);
    let rank = (rank << 1) | u64::from(source_change);
    let rank = (rank << NEEDED_BITS) | needed.min(NEEDED_MAX);
    ((rank << WAIT_BITS) | wait.min((1 << WAIT_BITS) - 1)) as f64
}

/// Refreshes need not fetch and decode every job's buildinfo XML.
pub fn needed(score: f64) -> u64 {
    ((score as u64) >> WAIT_BITS) & NEEDED_MAX
}

#[cfg(kani)]
mod verification;
