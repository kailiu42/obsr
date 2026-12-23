//! Ordered three-dimensional packing and EASY backfill decisions.

use obsr_model::types::ResourceVector;

use crate::SizingParams;

/// Number of scheduler score bits below the priority, fairness and source-change fields.
pub const FAIRNESS_SHIFT: u32 = 27;

/// Retains the priority, project fairness and source-change fields of a scheduler score.
#[must_use]
pub fn fairness_tier(score: f64) -> u64 {
    (score as u64) >> FAIRNESS_SHIFT
}

/// An admission-compatible, priced job ordered by its queue position.
#[derive(Debug, Clone, Copy)]
pub struct Candidate {
    /// Scheduler fairness tier, higher first.
    pub tier: u64,
    /// When the job became ready, in milliseconds on the caller's timeline.
    pub ready_ms: u64,
    /// Estimated duration of the critical path starting at this job.
    pub tail_seconds: u64,
    /// CPU, memory and disk to charge to the worker.
    pub demand: ResourceVector,
    /// Estimated wall time for this grant, if known.
    pub duration_ms: Option<u64>,
}

/// Whether the worker's remaining capacity is reserved.
#[derive(Debug, Clone, Copy)]
pub enum Window {
    /// May create a new reservation.
    Open,
    /// Dispatch normally but cannot create a reservation.
    NoReservation,
    /// Only dispatch jobs predicted to finish strictly before this time.
    BackfillUntil(u64),
}

/// Decision for one candidate window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// Dispatch this index into the input page.
    Dispatch(usize),
    /// Request a hold for this index before considering backfill.
    Reserve(usize),
    /// No dispatch or hold is possible.
    None,
}

/// Chooses from at most 64 jobs in descending tier and stable queue order.
///
/// The reserved job, if any, must be checked separately before passing backfill
/// candidates. Within a tier the first fitting job sets the tail and age limits.
#[must_use]
pub fn select(
    candidates: &[Candidate],
    free: ResourceVector,
    capacity: ResourceVector,
    now_ms: u64,
    window: Window,
    params: &SizingParams,
) -> Selection {
    let wait_ms = params.starvation_wait_seconds.saturating_mul(1_000);
    let mut reserve = matches!(window, Window::Open);
    let mut first = None::<&Candidate>;
    let mut best = None::<(usize, u64)>;
    for (index, candidate) in candidates.iter().take(64).enumerate() {
        if first.is_some_and(|first| candidate.tier != first.tier) {
            break;
        }
        if let Window::BackfillUntil(start) = window
            && candidate
                .duration_ms
                .is_none_or(|duration| now_ms.saturating_add(duration) >= start)
        {
            continue;
        }
        if let Some(score) = packing_score(candidate.demand, free, capacity) {
            let head = first.get_or_insert(candidate);
            if candidate.ready_ms <= head.ready_ms.saturating_add(wait_ms)
                && candidate.tail_seconds as f64
                    >= head.tail_seconds as f64 * params.packing_tail_ratio
                && best.is_none_or(|(_, best_score)| score > best_score)
            {
                best = Some((index, score));
            }
        } else if reserve && first.is_none() && fits(candidate.demand, capacity) {
            // The first job that could run on this worker once drained is
            // the only unfit candidate allowed to open a hold.
            reserve = false;
            if now_ms.saturating_sub(candidate.ready_ms) >= wait_ms {
                return Selection::Reserve(index);
            }
        }
    }
    best.map_or(Selection::None, |(index, _)| Selection::Dispatch(index))
}

/// Finds the first time at which enough resources will have been released.
///
/// Completion times are relative milliseconds; `0` means the demand fits now.
/// If releases must be considered, the slice is sorted in place.
#[must_use]
pub fn earliest_start(
    mut free: ResourceVector,
    demand: ResourceVector,
    capacity: ResourceVector,
    completions: &mut [(u64, ResourceVector)],
) -> Option<u64> {
    if !fits(demand, capacity) {
        return None;
    }
    if fits(demand, free) {
        return Some(0);
    }
    completions.sort_unstable_by_key(|&(at, _)| at);
    for &(at, released) in completions.iter() {
        free = ResourceVector {
            cpu_millis: free.cpu_millis.saturating_add(released.cpu_millis),
            memory_bytes: free.memory_bytes.saturating_add(released.memory_bytes),
            disk_bytes: free.disk_bytes.saturating_add(released.disk_bytes),
        };
        if fits(demand, free) {
            return Some(at);
        }
    }
    None
}

fn fits(demand: ResourceVector, free: ResourceVector) -> bool {
    demand.cpu_millis <= free.cpu_millis
        && demand.memory_bytes <= free.memory_bytes
        && demand.disk_bytes <= free.disk_bytes
}

/// Returns the capacity-normalized dot product of demand and free resources.
///
/// Higher is better; callers break ties in queue order. Returns `None` if demand
/// exceeds either free resources or physical capacity in any dimension.
#[must_use]
pub fn packing_score(
    demand: ResourceVector,
    free: ResourceVector,
    capacity: ResourceVector,
) -> Option<u64> {
    Some(
        component(demand.cpu_millis, free.cpu_millis, capacity.cpu_millis)?
            + component(
                demand.memory_bytes,
                free.memory_bytes,
                capacity.memory_bytes,
            )?
            + component(demand.disk_bytes, free.disk_bytes, capacity.disk_bytes)?,
    )
}

const SCALE: u128 = 1_000_000;

fn component(demand: u64, free: u64, capacity: u64) -> Option<u64> {
    let free = free.min(capacity);
    if demand > free {
        return None;
    }
    if demand == 0 {
        return Some(0);
    }
    let normalize = |amount: u64| u128::from(amount) * SCALE / u128::from(capacity);
    // Both normalized factors are in [0, SCALE]; their product fits u64.
    Some((normalize(demand) * normalize(free)) as u64)
}

#[cfg(kani)]
mod verification;
