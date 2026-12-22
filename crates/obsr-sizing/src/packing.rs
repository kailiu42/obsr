use obsr_model::types::ResourceVector;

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
