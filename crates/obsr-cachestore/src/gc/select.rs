//! Bounded selection of the oldest eligible objects in a cache scan.

use std::{cmp::Ordering, collections::BinaryHeap, num::NonZeroUsize, time::SystemTime};

struct Entry<T> {
    mtime: SystemTime,
    value: T,
}

impl<T> PartialEq for Entry<T> {
    fn eq(&self, other: &Self) -> bool {
        self.mtime == other.mtime
    }
}

impl<T> Eq for Entry<T> {}

impl<T> PartialOrd for Entry<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Entry<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.mtime.cmp(&other.mtime)
    }
}

pub(super) struct Oldest<T> {
    cutoff: SystemTime,
    capacity: NonZeroUsize,
    heap: BinaryHeap<Entry<T>>,
}

impl<T> Oldest<T> {
    pub(super) fn new(cutoff: SystemTime, capacity: NonZeroUsize) -> Self {
        Self {
            cutoff,
            capacity,
            heap: BinaryHeap::new(),
        }
    }

    pub(super) fn consider(&mut self, mtime: SystemTime, value: T) {
        if !eligible(mtime, self.cutoff) {
            return;
        }
        let entry = Entry { mtime, value };
        if self.heap.len() < self.capacity.get() {
            self.heap.push(entry);
        } else if let Some(mut newest) = self.heap.peek_mut()
            && mtime < newest.mtime
        {
            *newest = entry;
        }
    }

    pub(super) fn ordered(self) -> impl ExactSizeIterator<Item = T> {
        self.heap
            .into_sorted_vec()
            .into_iter()
            .map(|entry| entry.value)
    }
}

fn eligible(mtime: SystemTime, cutoff: SystemTime) -> bool {
    mtime < cutoff
}

/// High/low watermarks expressed without floating-point rounding or overflow.
pub(super) fn exceeds_high(used: u64, total: u64) -> bool {
    u128::from(used) * 100 > u128::from(total) * 85
}

pub(super) fn exceeds_low(used: u64, total: u64) -> bool {
    u128::from(used) * 100 > u128::from(total) * 70
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::time::{Duration, UNIX_EPOCH};

    proptest! {
        #[test]
        fn bounded_scan_matches_a_full_sort(
            entries in prop::collection::vec(0u64..500, 0..128),
            cutoff in 0u64..500,
            batch in 1usize..64,
        ) {
            let time = |tick| UNIX_EPOCH + Duration::from_secs(tick);
            let mut oldest = Oldest::new(time(cutoff), NonZeroUsize::new(batch).unwrap());
            let mut eligible = Vec::new();
            for mtime in entries {
                oldest.consider(time(mtime), mtime);
                if mtime < cutoff {
                    eligible.push(mtime);
                }
            }
            eligible.sort_unstable();
            eligible.truncate(batch);
            prop_assert_eq!(oldest.ordered().collect::<Vec<_>>(), eligible);
        }

        #[test]
        fn reclamation_hits_low_watermark_or_exhausts_candidates(
            entries in prop::collection::vec((0u64..60, 1u64..50), 0..64),
            total in 1u64..600,
        ) {
            let mut used: u64 = entries.iter().map(|(_, size)| size).sum();
            let cutoff = UNIX_EPOCH + Duration::from_secs(30);
            let mut oldest = Oldest::new(cutoff, NonZeroUsize::new(64).unwrap());
            let eligible = entries.iter().filter(|(mtime, _)| *mtime < 30).count();
            for (mtime, size) in entries {
                oldest.consider(UNIX_EPOCH + Duration::from_secs(mtime), (mtime, size));
            }
            let mut deleted = 0;
            if exceeds_high(used, total) {
                for (mtime, size) in oldest.ordered() {
                    if !exceeds_low(used, total) {
                        break;
                    }
                    prop_assert!(mtime < 30);
                    used -= size;
                    deleted += 1;
                }
                prop_assert!(!exceeds_low(used, total) || deleted == eligible);
            } else {
                prop_assert_eq!(deleted, 0);
            }
        }
    }

    #[test]
    fn strict_watermarks_at_full_integer_precision() {
        assert!(!exceeds_high(85, 100));
        assert!(exceeds_high(86, 100));
        assert!(!exceeds_low(70, 100));
        assert!(exceeds_low(71, 100));
        assert!(exceeds_high(u64::MAX, u64::MAX));
    }
}

#[cfg(kani)]
mod verification {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    // The bounded heap is covered by the full-sort property test. Prove the
    // eligibility and watermark rules on a sorted scan without modeling an
    // allocator or the heap's internal sort.
    #[kani::proof]
    #[kani::unwind(5)]
    fn reclaim_only_idle_entries_until_low_watermark_or_exhaustion() {
        let entries: [(u8, u8); 3] = kani::any();
        kani::assume(entries[0].0 <= entries[1].0 && entries[1].0 <= entries[2].0);
        let cutoff = UNIX_EPOCH + Duration::from_secs(128);
        let mut eligible_count = 0;
        let mut used = 0_u64;
        for (mtime, size) in entries {
            used += u64::from(size);
            if mtime < 128 {
                eligible_count += 1;
            }
        }
        let mut deleted = 0;
        for (mtime, size) in entries {
            if !exceeds_low(used, 300) {
                break;
            }
            if eligible(UNIX_EPOCH + Duration::from_secs(mtime.into()), cutoff) {
                assert!(mtime < 128);
                used -= u64::from(size);
                deleted += 1;
            }
        }
        assert!(!exceeds_low(used, 300) || deleted == eligible_count);
    }
}
