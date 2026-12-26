//! Coalescing, dependency-ordered work list for one architecture.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    High,
    Med,
    Low,
    Next,
}

#[derive(Default)]
pub struct Lookat {
    queues: [VecDeque<i64>; 4],
    queued: BTreeMap<i64, Entry>,
    age_order: BTreeSet<(Instant, i64)>,
    delayed: BTreeMap<i64, u64>,
    fairness: Fairness,
}

struct Entry {
    priority: Priority,
    queued_at: Instant,
}

#[derive(Default)]
struct Fairness {
    not_low: u8,
    not_med: u8,
}

fn promote(old: Option<Priority>, requested: Priority) -> bool {
    old.is_none_or(|current| requested < current)
}

impl Lookat {
    pub fn push(&mut self, id: i64, priority: Priority) {
        use std::collections::btree_map::Entry::{Occupied, Vacant};

        match self.queued.entry(id) {
            Occupied(mut entry) => {
                let current = entry.get_mut();
                if !promote(Some(current.priority), priority) {
                    return;
                }
                self.queues[current.priority as usize].retain(|&item| item != id);
                current.priority = priority;
            }
            Vacant(entry) => {
                let queued_at = Instant::now();
                entry.insert(Entry {
                    priority,
                    queued_at,
                });
                self.age_order.insert((queued_at, id));
            }
        }
        self.queues[priority as usize].push_back(id);
    }

    pub fn delay(&mut self, id: i64, until: u64) {
        self.delayed.insert(id, until);
    }

    /// A fresh event takes precedence over periodic recovery for this target.
    pub fn wake(&mut self, id: i64, priority: Priority) {
        self.delayed.remove(&id);
        self.push(id, priority);
    }

    pub fn len(&self, priority: Priority) -> usize {
        self.queues[priority as usize].len()
    }

    pub fn oldest_queued_at(&self) -> Option<Instant> {
        self.age_order.first().map(|&(queued_at, _)| queued_at)
    }

    pub fn pop(&mut self, now: u64) -> Option<i64> {
        use Priority::*;
        if self.len(Low) == 0 && self.len(Next) != 0 {
            self.queues.swap(Low as usize, Next as usize);
            for id in &self.queues[Low as usize] {
                if let Some(entry) = self.queued.get_mut(id) {
                    entry.priority = Low;
                }
            }
        }
        let id = self.fairness.next(|priority| {
            let queue = &mut self.queues[priority as usize];
            let index = queue
                .iter()
                .position(|id| self.delayed.get(id).is_none_or(|&until| until <= now))?;
            queue.remove(index)
        })?;
        if let Some(entry) = self.queued.remove(&id) {
            self.age_order.remove(&(entry.queued_at, id));
        }
        self.delayed.remove(&id);
        Some(id)
    }
}

impl Fairness {
    fn next(&mut self, mut take: impl FnMut(Priority) -> Option<i64>) -> Option<i64> {
        use Priority::*;
        let mut order = if self.not_med >= 3 {
            [Med, High, Low]
        } else {
            [High, Med, Low]
        };
        if self.not_low >= 10 {
            order.rotate_right(1);
        }
        for priority in order {
            if let Some(id) = take(priority) {
                self.not_low = if priority == Low {
                    0
                } else {
                    (self.not_low + 1).min(10)
                };
                self.not_med = if priority == Med {
                    0
                } else {
                    (self.not_med + 1).min(3)
                };
                return Some(id);
            }
        }
        None
    }
}

#[cfg(test)]
mod diagnostics {
    use super::{Lookat, Priority};

    #[test]
    fn age_follows_membership_not_priority_or_cooldown() {
        let mut queue = Lookat::default();
        queue.push(1, Priority::Next);
        let first = queue.oldest_queued_at().expect("oldest queued entry");

        queue.push(2, Priority::High);
        queue.push(1, Priority::Med);
        queue.delay(1, 3);
        assert_eq!(queue.oldest_queued_at(), Some(first));
        assert_eq!(queue.pop(0), Some(2));
        assert_eq!(queue.pop(2), None);
        assert_eq!(queue.oldest_queued_at(), Some(first));
        assert_eq!(queue.pop(3), Some(1));
        assert_eq!(queue.oldest_queued_at(), None);
    }
}

#[cfg(kani)]
mod verification;
