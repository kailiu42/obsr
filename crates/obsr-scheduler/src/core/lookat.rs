//! Coalescing, dependency-ordered work list for one architecture.
use std::collections::{BTreeMap, VecDeque};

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
    queued: BTreeMap<i64, Priority>,
    delayed: BTreeMap<i64, u64>,
    fairness: Fairness,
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
        let current = self.queued.get(&id).copied();
        if !promote(current, priority) {
            return;
        }
        if let Some(old) = current {
            self.queues[old as usize].retain(|&item| item != id);
        }
        self.queues[priority as usize].push_back(id);
        self.queued.insert(id, priority);
    }

    pub fn delay(&mut self, id: i64, until: u64) {
        self.delayed.insert(id, until);
    }

    pub fn len(&self, priority: Priority) -> usize {
        self.queues[priority as usize].len()
    }

    pub fn pop(&mut self, now: u64) -> Option<i64> {
        use Priority::*;
        if self.len(Low) == 0 && self.len(Next) != 0 {
            self.queues.swap(Low as usize, Next as usize);
            for id in &self.queues[Low as usize] {
                self.queued.insert(*id, Low);
            }
        }
        let id = self.fairness.next(|priority| {
            let queue = &mut self.queues[priority as usize];
            let index = queue
                .iter()
                .position(|id| self.delayed.get(id).is_none_or(|&until| until <= now))?;
            queue.remove(index)
        })?;
        self.queued.remove(&id);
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

#[cfg(kani)]
mod verification;
