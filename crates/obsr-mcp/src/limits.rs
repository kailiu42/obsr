use std::{
    collections::HashMap,
    hash::Hash,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::upstream::Mode;

const WINDOW: Duration = Duration::from_secs(60);
const SOURCE_REQUESTS: u32 = 240;
const SUBJECT_READS: u32 = 120;
const SUBJECT_IN_FLIGHT: u32 = 4;
const PROCESS_IN_FLIGHT: usize = 128;
const MAX_KEYS: usize = 4096;

type Subjects = Buckets<(i64, Mode)>;

pub(crate) struct Limits {
    pending: Arc<Semaphore>,
    sources: Mutex<Buckets<Option<IpAddr>>>,
    subjects: Arc<Mutex<Subjects>>,
}

impl Limits {
    pub(crate) fn new() -> Self {
        Self {
            pending: Arc::new(Semaphore::new(PROCESS_IN_FLIGHT)),
            sources: Mutex::new(Buckets::new()),
            subjects: Arc::new(Mutex::new(Buckets::new())),
        }
    }

    pub(crate) fn enter(&self, source: Option<IpAddr>) -> Result<OwnedSemaphorePermit, u64> {
        let pending = self
            .pending
            .clone()
            .try_acquire_owned()
            .map_err(|_| 1_u64)?;
        lock(&self.sources).take(source, SOURCE_REQUESTS, None, Instant::now())?;
        Ok(pending)
    }

    pub(crate) fn subject(&self, subject_id: i64, mode: Mode) -> Result<SubjectPermit, u64> {
        let key = (subject_id, mode);
        lock(&self.subjects).take(key, SUBJECT_READS, Some(SUBJECT_IN_FLIGHT), Instant::now())?;
        Ok(SubjectPermit {
            buckets: self.subjects.clone(),
            key,
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .expect("MCP rate accounting must not panic while locked")
}

pub(crate) struct SubjectPermit {
    buckets: Arc<Mutex<Subjects>>,
    key: (i64, Mode),
}

impl Drop for SubjectPermit {
    fn drop(&mut self) {
        let mut buckets = lock(&self.buckets);
        let bucket = buckets
            .entries
            .get_mut(&self.key)
            .expect("an in-flight bucket is never evicted");
        bucket.in_flight -= 1;
    }
}

struct Buckets<K> {
    entries: HashMap<K, Bucket>,
}

impl<K: Eq + Hash + Copy> Buckets<K> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn take(
        &mut self,
        key: K,
        quota: u32,
        simultaneous: Option<u32>,
        now: Instant,
    ) -> Result<(), u64> {
        if self.entries.len() == MAX_KEYS && !self.entries.contains_key(&key) {
            self.entries
                .retain(|_, b| b.in_flight != 0 || now < b.reset);
            if self.entries.len() == MAX_KEYS {
                return Err(1);
            }
        }
        let bucket = self.entries.entry(key).or_insert(Bucket {
            reset: now + WINDOW,
            used: 0,
            in_flight: 0,
        });
        if now >= bucket.reset {
            bucket.reset = now + WINDOW;
            bucket.used = 0;
        }
        if bucket.used >= quota {
            let delay = bucket.reset - now;
            return Err(delay.as_secs() + u64::from(delay.subsec_nanos() != 0));
        }
        if let Some(max) = simultaneous {
            if bucket.in_flight >= max {
                return Err(1);
            }
            bucket.in_flight += 1;
        }
        bucket.used += 1;
        Ok(())
    }
}

struct Bucket {
    reset: Instant,
    used: u32,
    in_flight: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrency_is_released_and_endpoint_accounting_is_independent() {
        let limits = Limits::new();
        let mut permits = (0..4)
            .map(|_| {
                limits
                    .subject(1, Mode::Ro)
                    .expect("first four reads admitted")
            })
            .collect::<Vec<_>>();
        assert!(matches!(limits.subject(1, Mode::Ro), Err(1)));
        assert!(limits.subject(1, Mode::Rw).is_ok());
        assert!(limits.subject(2, Mode::Ro).is_ok());
        permits.pop();
        assert!(limits.subject(1, Mode::Ro).is_ok());
    }

    #[test]
    fn rate_window_reports_rounded_retry_and_keeps_in_flight_calls_across_reset() {
        let mut buckets = Buckets::new();
        let now = Instant::now();
        assert_eq!(buckets.take(1, 1, Some(1), now), Ok(()));
        assert_eq!(
            buckets.take(1, 1, Some(1), now + WINDOW - Duration::from_millis(1)),
            Err(1)
        );
        assert_eq!(buckets.take(1, 1, Some(1), now + WINDOW), Err(1));
        buckets
            .entries
            .get_mut(&1)
            .expect("live bucket is retained")
            .in_flight -= 1;
        assert_eq!(buckets.take(1, 1, Some(1), now + WINDOW), Ok(()));
    }
}
