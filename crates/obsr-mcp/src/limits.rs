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
const SUBJECT_DIAG: u32 = 10;
const SUBJECT_DEV_DIAG: u32 = 5;
const SUBJECT_WRITES: u32 = 20;
const SUBJECT_UPLOAD_CHUNKS: u32 = 60;
const SUBJECT_IN_FLIGHT: u32 = 4;
const PROCESS_IN_FLIGHT: usize = 128;
const MAX_KEYS: usize = 4096;

type Subjects = Buckets<(i64, Mode)>;

#[derive(Clone, Copy)]
pub(crate) enum CallClass {
    General,
    Diagnostic,
    DevDiagnostic,
    Write,
    UploadChunk,
}

impl CallClass {
    const fn is_write(self) -> bool {
        matches!(self, Self::Write | Self::UploadChunk)
    }
}

pub(crate) struct Limits {
    pending: Arc<Semaphore>,
    sources: Mutex<Buckets<Option<IpAddr>>>,
    subjects: Arc<Mutex<Subjects>>,
    diagnostics: Mutex<Subjects>,
    dev_diagnostics: Mutex<Subjects>,
    writes: Mutex<Subjects>,
    upload_chunks: Mutex<Subjects>,
}

impl Limits {
    pub(crate) fn new() -> Self {
        Self {
            pending: Arc::new(Semaphore::new(PROCESS_IN_FLIGHT)),
            sources: Mutex::new(Buckets::new()),
            subjects: Arc::new(Mutex::new(Buckets::new())),
            diagnostics: Mutex::new(Buckets::new()),
            dev_diagnostics: Mutex::new(Buckets::new()),
            writes: Mutex::new(Buckets::new()),
            upload_chunks: Mutex::new(Buckets::new()),
        }
    }

    pub(crate) fn enter(&self, source: Option<IpAddr>) -> Result<OwnedSemaphorePermit, u64> {
        let pending = self
            .pending
            .clone()
            .try_acquire_owned()
            .map_err(|_| 1_u64)?;
        lock(&self.sources)
            .available(source, SOURCE_REQUESTS, None, Instant::now())?
            .used += 1;
        Ok(pending)
    }

    pub(crate) fn subject(
        &self,
        subject_id: i64,
        mode: Mode,
        class: CallClass,
    ) -> Result<SubjectPermit, u64> {
        let key = (subject_id, mode);
        let mut subjects = lock(&self.subjects);
        let now = Instant::now();
        let general_quota = if class.is_write() {
            u32::MAX
        } else {
            SUBJECT_READS
        };
        let subject = subjects.available(key, general_quota, Some(SUBJECT_IN_FLIGHT), now)?;
        let quota = match class {
            CallClass::General => None,
            CallClass::Diagnostic => Some((&self.diagnostics, SUBJECT_DIAG)),
            CallClass::DevDiagnostic => Some((&self.dev_diagnostics, SUBJECT_DEV_DIAG)),
            CallClass::Write => Some((&self.writes, SUBJECT_WRITES)),
            CallClass::UploadChunk => Some((&self.upload_chunks, SUBJECT_UPLOAD_CHUNKS)),
        };
        if let Some((buckets, quota)) = quota {
            // Both quotas must admit the call before either is charged.
            lock(buckets).available(key, quota, None, now)?.used += 1;
        }
        if !class.is_write() {
            subject.used += 1;
        }
        subject.in_flight += 1;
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

    fn available(
        &mut self,
        key: K,
        quota: u32,
        simultaneous: Option<u32>,
        now: Instant,
    ) -> Result<&mut Bucket, u64> {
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
        if simultaneous.is_some_and(|max| bucket.in_flight >= max) {
            return Err(1);
        }
        Ok(bucket)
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
    use CallClass::{DevDiagnostic, Diagnostic, General, UploadChunk, Write};

    #[test]
    fn writes_and_upload_chunks_do_not_spend_the_read_quota_or_each_others_quota() {
        let limits = Limits::new();
        for _ in 0..SUBJECT_READS {
            assert!(limits.subject(1, Mode::Rw, General).is_ok());
        }
        for _ in 0..SUBJECT_WRITES {
            assert!(limits.subject(1, Mode::Rw, Write).is_ok());
        }
        for _ in 0..SUBJECT_UPLOAD_CHUNKS {
            assert!(limits.subject(1, Mode::Rw, UploadChunk).is_ok());
        }
        for class in [General, Write, UploadChunk] {
            assert!(matches!(limits.subject(1, Mode::Rw, class), Err(1..=60)));
            assert!(limits.subject(2, Mode::Rw, class).is_ok());
        }
    }

    #[test]
    fn concurrency_is_released_and_endpoint_accounting_is_independent() {
        let limits = Limits::new();
        let mut permits = (0..4)
            .map(|_| {
                limits
                    .subject(1, Mode::Ro, General)
                    .expect("first four reads admitted")
            })
            .collect::<Vec<_>>();
        assert!(matches!(limits.subject(1, Mode::Ro, General), Err(1)));
        assert!(limits.subject(1, Mode::Rw, General).is_ok());
        assert!(limits.subject(2, Mode::Ro, General).is_ok());
        permits.pop();
        assert!(limits.subject(1, Mode::Ro, General).is_ok());
    }

    #[test]
    fn diagnostic_rejections_do_not_charge_the_general_quota() {
        let limits = Limits::new();
        for _ in 0..SUBJECT_DIAG {
            assert!(limits.subject(1, Mode::Ro, Diagnostic).is_ok());
        }
        assert!(limits.subject(1, Mode::Ro, Diagnostic).is_err());
        assert!(limits.subject(1, Mode::Rw, Diagnostic).is_ok());
        assert!(limits.subject(2, Mode::Ro, Diagnostic).is_ok());
        for _ in SUBJECT_DIAG..SUBJECT_READS {
            assert!(limits.subject(1, Mode::Ro, General).is_ok());
        }
        assert!(limits.subject(1, Mode::Ro, General).is_err());
    }

    #[test]
    fn dev_quota_is_independent_of_regular_diagnostics_subjects_and_endpoints() {
        let limits = Limits::new();
        for _ in 0..5 {
            assert!(limits.subject(1, Mode::Ro, DevDiagnostic).is_ok());
        }
        assert!(matches!(
            limits.subject(1, Mode::Ro, DevDiagnostic),
            Err(1..=60)
        ));
        assert!(limits.subject(1, Mode::Rw, DevDiagnostic).is_ok());
        assert!(limits.subject(2, Mode::Ro, DevDiagnostic).is_ok());
        for _ in 0..SUBJECT_DIAG {
            assert!(limits.subject(1, Mode::Ro, Diagnostic).is_ok());
        }
        assert!(limits.subject(1, Mode::Ro, Diagnostic).is_err());
        for _ in 5 + SUBJECT_DIAG..SUBJECT_READS {
            assert!(limits.subject(1, Mode::Ro, General).is_ok());
        }
        assert!(limits.subject(1, Mode::Ro, General).is_err());
    }

    #[test]
    fn rate_window_reports_rounded_retry_and_keeps_in_flight_calls_across_reset() {
        let mut buckets = Buckets::new();
        let now = Instant::now();
        let issued = buckets.available(1, 1, Some(1), now).expect("first call");
        issued.used += 1;
        issued.in_flight += 1;
        assert!(matches!(
            buckets.available(1, 1, Some(1), now + WINDOW - Duration::from_millis(1)),
            Err(1)
        ));
        assert!(matches!(
            buckets.available(1, 1, Some(1), now + WINDOW),
            Err(1)
        ));
        buckets.entries.get_mut(&1).expect("live bucket").in_flight -= 1;
        assert!(buckets.available(1, 1, Some(1), now + WINDOW).is_ok());
    }
}
