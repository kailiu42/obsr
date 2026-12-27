//! Lossy per-lease snapshots. The worker session never awaits a Redis write.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use obsr_db::{build::jobs::JobLease, redis::Redis};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

use crate::Clock;

const NAMESPACE: &str = "yocto-progress";
const VERSION: u32 = 1;
const MAX_PENDING: usize = 256;
const MAX_BYTES: usize = 4096;
const MAX_AGE: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_millis(500);
const WRITE_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Serialize)]
pub(super) struct Sstate {
    pub hits: u64,
    pub queries: u64,
}

#[derive(Serialize)]
pub(super) struct Sample {
    pub unit: String,
    pub sequence: u64,
    pub completed: u64,
    pub total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sstate: Option<Sstate>,
}

struct Pending {
    lease: JobLease,
    rate: Arc<Rate>,
    sample: Sample,
    sampled_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    #[serde(flatten)]
    sample: &'a Sample,
    sampled_at_ms: i64,
    expires_at_ms: i64,
}

fn unix_ms(time: OffsetDateTime) -> i64 {
    time.unix_timestamp() * 1_000 + i64::from(time.millisecond())
}

impl Pending {
    fn key(&self) -> String {
        format!(
            "{}:{}:{}",
            self.lease.job.id.get(),
            self.lease.job.attempt.get(),
            self.lease.lease_id.get()
        )
    }

    fn snapshot(&self) -> Snapshot<'_> {
        Snapshot {
            sample: &self.sample,
            sampled_at_ms: unix_ms(self.sampled_at),
            expires_at_ms: unix_ms(self.expires_at),
        }
    }
}

struct Rate {
    next: Mutex<Instant>,
    stop: CancellationToken,
}

#[derive(Default)]
struct Queue(VecDeque<Pending>);

impl Queue {
    fn offer(&mut self, pending: Pending) {
        if let Some(existing) = self.0.iter_mut().find(|item| item.lease == pending.lease) {
            *existing = pending;
        } else if self.0.len() < MAX_PENDING {
            self.0.push_back(pending);
        }
    }

    fn take(
        &mut self,
        now: Instant,
        wall_time: OffsetDateTime,
    ) -> (Option<Pending>, Option<Instant>) {
        self.0
            .retain(|item| wall_time < item.expires_at && !item.rate.stop.is_cancelled());
        let mut wake = None;
        for (index, item) in self.0.iter().enumerate() {
            let mut next = item.rate.next.lock().expect("progress rate lock poisoned");
            if *next <= now {
                *next = now + INTERVAL;
                drop(next);
                return (self.0.remove(index), None);
            }
            wake = Some(wake.map_or(*next, |earliest: Instant| earliest.min(*next)));
        }
        (None, wake)
    }
}

#[derive(Clone)]
pub(super) struct Publisher {
    queue: Arc<Mutex<Queue>>,
    wake: mpsc::Sender<()>,
}

impl Publisher {
    pub(super) fn start(redis: Redis, clock: Arc<dyn Clock>, stop: CancellationToken) -> Self {
        let queue = Arc::new(Mutex::new(Queue::default()));
        let (wake, receiver) = mpsc::channel(1);
        tokio::spawn(run(queue.clone(), receiver, redis, clock, stop));
        Self { queue, wake }
    }

    pub(super) fn publication(&self, lease: JobLease, stop: &CancellationToken) -> Publication {
        Publication {
            publisher: self.clone(),
            lease,
            rate: Arc::new(Rate {
                next: Mutex::new(Instant::now()),
                stop: stop.clone(),
            }),
        }
    }
}

pub(super) struct Publication {
    publisher: Publisher,
    lease: JobLease,
    rate: Arc<Rate>,
}

impl Publication {
    pub(super) fn offer(&self, sample: Sample, now: OffsetDateTime, deadline: OffsetDateTime) {
        if sample.unit.len() > MAX_BYTES {
            return;
        }
        let Ok(mut queue) = self.publisher.queue.try_lock() else {
            return;
        };
        queue.offer(Pending {
            lease: self.lease,
            rate: self.rate.clone(),
            sample,
            sampled_at: now,
            expires_at: deadline.min(now + MAX_AGE),
        });
        drop(queue);
        let _ = self.publisher.wake.try_send(());
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        self.publisher
            .queue
            .lock()
            .expect("progress queue lock poisoned")
            .0
            .retain(|item| item.lease != self.lease);
    }
}

async fn run(
    queue: Arc<Mutex<Queue>>,
    mut receiver: mpsc::Receiver<()>,
    redis: Redis,
    clock: Arc<dyn Clock>,
    stop: CancellationToken,
) {
    loop {
        if stop.is_cancelled() {
            break;
        }
        let (pending, wake) = queue
            .lock()
            .expect("progress queue lock poisoned")
            .take(Instant::now(), clock.now());
        if let Some(pending) = pending {
            tokio::select! {
                () = stop.cancelled() => break,
                _ = tokio::time::timeout(WRITE_TIMEOUT, write(&redis, clock.as_ref(), &pending)) => {}
            }
        } else {
            tokio::select! {
                () = stop.cancelled() => break,
                notice = receiver.recv() => {
                    if notice.is_none() {
                        break;
                    }
                }
                () = async {
                    match wake {
                        Some(wake) => tokio::time::sleep_until(wake).await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
        }
    }
}

async fn write(redis: &Redis, clock: &dyn Clock, pending: &Pending) {
    let snapshot = pending.snapshot();
    let Ok(value) = serde_json::to_vec(&snapshot) else {
        return;
    };
    if value.len() > MAX_BYTES || pending.rate.stop.is_cancelled() {
        return;
    }
    let now_ms = unix_ms(clock.now());
    if let Ok(remaining_ms) = u64::try_from(snapshot.expires_at_ms - now_ms)
        && remaining_ms > 0
    {
        // No retry: this observation is disposable and a newer one may arrive.
        let _ = redis
            .put_cache(
                NAMESPACE,
                VERSION,
                &pending.key(),
                &value,
                Duration::from_millis(remaining_ms),
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(id: u64, instant: Instant, time: OffsetDateTime) -> Pending {
        Pending {
            lease: JobLease::from_wire(id, 2, 3).unwrap(),
            rate: Arc::new(Rate {
                next: Mutex::new(instant),
                stop: CancellationToken::new(),
            }),
            sample: Sample {
                unit: "root".into(),
                sequence: 9,
                completed: 3,
                total: 10,
                sstate: Some(Sstate {
                    hits: 4,
                    queries: 7,
                }),
            },
            sampled_at: time,
            expires_at: time + MAX_AGE,
        }
    }

    #[test]
    fn progress_wire_contract_has_no_lease_material() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let mut pending = pending(1, Instant::now(), now);
        let expected: serde_json::Value = serde_json::from_str(include_str!(
            "../../obsr-backend/tests/fixtures/yocto-progress-v1.json"
        ))
        .unwrap();
        assert_eq!(serde_json::to_value(pending.snapshot()).unwrap(), expected);
        assert_eq!(pending.key(), "1:2:3");
        pending.sample.sstate = None;
        assert!(
            serde_json::to_value(pending.snapshot())
                .unwrap()
                .get("sstate")
                .is_none()
        );
    }

    #[test]
    fn progress_backpressure_keeps_latest_with_one_slot_per_lease() {
        let now = Instant::now();
        let time = OffsetDateTime::UNIX_EPOCH;
        let mut queue = Queue::default();
        let mut newest = pending(1, now, time);
        let rate = newest.rate.clone();
        queue.offer(pending(1, now, time));
        for id in 2..=MAX_PENDING as u64 + 1 {
            let item = pending(id, now, time);
            item.rate.stop.cancel();
            queue.offer(item);
        }
        assert_eq!(
            queue.0.back().unwrap().lease.job.id.get(),
            MAX_PENDING as i64
        );
        newest.sample.sequence = 10;
        queue.offer(newest);
        assert_eq!(queue.take(now, time).0.unwrap().sample.sequence, 10);
        let mut next = pending(1, now, time);
        next.rate = rate;
        queue.offer(next);
        assert_eq!(queue.take(now, time).1, Some(now + INTERVAL));
        assert!(queue.take(now + INTERVAL, time + MAX_AGE).0.is_none());
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn progress_cache_skips_expired_and_oversized_values_and_uses_lease_ttl() {
        let test = obsr_db::testing::TestRedis::start().await;
        let redis = test.redis();
        let now = OffsetDateTime::now_utc();
        let clock = crate::ManualClock::new(now);
        let mut item = pending(1, Instant::now(), now);
        item.expires_at = now;
        write(redis, &clock, &item).await;
        assert!(
            redis
                .get_cache(NAMESPACE, VERSION, &item.key())
                .await
                .unwrap()
                .is_none()
        );

        item.expires_at = now + Duration::from_secs(1);
        item.sample.unit = "x".repeat(MAX_BYTES);
        write(redis, &clock, &item).await;
        assert!(
            redis
                .get_cache(NAMESPACE, VERSION, &item.key())
                .await
                .unwrap()
                .is_none()
        );

        item.sample.unit = "root".into();
        clock.advance(Duration::from_millis(600));
        write(redis, &clock, &item).await;
        let key = item.key();
        assert!(
            redis
                .get_cache(NAMESPACE, VERSION, &key)
                .await
                .unwrap()
                .is_some()
        );
        tokio::time::timeout(Duration::from_millis(900), async {
            while redis
                .get_cache(NAMESPACE, VERSION, &key)
                .await
                .unwrap()
                .is_some()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        test.close().await;
    }
}
