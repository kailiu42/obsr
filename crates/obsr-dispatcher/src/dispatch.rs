//! Serial claim coordinators, with one active database scan per architecture.

use std::collections::HashMap;
use std::future;
#[cfg(feature = "testing")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use obsr_db::build::BuildError;
use obsr_db::build::jobs::{BuildAssignment, BuildJobSelector, MatchCursor, PgBuildJobQueue};
use obsr_db::build::workers::WorkerHello;
use obsr_db::lease::Claim;
use obsr_model::types::Arch;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;

use crate::{Gateway, matching};

/// Routes claims to the single local coordinator for their build architecture.
#[derive(Clone, Debug, Default)]
pub(crate) struct Coordinator {
    lanes: Arc<Mutex<HashMap<Arch, Weak<Lane>>>>,
    #[cfg(feature = "testing")]
    suppress_cancel_hints: Arc<AtomicBool>,
}

#[derive(Debug)]
struct Lane(mpsc::UnboundedSender<Request>);

struct Request {
    gateway: Gateway,
    profile: Arc<WorkerHello>,
    selector: Arc<BuildJobSelector>,
    cursor: MatchCursor,
    idle_since: Instant,
    claim_until: Instant,
    reply: oneshot::Sender<Answer>,
}

type Claimed = Result<Option<Claim<BuildAssignment>>, BuildError>;

struct Answer {
    cursor: MatchCursor,
    // A request skipped after an empty scan keeps its place in the idle order.
    probed: bool,
    claim: Claimed,
}

impl Coordinator {
    fn lane(&self, gateway: &Gateway, arch: &Arch) -> Arc<Lane> {
        let mut lanes = self
            .lanes
            .lock()
            .expect("claim coordinator registry poisoned");
        if let Some(lane) = lanes.get(arch).and_then(Weak::upgrade) {
            return lane;
        }
        lanes.retain(|_, lane| lane.strong_count() != 0);
        let (send, receive) = mpsc::unbounded_channel();
        let lane = Arc::new(Lane(send));
        let registered = Arc::downgrade(&lane);
        lanes.insert(arch.clone(), registered.clone());
        tokio::spawn(run_lane(
            PgBuildJobQueue::new(&gateway.0.db),
            gateway.0.shutdown.clone(),
            registered,
            receive,
        ));
        lane
    }

    #[cfg(feature = "testing")]
    pub(crate) fn suppress_cancel_hints(&self) {
        self.suppress_cancel_hints.store(true, Ordering::Relaxed);
    }

    pub(crate) fn cancel_hints_suppressed(&self) -> bool {
        #[cfg(feature = "testing")]
        {
            self.suppress_cancel_hints.load(Ordering::Relaxed)
        }
        #[cfg(not(feature = "testing"))]
        {
            false
        }
    }
}

async fn run_lane(
    queue: PgBuildJobQueue,
    shutdown: CancellationToken,
    lane: Weak<Lane>,
    mut receive: mpsc::UnboundedReceiver<Request>,
) {
    let mut batch = Vec::new();
    loop {
        let first = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            next = receive.recv() => next,
        };
        let Some(first) = first else { return };
        // Keep the lane registered through every in-flight scan even if its
        // last session disconnects while PostgreSQL is responding.
        let Some(_live_lane) = lane.upgrade() else {
            return;
        };
        batch.push(first);
        // Do not let a stream of fresh requests delay an already waiting batch.
        for _ in 0..receive.len() {
            let Ok(next) = receive.try_recv() else { break };
            batch.push(next);
        }
        batch.sort_by_key(|request| request.idle_since);

        let mut exhausted = false;
        for mut request in batch.drain(..) {
            if request.reply.is_closed() {
                continue;
            }
            if exhausted || Instant::now() >= request.claim_until {
                let _ = request.reply.send(Answer {
                    cursor: request.cursor,
                    probed: false,
                    claim: Ok(None),
                });
                continue;
            }

            let settings = &request.gateway.0.settings;
            let mut matcher = matching::Matcher::new(
                &request.profile,
                &request.selector.arch,
                &settings.secure_sandboxes,
            );
            let mut visited = false;
            let claim = tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                () = request.reply.closed() => continue,
                () = time::sleep_until(request.claim_until) => {
                    let _ = request.reply.send(Answer {
                        cursor: request.cursor,
                        probed: false,
                        claim: Ok(None),
                    });
                    continue;
                }
                result = async {
                    // SKIP LOCKED can hide a whole page while another replica
                    // takes one job. Retry a completely empty scan briefly,
                    // outside the transaction, then return to NOTIFY-driven idle.
                    let mut retry = 0;
                    loop {
                        let mut claims = queue.claim_matching(
                            &request.selector,
                            1,
                            settings.lease_duration.as_std(),
                            &request.profile.worker_id,
                            &mut request.cursor,
                            |candidate| {
                                visited = true;
                                matcher.matches(candidate)
                            },
                        ).await?;
                        if visited || retry == 2 {
                            break Ok(claims.pop());
                        }
                        let jitter = uuid::Uuid::new_v4().as_bytes()[0];
                        let delay = crate::lease::backoff(25, 50, retry, jitter);
                        retry += 1;
                        time::sleep(std::time::Duration::from_millis(delay)).await;
                    }
                } => result,
            };
            // A profile mismatch does not imply that the next worker cannot build it.
            exhausted = !visited && claim.as_ref().is_ok_and(Option::is_none);
            // If the session disappeared after commit, the reaper owns recovery.
            let _ = request.reply.send(Answer {
                cursor: request.cursor,
                probed: true,
                claim,
            });
        }
    }
}

struct Slot {
    lane: Arc<Lane>,
    selector: Arc<BuildJobSelector>,
    cursor: MatchCursor,
    idle_since: Instant,
}

struct InFlight {
    arch: usize,
    reply: oneshot::Receiver<Answer>,
}

/// A session can have at most one claim in flight, even with several eligible architectures.
pub(crate) struct SessionClaims {
    profile: Arc<WorkerHello>,
    slots: Vec<Slot>,
    order: ArchOrder,
    wake: bool,
    in_flight: Option<InFlight>,
    claim_until: Instant,
}

impl SessionClaims {
    pub(crate) fn new(
        gateway: &Gateway,
        profile: Arc<WorkerHello>,
        session: &str,
        claim_until: Instant,
    ) -> Self {
        let now = Instant::now();
        let slots = profile
            .build_arches
            .iter()
            .map(|arch| Slot {
                lane: gateway.0.claims.lane(gateway, arch),
                selector: Arc::new(BuildJobSelector {
                    arch: arch.clone(),
                    host_arch: profile.host_arch.clone(),
                    session_id: session.to_owned(),
                }),
                cursor: MatchCursor::default(),
                idle_since: now,
            })
            .collect();
        let order = ArchOrder::new(
            profile.build_arches.len(),
            profile.build_arches.first() == Some(&profile.host_arch),
        );
        Self {
            profile,
            slots,
            order,
            wake: false,
            in_flight: None,
            claim_until,
        }
    }

    pub(crate) fn available_since(&mut self, now: Instant) {
        for slot in &mut self.slots {
            slot.idle_since = now;
        }
    }

    pub(crate) fn supports(&self, arch: &Arch) -> bool {
        self.profile.build_arches.contains(arch)
    }

    pub(crate) fn wake(&mut self) {
        self.wake = true;
    }

    pub(crate) fn pause(&mut self) {
        self.in_flight = None;
        self.order.stop();
        self.wake = false;
    }

    pub(crate) fn schedule(&mut self, gateway: &Gateway) {
        if self.in_flight.is_some()
            || Instant::now() >= self.claim_until
            || gateway.0.shutdown.is_cancelled()
        {
            return;
        }
        let arch = self.order.next().or_else(|| {
            if std::mem::take(&mut self.wake) {
                self.order.start();
                self.order.next()
            } else {
                None
            }
        });
        let Some(index) = arch else { return };
        let slot = &mut self.slots[index];
        let (reply, receive) = oneshot::channel();
        let request = Request {
            gateway: gateway.clone(),
            profile: self.profile.clone(),
            selector: slot.selector.clone(),
            cursor: std::mem::take(&mut slot.cursor),
            idle_since: slot.idle_since,
            claim_until: self.claim_until,
            reply,
        };
        if slot.lane.0.send(request).is_ok() {
            self.in_flight = Some(InFlight {
                arch: index,
                reply: receive,
            });
        }
    }

    pub(crate) async fn result(&mut self) -> Claimed {
        let Some(in_flight) = &mut self.in_flight else {
            return future::pending().await;
        };
        let result = (&mut in_flight.reply).await;
        let slot = &mut self.slots[in_flight.arch];
        self.in_flight = None;
        let Ok(answer) = result else { return Ok(None) };
        slot.cursor = answer.cursor;
        if answer.probed {
            slot.idle_since = Instant::now();
        }
        if answer.claim.as_ref().is_ok_and(Option::is_some) {
            self.order.stop();
            self.wake();
        }
        answer.claim
    }
}

struct ArchOrder {
    len: usize,
    native: usize,
    rotation: usize,
    start: usize,
    seen: usize,
}

impl ArchOrder {
    fn new(len: usize, has_native: bool) -> Self {
        Self {
            len,
            native: usize::from(has_native),
            rotation: 0,
            start: 0,
            seen: len,
        }
    }

    fn start(&mut self) {
        self.seen = 0;
        self.start = self.rotation;
    }

    fn stop(&mut self) {
        self.seen = self.len;
    }

    fn next(&mut self) -> Option<usize> {
        if self.seen == self.len {
            return None;
        }
        let seen = self.seen;
        self.seen += 1;
        Some(if seen < self.native {
            0
        } else {
            let non_native = self.len - self.native;
            if seen == self.native {
                self.rotation = (self.rotation + 1) % non_native;
            }
            self.native + (self.start + seen - self.native) % non_native
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_stays_first_while_other_arches_rotate_between_sweeps() {
        let mut order = ArchOrder::new(4, true);
        for expected in [[0, 1, 2, 3], [0, 2, 3, 1], [0, 3, 1, 2], [0, 1, 2, 3]] {
            // A native-only success between sweeps must not skip a non-native turn.
            order.start();
            assert_eq!(order.next(), Some(0));
            order.stop();
            order.start();
            assert!(expected.into_iter().all(|arch| order.next() == Some(arch)));
            assert_eq!(order.next(), None);
        }
    }
}
