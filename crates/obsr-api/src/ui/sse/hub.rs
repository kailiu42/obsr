//! One polled snapshot and one coalescing hint queue per active project.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use obsr_backend::ResultQuery;
use obsr_db::redis::Redis;
use obsr_model::types::ProjectName;
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, Semaphore, watch},
    time::{self, Instant},
};

use super::delta::{Snapshot, Update};
use crate::{app::AppState, build, error::ApiError};

const TOPIC: &str = "ui:results";
const HISTORY_LIMIT: usize = 8;
const HISTORY_BYTES: usize = 32 * 1024 * 1024;

pub(crate) struct ResultsHub {
    active: Mutex<HashMap<ProjectName, Arc<Project>>>,
    history: Mutex<History>,
    refreshes: Semaphore,
}

struct Project {
    query: ResultQuery,
    hint: Notify,
    next_poll: AsyncMutex<Instant>,
    latest: watch::Sender<Option<Arc<Update>>>,
}

#[derive(Default)]
struct History {
    snapshots: VecDeque<Retained>,
    bytes: usize,
}

struct Retained {
    project: ProjectName,
    snapshot: Arc<Snapshot>,
    bytes: usize,
}

impl History {
    fn remember(&mut self, project: &ProjectName, snapshot: Arc<Snapshot>, bytes: usize) {
        if bytes > HISTORY_BYTES {
            return;
        }
        let mut count = 0;
        let remove = self.snapshots.iter().rposition(|entry| {
            if entry.project != *project {
                return false;
            }
            count += 1;
            count == HISTORY_LIMIT || entry.snapshot.cursor() == snapshot.cursor()
        });
        if let Some(entry) = remove.and_then(|i| self.snapshots.remove(i)) {
            self.bytes -= entry.bytes;
        }
        self.bytes += bytes;
        self.snapshots.push_back(Retained {
            project: project.clone(),
            snapshot,
            bytes,
        });
        while self.bytes > HISTORY_BYTES {
            let entry = self
                .snapshots
                .pop_front()
                .expect("nonempty history exceeds byte limit");
            self.bytes -= entry.bytes;
        }
    }
}

/// Slow clients see the latest version rather than accumulating a private backlog.
pub(crate) struct Subscription {
    receiver: watch::Receiver<Option<Arc<Update>>>,
}

impl Subscription {
    pub(crate) fn current(&self) -> Arc<Snapshot> {
        self.receiver
            .borrow()
            .as_ref()
            .expect("initialized before subscribing")
            .current
            .clone()
    }

    pub(crate) async fn changed(&mut self) -> Option<Arc<Snapshot>> {
        Some(self.update().await?.current.clone())
    }

    pub(crate) async fn update(&mut self) -> Option<Arc<Update>> {
        self.receiver.changed().await.ok()?;
        self.receiver.borrow_and_update().clone()
    }
}

impl ResultsHub {
    pub(crate) fn new() -> Self {
        Self {
            active: Mutex::default(),
            history: Mutex::default(),
            refreshes: Semaphore::new(4),
        }
    }

    pub(crate) async fn subscribe(
        &self,
        state: &AppState,
        project: &str,
    ) -> Result<Subscription, ApiError> {
        self.subscribe_from(state, project, None, None).await
    }

    pub(crate) async fn subscribe_from(
        &self,
        state: &AppState,
        project: &str,
        since: Option<&str>,
        package: Option<&str>,
    ) -> Result<Subscription, ApiError> {
        build::reads(state)?;
        let (slot, mut receiver) = {
            let mut active = self.active.lock().expect("active projects lock poisoned");
            let slot = if let Some(slot) = active.get(project) {
                Arc::clone(slot)
            } else {
                let name = ProjectName::try_from(project).map_err(|_| ApiError::missing())?;
                let slot = Arc::new(Project {
                    query: ResultQuery::new(name.clone()),
                    hint: Notify::new(),
                    next_poll: AsyncMutex::new(Instant::now() + state.sse.options().poll_interval),
                    latest: watch::Sender::new(None),
                });
                active.insert(name, Arc::clone(&slot));
                tokio::spawn(Arc::clone(&slot).serve(state.clone()));
                slot
            };
            let receiver = slot.latest.subscribe();
            (slot, receiver)
        };
        // Serialize initialization with polling. An unrecognized cursor might be
        // newer than this replica, so check PG once before telling it to reset.
        {
            let mut deadline = slot.next_poll.lock().await;
            let current = slot.latest.borrow().clone();
            if current.as_ref().is_none_or(|update| {
                since.is_some_and(|id| {
                    !update.current.matches(id, package)
                        && self.retained(project, id, package).is_none()
                })
            }) {
                slot.refresh(state, &mut deadline).await?;
            }
        }
        receiver.borrow_and_update();
        Ok(Subscription { receiver })
    }

    pub(crate) fn retained(
        &self,
        project: &str,
        since: &str,
        package: Option<&str>,
    ) -> Option<Arc<Snapshot>> {
        if since.is_empty() {
            return None;
        }
        let history = self.history.lock().expect("results history lock poisoned");
        let mut candidates = Vec::new();
        for entry in history
            .snapshots
            .iter()
            .rev()
            .filter(|entry| entry.project.as_str() == project)
        {
            if entry.snapshot.cursor() == since {
                return Some(Arc::clone(&entry.snapshot));
            }
            if package.is_some() {
                candidates.push(Arc::clone(&entry.snapshot));
            }
        }
        // Hash projected rows outside the shared history lock.
        drop(history);
        candidates
            .into_iter()
            .find(|snapshot| snapshot.matches(since, package))
    }

    fn wake(&self, project: &str) {
        if let Some(slot) = self
            .active
            .lock()
            .expect("active projects lock poisoned")
            .get(project)
        {
            slot.hint.notify_one();
        }
    }

    pub(crate) async fn results_changed(&self, state: &AppState, project: &str) {
        self.wake(project);
        publish(state.redis.as_ref(), project).await;
    }

    /// One subscription per replica. A successful reconnect covers missed
    /// publications by waking every active project, including on first connect.
    pub(crate) async fn run(&self, state: &AppState) {
        let Some(redis) = &state.redis else {
            return std::future::pending().await;
        };
        loop {
            match redis.subscribe(TOPIC).await {
                Ok(mut subscription) => {
                    for slot in self
                        .active
                        .lock()
                        .expect("active projects lock poisoned")
                        .values()
                    {
                        slot.hint.notify_one();
                    }
                    while let Ok(payload) = subscription.recv().await {
                        if let Ok(project) = std::str::from_utf8(&payload) {
                            count_hint("received");
                            self.wake(project);
                        }
                    }
                    count_hint("disconnected");
                }
                Err(error) => {
                    count_hint("subscribe_failed");
                    tracing::warn!(%error, "results hints unavailable, using polling");
                }
            }
            time::sleep(Duration::from_secs(1)).await;
        }
    }
}

impl Project {
    async fn serve(self: Arc<Self>, state: AppState) {
        loop {
            tokio::select! {
                biased;
                () = self.latest.closed() => {
                    // Recheck under the same lock as registration: a subscriber
                    // can arrive between the close notification and removal.
                    let mut active = state.hub.active.lock().expect("active projects lock poisoned");
                    if self.latest.receiver_count() == 0 {
                        active.remove(&self.query.project);
                        return;
                    }
                }
                () = self.poll(&state) => {}
            }
        }
    }

    async fn poll(&self, state: &AppState) {
        let deadline = *self.next_poll.lock().await;
        let hinted = tokio::select! {
            () = self.hint.notified() => true,
            () = time::sleep_until(deadline) => false,
        };
        let changed = {
            let mut next = self.next_poll.lock().await;
            if !hinted && *next > Instant::now() {
                return;
            }
            match self.refresh(state, &mut next).await {
                Ok(changed) => changed,
                Err(error) => {
                    tracing::warn!(code = error.code(), "project results refresh failed");
                    return;
                }
            }
        };
        // Hints are one-way invalidations. Never republish a hint-triggered read.
        if changed && !hinted {
            publish(state.redis.as_ref(), self.query.project.as_str()).await;
        }
    }

    async fn refresh(&self, state: &AppState, deadline: &mut Instant) -> Result<bool, ApiError> {
        let _permit = state
            .hub
            .refreshes
            .acquire()
            .await
            .expect("refresh semaphore stays open");
        let started = Instant::now();
        let result = self.load(state).await;
        let elapsed = started.elapsed();
        metrics::histogram!("obsr_api_results_refresh_seconds").record(elapsed.as_secs_f64());
        *deadline = Instant::now() + state.sse.options().poll_interval.max(elapsed * 10);
        result
    }

    async fn load(&self, state: &AppState) -> Result<bool, ApiError> {
        let list = build::reads(state)?.status(&self.query).await?;
        let previous = self.latest.borrow().clone();
        let update = tokio::task::spawn_blocking(move || {
            let current = Arc::new(Snapshot::new(list));
            let old = previous.as_ref().map(|update| update.current.as_ref());
            if old.is_some_and(|old| current.unchanged(old)) {
                return None;
            }
            let bytes = current.retained_bytes();
            Some((Update::new(current, old), bytes))
        })
        .await
        .map_err(ApiError::internal)?;
        let Some((update, bytes)) = update else {
            return Ok(false);
        };
        let project = &self.query.project;
        state
            .hub
            .history
            .lock()
            .expect("results history lock poisoned")
            .remember(
                project,
                Arc::clone(&update.current),
                bytes + size_of::<Retained>() + project.as_str().len(),
            );
        let old = self.latest.send_replace(Some(Arc::new(update)));
        Ok(old.is_some())
    }
}

async fn publish(redis: Option<&Redis>, project: &str) {
    let Some(redis) = redis else { return };
    match redis.publish(TOPIC, project.as_bytes()).await {
        Ok(_) => count_hint("published"),
        Err(error) => {
            count_hint("publish_failed");
            tracing::warn!(%error, "results hint could not be published");
        }
    }
}

fn count_hint(result: &'static str) {
    metrics::counter!("obsr_api_sse_hints_total", "result" => result).increment(1);
}
