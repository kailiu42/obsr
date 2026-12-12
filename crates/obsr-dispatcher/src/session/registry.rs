use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::wakeup::Hint;

const HINT_CAPACITY: usize = 256;

/// Tracks local sessions and delivers wakeups without holding locks across I/O.
#[derive(Clone, Debug)]
pub struct Registry(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    sessions: Mutex<Sessions>,
    hints: broadcast::Sender<Hint>,
}

#[derive(Debug, Default)]
struct Sessions {
    next_order: u64,
    workers: HashMap<Arc<str>, HashMap<Uuid, Entry>>,
}

#[derive(Debug)]
struct Entry {
    stop: CancellationToken,
    local_order: Option<u64>,
    observed: bool,
}

impl Default for Registry {
    fn default() -> Self {
        Self(Arc::new(Inner {
            sessions: Mutex::new(Sessions::default()),
            hints: broadcast::channel(HINT_CAPACITY).0,
        }))
    }
}

impl Registry {
    pub(super) fn enter(&self, worker: &str, session: Uuid, stop: CancellationToken) -> Guard<'_> {
        let worker: Arc<str> = Arc::from(worker);
        self.0
            .sessions
            .lock()
            .expect("session registry poisoned")
            .workers
            .entry(worker.clone())
            .or_default()
            .insert(
                session,
                Entry {
                    stop,
                    local_order: None,
                    observed: false,
                },
            );
        Guard {
            registry: self,
            worker,
            session,
        }
    }

    pub(crate) fn observe_registration(&self, worker: &str, session: Uuid) {
        let mut sessions = self.0.sessions.lock().expect("session registry poisoned");
        let Some(entries) = sessions.workers.get_mut(worker) else {
            return;
        };
        for (id, entry) in entries {
            if *id == session {
                entry.observed = true;
            } else if entry.observed {
                // NOTIFYs from different transactions are delivered in commit order.
                entry.stop.cancel();
            }
        }
    }

    pub(crate) fn publish(&self, hint: Hint) {
        let _ = self.0.hints.send(hint);
    }

    pub(super) fn subscribe(&self) -> broadcast::Receiver<Hint> {
        self.0.hints.subscribe()
    }
}

pub(super) struct Guard<'registry> {
    registry: &'registry Registry,
    worker: Arc<str>,
    session: Uuid,
}

impl Guard<'_> {
    // The worker upsert locks the registration row, so this records the order
    // of transactions, not the order in which their tasks return from commit.
    pub(super) fn before_commit(&self) {
        let mut sessions = self
            .registry
            .0
            .sessions
            .lock()
            .expect("session registry poisoned");
        let order = sessions.next_order;
        sessions.next_order += 1;
        sessions
            .workers
            .get_mut(&self.worker)
            .and_then(|entries| entries.get_mut(&self.session))
            .expect("guard owns a registered session entry")
            .local_order = Some(order);
    }

    pub(super) fn after_commit(&self) {
        let sessions = self
            .registry
            .0
            .sessions
            .lock()
            .expect("session registry poisoned");
        let entries = &sessions.workers[&self.worker];
        let current = &entries[&self.session];
        for entry in entries.values() {
            if let (Some(other), Some(ours)) = (entry.local_order, current.local_order)
                && other < ours
            {
                entry.stop.cancel();
            }
        }
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let mut sessions = self
            .registry
            .0
            .sessions
            .lock()
            .expect("session registry poisoned");
        if let Some(entries) = sessions.workers.get_mut(&self.worker) {
            entries.remove(&self.session);
            if entries.is_empty() {
                sessions.workers.remove(&self.worker);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_notifications_do_not_displace_unconfirmed_new_session() {
        let registry = Registry::default();
        let current = CancellationToken::new();
        let session = Uuid::new_v4();
        let _guard = registry.enter("worker", session, current.clone());

        registry.observe_registration("worker", Uuid::new_v4());
        assert!(
            !current.is_cancelled(),
            "an earlier commit has not seen our registration"
        );

        registry.observe_registration("worker", session);
        registry.observe_registration("worker", Uuid::new_v4());
        assert!(
            current.is_cancelled(),
            "a later commit supersedes our registration"
        );
    }

    #[test]
    fn newer_local_commit_wins_even_before_notifications() {
        let registry = Registry::default();
        let old = CancellationToken::new();
        let new = CancellationToken::new();
        let old_guard = registry.enter("worker", Uuid::new_v4(), old.clone());
        let new_guard = registry.enter("worker", Uuid::new_v4(), new.clone());
        old_guard.before_commit();
        new_guard.before_commit();
        old_guard.after_commit();
        assert!(
            !old.is_cancelled(),
            "uncommitted registration cannot displace the stream"
        );
        new_guard.after_commit();
        assert!(old.is_cancelled());
        assert!(!new.is_cancelled());
    }
}
