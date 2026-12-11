//! Commit-time wakeup hints backed by PostgreSQL `LISTEN`/`NOTIFY`.
//!
//! Hints are not durable: subscribe before the initial durable scan, rescan on
//! [`Wakeup::Resync`], and continue polling as a fallback.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::{PgConnection, PgPool};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio::time;

use crate::pool::Db;

const BUFFER_CAPACITY: usize = 256;
const RECONNECT_DELAY: Duration = Duration::from_millis(250);

/// Fixed channels shared by durable work producers and consumers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Topic {
    /// New outbox events.
    Events,
    /// Changes to background work queues.
    Tasks,
    /// Dispatch work or routing changes.
    Dispatch,
}

impl Topic {
    const ALL: [Self; 3] = [Self::Events, Self::Tasks, Self::Dispatch];

    pub(crate) fn channel(self) -> &'static str {
        match self {
            Self::Events => "obsr_events",
            Self::Tasks => "obsr_tasks",
            Self::Dispatch => "obsr_dispatch",
        }
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A lossy hint or notice that the consumer must rescan durable state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wakeup {
    /// Work may be available on a particular topic.
    Hint {
        /// The topic that changed.
        topic: Topic,
        /// A short routing hint, not a durable message.
        hint: String,
    },
    /// Some hints may have been missed: rescan all subscribed durable sources.
    Resync,
}

/// Receives wakeups for the subscribed set of topics.
pub trait Subscription: Send {
    /// Waits for the next hint or rescan signal, returning `None` once closed.
    ///
    /// This operation is cancellation-safe and can be used in `tokio::select!`.
    fn recv(&mut self) -> impl Future<Output = Option<Wakeup>> + Send;
}

/// Sends transactional work hints and subscribes consumers to them.
pub trait WakeupBus: Send + Sync {
    /// Type that receives wakeup hints and resync signals.
    type Subscription: Subscription;

    /// Queues a notification on the writer's connection, delivered only on commit.
    ///
    /// # Errors
    ///
    /// Returns a database error if the notification cannot be queued.
    fn notify(
        &self,
        writer: &mut PgConnection,
        topic: Topic,
        hint: &str,
    ) -> impl Future<Output = Result<(), sqlx::Error>> + Send;

    /// Subscribes to the requested topics.
    ///
    /// # Errors
    ///
    /// Returns an error if the bus cannot register the subscription.
    fn subscribe(
        &self,
        topics: &[Topic],
    ) -> impl Future<Output = Result<Self::Subscription, sqlx::Error>> + Send;
}

/// Queues a PostgreSQL notification using the same transaction as the write.
///
/// Pass a short hint such as a queue name, not a serialized work item.
///
/// # Errors
///
/// Returns a database error if the notification cannot be queued.
pub async fn notify(
    writer: &mut PgConnection,
    topic: Topic,
    hint: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query!("SELECT pg_notify($1, $2)", topic.channel(), hint)
        .execute(writer)
        .await?;
    Ok(())
}

/// Share one PostgreSQL listener across a process by cloning this handle.
///
/// The listener requires a direct PostgreSQL connection, not a transaction-mode
/// pooler. The background listener stops when the last bus handle is dropped.
#[derive(Clone, Debug)]
pub struct PgWakeupBus(Arc<Listener>);

#[derive(Debug)]
struct Listener {
    send: broadcast::Sender<Wakeup>,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PgWakeupBus {
    /// Starts listening on all fixed channels before returning the bus.
    ///
    /// # Errors
    ///
    /// Returns a database error if opening the listener or registering channels fails.
    pub async fn connect(db: &Db) -> Result<Self, sqlx::Error> {
        // PgListener needs a pool to reconnect, but must not use a slot in the
        // application pool or return a LISTEN session to application traffic.
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .max_lifetime(None)
            .idle_timeout(None)
            .acquire_timeout(db.pool().options().get_acquire_timeout())
            .after_release(|_, _| Box::pin(async { Ok(false) }))
            .connect_lazy_with((*db.pool().connect_options()).clone());
        let listener = open_listener(&pool).await?;
        let (send, _) = broadcast::channel(BUFFER_CAPACITY);
        let task = tokio::spawn(listen(listener, pool, send.clone()));
        Ok(Self(Arc::new(Listener { send, task })))
    }
}

impl WakeupBus for PgWakeupBus {
    type Subscription = PgSubscription;

    async fn notify(
        &self,
        writer: &mut PgConnection,
        topic: Topic,
        hint: &str,
    ) -> Result<(), sqlx::Error> {
        notify(writer, topic, hint).await
    }

    async fn subscribe(&self, topics: &[Topic]) -> Result<PgSubscription, sqlx::Error> {
        Ok(PgSubscription {
            recv: self.0.send.subscribe(),
            topics: topics.iter().fold(0, |mask, topic| mask | topic.bit()),
        })
    }
}

/// A receiver of hints from the process-wide PostgreSQL listener.
#[derive(Debug)]
pub struct PgSubscription {
    recv: broadcast::Receiver<Wakeup>,
    topics: u8,
}

impl Subscription for PgSubscription {
    async fn recv(&mut self) -> Option<Wakeup> {
        loop {
            match self.recv.recv().await {
                Ok(wakeup @ Wakeup::Hint { topic, .. }) if self.topics & topic.bit() != 0 => {
                    return Some(wakeup);
                }
                Ok(Wakeup::Resync) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    return Some(Wakeup::Resync);
                }
                Ok(Wakeup::Hint { .. }) => {}
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

async fn open_listener(pool: &PgPool) -> Result<PgListener, sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen_all(Topic::ALL.map(Topic::channel)).await?;
    Ok(listener)
}

async fn listen(mut listener: PgListener, pool: PgPool, send: broadcast::Sender<Wakeup>) {
    loop {
        match listener.try_recv().await {
            Ok(Some(message)) => {
                if let Some(topic) = Topic::ALL
                    .into_iter()
                    .find(|topic| topic.channel() == message.channel())
                    && send.receiver_count() != 0
                {
                    let _ = send.send(Wakeup::Hint {
                        topic,
                        hint: message.payload().to_owned(),
                    });
                }
            }
            // SQLx eagerly restores LISTEN before reporting an I/O disconnect.
            Ok(None) => {
                let _ = send.send(Wakeup::Resync);
            }
            Err(error) => {
                tracing::warn!(%error, "PostgreSQL notification listener disconnected");
                // Backend termination and unsuccessful automatic reconnects can
                // surface as errors instead of the normal disconnect result.
                drop(listener);
                listener = loop {
                    time::sleep(RECONNECT_DELAY).await;
                    match open_listener(&pool).await {
                        Ok(listener) => break listener,
                        Err(error) => {
                            tracing::warn!(%error, "could not reconnect PostgreSQL listener");
                        }
                    }
                };
                let _ = send.send(Wakeup::Resync);
            }
        }
    }
}
