//! Shared admission, session lifetime and wire behavior for browser event streams.

pub(crate) mod delta;
pub(crate) mod hub;
pub(crate) mod utf8;

use std::{
    collections::HashMap,
    convert::Infallible,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{self, Event, KeepAlive},
    },
};
use futures_util::{Stream, StreamExt, stream};
use obsr_db::{
    auth::sessions::{PgSessions, SessionHash, SessionRepository},
    pool::Db,
    wakeup::{PgSubscription, PgWakeupBus, Topic, WakeupBus},
};
use time::OffsetDateTime;
use tokio::{
    sync::{OnceCell, Semaphore, SemaphorePermit},
    time::{Instant, sleep_until},
};
use tokio_util::sync::CancellationToken;

use super::session::{self, Account, LiveSession};
use crate::{app::AppState, error::ApiError};

/// Per-replica limits and polling cadence for UI event streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SseOptions {
    /// Interval between periodic project and source service checks.
    pub poll_interval: Duration,
    /// Initial live log polling interval before idle backoff.
    pub log_poll_interval: Duration,
    /// Upper bound on a connection's lifetime, before reconnect jitter.
    pub max_lifetime: Duration,
    /// Combined limit for all UI event streams.
    pub max_streams: usize,
    /// Combined limit per browser session or anonymous client IP.
    pub max_per_client: usize,
}

impl Default for SseOptions {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(3),
            log_poll_interval: Duration::from_millis(500),
            max_lifetime: Duration::from_secs(600),
            max_streams: 2048,
            max_per_client: 8,
        }
    }
}

pub(super) fn passive(path: &str) -> bool {
    path.ends_with("/results/events")
        || path.ends_with("/log/events")
        || path.ends_with("/services/events")
        || (path.ends_with("/events") && path.contains("/yocto/builds/"))
}

/// A single lazy PostgreSQL wakeup listener shared by a replica's service feeds.
pub(crate) struct ServiceWakeups {
    db: Db,
    bus: OnceCell<PgWakeupBus>,
}

impl ServiceWakeups {
    pub(crate) fn new(db: Db) -> Self {
        Self {
            db,
            bus: OnceCell::new(),
        }
    }

    pub(crate) async fn subscribe(&self) -> Option<PgSubscription> {
        match self
            .bus
            .get_or_try_init(|| PgWakeupBus::connect(&self.db))
            .await
        {
            Ok(bus) => bus.subscribe(&[Topic::Events]).await.ok(),
            Err(error) => {
                tracing::warn!(%error, "source service feed is using polling");
                None
            }
        }
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Key {
    Anonymous(Option<IpAddr>),
    Session(SessionHash),
}

/// Derived from the authenticated request, never from unverified cookie or proxy headers.
#[derive(Clone)]
pub(crate) struct Client {
    state: AppState,
    ip: Option<IpAddr>,
    session: Option<(SessionHash, Arc<Account>)>,
}

impl Client {
    pub(super) fn new(
        state: &AppState,
        ip: Option<IpAddr>,
        session: Option<&(LiveSession, Arc<Account>)>,
    ) -> Self {
        Self {
            state: state.clone(),
            ip,
            session: session.map(|(live, account)| (live.hash, Arc::clone(account))),
        }
    }

    fn key(&self) -> Key {
        match &self.session {
            Some((hash, _)) => Key::Session(*hash),
            None => Key::Anonymous(self.ip),
        }
    }

    // The handler checks resource permissions against its original principal.
    // Close rather than keep using it after logout, expiry or an identity change.
    pub(crate) async fn active(&self) -> Result<bool, ApiError> {
        let Some((hash, account)) = &self.session else {
            return Ok(self.state.authz.settings().await?.anonymous);
        };
        let bff = self.state.ui.as_ref().ok_or_else(session::expired)?;
        let row = {
            let mut conn = self
                .state
                .pool
                .acquire()
                .await
                .map_err(ApiError::internal)?;
            PgSessions
                .get_live(&mut conn, *hash)
                .await
                .map_err(ApiError::internal)?
        };
        let Some(row) = row else {
            return Ok(false);
        };
        let now = OffsetDateTime::now_utc();
        if session::idle(bff, &row, now) || row.access_expires_at <= now {
            return Ok(false);
        }
        let current = session::account(bff, &self.state.pool, row.user_id).await?;
        Ok(current.user.id == account.user.id && current.roles == account.roles)
    }
}

#[derive(Default)]
struct Counts {
    total: usize,
    clients: HashMap<Key, usize>,
}

struct Inner {
    options: SseOptions,
    streams: Mutex<Counts>,
    log_reads: Semaphore,
    shutdown: CancellationToken,
}

#[derive(Clone)]
pub(crate) struct Sse(Arc<Inner>);

impl Sse {
    pub(crate) fn new(options: SseOptions, shutdown: CancellationToken) -> Self {
        Self(Arc::new(Inner {
            options,
            streams: Mutex::default(),
            log_reads: Semaphore::new(16),
            shutdown,
        }))
    }

    pub(crate) fn options(&self) -> &SseOptions {
        &self.0.options
    }

    pub(crate) async fn log_permit(&self) -> SemaphorePermit<'_> {
        self.0
            .log_reads
            .acquire()
            .await
            .expect("log read semaphore is never closed")
    }

    pub(crate) fn acquire(&self, client: Client) -> Result<Permit, ApiError> {
        // Stagger reconnects without ever exceeding the configured lifetime.
        let mut sample = [0];
        aws_lc_rs::rand::fill(&mut sample).map_err(ApiError::internal)?;
        let lifetime = self.options().max_lifetime;
        let jitter = lifetime / 10 / u32::from(u8::MAX) * u32::from(sample[0]);
        let deadline = Instant::now() + (lifetime - jitter);
        let key = client.key();
        let mut counts = self.0.streams.lock().expect("stream counts lock poisoned");
        if counts.total >= self.options().max_streams
            || counts.clients.get(&key).copied().unwrap_or(0) >= self.options().max_per_client
        {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "stream_capacity_exceeded",
                "Too many event streams",
            )
            .header(header::RETRY_AFTER, HeaderValue::from_static("3")));
        }
        counts.total += 1;
        *counts.clients.entry(key).or_default() += 1;
        drop(counts);
        metrics::gauge!("obsr_api_sse_streams").increment(1.0);
        Ok(Permit {
            sse: self.clone(),
            client,
            deadline,
        })
    }
}

pub(crate) struct Permit {
    sse: Sse,
    client: Client,
    deadline: Instant,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let key = self.client.key();
        let mut counts = self
            .sse
            .0
            .streams
            .lock()
            .expect("stream counts lock poisoned");
        counts.total -= 1;
        let count = counts
            .clients
            .get_mut(&key)
            .expect("permit holds a client slot");
        *count -= 1;
        if *count == 0 {
            counts.clients.remove(&key);
        }
        drop(counts);
        metrics::gauge!("obsr_api_sse_streams").decrement(1.0);
    }
}

impl Permit {
    pub(crate) fn response(self, events: impl Stream<Item = Event> + Send + 'static) -> Response {
        // The body owns the permit and event producer. Dropping it cancels all
        // pending reads; neither a blocked producer nor a slow consumer needs a task.
        let events = stream::unfold(
            (self, Box::pin(events), true),
            |(permit, mut events, first)| async move {
                let event = tokio::select! {
                    biased;
                    () = permit.sse.0.shutdown.cancelled() => return None,
                    () = sleep_until(permit.deadline) => return None,
                    event = async {
                        let event = events.next().await?;
                        permit.client.active().await.ok()?.then_some(event)
                    } => event?,
                };
                let event = if first {
                    event.retry(Duration::from_secs(3))
                } else {
                    event
                };
                Some((Ok::<_, Infallible>(event), (permit, events, false)))
            },
        );
        let mut response = sse::Sse::new(events)
            .keep_alive(
                KeepAlive::new()
                    .interval(Duration::from_secs(15))
                    .text("ping"),
            )
            .into_response();
        response
            .headers_mut()
            .insert("x-accel-buffering", HeaderValue::from_static("no"));
        super::no_store(response)
    }
}
