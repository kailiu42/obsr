//! TTL-bounded Valkey hints and caches for deployments with a single primary.
//!
//! PostgreSQL is the source of truth: use its leases without heartbeats, broadcast
//! cancellations through PostgreSQL without routes, and poll/reconcile PostgreSQL
//! when notification delivery is unavailable. Read archived logs from repostore.
//! Do not depend on Valkey for readiness. A timed-out write may have been applied.
//! Daemon heartbeats are for display only, never election or fencing: use
//! PostgreSQL `leader_epochs` for those decisions.

mod connection;
mod daemon;
mod keys;
#[cfg(feature = "testing")]
pub(crate) mod testing;
mod worker_components;

use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
use std::ops::{Bound, RangeBounds};
use std::sync::Arc;
use std::time::Duration;

use ::redis::aio::{ConnectionManager, ConnectionManagerConfig, PubSubStream};
use ::redis::{self as client, Client, Cmd, ErrorKind, FromRedisValue, IntoConnectionInfo};
use futures_util::StreamExt;

pub use ::redis::{RedisError, RedisResult};
pub use connection::RedisConnection;
pub use daemon::{DaemonHeartbeat, DaemonKind, DaemonState, DaemonStatus, SchedulerStats};
pub use worker_components::{WorkerBuildCrate, WorkerBuildMetadata, WorkerBuildSnapshot};

use keys::Keys;

/// Largest exclusive log end for which Lua doubles represent every byte offset exactly.
pub const MAX_LOG_END: u64 = 1 << 53;

// XADD and expiration must be indivisible even if the producer dies immediately.
// Lua does not roll back earlier writes on error, so check expiration permission
// before XADD. The TTL argument has already been validated by the caller.
const APPEND_LOG: &str = r"
if not redis.acl_check_cmd('PEXPIRE', KEYS[1], ARGV[4]) then
    return redis.error_reply('NOPERM log append requires PEXPIRE')
end
local tail = 0
local last = redis.call('XREVRANGE', KEYS[1], '+', '-', 'COUNT', 1)[1]
if last then
    local digits = string.match(last[1], '^(%d+)%-1$')
    local fields = last[2]
    -- Neither parsing 2^53 + 1 nor adding 1 to 2^53 can detect overflow.
    if not digits or #digits > 16 or (#digits == 16 and digits > '9007199254740992')
        or #fields ~= 2 or fields[1] ~= 'd' then
        return redis.error_reply('ERR invalid live log stream tail')
    end
    local base = tonumber(digits)
    if #fields[2] > 9007199254740992 - base then
        return redis.error_reply('ERR invalid live log stream tail')
    end
    tail = base + #fields[2]
end
local offset, data = tonumber(ARGV[2]), ARGV[3]
local stop = offset + #data
if #data == 0 or tail >= stop then return math.min(tail, stop) end
local start = math.max(tail, offset)
if start > offset then data = string.sub(data, start - offset + 1) end
-- Implicit conversion can round large IDs or use scientific notation.
redis.call('XADD', KEYS[1], 'MAXLEN', '~', ARGV[1], string.format('%.0f-1', start), 'd', data)
redis.call('PEXPIRE', KEYS[1], ARGV[4])
return stop
";

/// Configuration for the ephemeral Valkey client.
#[derive(Debug, Clone)]
pub struct RedisOptions {
    /// Prefix applied verbatim to keys and channels; defaults to `obsr:`.
    pub key_prefix: String,
    /// End-to-end timeout for each operation, including any wait for reconnect.
    pub command_timeout: Duration,
    /// Worker and daemon heartbeat interval; heartbeat and route TTLs are three times this.
    pub heartbeat_interval: Duration,
    /// Keep offline daemon roles for seven days by default. Must exceed the heartbeat TTL.
    pub daemon_retention: Duration,
    /// Stream TTL from the last append or finish, including abandoned streams.
    pub log_ttl: Duration,
    /// Approximate log stream cap, measured in chunks.
    pub log_max_chunks: NonZeroUsize,
}

impl Default for RedisOptions {
    fn default() -> Self {
        Self {
            key_prefix: "obsr:".to_owned(),
            command_timeout: Duration::from_millis(500),
            heartbeat_interval: Duration::from_secs(15),
            daemon_retention: Duration::from_secs(7 * 24 * 3600),
            log_ttl: Duration::from_secs(3600),
            log_max_chunks: NonZeroUsize::new(4096).expect("default stream cap is nonzero"),
        }
    }
}

/// A cloneable client for ephemeral data; clones share the command connection.
#[derive(Clone)]
pub struct Redis(Arc<Inner>);

struct Inner {
    client: Client,
    connection: ConnectionManager,
    keys: Keys,
    timeout: Duration,
    worker_ttl_ms: i64,
    daemon_retention_ms: i64,
    log_ttl_ms: i64,
    log_max_chunks: usize,
}

impl fmt::Debug for Redis {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Redis")
            .field("command_timeout", &self.0.timeout)
            .finish_non_exhaustive()
    }
}

impl Redis {
    /// Configure a lazy connection manager without contacting Valkey.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid URL, timeout, or TTL.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime.
    pub fn new(connection: impl IntoConnectionInfo, options: RedisOptions) -> RedisResult<Self> {
        Self::build(Client::open(connection)?, options)
    }

    /// Configure lazy Valkey connections using separate credentials and optional TLS trust roots.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid connection settings, CA files, timeouts, or TTLs.
    /// Network, TLS handshake, and authentication errors are reported on use.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime.
    pub fn with_connection(
        connection: &RedisConnection,
        options: RedisOptions,
    ) -> RedisResult<Self> {
        Self::build(connection.client()?, options)
    }

    fn build(client: Client, options: RedisOptions) -> RedisResult<Self> {
        if options.key_prefix.is_empty() || options.command_timeout.is_zero() {
            return Err((
                ErrorKind::InvalidClientConfig,
                "key prefix must be nonempty and command timeout must be positive",
            )
                .into());
        }
        let worker_ttl = options.heartbeat_interval.saturating_mul(3);
        let worker_ttl_ms = ttl_ms(worker_ttl)?;
        let daemon_retention_ms = ttl_ms(options.daemon_retention)?;
        if daemon_retention_ms <= worker_ttl_ms {
            return Err((
                ErrorKind::InvalidClientConfig,
                "daemon retention must exceed the heartbeat TTL",
            )
                .into());
        }
        let log_ttl_ms = ttl_ms(options.log_ttl)?;
        connection::prepare_tls(client.get_connection_info().addr())?;
        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(options.command_timeout))
            .set_response_timeout(Some(options.command_timeout));
        let connection = client.get_connection_manager_lazy(config)?;
        Ok(Self(Arc::new(Inner {
            client,
            connection,
            keys: Keys(options.key_prefix),
            timeout: options.command_timeout,
            worker_ttl_ms,
            daemon_retention_ms,
            log_ttl_ms,
            log_max_chunks: options.log_max_chunks.get(),
        })))
    }

    /// Refresh one instance and its role registration atomically using Valkey time.
    ///
    /// `daemon:live` tracks instance deadlines, `daemon:hb` stores JSON, and
    /// `daemon:registry` retains the last sighting per role and scheduler arch.
    /// Each write reclaims expired entries. All three keys expire after the
    /// retention period if every writer stops.
    ///
    /// # Errors
    ///
    /// Rejects invalid heartbeats locally. Valkey failures and timeouts should
    /// be handled with [`best_effort`] and [`RedisOp::SetDaemonHeartbeat`].
    pub async fn set_daemon_heartbeat(&self, hb: &DaemonHeartbeat) -> RedisResult<()> {
        hb.validate()?;
        let json = serde_json::to_vec(hb)
            .map_err(|_| (ErrorKind::Client, "cannot encode daemon heartbeat"))?;
        let keys = &self.0.keys;
        self.query(
            client::cmd("EVAL")
                .arg(daemon::SET_HEARTBEAT)
                .arg(3)
                .arg(keys.daemon_live())
                .arg(keys.daemon_docs())
                .arg(keys.daemon_registry())
                .arg(hb.member())
                .arg(json)
                .arg(hb.registry_member())
                .arg(self.0.worker_ttl_ms)
                .arg(self.0.daemon_retention_ms),
        )
        .await
    }

    /// Remove one instance on graceful shutdown, retaining its role and last sighting.
    ///
    /// Stop and await the heartbeat task first: a late write can revive the instance.
    /// After a crash, the heartbeat TTL takes care of expiry. An absent instance
    /// is already offline, so repeated removal succeeds.
    ///
    /// # Errors
    ///
    /// Rejects invalid identities locally. Handle Valkey errors and timeouts with
    /// [`best_effort`] and [`RedisOp::RemoveDaemonHeartbeat`].
    pub async fn remove_daemon_heartbeat(&self, hb: &DaemonHeartbeat) -> RedisResult<()> {
        hb.validate_identity()?;
        let member = hb.member();
        let keys = &self.0.keys;
        let mut pipe = client::pipe();
        pipe.atomic()
            .cmd("ZREM")
            .arg(keys.daemon_live())
            .arg(&member)
            .ignore()
            .cmd("HDEL")
            .arg(keys.daemon_docs())
            .arg(&member)
            .ignore();
        let mut connection = self.0.connection.clone();
        self.bounded(pipe.query_async(&mut connection)).await
    }

    /// Read a consistent snapshot in one round trip, ordered by role and arch.
    ///
    /// A registered role without live instances is dead. Stale registrations
    /// are filtered even when there are no writers to reclaim them.
    ///
    /// # Errors
    ///
    /// On Valkey failure or timeout, report an empty snapshot with
    /// `best_effort(RedisOp::DaemonSnapshot, redis.daemon_snapshot().await).unwrap_or_default()`.
    pub async fn daemon_snapshot(&self) -> RedisResult<Vec<DaemonStatus>> {
        let keys = &self.0.keys;
        let mut pipe = client::pipe();
        pipe.atomic()
            .cmd("TIME")
            .cmd("ZRANGE")
            .arg(keys.daemon_live())
            .arg(0)
            .arg(-1)
            .arg("WITHSCORES")
            .cmd("HGETALL")
            .arg(keys.daemon_docs())
            .cmd("ZRANGE")
            .arg(keys.daemon_registry())
            .arg(0)
            .arg(-1)
            .arg("WITHSCORES");
        let mut connection = self.0.connection.clone();
        let (time, live, docs, registry) = self.bounded(pipe.query_async(&mut connection)).await?;
        Ok(daemon::group_snapshot(
            time,
            live,
            registry,
            docs,
            self.0.daemon_retention_ms.unsigned_abs(),
        ))
    }

    /// Store a heartbeat JSON document using the configured worker TTL.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails or times out.
    pub async fn set_heartbeat(&self, worker: &str, json: &str) -> RedisResult<()> {
        self.set(
            self.0.keys.heartbeat(worker),
            json.as_bytes(),
            self.0.worker_ttl_ms,
        )
        .await
    }

    /// Read a heartbeat hint; on a miss or error, use the PostgreSQL lease alone.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails or times out.
    pub async fn heartbeat(&self, worker: &str) -> RedisResult<Option<String>> {
        self.query(client::cmd("GET").arg(self.0.keys.heartbeat(worker)))
            .await
    }

    /// Store the dispatcher replica ID using the configured worker TTL.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails or times out.
    pub async fn set_route(&self, worker: &str, dispatcher: &str) -> RedisResult<()> {
        self.set(
            self.0.keys.route(worker),
            dispatcher.as_bytes(),
            self.0.worker_ttl_ms,
        )
        .await
    }

    /// Read a dispatcher hint; on a miss or error, broadcast via PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails or times out.
    pub async fn route(&self, worker: &str) -> RedisResult<Option<String>> {
        self.query(client::cmd("GET").arg(self.0.keys.route(worker)))
            .await
    }

    /// Cache a value with a TTL of one millisecond or more, rounded down to milliseconds.
    ///
    /// The namespace must be nonempty and cannot contain `:`.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid namespace or TTL, or if the command fails
    /// or times out.
    pub async fn put_cache(
        &self,
        namespace: &str,
        version: u32,
        key: &str,
        value: &[u8],
        ttl: Duration,
    ) -> RedisResult<()> {
        self.set(
            self.0.keys.cache(namespace, version, key)?,
            value,
            ttl_ms(ttl)?,
        )
        .await
    }

    /// Read bytes from a versioned cache namespace.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid namespace, or if the command fails or times out.
    pub async fn get_cache(
        &self,
        namespace: &str,
        version: u32,
        key: &str,
    ) -> RedisResult<Option<Vec<u8>>> {
        self.query(client::cmd("GET").arg(self.0.keys.cache(namespace, version, key)?))
            .await
    }

    /// Atomically append only bytes beyond the current tail and return the acknowledged offset.
    ///
    /// A new suffix refreshes the TTL and acknowledges `offset + data.len()`.
    /// Gaps are preserved. Empty or already covered chunks acknowledge the smaller
    /// of that end and the tail (zero for a missing stream), without creating a
    /// key or refreshing its TTL. Retrying after a timeout is idempotent while
    /// the stream exists, even if another writer has advanced the tail.
    ///
    /// # Errors
    ///
    /// Rejects ends above [`MAX_LOG_END`] locally. Also returns errors for an
    /// invalid stream tail, command failures or timeouts.
    pub async fn append_log(
        &self,
        job: &str,
        attempt: u32,
        offset: u64,
        data: &[u8],
    ) -> RedisResult<u64> {
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > MAX_LOG_END)
        {
            return Err((ErrorKind::Client, "log end exceeds MAX_LOG_END").into());
        }
        self.query(
            client::cmd("EVAL")
                .arg(APPEND_LOG)
                .arg(1)
                .arg(self.0.keys.log(job, attempt))
                .arg(self.0.log_max_chunks)
                .arg(offset)
                .arg(data)
                .arg(self.0.log_ttl_ms),
        )
        .await
    }

    /// Read up to `limit` available chunks in ascending byte-offset order.
    ///
    /// Trimming, expiration or eviction can leave gaps or an empty range.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails, times out, or returns an invalid chunk.
    pub async fn read_log(
        &self,
        job: &str,
        attempt: u32,
        offsets: impl RangeBounds<u64> + Send,
        limit: NonZeroUsize,
    ) -> RedisResult<Vec<LogChunk>> {
        let chunks: Vec<WireChunk> = self
            .query(
                client::cmd("XRANGE")
                    .arg(self.0.keys.log(job, attempt))
                    .arg(stream_bound(offsets.start_bound(), "-").as_ref())
                    .arg(stream_bound(offsets.end_bound(), "+").as_ref())
                    .arg("COUNT")
                    .arg(limit.get()),
            )
            .await?;
        chunks.into_iter().map(parse_log_chunk).collect()
    }

    /// Find the last retained chunk starting at or before `offset` across the full `u64` range.
    ///
    /// The chunk may end at or before `offset` in a gap or past the tail.
    /// Returns `None` before the first retained chunk or for a missing, expired
    /// or empty stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails, times out, or returns an invalid chunk.
    pub async fn seek_log(
        &self,
        job: &str,
        attempt: u32,
        offset: u64,
    ) -> RedisResult<Option<LogChunk>> {
        self.last_chunk(self.0.keys.log(job, attempt), &format!("{offset}-1"))
            .await
    }

    /// Return the exclusive end byte offset of the latest live log chunk, if any.
    ///
    /// Trimming older chunks does not change this offset. Missing, expired,
    /// and empty streams return `None`.
    ///
    /// Use [`Self::append_log`] directly to read the tail and append atomically.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails, times out, returns an invalid
    /// chunk, or the exclusive end exceeds `u64::MAX`.
    pub async fn log_end(&self, job: &str, attempt: u32) -> RedisResult<Option<u64>> {
        let Some(LogChunk { offset, data }) =
            self.last_chunk(self.0.keys.log(job, attempt), "+").await?
        else {
            return Ok(None);
        };
        offset
            .checked_add(data.len() as u64)
            .map(Some)
            .ok_or_else(|| (ErrorKind::UnexpectedReturnType, "log end offset overflow").into())
    }

    async fn last_chunk(&self, key: String, upper: &str) -> RedisResult<Option<LogChunk>> {
        let mut chunks: Vec<WireChunk> = self
            .query(
                client::cmd("XREVRANGE")
                    .arg(key)
                    .arg(upper)
                    .arg("-")
                    .arg("COUNT")
                    .arg(1),
            )
            .await?;
        chunks.pop().map(parse_log_chunk).transpose()
    }

    /// Start the configured retention period at job completion without creating a key.
    ///
    /// Returns whether the stream existed.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails or times out.
    pub async fn finish_log(&self, job: &str, attempt: u32) -> RedisResult<bool> {
        self.query(
            client::cmd("PEXPIRE")
                .arg(self.0.keys.log(job, attempt))
                .arg(self.0.log_ttl_ms),
        )
        .await
    }

    /// Publish a volatile hint and return the number of current subscribers.
    ///
    /// # Errors
    ///
    /// Returns an error if the command fails or times out.
    pub async fn publish(&self, topic: &str, payload: &[u8]) -> RedisResult<usize> {
        self.query(
            client::cmd("PUBLISH")
                .arg(self.0.keys.channel(topic))
                .arg(payload),
        )
        .await
    }

    /// Subscribe on a dedicated connection, returning only after acknowledgement.
    ///
    /// Hints are not replayed. Subscribe again after disconnect and resynchronize
    /// from PostgreSQL before using new hints.
    ///
    /// # Errors
    ///
    /// Returns an error if connecting or subscribing fails or times out.
    pub async fn subscribe(&self, topic: &str) -> RedisResult<Subscription> {
        self.bounded(async {
            let mut sub = self.0.client.get_async_pubsub().await?;
            sub.subscribe(self.0.keys.channel(topic)).await?;
            Ok(Subscription(sub.into_on_message()))
        })
        .await
    }

    async fn set(&self, key: String, value: &[u8], ttl_ms: i64) -> RedisResult<()> {
        self.query(client::cmd("SET").arg(key).arg(value).arg("PX").arg(ttl_ms))
            .await
    }

    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> RedisResult<T> {
        let mut connection = self.0.connection.clone();
        self.bounded(cmd.query_async(&mut connection)).await
    }

    async fn bounded<T>(&self, work: impl Future<Output = RedisResult<T>>) -> RedisResult<T> {
        tokio::time::timeout(self.0.timeout, work)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Valkey operation timed out"))?
    }
}

/// An available log chunk read from a live stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogChunk {
    /// Byte offset at which the chunk starts.
    pub offset: u64,
    /// Unmodified log bytes.
    pub data: Vec<u8>,
}

/// A subscription to one ephemeral hint channel.
pub struct Subscription(PubSubStream);

impl fmt::Debug for Subscription {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Subscription")
            .finish_non_exhaustive()
    }
}

impl Subscription {
    /// Wait for the next hint. This passive wait does not send a command or time out.
    ///
    /// # Errors
    ///
    /// Returns an error when the connection closes or the message cannot be decoded.
    pub async fn recv(&mut self) -> RedisResult<Vec<u8>> {
        let message = self.0.next().await.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Valkey subscription disconnected",
            )
        })?;
        message.get_payload()
    }
}

/// Low-cardinality operation names for observing best-effort failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedisOp {
    /// Read a heartbeat.
    Heartbeat,
    /// Write a heartbeat.
    SetHeartbeat,
    /// Bind a worker build to a display session.
    RegisterWorkerBuild,
    /// Refresh a worker display heartbeat.
    RefreshWorkerBuild,
    /// Read worker display snapshots.
    WorkerBuildSnapshots,
    /// Refresh a daemon instance.
    SetDaemonHeartbeat,
    /// Remove a daemon instance on graceful shutdown.
    RemoveDaemonHeartbeat,
    /// Read registered daemons and live instances.
    DaemonSnapshot,
    /// Read a route.
    Route,
    /// Write a route.
    SetRoute,
    /// Read a cache entry.
    GetCache,
    /// Write a cache entry.
    PutCache,
    /// Append a log chunk.
    AppendLog,
    /// Read log chunks.
    ReadLog,
    /// Locate a retained chunk by byte offset.
    SeekLog,
    /// Read the exclusive end offset of a live log.
    LogEnd,
    /// Set a finished stream's retention.
    FinishLog,
    /// Publish a hint.
    Publish,
    /// Attach a subscription.
    Subscribe,
    /// Read a hint.
    Recv,
}

impl RedisOp {
    fn label(self) -> &'static str {
        match self {
            Self::Heartbeat => "heartbeat",
            Self::SetHeartbeat => "set_heartbeat",
            Self::RegisterWorkerBuild => "register_worker_build",
            Self::RefreshWorkerBuild => "refresh_worker_build",
            Self::WorkerBuildSnapshots => "worker_build_snapshots",
            Self::SetDaemonHeartbeat => "set_daemon_heartbeat",
            Self::RemoveDaemonHeartbeat => "remove_daemon_heartbeat",
            Self::DaemonSnapshot => "daemon_snapshot",
            Self::Route => "route",
            Self::SetRoute => "set_route",
            Self::GetCache => "get_cache",
            Self::PutCache => "put_cache",
            Self::AppendLog => "append_log",
            Self::ReadLog => "read_log",
            Self::SeekLog => "seek_log",
            Self::LogEnd => "log_end",
            Self::FinishLog => "finish_log",
            Self::Publish => "publish",
            Self::Subscribe => "subscribe",
            Self::Recv => "recv",
        }
    }
}

/// Log and count a failed Valkey operation, treating it as unavailable data.
pub fn best_effort<T>(op: RedisOp, result: RedisResult<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            let op = op.label();
            metrics::counter!("obsr_db_redis_errors_total", "op" => op).increment(1);
            tracing::warn!(op, kind = ?error.kind(), "Valkey operation failed");
            None
        }
    }
}

fn ttl_ms(ttl: Duration) -> RedisResult<i64> {
    // Leave room for the server to add its current Unix timestamp.
    i64::try_from(ttl.as_millis())
        .ok()
        .filter(|ms| (1..=i64::MAX / 2).contains(ms))
        .ok_or_else(|| (ErrorKind::Client, "TTL is outside the supported range").into())
}

fn stream_bound(offset: Bound<&u64>, unbounded: &'static str) -> Cow<'static, str> {
    match offset {
        Bound::Included(offset) => Cow::Owned(format!("{offset}-1")),
        Bound::Excluded(offset) => Cow::Owned(format!("({offset}-1")),
        Bound::Unbounded => Cow::Borrowed(unbounded),
    }
}

type WireChunk = (String, (String, Vec<u8>));

fn parse_log_chunk((id, (field, data)): WireChunk) -> RedisResult<LogChunk> {
    let offset = id
        .strip_suffix("-1")
        .filter(|_| field == "d")
        .and_then(|offset| offset.parse().ok())
        .ok_or((ErrorKind::UnexpectedReturnType, "invalid log stream entry"))?;
    Ok(LogChunk { offset, data })
}

#[cfg(test)]
mod tests {
    use super::RedisOp;

    #[test]
    fn daemon_removal_has_a_stable_metric_label() {
        assert_eq!(
            RedisOp::RemoveDaemonHeartbeat.label(),
            "remove_daemon_heartbeat"
        );
    }
}
