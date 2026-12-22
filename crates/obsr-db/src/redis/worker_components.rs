use ::redis::{ErrorKind, RedisResult, cmd};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::Redis;

const RETENTION_MS: i64 = 24 * 60 * 60 * 1_000;
const READ_BATCH: usize = 256;

// Fixed-width decimal strings preserve BIGINT ordering beyond Lua's safe integer range.
const REGISTER: &str = r"
local current = redis.call('GET', KEYS[1])
if current then
    local snapshot = cjson.decode(current)
    if snapshot.generation >= ARGV[1] then
        if snapshot.generation == ARGV[1] and snapshot.session == ARGV[2] then return 1 end
        return 0
    end
end
local snapshot = {generation = ARGV[1], session = ARGV[2], metadata = ARGV[3]}
redis.call('SET', KEYS[1], cjson.encode(snapshot), 'PX', ARGV[4])
return 1
";

const REFRESH: &str = r"
local current = redis.call('GET', KEYS[1])
if not current then return 0 end
local snapshot = cjson.decode(current)
if snapshot.session ~= ARGV[1] then return 0 end
local now = redis.call('TIME')
snapshot.last_seen_ms = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000)
redis.call('SET', KEYS[1], cjson.encode(snapshot), 'PX', ARGV[2])
return 1
";

/// One workspace dependency reported by a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerBuildCrate {
    /// Cargo package name.
    pub name: String,
    /// Cargo package version.
    pub version: String,
}

/// Validated optional build information attached to one worker session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerBuildMetadata {
    /// Twelve lowercase hexadecimal digits identifying the build revision.
    pub git_commit: String,
    /// Internal workspace dependencies, ordered by package name.
    pub crates: Vec<WorkerBuildCrate>,
}

/// Retained display data for a successfully registered worker session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkerBuildSnapshot {
    /// PostgreSQL registration fence. Callers must compare it to the current registration.
    pub generation: i64,
    /// Build information when available, independent of heartbeat presence.
    pub metadata: Option<WorkerBuildMetadata>,
    /// Time of the last valid heartbeat, not the session registration time.
    pub last_seen_at: Option<OffsetDateTime>,
    /// Whether the last heartbeat is within the configured worker TTL.
    pub online: bool,
}

#[derive(Debug, Deserialize)]
struct Stored {
    generation: String,
    metadata: String,
    last_seen_ms: Option<i64>,
}

impl Redis {
    /// Binds display metadata to a committed PostgreSQL registration.
    ///
    /// Older registrations are ignored. Repeating the current registration
    /// leaves its last heartbeat intact. `None` still binds a legacy session.
    ///
    /// # Errors
    ///
    /// Returns an error when encoding fails or Valkey rejects or times out the command.
    pub async fn register_worker_build(
        &self,
        worker: &str,
        registration: i64,
        session: &str,
        metadata: Option<&WorkerBuildMetadata>,
    ) -> RedisResult<bool> {
        let metadata = serde_json::to_string(&metadata)
            .map_err(|_| (ErrorKind::Client, "cannot encode worker build metadata"))?;
        self.query(
            cmd("EVAL")
                .arg(REGISTER)
                .arg(1)
                .arg(self.0.keys.worker_build(worker))
                .arg(format!("{registration:019}"))
                .arg(session)
                .arg(metadata)
                .arg(RETENTION_MS),
        )
        .await
    }

    /// Records Valkey's current time only if the session is still current.
    ///
    /// # Errors
    ///
    /// Returns an error if Valkey rejects or times out the command.
    pub async fn refresh_worker_build(&self, worker: &str, session: &str) -> RedisResult<bool> {
        self.query(
            cmd("EVAL")
                .arg(REFRESH)
                .arg(1)
                .arg(self.0.keys.worker_build(worker))
                .arg(session)
                .arg(RETENTION_MS),
        )
        .await
    }

    /// Reads display snapshots in the same order as `workers`, retaining misses.
    ///
    /// Corrupt entries are treated as missing, without dropping other workers.
    ///
    /// # Errors
    ///
    /// Returns an error if any Valkey batch fails or times out.
    pub async fn worker_build_snapshots(
        &self,
        workers: &[&str],
    ) -> RedisResult<Vec<Option<WorkerBuildSnapshot>>> {
        let mut snapshots = Vec::with_capacity(workers.len());
        let mut connection = self.0.connection.clone();
        self.bounded(async {
            for batch in workers.chunks(READ_BATCH) {
                let mut pipeline = ::redis::pipe();
                pipeline.atomic().cmd("TIME").cmd("MGET");
                for worker in batch {
                    pipeline.arg(self.0.keys.worker_build(worker));
                }
                let ((seconds, micros), docs): ((i64, i64), Vec<Option<Vec<u8>>>) =
                    pipeline.query_async(&mut connection).await?;
                let now = seconds * 1_000 + micros / 1_000;
                snapshots.extend(docs.into_iter().map(|document| {
                    let snapshot: Stored = serde_json::from_slice(&document?).ok()?;
                    let last_seen_at = snapshot.last_seen_ms.and_then(|ms| {
                        OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()
                    });
                    Some(WorkerBuildSnapshot {
                        generation: snapshot.generation.parse().ok()?,
                        metadata: serde_json::from_str(&snapshot.metadata).ok()?,
                        last_seen_at,
                        online: snapshot
                            .last_seen_ms
                            .is_some_and(|seen| seen > now - self.0.worker_ttl_ms),
                    })
                }));
            }
            Ok(snapshots)
        })
        .await
    }
}
