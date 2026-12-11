use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use obsr_db::redis::{Redis, RedisOp, RedisResult, best_effort};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

const VERSION: u32 = 1;
const FACTS_NAMESPACE: &str = "authz";
const GENERATION_NAMESPACE: &str = "authzgen";
const GENERATION_KEY: &str = "global";
const FACTS_TTL: Duration = Duration::from_secs(60);
const GENERATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const BYPASS_DURATION: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub(super) struct Cache {
    redis: Option<Redis>,
    bypass_until: Mutex<Option<Instant>>,
}

impl Cache {
    pub(super) fn new(redis: Option<Redis>) -> Self {
        Self {
            redis,
            bypass_until: Mutex::new(None),
        }
    }

    /// Capture once per request, before reading any facts from PostgreSQL.
    pub(super) async fn generation(&self) -> Option<Uuid> {
        let Some(redis) = self.active_redis() else {
            record_cache("bypass");
            return None;
        };
        let raw = redis
            .get_cache(GENERATION_NAMESPACE, VERSION, GENERATION_KEY)
            .await;
        let Some(raw) = self.redis_result(RedisOp::GetCache, raw) else {
            record_cache("error");
            return None;
        };
        if let Some(generation) = raw
            .as_deref()
            .and_then(|value| Uuid::try_parse_ascii(value).ok())
        {
            return Some(generation);
        }

        // Concurrent initialization may replace an invalidation's generation. It
        // cannot republish stale facts: this token is fresh, and no reader uses it
        // until the SET succeeds and before starting its PostgreSQL reads.
        let generation = self.rotate(redis).await;
        if generation.is_none() {
            record_cache("error");
        }
        generation
    }

    /// Rotate only after the PostgreSQL transaction affecting authorization commits.
    pub(super) async fn invalidate(&self) {
        // Try even during read bypass: another process may still be using the cache.
        let result = match self.redis.as_ref() {
            None => "disabled",
            Some(redis) if self.rotate(redis).await.is_some() => "success",
            Some(_) => "error",
        };
        metrics::counter!("obsr_api_authz_invalidations_total", "result" => result).increment(1);
    }

    pub(super) async fn get<T: DeserializeOwned>(&self, generation: Uuid, key: &str) -> Option<T> {
        let Some(redis) = self.active_redis() else {
            record_cache("bypass");
            return None;
        };
        let key = format!("{generation}:{key}");
        let raw = redis.get_cache(FACTS_NAMESPACE, VERSION, &key).await;
        let Some(raw) = self.redis_result(RedisOp::GetCache, raw) else {
            record_cache("error");
            return None;
        };
        let facts = raw.and_then(|raw| serde_json::from_slice(&raw).ok());
        record_cache(if facts.is_some() { "hit" } else { "miss" });
        facts
    }

    pub(super) async fn put<T: Serialize>(&self, generation: Uuid, key: &str, facts: &T) {
        let Some(redis) = self.active_redis() else {
            return;
        };
        let Ok(raw) = serde_json::to_vec(facts) else {
            record_cache("error");
            return;
        };
        // Use the caller's captured token, never the current one: a slow read might
        // still hold facts observed before an invalidation.
        let key = format!("{generation}:{key}");
        let result = redis
            .put_cache(FACTS_NAMESPACE, VERSION, &key, &raw, FACTS_TTL)
            .await;
        if self.redis_result(RedisOp::PutCache, result).is_none() {
            record_cache("error");
        }
    }

    async fn rotate(&self, redis: &Redis) -> Option<Uuid> {
        let generation = Uuid::new_v4();
        let mut buffer = Uuid::encode_buffer();
        let result = redis
            .put_cache(
                GENERATION_NAMESPACE,
                VERSION,
                GENERATION_KEY,
                generation.hyphenated().encode_lower(&mut buffer).as_bytes(),
                GENERATION_TTL,
            )
            .await;
        self.redis_result(RedisOp::PutCache, result)?;
        Some(generation)
    }

    fn active_redis(&self) -> Option<&Redis> {
        let redis = self.redis.as_ref()?;
        let bypass = self
            .bypass_until
            .lock()
            .expect("authz cache bypass deadline lock poisoned")
            .is_some_and(|until| Instant::now() < until);
        (!bypass).then_some(redis)
    }

    fn redis_result<T>(&self, operation: RedisOp, result: RedisResult<T>) -> Option<T> {
        if result.is_err() {
            *self
                .bypass_until
                .lock()
                .expect("authz cache bypass deadline lock poisoned") =
                Some(Instant::now() + BYPASS_DURATION);
        }
        best_effort(operation, result)
    }
}

fn record_cache(result: &'static str) {
    metrics::counter!("obsr_api_authz_cache_total", "result" => result).increment(1);
}

#[cfg(test)]
mod tests {
    use obsr_db::{
        redis::RedisOptions,
        source::meta::{FlagSpec, GroupSpec, PersonSpec},
        testing::TestRedis,
    };
    use obsr_model::types::{FlagKind, FlagState, LocalRole};
    use tokio::net::TcpListener;

    use super::*;
    use crate::authz::facts::ProjectFacts;

    #[tokio::test]
    async fn unresponsive_redis_bypasses_cache() {
        // Reserve the port but never accept or reply to the Redis handshake.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind unresponsive endpoint");
        let addr = listener.local_addr().expect("get endpoint address");
        let redis = Redis::new(
            format!("redis://{addr}/").as_str(),
            RedisOptions {
                command_timeout: Duration::from_millis(25),
                ..RedisOptions::default()
            },
        )
        .expect("configure Redis for unresponsive endpoint");
        let cache = Cache::new(Some(redis));
        assert_eq!(
            cache.generation().await,
            Cache::new(None).generation().await
        );
        assert!(
            cache.active_redis().is_none(),
            "bypass opens after the timeout"
        );
    }

    #[tokio::test]
    async fn late_write_stays_in_the_invalidated_generation() {
        let valkey = TestRedis::start().await;
        let cache = Cache::new(Some(valkey.redis().clone()));
        let old = cache.generation().await.expect("initial generation");
        cache.invalidate().await;
        let current = cache.generation().await.expect("current generation");
        assert_ne!(old, current);

        let key = "prj:Example:Project";
        let stale = ProjectFacts {
            id: 17,
            name: "Example:Project".parse().expect("valid project name"),
            flags: vec![FlagSpec {
                kind: FlagKind::BinaryDownload,
                state: FlagState::Disable,
                repository: Some("standard".parse().expect("valid repository name")),
                arch: Some("x86_64".parse().expect("valid architecture")),
            }],
            people: vec![PersonSpec {
                login: "alice".parse().expect("valid login"),
                role: LocalRole::Reader,
            }],
            groups: vec![GroupSpec {
                title: "Builders".parse().expect("valid group title"),
                role: LocalRole::Maintainer,
            }],
        };
        cache.put(old, key, &stale).await;
        assert_eq!(cache.get(old, key).await, Some(stale));
        assert!(cache.get::<ProjectFacts>(current, key).await.is_none());
        valkey.close().await;
    }

    #[tokio::test]
    async fn lost_generation_does_not_resurrect_negative_facts() {
        let valkey = TestRedis::start().await;
        let cache = Cache::new(Some(valkey.redis().clone()));
        let old = cache.generation().await.expect("initial generation");
        let key = "prj:Example:Missing";
        cache.put(old, key, &None::<ProjectFacts>).await;

        // Expire just the token, leaving its previous facts intact.
        valkey
            .redis()
            .put_cache(
                GENERATION_NAMESPACE,
                VERSION,
                GENERATION_KEY,
                old.to_string().as_bytes(),
                Duration::from_millis(1),
            )
            .await
            .expect("set a short expiry for the generation");
        tokio::time::sleep(Duration::from_millis(10)).await;
        let current = cache.generation().await.expect("replacement generation");
        assert_ne!(old, current);
        assert_eq!(
            cache.get::<Option<ProjectFacts>>(old, key).await,
            Some(None)
        );
        assert_eq!(cache.get::<Option<ProjectFacts>>(current, key).await, None);
        valkey.close().await;
    }
}
