use std::env::{self, VarError};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};
use testcontainers_modules::valkey::{VALKEY_PORT, Valkey};

use super::{Redis, RedisOptions, client};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A private Valkey container or a unique key and channel namespace on an external service.
pub struct TestRedis {
    redis: Redis,
    url: String,
    container: Option<ContainerAsync<Valkey>>,
}

impl fmt::Debug for TestRedis {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TestRedis")
            .field("key_prefix", &self.key_prefix())
            .finish_non_exhaustive()
    }
}

impl TestRedis {
    /// Open the external `OBSR_TEST_REDIS_URL` service or start a Valkey 8.1 container.
    ///
    /// # Panics
    ///
    /// Panics if the override is invalid or if the service cannot be started or contacted.
    pub async fn start() -> Self {
        let (url, container) = match env::var("OBSR_TEST_REDIS_URL") {
            Ok(url) => (url, None),
            Err(VarError::NotUnicode(_)) => panic!("OBSR_TEST_REDIS_URL is not valid UTF-8"),
            Err(VarError::NotPresent) => {
                let container = crate::testing::container::start_with_pull_retry(
                    "start Valkey 8.1: run Docker or set OBSR_TEST_REDIS_URL (valkey/valkey:8.1)",
                    || Valkey::default().with_tag("8.1"),
                )
                .await;
                let host = container.get_host().await.expect("resolve Valkey host");
                let port = container
                    .get_host_port_ipv4(VALKEY_PORT)
                    .await
                    .expect("resolve mapped Valkey port");
                (format!("redis://{host}:{port}/"), Some(container))
            }
        };

        let timestamp = SystemTime::UNIX_EPOCH
            .elapsed()
            .expect("test clock before Unix epoch");
        let pid = std::process::id();
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let nonce = RandomState::new().hash_one((pid, timestamp, sequence));
        let key_prefix = format!("obsr-test:{pid}:{sequence}:{nonce:016x}:");
        let redis = Redis::new(
            url.as_str(),
            RedisOptions {
                key_prefix,
                ..RedisOptions::default()
            },
        )
        .expect("configure test Valkey client: check OBSR_TEST_REDIS_URL");
        redis
            .query::<String>(&client::cmd("PING"))
            .await
            .expect("connect to test Valkey: check Docker or OBSR_TEST_REDIS_URL");
        Self {
            redis,
            url,
            container,
        }
    }

    /// Return the client scoped to this fixture's key and channel prefix.
    pub fn redis(&self) -> &Redis {
        &self.redis
    }

    /// Return the service URL, which may contain credentials.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Return the fixture prefix for additional clients and wire-level assertions.
    pub fn key_prefix(&self) -> &str {
        &self.redis.0.keys.0
    }

    /// Remove the container or delete only the fixture's keys on the external service.
    ///
    /// Stop writing to the fixture before calling this. If unwinding skips it,
    /// the container guard removes the container and external keys expire by TTL.
    ///
    /// # Panics
    ///
    /// Panics if test resources cannot be removed.
    pub async fn close(mut self) {
        if let Some(container) = self.container.take() {
            container.rm().await.expect("remove test Valkey container");
            return;
        }

        let pattern = format!("{}*", self.key_prefix());
        let mut cursor = 0_u64;
        loop {
            let (next, keys): (u64, Vec<String>) = self
                .redis
                .query(client::cmd("SCAN").arg(cursor).arg("MATCH").arg(&pattern))
                .await
                .expect("scan test Valkey namespace");
            if !keys.is_empty() {
                self.redis
                    .query::<usize>(client::cmd("UNLINK").arg(&keys))
                    .await
                    .expect("delete test Valkey keys");
            }
            if next == 0 {
                break;
            }
            cursor = next;
        }
    }
}
