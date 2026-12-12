#![cfg(all(feature = "redis", feature = "testing"))]

use std::error::Error;
use std::io;
use std::num::NonZeroUsize;
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use obsr_db::redis::{LogChunk, Redis, RedisOp, RedisOptions, best_effort};
use obsr_db::testing::TestRedis;
use redis::aio::MultiplexedConnection;
use redis::{AsyncConnectionConfig, Client, ConnectionAddr, ConnectionInfo, RedisResult};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

type TestResult = Result<(), Box<dyn Error>>;

const WAIT: Duration = Duration::from_secs(2);

async fn wire(test: &TestRedis) -> RedisResult<MultiplexedConnection> {
    let config = AsyncConnectionConfig::new()
        .set_connection_timeout(Some(WAIT))
        .set_response_timeout(Some(WAIT));
    Client::open(test.url())?
        .get_multiplexed_async_connection_with_config(&config)
        .await
}

#[tokio::test]
async fn worker_hints_cache_and_abandoned_logs_expire() -> TestResult {
    let test = TestRedis::start().await;
    let worker_interval = Duration::from_millis(600);
    let ttl = worker_interval * 3;
    let redis = Redis::new(
        test.url(),
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            heartbeat_interval: worker_interval,
            log_ttl: ttl,
            ..RedisOptions::default()
        },
    )?;
    let json = r#"{"busy":true}"#;
    let bytes = b"\0\xff";
    redis.set_heartbeat("worker", json).await?;
    redis.set_route("worker", "dispatcher-2").await?;
    redis.put_cache("metadata", 1, "entry", bytes, ttl).await?;
    redis.append_log("abandoned", 1, 0, bytes).await?;

    assert_eq!(redis.heartbeat("worker").await?.as_deref(), Some(json));
    assert_eq!(
        redis.route("worker").await?.as_deref(),
        Some("dispatcher-2")
    );
    assert_eq!(
        redis.get_cache("metadata", 1, "entry").await?.as_deref(),
        Some(bytes.as_slice())
    );
    assert_eq!(redis.get_cache("metadata", 2, "entry").await?, None);
    assert!(
        redis
            .put_cache("metadata", 1, "invalid", b"no", Duration::ZERO)
            .await
            .is_err()
    );
    assert_eq!(redis.get_cache("metadata", 1, "invalid").await?, None);

    let mut conn = wire(&test).await?;
    for suffix in [
        "worker:worker:hb",
        "worker:worker:route",
        "cache:metadata:v1:entry",
        "log:abandoned:1",
    ] {
        let remaining: u128 = redis::cmd("PTTL")
            .arg(format!("{}{suffix}", test.key_prefix()))
            .query_async::<i64>(&mut conn)
            .await?
            .try_into()?;
        assert!(
            ((ttl / 2).as_millis()..=ttl.as_millis()).contains(&remaining),
            "{suffix} should already have a TTL; remaining {remaining}ms"
        );
    }

    timeout(ttl + WAIT, async {
        loop {
            if redis.heartbeat("worker").await?.is_none()
                && redis.route("worker").await?.is_none()
                && redis.get_cache("metadata", 1, "entry").await?.is_none()
                && redis
                    .read_log("abandoned", 1, .., NonZeroUsize::MIN)
                    .await?
                    .is_empty()
            {
                // The crashed producer never called finish_log.
                return Ok::<_, redis::RedisError>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn stream_rejects_retries_and_ranges_by_byte_offset() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    redis.append_log("job", 1, 0, b"zero").await?;
    assert_eq!(redis.log_end("job", 1).await?, Some(4));
    redis.append_log("job", 1, 4, b"\0\xff").await?;
    redis.append_log("job", 1, 6, b"last").await?;
    assert!(redis.append_log("job", 1, 6, b"retry").await.is_err());
    assert!(redis.append_log("job", 1, 5, b"late").await.is_err());
    assert_eq!(redis.log_end("job", 1).await?, Some(10));
    assert_eq!(redis.log_end("job", 2).await?, None);

    let two = NonZeroUsize::new(2).expect("range limit is nonzero");
    let chunks = redis.read_log("job", 1, 4..6, two).await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: 4,
            data: b"\0\xff".to_vec(),
        }]
    );
    let chunks = redis
        .read_log(
            "job",
            1,
            (Bound::Excluded(4), Bound::Unbounded),
            NonZeroUsize::MIN,
        )
        .await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: 6,
            data: b"last".to_vec(),
        }]
    );
    assert!(
        redis
            .read_log("job", 2, .., NonZeroUsize::MIN)
            .await?
            .is_empty()
    );

    redis.append_log("job", 1, u64::MAX, b"highest").await?;
    assert!(
        redis
            .log_end("job", 1)
            .await
            .is_err_and(|error| error.kind() == redis::ErrorKind::UnexpectedReturnType)
    );
    let chunks = redis.read_log("job", 1, .., NonZeroUsize::MIN).await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: 0,
            data: b"zero".to_vec(),
        }]
    );
    let chunks = redis
        .read_log("job", 1, u64::MAX..=u64::MAX, NonZeroUsize::MIN)
        .await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: u64::MAX,
            data: b"highest".to_vec(),
        }]
    );

    let mut conn = wire(&test).await?;
    let key = format!("{}log:job:1", test.key_prefix());
    assert!(
        redis::cmd("PEXPIRE")
            .arg(&key)
            .arg(20_000)
            .query_async::<bool>(&mut conn)
            .await?
    );
    assert!(redis.finish_log("job", 1).await?);
    let remaining: i64 = redis::cmd("PTTL").arg(key).query_async(&mut conn).await?;
    assert!((3_590_000..=3_600_000).contains(&remaining));
    assert!(!redis.finish_log("job", 2).await?);

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn log_end_survives_trimming_until_the_finished_log_expires() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    redis.append_log("job", 1, 12, b"first").await?;
    redis.append_log("job", 1, 32, b"\0\xff").await?;
    assert_eq!(redis.log_end("job", 1).await?, Some(34));

    let mut conn = wire(&test).await?;
    let key = format!("{}log:job:1", test.key_prefix());
    let trimmed: usize = redis::cmd("XTRIM")
        .arg(key)
        .arg("MAXLEN")
        .arg(1)
        .query_async(&mut conn)
        .await?;
    assert_eq!(trimmed, 1);
    let chunks = redis.read_log("job", 1, .., NonZeroUsize::MIN).await?;
    assert_eq!(
        chunks,
        [LogChunk {
            offset: 32,
            data: b"\0\xff".to_vec(),
        }]
    );
    assert_eq!(redis.log_end("job", 1).await?, Some(34));

    let ttl = Duration::from_millis(600);
    let finisher = Redis::new(
        test.url(),
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            log_ttl: ttl,
            ..RedisOptions::default()
        },
    )?;
    assert!(finisher.finish_log("job", 1).await?);
    timeout(ttl + WAIT, async {
        while redis.log_end("job", 1).await?.is_some() {
            sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, redis::RedisError>(())
    })
    .await??;

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn hints_round_trip_only_within_their_namespace() -> TestResult {
    let test = TestRedis::start().await;
    let redis = test.redis();
    let other = Redis::new(
        test.url(),
        RedisOptions {
            key_prefix: format!("{}other:", test.key_prefix()),
            ..RedisOptions::default()
        },
    )?;
    let mut subscription = redis.subscribe("events").await?;
    assert_eq!(other.publish("events", b"other namespace").await?, 0);
    assert_eq!(redis.publish("events", b"\0\xff").await?, 1);
    assert_eq!(timeout(WAIT, subscription.recv()).await??, b"\0\xff");
    drop(subscription);

    test.close().await;
    Ok(())
}

#[tokio::test]
async fn disconnect_bounds_commands_and_requires_resubscription() -> TestResult {
    let test = TestRedis::start().await;
    let listener = Arc::new(TcpListener::bind(("127.0.0.1", 0)).await?);
    let upstream: ConnectionInfo = test.url().parse()?;
    let proxy = upstream.clone().set_addr(ConnectionAddr::Tcp(
        "127.0.0.1".to_owned(),
        listener.local_addr()?.port(),
    ));
    let mut relay = JoinSet::new();
    relay.spawn(relay_connections(
        Arc::clone(&listener),
        upstream.addr().clone(),
    ));
    let redis = Redis::new(
        proxy,
        RedisOptions {
            key_prefix: test.key_prefix().to_owned(),
            ..RedisOptions::default()
        },
    )?;

    redis.set_route("worker", "dispatcher").await?;
    let mut subscription = redis.subscribe("events").await?;
    relay.shutdown().await;
    // The listener remains bound but no commands receive replies, even after a reconnect.
    assert!(timeout(WAIT, subscription.recv()).await?.is_err());

    let (route, cache, append, range, finish, publish, subscribe) = timeout(WAIT, async {
        tokio::join!(
            redis.route("worker"),
            redis.put_cache("metadata", 1, "unavailable", b"x", WAIT),
            redis.append_log("unavailable", 1, 0, b"x"),
            redis.read_log("unavailable", 1, .., NonZeroUsize::MIN),
            redis.finish_log("unavailable", 1),
            redis.publish("events", b"unavailable"),
            redis.subscribe("events"),
        )
    })
    .await?;
    assert!(route.is_err());
    assert!(cache.is_err());
    assert!(append.is_err());
    assert!(range.is_err());
    assert!(finish.is_err());
    assert!(publish.is_err());
    assert!(subscribe.is_err_and(|error| error.is_timeout()));
    assert!(best_effort(RedisOp::Route, route).is_none());

    relay.spawn(relay_connections(listener, upstream.addr().clone()));
    let route = timeout(WAIT, async {
        loop {
            if let Ok(route) = redis.route("worker").await {
                break route;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    assert_eq!(route.as_deref(), Some("dispatcher"));
    assert_eq!(redis.publish("events", b"before resubscribe").await?, 0);
    let mut subscription = redis.subscribe("events").await?;
    assert_eq!(redis.publish("events", b"after resubscribe").await?, 1);
    assert_eq!(
        timeout(WAIT, subscription.recv()).await??,
        b"after resubscribe"
    );
    relay.shutdown().await;

    test.close().await;
    Ok(())
}

// Fail only this test's connections, including with a shared OBSR_TEST_REDIS_URL.
async fn relay_connections(listener: Arc<TcpListener>, target: ConnectionAddr) -> io::Result<()> {
    let mut sockets = JoinSet::new();
    loop {
        tokio::select! {
            incoming = listener.accept() => {
                let (mut downstream, _) = incoming?;
                let target = target.clone();
                sockets.spawn(async move {
                    match target {
                        ConnectionAddr::Tcp(host, port) => {
                            let mut upstream = TcpStream::connect((host, port)).await?;
                            tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
                        }
                        #[cfg(unix)]
                        ConnectionAddr::Unix(path) => {
                            let mut upstream = tokio::net::UnixStream::connect(path).await?;
                            tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
                        }
                        _ => Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported Valkey address")),
                    }
                });
            }
            _ = sockets.join_next(), if !sockets.is_empty() => {}
        }
    }
}
