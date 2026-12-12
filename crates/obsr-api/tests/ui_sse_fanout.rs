#[path = "support/ui_builds.rs"]
pub mod support;
#[path = "support/ui_session.rs"]
pub mod ui_session;

use std::{net::Ipv4Addr, time::Duration};

use axum::http::{Request, StatusCode, header};
use obsr_api::SseOptions;
use obsr_db::{
    redis::{Redis, RedisOptions},
    testing::TestRedis,
};
use obsr_model::types::{FlagKind, PackageCode};
use support::{EVENTS, Events, Fixture, LOG, RESULTS, from_ip, options, problem, snapshot};
use time::OffsetDateTime;
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use url::Url;

// Interrupt just these replicas, even when OBSR_TEST_REDIS_URL is shared by other tests.
async fn relay(cache: &TestRedis) -> (Redis, JoinSet<()>) {
    let mut url = Url::parse(cache.url()).expect("Valkey fixture URL");
    let host = url.host_str().expect("Valkey TCP host").to_owned();
    let port = url.port().unwrap_or(6379);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind relay");
    url.set_host(Some("127.0.0.1")).expect("relay host");
    url.set_port(Some(listener.local_addr().expect("relay address").port()))
        .expect("relay port");
    let mut relay = JoinSet::new();
    relay.spawn(async move {
        let mut sockets = JoinSet::new();
        loop {
            let (mut local, _) = listener.accept().await.expect("accept Valkey client");
            let host = host.clone();
            sockets.spawn(async move {
                let mut remote = TcpStream::connect((host, port)).await?;
                tokio::io::copy_bidirectional(&mut local, &mut remote).await
            });
        }
    });
    let connection = Redis::new(
        url.as_str(),
        RedisOptions {
            key_prefix: cache.key_prefix().to_owned(),
            command_timeout: Duration::from_millis(250),
            ..RedisOptions::default()
        },
    )
    .expect("Valkey via relay");
    (connection, relay)
}

async fn subscribed(cache: &TestRedis, replicas: usize) {
    timeout(Duration::from_secs(5), async {
        while cache
            .redis()
            .publish("ui:results", b"unused")
            .await
            .expect("probe subscriptions")
            < replicas
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replicas subscribed to the results channel");
}

#[tokio::test]
async fn direct_hints_and_polling_fan_out_across_replicas_and_survive_transport_loss() {
    let (fixture, cache) = tokio::join!(Fixture::start(), TestRedis::start());
    let (redis, mut relay) = relay(&cache).await;
    let b = fixture.replica(
        Some(redis.clone()),
        SseOptions {
            poll_interval: Duration::from_secs(3600),
            ..options()
        },
    );
    subscribed(&cache, 1).await;
    let mut slow = b.events(EVENTS).await;
    slow.next("reset").await;
    fixture.reads.set_results(snapshot(PackageCode::Failed));
    cache
        .redis()
        .publish("ui:results", b"Example")
        .await
        .expect("publish direct hint");
    let direct = timeout(Duration::from_secs(2), slow.next("result"))
        .await
        .expect("hint wakes B without polling");
    assert_eq!(direct.data["code"], "failed");

    let a = fixture.replica(Some(redis.clone()), options());
    subscribed(&cache, 2).await;
    let mut fast = a.events(EVENTS).await;
    assert_eq!(
        fast.next("reset").await.id,
        direct.id,
        "replicas agree on cursor"
    );
    fixture.reads.set_results(snapshot(PackageCode::Succeeded));
    let pushed = timeout(Duration::from_secs(2), slow.next("result"))
        .await
        .expect("A's poll must wake B");
    assert_eq!(pushed.data["code"], "succeeded");
    assert_eq!(fast.next("result").await.id, pushed.id);

    relay.shutdown().await;
    assert!(redis.publish("ui:results", b"Example").await.is_err());
    fixture.reads.set_results(snapshot(PackageCode::Scheduled));
    assert_eq!(fast.next("result").await.data["code"], "scheduled");
    fixture.reads.set_results(snapshot(PackageCode::Building));
    assert_eq!(fast.next("result").await.data["code"], "building");
    a.stop().await;
    b.stop().await;
    fast.closed().await;
    slow.closed().await;
    cache.close().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn revoking_visibility_closes_existing_streams_before_any_further_data() {
    let fixture = Fixture::start().await;
    fixture.reads.set_live(1, 0, b"public");
    let api = fixture.replica(None, options());
    let mut results = api.events(EVENTS).await;
    results.next("reset").await;
    let mut log = api.events(&format!("{LOG}/events")).await;
    log.next("status").await;
    assert_eq!(log.next("chunk").await.data["text"], "public");
    fixture.disable(FlagKind::Access).await;
    fixture.reads.set_results(snapshot(PackageCode::Failed));
    fixture.reads.set_live(1, 0, b"public private");
    tokio::join!(results.closed(), log.closed());
    problem(
        api.get(EVENTS).await,
        StatusCode::NOT_FOUND,
        "unknown_project",
    )
    .await;
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn capacity_is_shared_by_result_and_log_streams_and_released_on_disconnect() {
    let fixture = Fixture::start().await;
    fixture.reads.set_live(1, 0, b"public");
    let api = fixture.replica(
        None,
        SseOptions {
            max_per_client: 1,
            max_streams: 2,
            ..options()
        },
    );
    let first = [192, 0, 2, 1];
    let second = [192, 0, 2, 2];
    let log_path = format!("{LOG}/events");
    let mut results = Events::new(api.send(from_ip(EVENTS, first)).await);
    results.next("reset").await;
    let rejected = api.send(from_ip(&log_path, first)).await;
    assert_eq!(rejected.headers()[header::RETRY_AFTER], "3");
    problem(
        rejected,
        StatusCode::SERVICE_UNAVAILABLE,
        "stream_capacity_exceeded",
    )
    .await;
    let mut log = Events::new(api.send(from_ip(&log_path, second)).await);
    log.next("status").await;
    log.next("chunk").await;
    problem(
        api.send(from_ip(EVENTS, [192, 0, 2, 3])).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "stream_capacity_exceeded",
    )
    .await;
    assert_eq!(
        api.get(RESULTS).await.status(),
        StatusCode::OK,
        "polling remains available"
    );
    drop(results);
    let mut replacement = Events::new(api.send(from_ip(EVENTS, first)).await);
    replacement.next("reset").await;
    api.stop().await;
    tokio::join!(replacement.closed(), log.closed());
    fixture.db.close().await;
}

#[tokio::test]
async fn lifetime_closes_an_idle_stream_without_waiting_for_an_update() {
    let fixture = Fixture::start().await;
    let lifetime = Duration::from_millis(500);
    let api = fixture.replica(
        None,
        SseOptions {
            max_lifetime: lifetime,
            ..options()
        },
    );
    let start = Instant::now();
    let mut results = api.events(EVENTS).await;
    results.next("reset").await;
    timeout(Duration::from_secs(2), results.closed())
        .await
        .expect("lifetime enforced");
    assert!(
        start.elapsed() >= lifetime * 9 / 10,
        "closed before the jitter window"
    );
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn passive_streams_do_not_extend_session_idle_time() {
    let fixture = Fixture::start().await;
    fixture.reads.set_live(1, 0, b"live");
    let api = fixture.replica(None, options());
    let pool = fixture.db.db().pool();
    sqlx::query("INSERT INTO users (login) VALUES ('reader')")
        .execute(pool)
        .await
        .expect("test user");
    let cookie = ui_session::cookie(pool, "reader").await;
    let old: OffsetDateTime = sqlx::query_scalar(
        "UPDATE ui_sessions SET last_seen_at = clock_timestamp() - interval '2 minutes' RETURNING last_seen_at"
    ).fetch_one(pool).await.expect("age session beyond the touch interval");
    let last_seen = || {
        sqlx::query_scalar::<_, OffsetDateTime>("SELECT last_seen_at FROM ui_sessions")
            .fetch_one(pool)
    };
    let mut results = Events::new(
        api.send(Request::get(EVENTS).header(header::COOKIE, &cookie))
            .await,
    );
    results.next("reset").await;
    let mut log = Events::new(
        api.send(Request::get(format!("{LOG}/events")).header(header::COOKIE, &cookie))
            .await,
    );
    log.next("status").await;
    log.next("chunk").await;
    fixture.reads.set_results(snapshot(PackageCode::Failed));
    results.next("result").await;
    log.next("status").await;
    assert_eq!(last_seen().await.expect("passive last seen"), old);
    let active = api
        .send(Request::get(RESULTS).header(header::COOKIE, cookie))
        .await;
    assert_eq!(active.status(), StatusCode::OK);
    assert!(
        last_seen().await.expect("active last seen") > old,
        "a normal read must touch the same session"
    );
    api.stop().await;
    fixture.db.close().await;
}
