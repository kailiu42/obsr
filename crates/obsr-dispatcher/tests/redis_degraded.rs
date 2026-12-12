#![cfg(feature = "testing")]

mod common;

use std::net::Ipv4Addr;

use common::{Fixture, assign, heartbeat, reply};
use obsr_db::build::jobs::BuildJobState;
use obsr_db::redis::{Redis, RedisOptions};
use obsr_db::testing::{TestRedis, expire_build_job_lease};
use obsr_dispatcher::reaper;
use obsr_proto::worker::v1::session_response::Message;
use tokio::net::{TcpListener, TcpStream};
use url::Url;

#[tokio::test]
async fn losing_redis_does_not_interrupt_dispatch_renewal_or_recovery() {
    let fixture = Fixture::start().await;
    let redis = TestRedis::start().await;

    // Break only this test's connection, even on a shared external Valkey.
    // The Redis client multiplexes commands on one connection.
    let mut url = Url::parse(redis.url()).expect("valid Redis fixture URL");
    let host = url
        .host_str()
        .expect("Redis fixture has a TCP host")
        .to_owned();
    let port = url.port().unwrap_or(6379);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind Redis connection relay");
    let address = listener.local_addr().expect("relay address");
    url.set_host(Some("127.0.0.1"))
        .expect("replace relay hostname");
    url.set_port(Some(address.port()))
        .expect("replace relay port");
    let relay = tokio::spawn(async move {
        let (mut local, _) = listener.accept().await?;
        let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
        tokio::io::copy_bidirectional(&mut local, &mut upstream).await
    });
    let connection = Redis::new(
        url.as_str(),
        RedisOptions {
            key_prefix: redis.key_prefix().to_owned(),
            ..RedisOptions::default()
        },
    )
    .expect("configure Redis through the relay");
    connection
        .set_heartbeat("probe", "{}")
        .await
        .expect("Redis is reachable before failure");
    assert_eq!(
        redis
            .redis()
            .heartbeat("probe")
            .await
            .expect("read real Redis"),
        Some("{}".to_owned()),
    );

    let replica = fixture.replica(Some(connection.clone())).await;
    relay.abort();
    assert!(
        relay
            .await
            .expect_err("the relay stream was interrupted")
            .is_cancelled()
    );
    assert!(
        connection.heartbeat("probe").await.is_err(),
        "simulate Redis transport loss"
    );

    let id = fixture.enqueue("degraded").await;
    let mut worker = replica.worker("degraded", 1).await;
    let original = assign(&mut worker).await;
    fixture.advance_to_renewal(&original);
    worker
        .send(heartbeat(&original))
        .await
        .expect("send renewal while Redis is down");
    let Message::LeaseRenewed(renewed) = reply(&mut worker).await else {
        panic!("Redis failure must not prevent a PostgreSQL lease renewal");
    };
    assert_eq!(
        (renewed.job_id, renewed.attempt, renewed.lease_id),
        (original.job_id, original.attempt, original.lease_id),
    );
    assert!(
        renewed.capability_token != original.capability_token,
        "renewal did not refresh token"
    );

    drop(worker);
    assert!(
        expire_build_job_lease(fixture.db().pool(), id)
            .await
            .expect("expire renewed lease")
    );
    let (leader, fence) = fixture.elect_reaper("degraded").await;
    reaper::tick(&replica.gateway, &fence)
        .await
        .expect("reap with PostgreSQL alone");
    assert_eq!(fixture.location(id).await.state, BuildJobState::Scheduled);
    let mut next_worker = replica.worker("replacement", 1).await;
    let replacement = assign(&mut next_worker).await;
    assert_eq!(replacement.job_id, original.job_id);
    assert_eq!(replacement.attempt, original.attempt + 1);
    assert!(replacement.lease_id > original.lease_id);

    drop((next_worker, leader, replica, connection));
    redis.close().await;
    fixture.close().await;
}
