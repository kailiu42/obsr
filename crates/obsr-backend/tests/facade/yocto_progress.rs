use std::net::TcpListener;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_backend::{Backend, YoctoProgressSstate};
use obsr_db::build::jobs::JobLease;
use obsr_db::redis::{Redis, RedisOptions};
use obsr_db::testing::{TestDb, TestRedis};
use serde_json::{Value, json};
use time::OffsetDateTime;

const SNAPSHOT: &[u8] = include_bytes!("../fixtures/yocto-progress-v1.json");

fn fresh_snapshot() -> Result<Value> {
    let now_ms = i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)?;
    let mut value: Value = serde_json::from_slice(SNAPSHOT)?;
    value["sampled_at_ms"] = json!(now_ms);
    value["expires_at_ms"] = json!(now_ms + 30_000);
    Ok(value)
}

async fn put(redis: &Redis, value: &[u8]) -> Result<()> {
    redis
        .put_cache(
            "yocto-progress",
            1,
            "17:2:3",
            value,
            Duration::from_secs(30),
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn yocto_progress_reads_only_the_latest_snapshot_for_the_exact_lease() -> Result<()> {
    let db = TestDb::start().await;
    let valkey = TestRedis::start().await;
    let redis = valkey.redis();
    let backend = Backend::connect(db.db().clone(), "unused-progress-token")?;
    let lease = JobLease::from_wire(17, 2, 3)?;
    assert!(backend.yocto_progress(lease).await.is_none());
    let backend = backend.with_redis(redis.clone());

    let mut value = fresh_snapshot()?;
    let bytes = serde_json::to_vec(&value)?;
    redis
        .put_cache(
            "yocto-progress",
            2,
            "17:2:3",
            &bytes,
            Duration::from_secs(30),
        )
        .await?;
    assert!(backend.yocto_progress(lease).await.is_none());
    put(redis, &bytes).await?;

    let sample = backend
        .yocto_progress(lease)
        .await
        .context("fresh sample")?;
    assert_eq!(sample.unit.as_str(), "root");
    assert_eq!(sample.sequence, 9);
    assert_eq!((sample.completed, sample.total), (3, 10));
    assert_eq!(
        sample.sstate,
        Some(YoctoProgressSstate {
            hits: 4,
            queries: 7
        })
    );
    // The complete serialized output consists only of the safe snapshot fields.
    assert_eq!(serde_json::to_value(sample)?, value);

    for other in [
        JobLease::from_wire(18, 2, 3)?,
        JobLease::from_wire(17, 1, 3)?,
        JobLease::from_wire(17, 2, 4)?,
    ] {
        assert!(backend.yocto_progress(other).await.is_none());
    }

    value["unit"] = json!("root:dependency");
    value["sequence"] = json!(10);
    value["completed"] = json!(5);
    value
        .as_object_mut()
        .context("snapshot object")?
        .remove("sstate");
    put(redis, &serde_json::to_vec(&value)?).await?;
    let latest = backend
        .yocto_progress(lease)
        .await
        .context("latest sample")?;
    assert_eq!(serde_json::to_value(latest)?, value);
    valkey.close().await;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn yocto_progress_omits_bad_expired_and_unavailable_snapshots() -> Result<()> {
    let db = TestDb::start().await;
    let valkey = TestRedis::start().await;
    let redis = valkey.redis();
    let backend =
        Backend::connect(db.db().clone(), "unused-progress-token")?.with_redis(redis.clone());
    let lease = JobLease::from_wire(17, 2, 3)?;
    let value = fresh_snapshot()?;
    let mut padded = serde_json::to_vec(&value)?;
    padded.resize(4096, b' ');
    put(redis, &padded).await?;
    assert!(backend.yocto_progress(lease).await.is_some());
    padded.push(b' ');

    for bytes in [b"not JSON".as_slice(), SNAPSHOT, &padded] {
        put(redis, bytes).await?;
        assert!(backend.yocto_progress(lease).await.is_none());
    }
    for (field, invalid) in [
        ("completed", json!(11)),
        ("unit", json!("bad/unit")),
        ("sstate", json!({ "hits": 8, "queries": 7 })),
        (
            "sstate",
            json!({ "hits": 4, "queries": 7, "session_id": "private-session" }),
        ),
        ("sampled_at_ms", value["expires_at_ms"].clone()),
        ("lease_id", json!(3)),
        ("capability_token", json!("private-token")),
    ] {
        let mut malformed = value.clone();
        malformed[field] = invalid;
        put(redis, &serde_json::to_vec(&malformed)?).await?;
        assert!(backend.yocto_progress(lease).await.is_none(), "{field}");
    }

    // Reserve a TCP address without responding to Redis commands.
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let offline = Redis::new(
        format!("redis://{}/", listener.local_addr()?),
        RedisOptions {
            command_timeout: Duration::from_millis(50),
            ..RedisOptions::default()
        },
    )?;
    assert!(
        backend
            .with_redis(offline)
            .yocto_progress(lease)
            .await
            .is_none()
    );
    valkey.close().await;
    db.close().await;
    Ok(())
}
