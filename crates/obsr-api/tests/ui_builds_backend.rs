#[path = "support/real_builds.rs"]
pub mod real_builds;
#[path = "support/ui_session.rs"]
pub mod ui_session;

use std::{
    num::NonZeroUsize,
    time::{Duration, UNIX_EPOCH},
};

use anyhow::Result;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use obsr_backend::LogSelect;
use obsr_db::{
    build::jobs::{BuildJobRepository, PgBuildJobs},
    redis::{Redis, RedisOptions},
    testing::TestRedis,
};
use obsr_model::types::BuildOutcome;
use serde_json::json;
use tower::ServiceExt;

use real_builds::{Build, LOG, RESULTS, bytes, json, row};

#[tokio::test]
async fn matrix_overlays_active_jobs_on_the_scheduler_snapshot() -> Result<()> {
    let build = Build::start().await?;
    let router = build.replica(&ui_session::config(), None)?;
    let matrix = json(&router, RESULTS).await?;
    assert_eq!(
        matrix["targets"],
        json!([{
            "repository": "standard", "arch": "x86_64", "state": "scheduling",
            "details": "checking dependencies", "dirty": true,
        }])
    );
    let active = row(&matrix, "hello");
    assert_eq!(active["codes"], json!(["building"]));
    assert_eq!(active["details"]["0"], "building on worker");
    let disabled = row(&matrix, "disabled");
    assert_eq!(disabled["codes"], json!(["disabled"]));
    assert_eq!(disabled["details"]["0"], "disabled by project");
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn live_offsets_resume_across_replicas_and_into_the_archive() -> Result<()> {
    let (build, valkey) = tokio::join!(Build::start(), TestRedis::start());
    let build = build?;
    let config = ui_session::config();
    let redis = valkey.redis();
    let first = build.replica(&config, Some(redis))?;
    let second = build.replica(&config, Some(redis))?;
    let job = build.lease.job;
    let attempt = job.attempt.get();
    let id = job.id.to_string();
    let prefix = "starting\n";
    let next = "compiling café\n";
    let end = redis.append_log(&id, attempt, 0, prefix.as_bytes()).await?;
    let live = json(&first, &format!("{LOG}?offset=0")).await?;
    assert_eq!(live["state"], "live");
    assert_eq!(live["attempt"], attempt);
    assert_eq!(live["start_offset"], 0);
    assert_eq!(live["end_offset"], end);
    assert_eq!(live["text"], prefix);
    assert_eq!(json(&second, &format!("{LOG}?offset=0")).await?, live);

    let live_end = redis.append_log(&id, attempt, end, next.as_bytes()).await?;
    let tail = json(&second, &format!("{LOG}?tail_bytes={}", next.len())).await?;
    assert_eq!(tail["start_offset"], live["end_offset"]);
    assert_eq!(tail["text"], next);
    assert_eq!(tail["end_offset"], live_end);
    assert_eq!(tail["truncated_before"], true);

    // The completed log has bytes that never reached Valkey. Its prefix is
    // still in the live stream, so settlement must select the archive.
    let complete = "starting\ncompiling café\nfailed\n";
    build.archive(complete.as_bytes()).await?;
    let resume = format!("{LOG}?offset={}", tail["end_offset"]);
    let archived = json(&first, &resume).await?;
    assert_eq!(archived["state"], "archived");
    assert_eq!(archived["start_offset"], live_end);
    assert_eq!(archived["end_offset"], complete.len());
    assert_eq!(archived["text"], "failed\n");
    for which in ["current", "last"] {
        let download = bytes(
            &second,
            Request::get(format!("{LOG}/download?which={which}")),
        )
        .await?;
        assert_eq!(download.as_ref(), complete.as_bytes(), "{which}");
    }
    valkey.close().await;
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn current_download_requires_a_complete_live_snapshot_across_replicas() -> Result<()> {
    let (build, valkey) = tokio::join!(Build::start(), TestRedis::start());
    let build = build?;
    let config = ui_session::config();
    let writer = valkey.redis();
    let trimming_client = Redis::new(
        valkey.url(),
        RedisOptions {
            key_prefix: valkey.key_prefix().into(),
            log_max_chunks: NonZeroUsize::MIN,
            ..RedisOptions::default()
        },
    )?;
    let first = build.replica(&config, Some(writer))?;
    let second = build.replica(&config, Some(&trimming_client))?;
    let unconfigured = build.replica(&config, None)?;
    let previous = b"previous completed build\n";
    build.repo.put_package_log(
        &build.prpa,
        &build.package,
        LogSelect::Last,
        previous.as_slice(),
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    );

    // An active attempt without a Valkey stream is not the previous build.
    assert_eq!(
        current_download(&second).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    let job = build.lease.job;
    let id = job.id.to_string();
    let attempt = job.attempt.get();
    // Cross the download's 64 KiB page boundary inside a Valkey chunk.
    let mut expected = b"\0\xff\r\n".repeat(16 * 1024);
    expected.push(0xe2);
    let end = writer.append_log(&id, attempt, 0, &expected).await?;
    let tail = b"\x82\xac\0\xff\n";
    let mut end = writer.append_log(&id, attempt, end, tail).await?;
    expected.extend_from_slice(tail);
    for replica in [&first, &second] {
        let (parts, body) = current_download(replica).await?.into_parts();
        assert_eq!(parts.status, StatusCode::OK);
        assert_eq!(
            parts.headers[header::CONTENT_LENGTH],
            header::HeaderValue::from(expected.len() as u64)
        );
        assert_eq!(
            parts.headers[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert_eq!(parts.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(parts.headers[header::CONTENT_SECURITY_POLICY], "sandbox");
        assert_eq!(
            to_bytes(body, expected.len()).await?.as_ref(),
            expected.as_slice()
        );
    }
    assert_eq!(
        current_download(&unconfigured).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Large entries occupy separate stream nodes, so the one-chunk cap can
    // trim the head even though Valkey uses approximate trimming.
    for _ in 0..2 {
        end = trimming_client
            .append_log(&id, attempt, end, &expected)
            .await?;
    }
    assert_eq!(writer.seek_log(&id, attempt, 0).await?, None);
    assert_eq!(writer.log_end(&id, attempt).await?, Some(end));
    assert_eq!(
        current_download(&first).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let download = bytes(&first, Request::get(format!("{LOG}/download?which=last"))).await?;
    assert_eq!(download.as_ref(), previous);
    valkey.close().await;
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn current_download_matches_last_after_a_successful_build() -> Result<()> {
    let build = Build::start().await?;
    let router = build.replica(&ui_session::config(), None)?;
    let complete = b"succeeded\r\n\xff\0";
    build.repo.put_job_log(
        build.lease.job,
        complete.as_slice(),
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    );
    let mut tx = build.db.db().pool().begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, build.lease, &BuildOutcome::Succeeded, &[])
        .await?;
    tx.commit().await?;
    for which in ["current", "last"] {
        let download = bytes(
            &router,
            Request::get(format!("{LOG}/download?which={which}")),
        )
        .await?;
        assert_eq!(download.as_ref(), complete, "{which}");
    }

    // This package was never built: neither an active attempt nor an archive exists.
    let missing = LOG.replace("/hello/", "/disabled/");
    let request = Request::get(format!("{missing}/download?which=current")).body(Body::empty())?;
    let response = router.oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    build.close().await;
    Ok(())
}

async fn current_download(router: &Router) -> Result<Response> {
    let request = Request::get(format!("{LOG}/download?which=current")).body(Body::empty())?;
    Ok(router.clone().oneshot(request).await?)
}
