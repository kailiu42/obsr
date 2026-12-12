#[path = "support/real_builds.rs"]
pub mod real_builds;
#[path = "support/ui_session.rs"]
pub mod ui_session;

use anyhow::Result;
use axum::http::Request;
use obsr_db::testing::TestRedis;
use serde_json::json;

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
    let download = bytes(&second, Request::get(format!("{LOG}/download?which=last"))).await?;
    assert_eq!(download.as_ref(), complete.as_bytes());
    valkey.close().await;
    build.close().await;
    Ok(())
}
