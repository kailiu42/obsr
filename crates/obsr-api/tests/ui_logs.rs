#[path = "support/ui_builds.rs"]
pub mod support;
#[path = "support/ui_session.rs"]
pub mod ui_session;

use std::time::Duration;

use axum::{
    body::to_bytes,
    http::{Request, StatusCode, header},
    response::Response,
};
use obsr_api::build::{BuildReadError, LiveChunk};
use obsr_backend::{BackendErrorKind, LogSelect};
use obsr_db::build::jobs::JobAttempt;
use obsr_model::{
    types::{Attempt, FlagKind, JobId, PackageCode},
    xml::{BuildStatus, result::ResultEntry},
};
use serde_json::json;
use support::{Events, Fixture, LOG, RESULTS, options, problem, snapshot};

const PAGE_BYTES: usize = 64 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

fn assert_download_headers(download: &Response, len: usize) {
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(
        download.headers()[header::CONTENT_LENGTH]
            .to_str()
            .expect("ASCII content length"),
        len.to_string()
    );
    assert_eq!(
        download.headers()[header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        download.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    assert_eq!(
        download.headers()[header::CONTENT_SECURITY_POLICY],
        "sandbox"
    );
}

async fn assert_download(download: Response, expected: &[u8]) {
    assert_download_headers(&download, expected.len());
    assert_eq!(
        to_bytes(download.into_body(), expected.len())
            .await
            .expect("raw download"),
        expected
    );
}

fn live_chunk(job: i64, attempt: u32, offset: u64, data: Vec<u8>) -> LiveChunk {
    LiveChunk {
        job: JobAttempt {
            id: JobId::new(job),
            attempt: Attempt::new(attempt),
        },
        offset,
        end: Some(offset + data.len() as u64),
        data,
    }
}

#[tokio::test]
async fn log_polling_tracks_live_and_archived_byte_ranges_and_download_is_inert() {
    let fixture = Fixture::start().await;
    let mut result = snapshot(PackageCode::Building);
    result.results[0].entries[0] = ResultEntry::Status(BuildStatus {
        package: Some("pkg".parse().expect("valid package")),
        code: Some(PackageCode::Building),
        details: vec!["compiling".into()],
        worker_id: Some("worker-1".into()),
        start_time: Some(1700000000),
        ..BuildStatus::default()
    });
    fixture.reads.set_results(result);
    let api = fixture.replica(None, options());
    assert_eq!(api.json(LOG).await["state"], "none");
    fixture.reads.set_live(3, 0, "head\n雪\n".as_bytes());
    let tail = api.json(&format!("{LOG}?tail_bytes=4")).await;
    assert_eq!(tail["state"], "live");
    assert_eq!(tail["attempt"], 3);
    assert_eq!(tail["start_offset"], 5);
    assert_eq!(tail["end_offset"], 9);
    assert_eq!(tail["text"], "雪\n");
    assert_eq!(tail["truncated_before"], true);
    assert_eq!(
        tail["job"],
        json!({"code":"building", "details":"compiling", "worker":"worker-1", "started_at":1700000000})
    );
    let live = api.json(&format!("{LOG}?offset=2")).await;
    assert_eq!(live["text"], "ad\n雪\n");
    assert_eq!(live["start_offset"], 2);
    assert_eq!(live["end_offset"], 9);

    fixture.reads.end_live();
    let archived = "head\n雪\ndone\n".as_bytes();
    fixture.reads.set_archive(LogSelect::Last, archived);
    fixture
        .reads
        .set_archive(LogSelect::LastSucceeded, b"<script>ok()</script>\xff");
    let remainder = api
        .json(&format!("{LOG}?offset={}", live["end_offset"]))
        .await;
    assert_eq!(remainder["state"], "archived");
    assert_eq!(remainder["start_offset"], 9);
    assert_eq!(remainder["end_offset"], archived.len());
    assert_eq!(remainder["text"], "done\n");
    let tail = api.json(&format!("{LOG}?tail_bytes=3")).await;
    assert_eq!(tail["start_offset"], archived.len() - 3);
    assert_eq!(tail["text"], "ne\n");
    fixture.reads.set_live(4, 0, b"new attempt");
    for (query, expected) in [
        ("", archived),
        ("?which=last", archived),
        ("?which=last_succeeded", b"<script>ok()</script>\xff"),
        ("?which=current", b"new attempt"),
    ] {
        assert_download(api.get(&format!("{LOG}/download{query}")).await, expected).await;
    }
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn current_download_serves_first_build_raw_across_pages_then_falls_back_to_last() {
    let fixture = Fixture::start().await;
    let api = fixture.replica(None, options());
    let path = format!("{LOG}/download?which=current");
    problem(api.get(&path).await, StatusCode::NOT_FOUND, "not_found").await;

    let mut bytes = vec![b'x'; PAGE_BYTES - 1];
    bytes[..9].copy_from_slice(b"<script>\xff");
    bytes.extend_from_slice(b"\xe9\x9b\xaa\xfe</script>");
    fixture.reads.set_live(1, 0, &bytes);
    assert_download(api.get(&path).await, &bytes).await;

    fixture.reads.set_archive(LogSelect::Last, b"completed");
    fixture
        .reads
        .set_archive(LogSelect::LastSucceeded, b"previous success");
    fixture.reads.set_live(1, 0, b"");
    assert_download(api.get(&path).await, b"").await;
    fixture.reads.end_live();
    assert_download(api.get(&path).await, b"completed").await;

    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn current_download_freezes_at_the_probed_end_when_the_live_log_grows() {
    let fixture = Fixture::start().await;
    let api = fixture.replica(None, options());
    let path = format!("{LOG}/download?which=current");
    let mut bytes = vec![b'x'; PAGE_BYTES];
    bytes.extend_from_slice(b"end");
    fixture.reads.set_live(1, 0, &bytes);

    let mut grown = bytes.clone();
    grown.extend_from_slice(b" of the longer log");
    fixture.reads.change_live_at(
        PAGE_BYTES as u64,
        Ok(Some(live_chunk(1, 1, 0, grown.clone()))),
    );
    assert_download(api.get(&path).await, &bytes).await;
    assert_download(api.get(&path).await, &grown).await;
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn current_download_rejects_unavailable_or_inconsistent_live_logs_without_archive_fallback() {
    let fixture = Fixture::start().await;
    let api = fixture.replica(None, options());
    let path = format!("{LOG}/download?which=current");
    fixture.reads.set_archive(LogSelect::Last, b"older archive");

    fixture.reads.set_live_unknown_end(1, 0, b"live");
    problem(
        api.get(&path).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "build_service_unavailable",
    )
    .await;
    fixture
        .reads
        .change_live_at(0, Err(BuildReadError::Kind(BackendErrorKind::Unavailable)));
    problem(
        api.get(&path).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "build_service_unavailable",
    )
    .await;

    let page = PAGE_BYTES as u64;
    let bytes = vec![b'x'; PAGE_BYTES + 8];
    let last_page = || b"replaced".to_vec();
    for (case, change) in [
        (
            "job replaced",
            Ok(Some(live_chunk(2, 1, page, last_page()))),
        ),
        (
            "attempt replaced",
            Ok(Some(live_chunk(1, 2, page, last_page()))),
        ),
        ("finished", Ok(None)),
        ("gap", Ok(Some(live_chunk(1, 1, page + 1, last_page())))),
        (
            "short read with unchanged end",
            Ok(Some(LiveChunk {
                end: Some(page + 8),
                ..live_chunk(1, 1, page, b"short".to_vec())
            })),
        ),
        (
            "end moves behind the original end",
            Ok(Some(LiveChunk {
                end: Some(page + 7),
                ..live_chunk(1, 1, page, last_page())
            })),
        ),
        (
            "end becomes unknown",
            Ok(Some(LiveChunk {
                end: None,
                ..live_chunk(1, 1, page, last_page())
            })),
        ),
        (
            "backend unavailable",
            Err(BuildReadError::Kind(BackendErrorKind::Unavailable)),
        ),
    ] {
        fixture.reads.set_live(1, 0, &bytes);
        fixture.reads.change_live_at(page, change);
        let response = api.get(&path).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{case}");
        problem(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "build_service_unavailable",
        )
        .await;
    }
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn current_download_times_out_if_collecting_a_page_stalls() {
    let fixture = Fixture::start().await;
    let api = fixture.replica(None, options());
    let path = format!("{LOG}/download?which=current");
    fixture.reads.set_archive(LogSelect::Last, b"older archive");
    fixture.reads.set_live(1, 0, &vec![b'x'; PAGE_BYTES + 1]);
    let entered = fixture.reads.stall_live_at(PAGE_BYTES as u64);
    let response = {
        let download = api.get(&path);
        tokio::pin!(download);
        tokio::select! {
            response = &mut download => panic!("download returned before the stalled page: {}", response.status()),
            result = tokio::time::timeout(Duration::from_secs(5), entered) => {
                result.expect("reached stalled page").expect("read entered");
            }
        }

        // Keep the real clock through authorization and DB work.
        tokio::time::pause();
        let interval = Duration::from_secs(30);
        let response = tokio::time::timeout(interval, download);
        tokio::time::advance(interval).await;
        let response = response.await;
        tokio::time::resume();
        response.expect("server timed out within 30 seconds")
    };
    problem(
        response,
        StatusCode::SERVICE_UNAVAILABLE,
        "build_service_unavailable",
    )
    .await;
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn current_download_caps_snapshots_and_holds_shared_budget_until_consumed_or_dropped() {
    let fixture = Fixture::start().await;
    let api = fixture.replica(None, options());
    let path = format!("{LOG}/download?which=current");
    fixture.reads.set_archive(LogSelect::Last, b"older archive");

    fixture.reads.set_live(1, MAX_SNAPSHOT_BYTES as u64, b"x");
    problem(
        api.get(&path).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "log_snapshot_too_large",
    )
    .await;

    fixture.reads.change_live_at(
        0,
        Ok(Some(live_chunk(1, 1, 0, vec![b'x'; MAX_SNAPSHOT_BYTES]))),
    );
    let at_cap = api.get(&path).await;
    assert_download_headers(&at_cap, MAX_SNAPSHOT_BYTES);
    fixture.reads.end_live();
    let other_len = MAX_SNAPSHOT_BYTES - PAGE_BYTES;
    fixture
        .reads
        .change_live_at(0, Ok(Some(live_chunk(1, 1, 0, vec![b'y'; other_len]))));
    let almost_cap = api.get(&path).await;
    assert_download_headers(&almost_cap, other_len);

    fixture.reads.set_live(1, 0, b"z");
    let last_page = api.get(&path).await;
    assert_download_headers(&last_page, 1);
    problem(
        api.get(&path).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "build_service_unavailable",
    )
    .await;
    assert_download(last_page, b"z").await;

    let last_page = api.get(&path).await;
    assert_download_headers(&last_page, 1);
    problem(
        api.get(&path).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "build_service_unavailable",
    )
    .await;
    drop(last_page);
    assert_download(api.get(&path).await, b"z").await;
    drop((at_cap, almost_cap));

    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn stream_defers_partial_utf8_resumes_by_byte_and_restarts_after_trim() {
    let fixture = Fixture::start().await;
    fixture.reads.set_live(1, 0, b"A\xe9\x9b");
    let api = fixture.replica(None, options());
    let path = format!("{LOG}/events?offset=0");
    let mut stream = api.events(&path).await;
    assert_eq!(stream.next("status").await.data["code"], "building");
    assert_eq!(
        stream.next("chunk").await.data,
        json!({"attempt":1,"offset":0,"text":"A"})
    );
    fixture.reads.set_live(1, 0, "A雪B".as_bytes());
    let chunk = stream.next("chunk").await;
    assert_eq!(chunk.data, json!({"attempt":1,"offset":1,"text":"雪B"}));
    assert!(!chunk.id.is_empty());
    drop(stream);

    fixture.reads.set_live(1, 0, "A雪Bé".as_bytes());
    let mut resumed = Events::new(
        api.send(Request::get(path).header("last-event-id", chunk.id))
            .await,
    );
    assert_eq!(resumed.next("status").await.data["code"], "building");
    assert_eq!(
        resumed.next("chunk").await.data,
        json!({"attempt":1,"offset":5,"text":"é"})
    );
    fixture.reads.set_live(1, 27, b"late");
    assert_eq!(
        resumed.next("chunk").await.data,
        json!({"attempt":1,"offset":27,"text":"late"})
    );

    fixture.reads.set_live(2, 0, b"next");
    assert_eq!(resumed.next("restart").await.data["attempt"], 2);
    assert_eq!(
        resumed.next("chunk").await.data,
        json!({"attempt":2,"offset":0,"text":"next"})
    );
    fixture.reads.set_results(snapshot(PackageCode::Succeeded));
    assert_eq!(resumed.next("status").await.data["code"], "succeeded");
    fixture.reads.end_live();
    assert_eq!(
        resumed.next("end").await.data,
        json!({"attempt":2,"offset":4})
    );
    resumed.closed().await;
    api.stop().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn polling_events_and_download_require_source_and_binary_access() {
    let fixture = Fixture::start().await;
    fixture.reads.set_live(1, 0, b"private");
    fixture.reads.set_archive(LogSelect::Last, b"private");
    let api = fixture.replica(None, options());
    for (flag, status, code) in [
        (
            FlagKind::SourceAccess,
            StatusCode::FORBIDDEN,
            "source_access_no_permission",
        ),
        (
            FlagKind::BinaryDownload,
            StatusCode::FORBIDDEN,
            "download_binary_no_permission",
        ),
        (FlagKind::Access, StatusCode::NOT_FOUND, "unknown_project"),
    ] {
        fixture.disable(flag).await;
        for suffix in [
            "",
            "/events",
            "/download?which=last",
            "/download?which=current",
        ] {
            problem(api.get(&format!("{LOG}{suffix}")).await, status, code).await;
        }
        // Results are public for visible projects even when their logs are protected.
        if status == StatusCode::FORBIDDEN {
            assert_eq!(api.get(RESULTS).await.status(), StatusCode::OK);
        } else {
            problem(api.get(RESULTS).await, status, code).await;
        }
    }
    api.stop().await;
    fixture.db.close().await;
}
