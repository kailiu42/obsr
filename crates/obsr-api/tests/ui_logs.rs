#[path = "support/ui_builds.rs"]
pub mod support;
#[path = "support/ui_session.rs"]
pub mod ui_session;

use axum::{
    body::to_bytes,
    http::{Request, StatusCode, header},
};
use obsr_backend::LogSelect;
use obsr_model::{
    types::{FlagKind, PackageCode},
    xml::{BuildStatus, result::ResultEntry},
};
use serde_json::json;
use support::{Events, Fixture, LOG, RESULTS, options, problem, snapshot};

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
    for (which, expected) in [
        ("last", archived),
        ("last_succeeded", b"<script>ok()</script>\xff"),
    ] {
        let download = api.get(&format!("{LOG}/download?which={which}")).await;
        assert_eq!(download.status(), StatusCode::OK);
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
        assert_eq!(
            to_bytes(download.into_body(), 1024)
                .await
                .expect("raw download"),
            expected
        );
    }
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
        for suffix in ["", "/events", "/download?which=last"] {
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
