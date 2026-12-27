use std::{fs, sync::Arc, time::Duration};

use axum::body::to_bytes;
use obsr_api::SseOptions;
use obsr_backend::Backend;
use obsr_db::{
    testing::yocto_execution,
    yocto::results::{self, YoctoWaveJob},
};
use obsr_model::{
    types::JobId,
    yocto::{YoctoJobMode, YoctoJobSpec, YoctoSchemaVersion},
};
use tempfile::NamedTempFile;
use tokio::time::timeout;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header as has_header, method, path, query_param},
};

use super::*;

const LOG: &str = "/build/Images/standard/x86_64/image:qemux86/_log";
const UI_LOG: &str =
    "/ui-api/v1/projects/Images/packages/image:qemux86/repositories/standard/x86_64/log";
const SHARD_LOG: &str = "/v1/yocto/Images/standard/x86_64/image:qemux86/100/2/log";

async fn fixture() -> (SourceApi, MockServer, NamedTempFile, (Target, i64), Value) {
    let shard = MockServer::start().await;
    let token = NamedTempFile::new().expect("shard token file");
    fs::write(token.path(), "repo-test-service").expect("write shard token");
    let api = SourceApi::configured(Some(&shard.uri()), |api, db| {
        let backend = Arc::new(Backend::connect(db.clone(), token.path()).expect("build backend"));
        api.with_worker_components(backend.clone())
            .with_build_reads(backend)
            .with_sse_options(SseOptions {
                log_poll_interval: Duration::from_millis(10),
                ..SseOptions::default()
            })
    })
    .await;
    let tool = snapshot(&api, "Tool", "bitbake").await;
    let core = snapshot(&api, "Core", "layer").await;
    let target = plan(&api, &tool, &core).await;
    let sources = json!({"bitbake":tool, "core":core, "layers":[]});
    (api, shard, token, target, sources)
}

#[tokio::test]
async fn log_reads_pin_attempt_unit_and_range_and_never_retry_a_denied_archive() {
    let (api, shard, _token, target, mut sources) = fixture().await;
    adopt_attempt(
        &api,
        &target,
        (100, 2),
        sources.clone(),
        &[("image:qemux86", "image.img", 10)],
    )
    .await;
    Mock::given(method("HEAD"))
        .and(path(SHARD_LOG))
        .and(query_param("select", "last"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-length", "10"))
        .expect(5)
        .mount(&shard)
        .await;
    Mock::given(method("GET"))
        .and(path(SHARD_LOG))
        .and(query_param("select", "last"))
        .and(has_header("range", "bytes=2-4"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "bytes 2-4/10")
                .set_body_bytes(b"cde"),
        )
        .expect(1)
        .mount(&shard)
        .await;
    Mock::given(method("GET"))
        .and(path(SHARD_LOG))
        .and(query_param("select", "last"))
        .and(has_header("range", "bytes=7-9"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "bytes 7-9/10")
                .set_body_bytes(b"hij"),
        )
        .expect(1)
        .mount(&shard)
        .await;
    Mock::given(method("GET"))
        .and(path(SHARD_LOG))
        .and(query_param("select", "succeeded"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"abcdefghij"))
        .expect(2)
        .mount(&shard)
        .await;

    let entry = get(&api, &format!("{LOG}?last&view=entry")).await;
    entry.assert_status(StatusCode::OK);
    let directory: Directory = xml::from_str(entry.text()).expect("log directory");
    let [DirectoryItem::Entry(entry)] = directory.items.as_slice() else {
        panic!("expected one logfile");
    };
    assert_eq!(entry.name.as_deref(), Some("_log"));
    assert_eq!(entry.size, Some(10));
    let range = get(&api, &format!("{LOG}?last&start=2&end=5")).await;
    range.assert_status(StatusCode::OK);
    assert_eq!(range.text(), "cde");
    let succeeded = get(&api, &format!("{LOG}?lastsucceeded")).await;
    succeeded.assert_status(StatusCode::OK);
    assert_eq!(succeeded.text(), "abcdefghij");
    for query in ["last=1&nostream=1&start=10", "nostream=1&start=10"] {
        let eof = get(&api, &format!("{LOG}?{query}")).await;
        eof.assert_status(StatusCode::OK);
        assert!(eof.body.is_empty());
    }
    let tail = get(&api, &format!("{UI_LOG}?tail_bytes=3")).await;
    tail.assert_status(StatusCode::OK);
    let tail: Value = serde_json::from_slice(&tail.body).expect("log snapshot");
    assert_eq!(tail["state"], "archived");
    assert_eq!(tail["start_offset"], 7);
    assert_eq!(tail["end_offset"], 10);
    assert_eq!(tail["text"], "hij");
    let download = get(&api, &format!("{UI_LOG}/download?which=last_succeeded")).await;
    download.assert_status(StatusCode::OK);
    assert_eq!(download.text(), "abcdefghij");
    get(&api, &format!("{XML_TARGET}/image/_log?last"))
        .await
        .assert_status(StatusCode::NOT_FOUND);

    let cookie = api.session(BOB).await;
    for (id, offset) in [("100:2:4", 4), ("100:1:4", 0), ("99:2:4", 0)] {
        let event = api
            .send(
                Request::get(format!("{UI_LOG}/events"))
                    .header(header::COOKIE, &cookie)
                    .header("last-event-id", id)
                    .body(Body::empty())
                    .expect("SSE request"),
            )
            .await;
        event.assert_status(StatusCode::OK);
        assert!(event.text().contains(&format!("id: 100:2:{offset}")));
        assert!(event.text().contains("event: end"));
    }

    for flags in ["<binarydownload><disable/></binarydownload>", ""] {
        api.call(
            Method::PUT,
            "/source/Images/_meta",
            Some(ADMIN),
            format!("<project>{flags}{REPOSITORY}</project>"),
        )
        .await
        .assert_ok();
        if !flags.is_empty() {
            get(&api, &format!("{LOG}?last"))
                .await
                .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
            get(&api, UI_LOG).await.assert_status(StatusCode::FORBIDDEN);
        }
    }

    let secret = snapshot(&api, "Historical", "layer").await;
    sources["layers"] = json!([secret]);
    adopt(
        &api,
        &(target.0, target.1 + 1_000),
        200,
        sources,
        &[("image:qemux86", "secret.img", 10)],
    )
    .await;
    api.call(
        Method::PUT,
        "/source/Historical/_meta",
        Some(ADMIN),
        r#"<project><sourceaccess><disable/></sourceaccess><repository name="layer"/></project>"#,
    )
    .await
    .assert_ok();
    for uri in [
        format!("{LOG}?last"),
        format!("{LOG}?lastsucceeded"),
        format!("{LOG}?view=entry"),
        UI_LOG.to_owned(),
        format!("{UI_LOG}/download"),
    ] {
        get(&api, &uri).await.assert_status(StatusCode::FORBIDDEN);
    }
    assert_eq!(
        shard
            .received_requests()
            .await
            .expect("shard requests")
            .len(),
        9,
        "authorization failures must never reach the shard"
    );
    api.close().await;
}

async fn pending(api: &SourceApi, (target, plan): &(Target, i64)) -> JobId {
    let mut tx = api.db().pool().begin().await.expect("job transaction");
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: 1,
    };
    let spec = YoctoJobSpec {
        version: YoctoSchemaVersion::V1,
        plan_id: *plan,
        mode: YoctoJobMode::Batch,
        mode_reason: None,
        execution: Some(yocto_execution()),
        inputs: Vec::new(),
        ignore_sstate: Vec::new(),
    };
    let job = results::enqueue_wave(
        &mut tx,
        &epoch,
        target,
        &spec,
        &[YoctoWaveJob {
            job_name: "logs-test",
            units: &[
                "image".parse().expect("unit"),
                "image:qemux86".parse().expect("unit"),
            ],
            dispatch_score: 0.0,
        }],
    )
    .await
    .expect("enqueue batch")
    .pop()
    .expect("batch job");
    sqlx::query(
        "UPDATE build_jobs SET state = 'dispatched', attempt = 1,
         lease_id = nextval('build_job_lease_seq'), session_id = 'logs-test',
         lease_expires_at = clock_timestamp() + interval '1 hour',
         worker_id = 'logs-test', host_arch = arch WHERE id = $1",
    )
    .bind(job.get())
    .execute(&mut *tx)
    .await
    .expect("dispatch batch");
    tx.commit().await.expect("commit dispatch");
    job
}

#[tokio::test]
async fn follow_stops_at_retry_instead_of_opening_the_new_attempt() {
    let (api, shard, _token, target, sources) = fixture().await;
    let job = pending(&api, &target).await;
    let url = format!("{LOG}?start=2");
    let response = api
        .send_raw(
            Request::get(url.as_str())
                .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
                .body(Body::empty())
                .expect("follow request"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    let snapshot = get(&api, UI_LOG).await;
    snapshot.assert_status(StatusCode::OK);
    let snapshot: Value = serde_json::from_slice(&snapshot.body).expect("pending log snapshot");
    assert_eq!(snapshot["state"], "live");
    assert_eq!(snapshot["attempt"], 1);
    assert_eq!(snapshot["text"], "");
    let download = get(&api, &format!("{UI_LOG}/download?which=current")).await;
    download.assert_status(StatusCode::OK);
    assert!(download.body.is_empty());
    for mode in ["last=1", "nostream=1"] {
        timeout(Duration::from_secs(2), get(&api, &format!("{LOG}?{mode}")))
            .await
            .expect("archive-only request does not wait")
            .assert_status(StatusCode::NOT_FOUND);
    }

    sqlx::query(
        "UPDATE build_jobs SET attempt = attempt + 1, lease_id = nextval('build_job_lease_seq')
         WHERE id = $1",
    )
    .bind(job.get())
    .execute(api.db().pool())
    .await
    .expect("retry batch");
    let body = timeout(Duration::from_secs(2), to_bytes(response.into_body(), 128))
        .await
        .expect("old follow must terminate after retry")
        .expect("old follow body");
    assert!(body.is_empty());
    assert!(
        shard
            .received_requests()
            .await
            .expect("shard requests")
            .is_empty()
    );

    let new_follow = api
        .send_raw(
            Request::get(url)
                .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
                .body(Body::empty())
                .expect("follow the new attempt"),
        )
        .await;
    assert_eq!(new_follow.status(), StatusCode::OK);
    let route = format!("/v1/yocto/Images/standard/x86_64/image:qemux86/{job}/2/log");
    Mock::given(method("HEAD"))
        .and(path(&route))
        .and(query_param("select", "last"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-length", "4"))
        .expect(1)
        .mount(&shard)
        .await;
    Mock::given(method("GET"))
        .and(path(&route))
        .and(query_param("select", "last"))
        .and(has_header("range", "bytes=2-3"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "bytes 2-3/4")
                .set_body_bytes(b"it"),
        )
        .expect(1)
        .mount(&shard)
        .await;
    adopt_attempt(
        &api,
        &target,
        (job.get(), 2),
        sources,
        &[("image:qemux86", "second.img", 4)],
    )
    .await;
    let resumed = timeout(
        Duration::from_secs(2),
        to_bytes(new_follow.into_body(), 128),
    )
    .await
    .expect("follow opens the reconciled unit archive")
    .expect("archive bytes");
    assert_eq!(&resumed[..], b"it");
    api.close().await;
}
