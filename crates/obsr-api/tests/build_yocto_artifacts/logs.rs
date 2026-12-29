use axum::body::to_bytes;
use obsr_db::{
    testing::yocto_execution,
    yocto::results::{self, YoctoWaveJob},
};
use obsr_model::{
    types::JobId,
    yocto::{YoctoJobMode, YoctoJobSpec, YoctoSchemaVersion},
};
use tokio::time::timeout;

use super::*;

const LOG: &str = "/build/Images/standard/x86_64/image:qemux86/_log";
const UI_LOG: &str =
    "/ui-api/v1/projects/Images/packages/image:qemux86/repositories/standard/x86_64/log";
const SHARD_LOG: &str = "/v1/yocto/Images/standard/x86_64/image:qemux86/100/2/log";

#[tokio::test]
async fn historical_log_proves_the_yocto_unit_before_reading_its_archive() {
    let (api, shard, _token, target, mut sources) = fixture().await;
    sources["layers"] = json!([snapshot(&api, "Historical", "layer").await]);
    adopt_attempt(
        &api,
        &target,
        (100, 2, "succeeded"),
        sources,
        &[(FLAVOR, "image.img", 5)],
    )
    .await;

    const EXACT: &str = "/v1/repo/Images/standard/x86_64/image:qemux86/_log/100/2";
    Mock::given(method("HEAD"))
        .and(path(EXACT))
        .respond_with(ResponseTemplate::new(200).insert_header("content-length", "5"))
        .expect(1)
        .mount(&shard)
        .await;
    Mock::given(method("GET"))
        .and(path(EXACT))
        .and(has_header("range", "bytes=1-4"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "bytes 1-4/5")
                .set_body_bytes(b"nit\n"),
        )
        .expect(1)
        .mount(&shard)
        .await;

    let base = UI_LOG.strip_suffix("/log").expect("base UI route");
    let response = get(&api, &format!("{base}/jobs/100/attempts/2/log?offset=1")).await;
    response.assert_status(StatusCode::OK);
    let page: Value = serde_json::from_slice(&response.body).expect("log page");
    assert_eq!(page["attempt"], 2);
    assert_eq!(page["text"], "nit\n");
    assert_eq!(page["end_offset"], 5);
    get(&api, &format!("{base}/jobs/100/attempts/1/log"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let wrong_unit = base.replace("/image:qemux86/", "/image/");
    get(&api, &format!("{wrong_unit}/jobs/100/attempts/2/log"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    api.call(
        Method::PUT,
        "/source/Historical/_meta",
        Some(ADMIN),
        r#"<project><sourceaccess><disable/></sourceaccess><repository name="layer"/></project>"#,
    )
    .await
    .assert_ok();
    get(&api, &format!("{base}/jobs/100/attempts/2/log"))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert_eq!(
        shard
            .received_requests()
            .await
            .expect("shard requests")
            .len(),
        2
    );
}

#[tokio::test]
async fn published_promotion_survives_pruning_and_a_failed_current_attempt() {
    const FILE: &str = "/build/Images/standard/x86_64/image:qemux86/disk.wic";
    const IMAGE: &[u8] = b"\0promoted";
    const LOG_BYTES: &[u8] = b"promoted build log\n";
    const FAILED_LOG: &str = "newest failed build\n";

    let shard = MockServer::start().await;
    let (api, _token) = artifact_api(&shard).await;
    let tool = snapshot(&api, "Tool", "bitbake").await;
    let core = snapshot(&api, "Core", "layer").await;
    let historical = snapshot(&api, "Historical", "layer").await;
    let current_sources = json!({"bitbake":tool, "core":core, "layers":[]});
    let mut original_sources = current_sources.clone();
    original_sources["layers"] = json!([historical]);
    let original = plan(&api, &original_sources).await;
    let (target, original_plan) = &original;

    // This is an older direct success for the same file and unit; it must not
    // be substituted for the promoted attempt (whose history stays finished).
    adopt(
        &api,
        &original,
        99,
        current_sources.clone(),
        &[(FLAVOR, "disk.wic", 3)],
    )
    .await;
    adopt_attempt(
        &api,
        &original,
        (100, 2, "finished"),
        original_sources,
        &[(FLAVOR, "disk.wic", IMAGE.len() as i64)],
    )
    .await;
    let artifact_digest = sha256_hex(IMAGE);
    sqlx::query(
        "UPDATE yocto_import_artifacts SET sha256 = $1
         WHERE job_id = 100 AND attempt = 2 AND unit = 'image:qemux86'",
    )
    .bind(&artifact_digest)
    .execute(api.db().pool())
    .await
    .expect("set promoted artifact digest");
    sqlx::query(
        "INSERT INTO yocto_unit_results (repository_id, arch, unit, plan_id, job_id, job_attempt,
             expected_signature, actual_signature, status)
         SELECT repository_id, arch, unit, plan_id, job_id, attempt,
             expected_signature, expected_signature, status
         FROM yocto_unit_history WHERE job_id = 100 AND attempt = 2",
    )
    .execute(api.db().pool())
    .await
    .expect("reconcile the finished result");

    let current_plan = replan(&api, target, &current_sources).await;
    let mut tx = api
        .db()
        .pool()
        .begin()
        .await
        .expect("retention transaction");
    let promoted = sqlx::query(
        "UPDATE yocto_unit_results SET plan_id = $1, job_id = 101, job_attempt = 1,
             status = 'failed', actual_signature = NULL
         WHERE repository_id = $2 AND arch = $3 AND unit = $4
           AND plan_id = $5 AND job_id = 100 AND job_attempt = 2 AND status = 'succeeded'
           AND last_success_signature = actual_signature",
    )
    .bind(current_plan)
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(FLAVOR)
    .bind(original_plan)
    .execute(&mut *tx)
    .await
    .expect("reconcile failure after real plan confirmation");
    assert_eq!(promoted.rows_affected(), 1);
    assert_eq!(
        plans::prune(&mut tx, target.repository_id, Some(1))
            .await
            .expect("prune the original plan"),
        1
    );
    tx.commit().await.expect("commit plan retention");

    let last_succeeded = format!("{LOG}?lastsucceeded");
    let reads = [FILE, last_succeeded.as_str()];
    let artifact = || {
        Mock::given(method("GET"))
            .and(path(format!("{SHARD_TARGET}/{FLAVOR}/100/2/artifact")))
            .and(query_param("path", "disk.wic"))
            .and(query_param("sha256", artifact_digest.as_str()))
            .and(has_header(
                "authorization",
                format!("Bearer {SERVICE_TOKEN}"),
            ))
    };
    let succeeded_log = || {
        Mock::given(method("GET"))
            .and(path(SHARD_LOG))
            .and(query_param("select", "succeeded"))
    };

    let publication = published(FLAVOR, Some((100, 2)))
        .expect(7)
        .mount_as_scoped(&shard)
        .await;
    let outfile = artifact()
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", format!("\"{artifact_digest}\""))
                .set_body_bytes(IMAGE),
        )
        .expect(1)
        .mount_as_scoped(&shard)
        .await;
    let logfile = succeeded_log()
        .respond_with(ResponseTemplate::new(200).set_body_bytes(LOG_BYTES))
        .expect(1)
        .mount_as_scoped(&shard)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{SHARD_TARGET}/{FLAVOR}/101/1/log")))
        .and(query_param("select", "last"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(FAILED_LOG.as_bytes()))
        .expect(1)
        .mount(&shard)
        .await;

    let metadata = binaries(&get(&api, &format!("{XML_TARGET}/{FLAVOR}")).await);
    let [entry] = metadata.binaries.as_slice() else {
        panic!("expected the promoted artifact");
    };
    assert_eq!(entry.filename.as_str(), "disk.wic");
    assert_eq!(entry.size, Some(WireValue::Value(IMAGE.len() as u64)));
    assert_eq!(entry.mtime, Some(WireValue::Value(100)));
    for (uri, expected) in reads.into_iter().zip([IMAGE, LOG_BYTES]) {
        let response = get(&api, uri).await;
        response.assert_status(StatusCode::OK);
        assert_eq!(&response.body[..], expected);
    }
    let last = get(&api, &format!("{LOG}?last")).await;
    last.assert_status(StatusCode::OK);
    assert_eq!(last.text(), FAILED_LOG);

    let set_access = |flags| {
        api.call(
            Method::PUT,
            "/source/Historical/_meta",
            Some(ADMIN),
            format!(r#"<project>{flags}<repository name="layer"/></project>"#),
        )
    };
    set_access("<sourceaccess><disable/></sourceaccess>")
        .await
        .assert_ok();
    for uri in reads {
        get(&api, uri).await.assert_status(StatusCode::FORBIDDEN);
    }
    set_access("").await.assert_ok();
    sqlx::query(
        "UPDATE yocto_unit_history SET adopted_at = NULL WHERE job_id = 100 AND attempt = 2",
    )
    .execute(api.db().pool())
    .await
    .expect("simulate retained history without source proof");
    for uri in reads {
        get(&api, uri).await.assert_status(StatusCode::FORBIDDEN);
    }
    assert_eq!(
        archive_requests(&shard).await,
        3,
        "protected and missing provenance must not trigger archive reads"
    );
    drop((outfile, logfile, publication));

    // Restore the exact provenance, then replace the public archive between
    // the success lookup and the read pinned to the original attempt.
    sqlx::query(
        "UPDATE yocto_unit_history h SET adopted_at = p.adopted_at
         FROM yocto_history_provenance p WHERE h.job_id = 100 AND h.attempt = 2
           AND p.job_id = h.job_id AND p.attempt = h.attempt",
    )
    .execute(api.db().pool())
    .await
    .expect("restore exact source proof for the replacement race");
    let publication = published(FLAVOR, Some((100, 2)))
        .expect(2)
        .mount_as_scoped(&shard)
        .await;
    artifact()
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&shard)
        .await;
    succeeded_log()
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&shard)
        .await;
    for uri in reads {
        get(&api, uri).await.assert_status(StatusCode::NOT_FOUND);
    }
    drop(publication);
    published(FLAVOR, None).expect(2).mount(&shard).await;
    for uri in reads {
        get(&api, uri).await.assert_status(StatusCode::NOT_FOUND);
    }
    assert_eq!(
        archive_requests(&shard).await,
        5,
        "neither replacement nor missing publication may fall back to older history"
    );
    api.close().await;
}

async fn fixture() -> (SourceApi, MockServer, NamedTempFile, (Target, i64), Value) {
    let shard = MockServer::start().await;
    let (api, token) = artifact_api(&shard).await;
    let tool = snapshot(&api, "Tool", "bitbake").await;
    let core = snapshot(&api, "Core", "layer").await;
    let sources = json!({"bitbake":tool, "core":core, "layers":[]});
    let target = plan(&api, &sources).await;
    (api, shard, token, target, sources)
}

#[tokio::test]
async fn log_reads_pin_attempt_unit_and_range_and_never_retry_a_denied_archive() {
    let (api, shard, _token, target, mut sources) = fixture().await;
    adopt_attempt(
        &api,
        &target,
        (100, 2, "succeeded"),
        sources.clone(),
        &[("image:qemux86", "image.img", 10)],
    )
    .await;
    let public = published(FLAVOR, Some((100, 2)))
        .expect(10)
        .mount_as_scoped(&shard)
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
    drop(public);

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
    published(FLAVOR, Some((200, 1)))
        .expect(5)
        .mount(&shard)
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
        archive_requests(&shard).await,
        9,
        "authorization failures must never open an archive"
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
        check_disabled_units: Vec::new(),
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
    let unpublished = published(FLAVOR, None).mount_as_scoped(&shard).await;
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
    assert_eq!(archive_requests(&shard).await, 0);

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
        (job.get(), 2, "succeeded"),
        sources,
        &[("image:qemux86", "second.img", 4)],
    )
    .await;
    drop(unpublished);
    published(FLAVOR, Some((job.get(), 2)))
        .expect(1)
        .mount(&shard)
        .await;
    let resumed = timeout(
        Duration::from_secs(2),
        to_bytes(new_follow.into_body(), 128),
    )
    .await
    .expect("follow opens the reconciled unit archive")
    .expect("archive bytes");
    assert_eq!(&resumed[..], b"it");
    assert_eq!(archive_requests(&shard).await, 2);
    api.close().await;
}
