#[path = "support/source.rs"]
pub mod support;
pub use support::ui_session;

#[path = "build_yocto_artifacts/logs.rs"]
mod logs;

#[path = "support/build_artifacts.rs"]
pub mod build_artifacts;

use std::{io::Write as _, num::NonZeroU16, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_api::SseOptions;
use obsr_backend::Backend;
use obsr_db::{
    build::{SchedulerEpoch, Target},
    source::scm::{self, queue::PgScmQueue},
    yocto::{
        domains, layers,
        plans::{self, PlanIndex},
        projects,
        tasks::{self, Completion, TaskKind},
    },
};
use obsr_model::{
    scm::ScmUrl,
    types::Sha256,
    xml::{
        self, WireValue,
        binary::BinaryList,
        directory::{Directory, DirectoryItem},
    },
    yocto::{YoctoPackageKind, YoctoPlanUnit},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256 as Hasher};
use support::{ADMIN, BOB, SourceApi, TestResponse};
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header as has_header, method, path, query_param},
};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const XML_TARGET: &str = "/build/Images/standard/x86_64";
const UI_FLAVOR: &str =
    "/ui-api/v1/projects/Images/packages/image:qemux86/repositories/standard/x86_64/binaries";
const REPOSITORY: &str = r#"<repository name="standard"><arch>x86_64</arch></repository>"#;
const SHARD_TARGET: &str = "/v1/yocto/Images/standard/x86_64";
const SERVICE_TOKEN: &str = "artifact-service";
const FLAVOR: &str = "image:qemux86";

async fn artifact_api(shard: &MockServer) -> (SourceApi, NamedTempFile) {
    let mut token = NamedTempFile::new().expect("service token");
    writeln!(token, "{SERVICE_TOKEN}").expect("write service token");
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
    (api, token)
}

fn published(unit: &str, attempt: Option<(i64, i32)>) -> Mock {
    Mock::given(method("GET"))
        .and(path(format!("{SHARD_TARGET}/{unit}/success")))
        .and(has_header(
            "authorization",
            format!("Bearer {SERVICE_TOKEN}"),
        ))
        .respond_with(attempt.map_or_else(
            || ResponseTemplate::new(404),
            |(job_id, attempt)| {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"job_id": job_id, "attempt": attempt}))
            },
        ))
}

async fn archive_requests(shard: &MockServer) -> usize {
    shard
        .received_requests()
        .await
        .expect("recorded shard requests")
        .iter()
        .filter(|request| !request.url.path().ends_with("/success"))
        .count()
}

fn digest() -> Sha256 {
    "a".repeat(64).parse().expect("fixture SHA-256")
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!(
        "{:x}",
        axum::body::Bytes::copy_from_slice(&Hasher::digest(bytes))
    )
}

async fn project(api: &SourceApi, name: &str, role: &str, inner: &str) {
    api.call(
        Method::PUT,
        &format!("/source/{name}/_meta"),
        Some(ADMIN),
        format!("<project>{inner}</project>"),
    )
    .await
    .assert_ok();
    api.call(
        Method::POST,
        &format!("/source/{name}/_yocto?cmd=setrole&role={role}"),
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
}

async fn snapshot(api: &SourceApi, name: &str, role: &str) -> Value {
    project(api, name, role, "").await;
    let pool = api.db().pool();
    let mut tx = pool.begin().await.expect("source registration transaction");
    let id: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE name = $1")
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .expect("source project");
    scm::set_source(
        &mut tx,
        id,
        None,
        &ScmUrl::parse("https://git.example.test/source.git#main").expect("fixture repository"),
    )
    .await
    .expect("register source");
    tx.commit().await.expect("commit registration");
    let claim = PgScmQueue::new(api.db())
        .claim(1, Duration::from_secs(60), "artifact-fixture")
        .await
        .expect("claim source scan")
        .pop()
        .expect("source scan");
    let mut tx = pool.begin().await.expect("snapshot transaction");
    let snapshot = layers::commit(
        &mut tx,
        &claim,
        layers::NewLayerSnapshot {
            commit_sha: &COMMIT.parse().expect("fixture commit"),
            manifest_sha256: &digest(),
            commit_time: None,
            commit_author: None,
            commit_subject: None,
            entries: &[],
        },
    )
    .await
    .expect("create source snapshot");
    tx.commit().await.expect("commit snapshot");
    json!({"project": name, "project_id": id, "snapshot_id": snapshot.snapshot.id, "commit": COMMIT})
}

async fn plan(api: &SourceApi, sources: &Value) -> (Target, i64) {
    project(api, "Images", "composition", REPOSITORY).await;
    let mut tx = api.db().pool().begin().await.expect("plan transaction");
    let (project, repository_id): (i64, i64) = sqlx::query_as(
        "SELECT p.id, r.id FROM projects p JOIN repositories r ON r.project_id = p.id
         WHERE p.name = 'Images' AND r.name = 'standard'",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("composition target");
    let epoch = SchedulerEpoch {
        arch: "x86_64".parse().expect("fixture architecture"),
        epoch: 1,
    };
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
         VALUES ($1, 1, 'artifact-fixture', now())",
    )
    .bind(SchedulerEpoch::election_name(&epoch.arch))
    .execute(&mut *tx)
    .await
    .expect("register scheduler");
    let domain = domains::create_domain(&mut tx, "fixture", None)
        .await
        .expect("create cache domain");
    projects::set_domain(&mut tx, project, Some(domain.id))
        .await
        .expect("assign domain");
    let target = Target {
        repository_id,
        arch: epoch.arch,
    };
    tx.commit().await.expect("commit target setup");
    let plan = replan(api, &target, sources).await;
    (target, plan)
}

async fn replan(api: &SourceApi, target: &Target, sources: &Value) -> i64 {
    let mut tx = api.db().pool().begin().await.expect("plan transaction");
    let domain_id: i64 = sqlx::query_scalar(
        "SELECT y.domain_id FROM yocto_projects y JOIN repositories r ON r.project_id = y.project_id
         WHERE r.id = $1",
    )
    .bind(target.repository_id)
    .fetch_one(&mut *tx)
    .await
    .expect("read composition domain");
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: 1,
    };
    let pinned = |source: &Value| {
        json!({
            "project": source["project"],
            "snapshot_id": source["snapshot_id"],
            "commit": source["commit"]
        })
    };
    let layers: Vec<_> = sources["layers"]
        .as_array()
        .expect("layer list")
        .iter()
        .map(|source| {
            let mut layer = pinned(source);
            layer["mount"] = source["project"].clone();
            layer
        })
        .collect();
    let inputs = json!({
        "schema_version": 1, "domain_id": domain_id, "release": "kirkstone",
        "executor_image": format!("sha256:{}", digest()),
        "bitbake": pinned(&sources["bitbake"]), "core_project": "Core",
        "core_snapshot": pinned(&sources["core"]),
        "layers": layers,
        "machine": "qemux86", "distro": "poky", "targets": ["image"],
        "config_rev": 1, "local_conf": "", "revisions": {}
    });
    let context_digest = sha256_hex(inputs.to_string().as_bytes())
        .parse()
        .expect("fixture context digest");
    let context = tasks::store_context(&mut tx, target, &context_digest, &inputs)
        .await
        .expect("store plan context");
    let generation = plans::request(&mut tx, target).await.expect("request plan");
    let task = plans::start_plan(
        &mut tx,
        &epoch,
        target,
        generation,
        context,
        NonZeroU16::MIN,
    )
    .await
    .expect("start planner")
    .expect("plan generation");
    let lease = tasks::claim(&mut tx, TaskKind::Plan, 1, Duration::from_secs(60))
        .await
        .expect("claim plan task")
        .pop()
        .expect("planner job")
        .lease;
    let blob = digest();
    tasks::complete(
        &mut tx,
        lease,
        Completion::Planned {
            blob_sha256: &blob,
            stats: &json!({}),
        },
    )
    .await
    .expect("complete plan");
    let units = ["empty", "image", "image:qemux86"].map(|unit| YoctoPlanUnit {
        unit: unit.parse().expect("fixture unit"),
        pn: unit.split(':').next().expect("recipe name").into(),
        kind: YoctoPackageKind::Recipe,
        layer: "Core".parse().expect("fixture project"),
        recipe_path: "recipes/image.bb".parse().expect("recipe path"),
        appends: Vec::new(),
        signature: digest(),
        dependencies: Vec::new(),
        missing_sstate: Vec::new(),
        downloads: Vec::new(),
        skip_reason: None,
        reason: None,
    });
    let plan = plans::ingest(
        &mut tx,
        &epoch,
        target,
        task,
        Some(PlanIndex {
            blob_sha256: &blob,
            units: &units,
        }),
    )
    .await
    .expect("install plan");
    tx.commit().await.expect("commit plan");
    plan
}

async fn adopt(
    api: &SourceApi,
    target: &(Target, i64),
    job: i64,
    sources: Value,
    artifacts: &[(&str, &str, i64)],
) {
    adopt_attempt(api, target, (job, 1, "succeeded"), sources, artifacts).await;
}

async fn adopt_attempt(
    api: &SourceApi,
    (target, plan): &(Target, i64),
    (job, attempt, status): (i64, i32, &str),
    sources: Value,
    artifacts: &[(&str, &str, i64)],
) {
    let mut tx = api.db().pool().begin().await.expect("adoption transaction");
    let adopted = OffsetDateTime::from_unix_timestamp(1_000 + job).expect("adoption time");
    sqlx::query(
        "INSERT INTO yocto_history_provenance
         (repository_id, arch, job_id, attempt, adopted_at, finished_at, plan_id, plan_digest, config_rev, sources)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(job)
    .bind(attempt)
    .bind(adopted)
    .bind(OffsetDateTime::from_unix_timestamp(job).expect("finish time"))
    .bind(plan)
    .bind(digest().as_str())
    .bind(sources)
    .execute(&mut *tx)
    .await
    .expect("record adopted provenance");
    for &(unit, path, size) in artifacts {
        sqlx::query(
            "INSERT INTO yocto_unit_history
             (repository_id, arch, job_id, attempt, unit, plan_id, expected_signature, status, adopted_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (job_id, attempt, unit) DO NOTHING",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(job)
        .bind(attempt)
        .bind(unit)
        .bind(plan)
        .bind(digest().as_str())
        .bind(status)
        .bind(adopted)
        .execute(&mut *tx)
        .await
        .expect("record unit result");
        sqlx::query(
            "INSERT INTO yocto_import_artifacts (job_id, attempt, unit, path, sha256, size)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(job)
        .bind(attempt)
        .bind(unit)
        .bind(path)
        .bind(digest().as_str())
        .bind(size)
        .execute(&mut *tx)
        .await
        .expect("record artifact");
    }
    tx.commit().await.expect("commit adoption");
}

async fn get(api: &SourceApi, path: &str) -> TestResponse {
    api.call(Method::GET, path, Some(BOB), "").await
}

fn binaries(response: &TestResponse) -> BinaryList {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "text/xml");
    xml::from_str(response.text()).expect("OBS binary list")
}

fn ui_binaries(response: &TestResponse) -> Vec<Value> {
    response.assert_status(StatusCode::OK);
    let mut rows: Vec<Value> = serde_json::from_slice(&response.body).expect("browser binary list");
    rows.sort_unstable_by(|a, b| a["filename"].as_str().cmp(&b["filename"].as_str()));
    rows
}

#[tokio::test]
async fn published_metadata_is_exact_to_the_unit_and_denied_latest_never_falls_back() {
    const NESTED: &str = "yocto-njThchzClLfahq35ItRVXARVw1qopxPd37saBhxbaYI--disk.wic.zst";

    let shard = MockServer::start().await;
    let (api, _token) = artifact_api(&shard).await;
    let tool = snapshot(&api, "Tool", "bitbake").await;
    let core = snapshot(&api, "Core", "layer").await;
    let historical = snapshot(&api, "Historical", "layer").await;
    let sources = json!({"bitbake":tool, "core":core, "layers":[]});
    let target = plan(&api, &sources).await;
    adopt(
        &api,
        &target,
        100,
        sources.clone(),
        &[("image:qemux86", "old.img", 2)],
    )
    .await;
    let public = published(FLAVOR, Some((200, 1)))
        .expect(2)
        .mount_as_scoped(&shard)
        .await;
    published("image", Some((200, 1)))
        .expect(1)
        .mount(&shard)
        .await;
    published("empty", None).expect(1).mount(&shard).await;
    adopt(
        &api,
        &target,
        200,
        sources.clone(),
        &[
            ("image:qemux86", "disk.wic.zst", 5),
            ("image:qemux86", "nested/disk.wic.zst", 500),
            ("image", "rootfs.tar.zst", 40),
        ],
    )
    .await;

    let response = get(&api, XML_TARGET).await;
    response.assert_status(StatusCode::OK);
    let directory: Directory = xml::from_str(response.text()).expect("OBS directory");
    let names: Vec<_> = directory
        .items
        .into_iter()
        .map(|item| match item {
            DirectoryItem::Entry(entry) => entry.name.expect("unit entry is named"),
            _ => panic!("unexpected directory item: {item:?}"),
        })
        .collect();
    assert_eq!(names, ["empty", "image", "image:qemux86"]);

    let path = format!("{XML_TARGET}/image:qemux86");
    let mut exact = binaries(&get(&api, &path).await).binaries;
    exact.sort_unstable_by(|a, b| a.filename.as_str().cmp(b.filename.as_str()));
    assert_eq!(exact.len(), 2);
    for (entry, (name, size)) in exact.iter().zip([("disk.wic.zst", 5), (NESTED, 500)]) {
        assert_eq!(entry.filename.as_str(), name);
        assert_eq!(entry.size, Some(WireValue::Value(size)));
        assert_eq!(entry.mtime, Some(WireValue::Value(200)));
    }
    let base = binaries(&get(&api, &format!("{XML_TARGET}/image")).await);
    assert_eq!(base.binaries.len(), 1);
    assert_eq!(base.binaries[0].filename.as_str(), "rootfs.tar.zst");
    assert!(
        binaries(&get(&api, &format!("{XML_TARGET}/empty")).await)
            .binaries
            .is_empty()
    );
    get(&api, &format!("{XML_TARGET}/image:other"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let ui = api
        .send(
            Request::get(UI_FLAVOR)
                .body(Body::empty())
                .expect("UI request"),
        )
        .await;
    assert_eq!(
        ui_binaries(&ui),
        [
            json!({"filename":"disk.wic.zst", "size":5, "mtime":200}),
            json!({"filename":NESTED, "size":500, "mtime":200}),
        ]
    );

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
            get(&api, &path)
                .await
                .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
            get(&api, UI_FLAVOR)
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
    }
    drop(public);

    let mut restricted = sources;
    restricted["layers"] = json!([historical]);
    let pruned_plan = (target.0.clone(), target.1 + 1_000);
    adopt(
        &api,
        &pruned_plan,
        300,
        restricted,
        &[("image:qemux86", "private.img", 60)],
    )
    .await;
    published(FLAVOR, Some((300, 1)))
        .expect(6)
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
    for route in [path.as_str(), UI_FLAVOR] {
        let denied = get(&api, route).await;
        denied.assert_status(StatusCode::FORBIDDEN);
        assert!(!denied.text().contains("disk.wic.zst"));
        assert!(!denied.text().contains("private.img"));
    }
    for route in [
        format!("{path}/private.img"),
        format!("{path}?view=cpio"),
        format!("{path}?view=binaryversions"),
        format!("{UI_FLAVOR}/private.img"),
    ] {
        let denied = get(&api, &route).await;
        denied.assert_status(StatusCode::FORBIDDEN);
        assert_eq!(denied.headers[header::CACHE_CONTROL], "no-store");
    }
    let history = get(&api, &format!("{path}/_history")).await;
    history.assert_backend_wire_xml(StatusCode::OK);
    support::xml::validate(&history.body, "buildhistory.xsd");
    let finished_at = |response: &TestResponse| {
        let doc = roxmltree::Document::parse(response.text()).expect("history XML");
        doc.descendants()
            .filter(|node| node.has_tag_name("entry"))
            .map(|node| {
                node.attribute("time")
                    .expect("known finish time")
                    .to_owned()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(finished_at(&history), ["100", "200"]);
    let latest_visible = get(&api, &format!("{path}/_history?limit=1")).await;
    latest_visible.assert_backend_wire_xml(StatusCode::OK);
    assert_eq!(finished_at(&latest_visible), ["200"]);
    assert_eq!(archive_requests(&shard).await, 0);
    api.close().await;
}

#[tokio::test]
async fn downloads_pin_the_variant_retry_and_digest_on_both_surfaces() {
    const DISK: &[u8] = b"\0disk";
    const MACHINE: &[u8] = b"\0main";
    const RECOVERY: &[u8] = b"\0safe";
    const MACHINE_NAME: &str = "yocto--y8YUZuHG81WM8q9JXPPrTeoJPWo8Wek2dVyvAwG1ZM--hidden.wic";
    const RECOVERY_NAME: &str = "yocto-yKORDOt6yM4FtG6-Fu5bI8agUuL8D8p7zAEg4cwZsQU--hidden.wic";
    const IMAGES: [(&str, &str, &[u8]); 3] = [
        ("disk.wic", "disk.wic", DISK),
        ("machines/qemux86/hidden.wic", MACHINE_NAME, MACHINE),
        ("recovery/qemux86/hidden.wic", RECOVERY_NAME, RECOVERY),
    ];
    const REPORT: &[u8] = &[b'x'; 600];
    const SHARD: &str = "/v1/yocto/Images/standard/x86_64/image:qemux86/42/2/artifact";
    const LAST_MODIFIED: &str = "Tue, 14 Nov 2023 22:13:20 GMT";

    let shard = MockServer::start().await;
    let (api, _token) = artifact_api(&shard).await;
    let tool = snapshot(&api, "Tool", "bitbake").await;
    let core = snapshot(&api, "Core", "layer").await;
    let sources = json!({"bitbake":tool, "core":core, "layers":[]});
    let target = plan(&api, &sources).await;
    adopt(
        &api,
        &target,
        42,
        sources.clone(),
        &[("image:qemux86", "disk.wic", 3)],
    )
    .await;
    adopt_attempt(
        &api,
        &target,
        (42, 2, "succeeded"),
        sources,
        &[
            (FLAVOR, IMAGES[0].0, DISK.len() as i64),
            (FLAVOR, IMAGES[1].0, MACHINE.len() as i64),
            (FLAVOR, IMAGES[2].0, RECOVERY.len() as i64),
            (FLAVOR, "report.txt", REPORT.len() as i64),
            ("image", "base.wic", 3),
        ],
    )
    .await;
    published(FLAVOR, Some((42, 2)))
        .expect(27)
        .mount(&shard)
        .await;
    published("image", Some((42, 2)))
        .expect(1)
        .mount(&shard)
        .await;
    let images = IMAGES.map(|(path, name, bytes)| (path, name, bytes, sha256_hex(bytes)));
    let report_digest = sha256_hex(REPORT);
    for (path, digest) in images
        .iter()
        .map(|(path, _, _, digest)| (*path, digest))
        .chain([("report.txt", &report_digest)])
    {
        sqlx::query(
            "UPDATE yocto_import_artifacts SET sha256 = $1
             WHERE job_id = 42 AND attempt = 2 AND unit = 'image:qemux86' AND path = $2",
        )
        .bind(digest)
        .bind(path)
        .execute(api.db().pool())
        .await
        .expect("set verified artifact digest");
    }
    let request = |verb, name, digest: &str| {
        Mock::given(method(verb))
            .and(path(SHARD))
            .and(query_param("path", name))
            .and(query_param("sha256", digest))
            .and(has_header(
                "authorization",
                format!("Bearer {SERVICE_TOKEN}"),
            ))
    };
    for &(path, name, bytes, ref digest) in &images {
        let etag = format!("\"{digest}\"");
        request("HEAD", path, digest)
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", "5")
                    .insert_header("last-modified", LAST_MODIFIED)
                    .insert_header("etag", etag.as_str()),
            )
            .expect(2)
            .mount(&shard)
            .await;
        request("GET", path, digest)
            .and(has_header("range", "bytes=1-3"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("content-range", "bytes 1-3/5")
                    .insert_header("etag", etag.as_str())
                    .set_body_bytes(&bytes[1..4]),
            )
            .expect(2)
            .mount(&shard)
            .await;
        request("GET", path, digest)
            .and(|req: &wiremock::Request| !req.headers.contains_key("range"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("last-modified", LAST_MODIFIED)
                    .insert_header("etag", etag.as_str())
                    .set_body_bytes(bytes),
            )
            .expect(if name == RECOVERY_NAME { 3 } else { 4 })
            .mount(&shard)
            .await;
    }
    request("GET", "disk.wic", &images[0].3)
        .and(has_header("range", "bytes=5-"))
        .respond_with(ResponseTemplate::new(416).insert_header("content-range", "bytes */5"))
        .expect(1)
        .mount(&shard)
        .await;
    let report_etag = format!("\"{report_digest}\"");
    request("GET", "report.txt", &report_digest)
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", report_etag.as_str())
                .set_body_bytes(REPORT),
        )
        .expect(1)
        .mount(&shard)
        .await;

    let flavor = format!("{XML_TARGET}/image:qemux86");
    let cookie = api.session(BOB).await;
    let xml = binaries(&get(&api, &flavor).await);
    let mut names: Vec<_> = xml
        .binaries
        .iter()
        .map(|binary| binary.filename.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["disk.wic", "report.txt", MACHINE_NAME, RECOVERY_NAME]
    );
    let ui = api
        .send(
            Request::get(UI_FLAVOR)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("UI request"),
        )
        .await;
    assert_eq!(
        ui_binaries(&ui)
            .iter()
            .map(|entry| entry["filename"].as_str().expect("listed filename"))
            .collect::<Vec<_>>(),
        names
    );

    let build_request = |url: &str| {
        Request::builder()
            .uri(url)
            .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
    };
    for (prefix, ui) in [(flavor.as_str(), false), (UI_FLAVOR, true)] {
        let request = |path: &str| {
            if ui {
                Request::builder().uri(path).header(header::COOKIE, &cookie)
            } else {
                build_request(path)
            }
        };
        for (_, name, bytes, digest) in &images {
            let path = format!("{prefix}/{name}");
            let etag = format!("\"{digest}\"");
            let head = api
                .send(
                    request(&path)
                        .method(Method::HEAD)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            head.assert_status(StatusCode::OK);
            assert!(head.body.is_empty());
            assert_eq!(head.headers[header::CONTENT_LENGTH], "5");
            assert_eq!(head.headers[header::LAST_MODIFIED], LAST_MODIFIED);
            assert_eq!(head.headers[header::ETAG], etag.as_str());

            let full = api.send(request(&path).body(Body::empty()).unwrap()).await;
            full.assert_status(StatusCode::OK);
            assert_eq!(full.headers[header::CACHE_CONTROL], "no-store");
            assert_eq!(full.headers[header::ACCEPT_RANGES], "bytes");
            assert_eq!(full.headers[header::ETAG], etag.as_str());
            assert_eq!(&full.body[..], *bytes);
            let range = api
                .send(
                    request(&path)
                        .header(header::RANGE, "bytes=1-3")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            range.assert_status(StatusCode::PARTIAL_CONTENT);
            assert_eq!(range.headers[header::CONTENT_RANGE], "bytes 1-3/5");
            assert_eq!(range.headers[header::CONTENT_LENGTH], "3");
            assert_eq!(&range.body[..], &bytes[1..4]);
        }
        api.send(
            request(&format!("{prefix}/hidden.wic"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .assert_status(StatusCode::NOT_FOUND);
    }
    let unsatisfied = api
        .send(
            build_request(&format!("{flavor}/disk.wic"))
                .header(header::RANGE, "bytes=5-")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    unsatisfied.assert_status(StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(unsatisfied.headers[header::CONTENT_RANGE], "bytes */5");

    let versions = get(&api, &format!("{flavor}?view=binaryversions")).await;
    versions.assert_backend_wire_xml(StatusCode::OK);
    let doc = roxmltree::Document::parse(versions.text()).expect("binary versions XML");
    let root = doc.root_element();
    assert!(root.has_tag_name("binaryversionlist"));
    let mut versions: Vec<_> = root
        .children()
        .filter(roxmltree::Node::is_element)
        .map(|node| {
            assert!(node.has_tag_name("binary"));
            assert_eq!(node.attributes().len(), 2);
            (node.attribute("name"), node.attribute("sizek"))
        })
        .collect();
    versions.sort_unstable();
    assert_eq!(
        versions,
        [
            (Some("disk.wic"), Some("0")),
            (Some("report.txt"), Some("1")),
            (Some(MACHINE_NAME), Some("0")),
            (Some(RECOVERY_NAME), Some("0")),
        ]
    );

    let archive = get(&api, &format!("{flavor}?view=cpio")).await;
    archive.assert_status(StatusCode::OK);
    assert_eq!(archive.headers[header::CONTENT_TYPE], "application/x-cpio");
    let mut members = build_artifacts::newc_members(&archive.body);
    members.sort_unstable_by_key(|(name, _)| *name);
    assert_eq!(
        members,
        [
            ("disk.wic", DISK),
            ("report.txt", REPORT),
            (MACHINE_NAME, MACHINE),
            (RECOVERY_NAME, RECOVERY),
        ]
    );
    let selected = get(
        &api,
        &format!(
            "{flavor}?view=cpio&binary=disk.wic&binary=disk.wic&binary={MACHINE_NAME}&binary=hidden.wic&binary=base.wic"
        ),
    )
    .await;
    selected.assert_status(StatusCode::OK);
    let mut selected = build_artifacts::newc_members(&selected.body);
    selected.sort_unstable_by_key(|(name, _)| *name);
    assert_eq!(selected, [("disk.wic", DISK), (MACHINE_NAME, MACHINE)]);
    for absent in [
        format!("{flavor}/base.wic"),
        format!("{XML_TARGET}/image/disk.wic"),
    ] {
        get(&api, &absent)
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    assert_eq!(
        archive_requests(&shard).await,
        25,
        "no artifact may fall back to another unit, retry, or shard route"
    );
    api.close().await;
}
