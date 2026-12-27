#[path = "support/source.rs"]
pub mod support;
pub use support::ui_session;

use std::{num::NonZeroU16, time::Duration};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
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
use support::{ADMIN, BOB, SourceApi, TestResponse};
use time::OffsetDateTime;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const XML_TARGET: &str = "/build/Images/standard/x86_64";
const UI_FLAVOR: &str =
    "/ui-api/v1/projects/Images/packages/image:qemux86/repositories/standard/x86_64/binaries";
const REPOSITORY: &str = r#"<repository name="standard"><arch>x86_64</arch></repository>"#;

fn digest() -> Sha256 {
    "a".repeat(64).parse().expect("fixture SHA-256")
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

async fn plan(api: &SourceApi, tool: &Value, core: &Value) -> (Target, i64) {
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
        arch: epoch.arch.clone(),
    };
    let pinned = |source: &Value| {
        json!({
            "project": source["project"],
            "snapshot_id": source["snapshot_id"],
            "commit": source["commit"]
        })
    };
    let inputs = json!({
        "schema_version": 1, "domain_id": domain.id, "release": "kirkstone",
        "executor_image": format!("sha256:{}", digest()),
        "bitbake": pinned(tool), "core_project": "Core", "core_snapshot": pinned(core),
        "layers": [], "machine": "qemux86", "distro": "poky", "targets": ["image"],
        "config_rev": 1, "local_conf": "", "revisions": {}
    });
    let context = tasks::store_context(&mut tx, &target, &digest(), &inputs)
        .await
        .expect("store plan context");
    let generation = plans::request(&mut tx, &target)
        .await
        .expect("request plan");
    let task = plans::start_plan(
        &mut tx,
        &epoch,
        &target,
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
        &target,
        task,
        Some(PlanIndex {
            blob_sha256: &blob,
            units: &units,
        }),
    )
    .await
    .expect("install plan");
    tx.commit().await.expect("commit plan");
    (target, plan)
}

async fn adopt(
    api: &SourceApi,
    (target, plan): &(Target, i64),
    job: i64,
    sources: Value,
    artifacts: &[(&str, &str, i64)],
) {
    let mut tx = api.db().pool().begin().await.expect("adoption transaction");
    let adopted = OffsetDateTime::from_unix_timestamp(1_000 + job).expect("adoption time");
    sqlx::query(
        "INSERT INTO yocto_history_provenance
         (repository_id, arch, job_id, attempt, adopted_at, finished_at, plan_id, plan_digest, config_rev, sources)
         VALUES ($1, $2, $3, 1, $4, $5, $6, $7, 1, $8)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(job)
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
             VALUES ($1, $2, $3, 1, $4, $5, $6, 'succeeded', $7)
             ON CONFLICT (job_id, attempt, unit) DO NOTHING",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(job)
        .bind(unit)
        .bind(plan)
        .bind(digest().as_str())
        .bind(adopted)
        .execute(&mut *tx)
        .await
        .expect("record unit result");
        sqlx::query(
            "INSERT INTO yocto_import_artifacts (job_id, attempt, unit, path, sha256, size)
             VALUES ($1, 1, $2, $3, $4, $5)",
        )
        .bind(job)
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

#[tokio::test]
async fn adopted_metadata_is_exact_to_the_unit_and_denied_latest_never_falls_back() {
    let api = SourceApi::start().await;
    let tool = snapshot(&api, "Tool", "bitbake").await;
    let core = snapshot(&api, "Core", "layer").await;
    let historical = snapshot(&api, "Historical", "layer").await;
    let target = plan(&api, &tool, &core).await;
    let sources = json!({"bitbake":tool, "core":core, "layers":[]});
    adopt(
        &api,
        &target,
        100,
        sources.clone(),
        &[("image:qemux86", "old.img", 2)],
    )
    .await;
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
    let exact = binaries(&get(&api, &path).await);
    assert_eq!(exact.binaries.len(), 1);
    assert_eq!(exact.binaries[0].filename.as_str(), "disk.wic.zst");
    assert_eq!(exact.binaries[0].size, Some(WireValue::Value(5)));
    assert_eq!(exact.binaries[0].mtime, Some(WireValue::Value(200)));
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
    ui.assert_status(StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&ui.body).expect("browser binary list"),
        json!([{"filename":"disk.wic.zst", "size":5, "mtime":200}])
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
    api.close().await;
}
