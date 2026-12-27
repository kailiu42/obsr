#[path = "support/source.rs"]
pub mod support;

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
    yocto::{YoctoAppend, YoctoCause, YoctoDirectCause, YoctoPackageKind, YoctoPlanUnit},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const PLANS: &str = "/ui-api/v1/projects/Alpha/yocto/plans";
const PLAN: &str = "/ui-api/v1/projects/Alpha/yocto/plans/standard/x86_64";
const COMPOSITIONS: &str = "/ui-api/v1/projects/Recipes/packages/image/yocto/compositions";
const MAINTAINER: &str = r#"<person userid="alice" role="maintainer"/>"#;
const SOURCE_PROTECTED: &str = "<sourceaccess><disable/></sourceaccess>";
const HIDDEN: &str = "<access><disable/></access>";
const RECIPE: &str = "recipes/image.bb";
const OTHER_RECIPE: &str = r#"recipes/other&"build".bb"#;
const APPEND: &str = "recipes/image.bbappend";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

async fn meta(api: &SourceApi, name: &str, inner: &str) {
    api.call(
        Method::PUT,
        &format!("/source/{name}/_meta"),
        Some(ADMIN),
        format!("<project>{inner}</project>"),
    )
    .await
    .assert_ok();
}

async fn role(api: &SourceApi, name: &str, role: &str) {
    api.call(
        Method::POST,
        &format!("/source/{name}/_yocto?cmd=setrole&role={role}"),
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
}

async fn composition(api: &SourceApi, name: &str, flags: &str, path: &str) {
    meta(
        api,
        name,
        &format!(
            r#"{MAINTAINER}{flags}<repository name="standard">{path}<arch>x86_64</arch></repository>"#
        ),
    )
    .await;
    role(api, name, "composition").await;
}

async fn get(api: &SourceApi, path: &str, cookie: Option<&str>) -> TestResponse {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    api.send(request.body(Body::empty()).expect("GET request"))
        .await
}

fn body(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    serde_json::from_slice(&response.body).expect("JSON response")
}

#[tokio::test]
async fn browser_plan_request_requires_csrf_and_project_maintenance() {
    let api = SourceApi::start().await;
    let alice = api.session(ALICE).await;
    let bob = api.session(BOB).await;
    composition(&api, "Alpha", "", "").await;
    for (cookie, use_csrf, expected) in [
        (&alice, false, StatusCode::FORBIDDEN),
        (&bob, true, StatusCode::FORBIDDEN),
        (&alice, true, StatusCode::ACCEPTED),
    ] {
        let session = get(&api, "/ui-api/v1/session", Some(cookie)).await;
        let session = body(&session, StatusCode::OK);
        let mut request = Request::post(PLANS)
            .header(header::COOKIE, cookie.as_str())
            .header(header::CONTENT_TYPE, "application/json");
        if use_csrf {
            request = request.header(
                "x-csrf-token",
                session["csrf_token"].as_str().expect("CSRF token"),
            );
        }
        let response = api
            .send(request.body(Body::from("{}")).expect("plan POST"))
            .await;
        let reply = body(&response, expected);
        if expected == StatusCode::ACCEPTED {
            assert_eq!(
                reply,
                json!([{"repository": "standard", "arch": "x86_64", "generation": 1}])
            );
        } else if use_csrf {
            assert_ne!(reply["code"], "csrf_failed");
        } else {
            assert_eq!(reply["code"], "csrf_failed");
        }
    }
    let listed = get(&api, PLANS, None).await;
    assert_eq!(body(&listed, StatusCode::OK)[0]["requested_generation"], 1);
    api.close().await;
}

fn digest(digit: &str) -> Sha256 {
    digit.repeat(64).parse().expect("valid fixture digest")
}

async fn snapshot(
    api: &SourceApi,
    name: &str,
    role_name: &str,
    entries: &[layers::LayerEntry],
) -> i64 {
    meta(api, name, "").await;
    role(api, name, role_name).await;
    let pool = api.db().pool();
    let mut tx = pool.begin().await.expect("begin SCM setup");
    let project: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE name = $1")
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .expect("find snapshot owner");
    scm::set_source(
        &mut tx,
        project,
        None,
        &ScmUrl::parse("https://git.example.test/yocto.git#main").expect("fixture SCM URL"),
    )
    .await
    .expect("register fixture SCM source");
    tx.commit().await.expect("commit SCM setup");
    let claim = PgScmQueue::new(api.db())
        .claim(1, Duration::from_secs(60), "planning-fixture")
        .await
        .expect("claim fixture scan")
        .pop()
        .expect("one pending scan");
    assert_eq!(claim.item.project_id, project);
    let mut tx = pool.begin().await.expect("begin snapshot promotion");
    let result = layers::commit(
        &mut tx,
        &claim,
        layers::NewLayerSnapshot {
            commit_sha: &COMMIT.parse().expect("fixture commit"),
            manifest_sha256: &digest("a"),
            commit_time: None,
            commit_author: None,
            commit_subject: None,
            entries,
        },
    )
    .await
    .expect("promote layer snapshot");
    tx.commit().await.expect("commit layer snapshot");
    result.snapshot.id
}

fn unit(name: &str, path: &str) -> YoctoPlanUnit {
    YoctoPlanUnit {
        unit: name.parse().expect("fixture unit"),
        pn: name.into(),
        kind: YoctoPackageKind::Recipe,
        layer: "Recipes".parse().expect("fixture layer"),
        recipe_path: path.parse().expect("fixture recipe path"),
        appends: Vec::new(),
        signature: digest("e"),
        dependencies: Vec::new(),
        missing_sstate: Vec::new(),
        downloads: Vec::new(),
        skip_reason: None,
        reason: None,
    }
}

async fn install(
    api: &SourceApi,
    name: &str,
    inputs: &Value,
    epoch: &SchedulerEpoch,
    units: &[YoctoPlanUnit],
) -> i64 {
    let mut tx = api.db().pool().begin().await.expect("begin plan install");
    let (project, repository_id): (i64, i64) = sqlx::query_as(
        "SELECT p.id, r.id FROM projects p JOIN repositories r ON r.project_id = p.id
         WHERE p.name = $1 AND r.name = 'standard'",
    )
    .bind(name)
    .fetch_one(&mut *tx)
    .await
    .expect("find fixture target");
    projects::set_domain(&mut tx, project, inputs["domain_id"].as_i64())
        .await
        .expect("assign fixture domain");
    let target = Target {
        repository_id,
        arch: epoch.arch.clone(),
    };
    let ctx = tasks::store_context(&mut tx, &target, &digest("b"), inputs)
        .await
        .expect("store frozen inputs");
    let generation = plans::request(&mut tx, &target)
        .await
        .expect("request plan");
    let task = plans::start_plan(&mut tx, epoch, &target, generation, ctx, NonZeroU16::MIN)
        .await
        .expect("start plan task")
        .expect("new generation");
    let lease = tasks::claim(&mut tx, TaskKind::Plan, 1, Duration::from_secs(60))
        .await
        .expect("claim plan task")
        .pop()
        .expect("one pending plan task")
        .lease;
    assert_eq!(lease.task_id, task);
    let blob = digest("c");
    tasks::complete(
        &mut tx,
        lease,
        Completion::Planned {
            blob_sha256: &blob,
            stats: &json!({"attribution": {
                "diff_sha256": digest("d"),
                "sigdata_sha256": digest("f")
            }}),
        },
    )
    .await
    .expect("complete plan task");
    let plan = plans::ingest(
        &mut tx,
        epoch,
        &target,
        task,
        Some(PlanIndex {
            blob_sha256: &blob,
            units,
        }),
    )
    .await
    .expect("install completed plan");
    tx.commit().await.expect("commit installed plan");
    plan
}

#[tokio::test]
async fn published_plan_reads_and_layer_pages_filter_frozen_references_before_disclosure() {
    let api = SourceApi::start().await;
    let admin = api.session(ADMIN).await;
    let alice = api.session(ALICE).await;
    let bob = api.session(BOB).await;
    let tool = snapshot(&api, "Tool", "bitbake", &[]).await;
    let core = snapshot(&api, "Core", "layer", &[]).await;
    let recipes = snapshot(
        &api,
        "Recipes",
        "layer",
        &[
            (RECIPE, "image", YoctoPackageKind::Recipe),
            (OTHER_RECIPE, "other", YoctoPackageKind::Recipe),
            (APPEND, "image-append", YoctoPackageKind::Append),
        ]
        .map(|(path, name, kind)| layers::LayerEntry {
            path: path.parse().expect("fixture recipe or append path"),
            package_name: name.parse().expect("fixture layer package"),
            kind,
            version: None,
        }),
    )
    .await;
    let frozen = snapshot(&api, "Frozen", "layer", &[]).await;
    let epoch = SchedulerEpoch {
        arch: "x86_64".parse().expect("fixture architecture"),
        epoch: 1,
    };
    let pool = api.db().pool();
    sqlx::query("INSERT INTO leader_epochs (name, epoch, holder, acquired_at) VALUES ($1, 1, 'fixture', now())")
        .bind(SchedulerEpoch::election_name(&epoch.arch))
        .execute(pool)
        .await
        .expect("register scheduler epoch");
    let mut conn = pool.acquire().await.expect("domain connection");
    let domain = domains::create_domain(&mut conn, "fixture", None)
        .await
        .expect("create fixture domain");
    drop(conn);
    let inputs = json!({
        "schema_version": 1,
        "domain_id": domain.id,
        "release": "kirkstone",
        "executor_image": format!("sha256:{}", digest("a")),
        "bitbake": {"project": "Tool", "snapshot_id": tool, "commit": COMMIT},
        "core_project": "Core",
        "core_snapshot": {"project": "Core", "snapshot_id": core, "commit": COMMIT},
        "layers": [{"project": "Recipes", "snapshot_id": recipes, "commit": COMMIT, "mount": "recipes"}],
        "machine": "qemux86",
        "distro": "poky",
        "targets": ["image"],
        "config_rev": 1,
        "local_conf": "PRIVATE = \"not sent\"",
        "revisions": {"image": COMMIT}
    });
    let mut image = unit("image", RECIPE);
    image.appends.push(YoctoAppend {
        layer: "Recipes".parse().expect("fixture append layer"),
        path: APPEND.parse().expect("fixture append path"),
    });
    let other = unit("other", OTHER_RECIPE);
    image.dependencies.push(other.unit.clone());
    image.reason = Some(YoctoCause {
        direct: vec![
            YoctoDirectCause::Variable {
                name: "SRCREV".into(),
            },
            YoctoDirectCause::File {
                layer: other.layer.clone(),
                path: other.recipe_path.clone(),
            },
            YoctoDirectCause::Dependency {
                unit: other.unit.clone(),
            },
        ],
        root_unit: Some(image.unit.clone()),
        origin: None,
    });
    let units = [image, other];
    let recipes_path = r#"<path project="Recipes" repository="layer"/>"#;
    composition(&api, "Alpha", "", recipes_path).await;
    let installed = install(&api, "Alpha", &inputs, &epoch, &units).await;
    composition(&api, "Hidden", HIDDEN, recipes_path).await;
    install(&api, "Hidden", &inputs, &epoch, &units).await;
    composition(&api, "Tail", "", recipes_path).await;
    install(&api, "Tail", &inputs, &epoch, &units).await;
    composition(
        &api,
        "WithFrozen",
        "",
        &format!(r#"{recipes_path}<path project="Frozen" repository="layer"/>"#),
    )
    .await;
    let mut with_frozen = inputs.clone();
    with_frozen["layers"]
        .as_array_mut()
        .expect("fixture layers")
        .push(
            json!({"project":"Frozen", "snapshot_id": frozen, "commit": COMMIT, "mount": "frozen"}),
        );
    install(&api, "WithFrozen", &with_frozen, &epoch, &units).await;
    let frozen_plan = "/ui-api/v1/projects/WithFrozen/yocto/plans/standard/x86_64";
    get(&api, frozen_plan, None)
        .await
        .assert_status(StatusCode::OK);
    meta(
        &api,
        "WithFrozen",
        &format!(
            r#"{MAINTAINER}<repository name="standard">{recipes_path}<arch>x86_64</arch></repository>"#
        ),
    )
    .await;
    let current_meta = api
        .call(Method::GET, "/source/WithFrozen/_meta", Some(ADMIN), "")
        .await;
    current_meta.assert_status(StatusCode::OK);
    assert!(!current_meta.text().contains(r#"project="Frozen""#));
    meta(
        &api,
        "Frozen",
        &format!(r#"{SOURCE_PROTECTED}<repository name="layer"/>"#),
    )
    .await;

    let denied = get(&api, frozen_plan, Some(&bob)).await;
    assert_eq!(
        body(&denied, StatusCode::FORBIDDEN)["code"],
        "yocto_references_forbidden"
    );
    assert!(!denied.text().contains("Frozen"));
    get(&api, frozen_plan, Some(&admin))
        .await
        .assert_status(StatusCode::OK);
    let hidden_plan = "/ui-api/v1/projects/Hidden/yocto/plans/standard/x86_64";
    let missing_plan = "/ui-api/v1/projects/Missing/yocto/plans/standard/x86_64";
    let missing = get(&api, missing_plan, Some(&bob)).await;
    let hidden = get(&api, hidden_plan, Some(&bob)).await;
    assert_eq!(
        body(&missing, StatusCode::NOT_FOUND)["code"],
        "unknown_project"
    );
    hidden.assert_status(StatusCode::NOT_FOUND);
    assert_eq!(hidden.body, missing.body);
    get(&api, hidden_plan, Some(&admin))
        .await
        .assert_status(StatusCode::OK);
    let hidden = api
        .call(Method::GET, "/source/Hidden/_yocto/plan", Some(BOB), "")
        .await;
    let missing = api
        .call(Method::GET, "/source/Missing/_yocto/plan", Some(BOB), "")
        .await;
    hidden.assert_error(StatusCode::NOT_FOUND, "unknown_project");
    missing.assert_error(StatusCode::NOT_FOUND, "unknown_project");
    assert_eq!(hidden.body, missing.body);

    let first = format!("{COMPOSITIONS}?limit=1");
    let page = body(&get(&api, &first, Some(&bob)).await, StatusCode::OK);
    assert_eq!(page["total"], 2);
    assert_eq!(page["compositions"][0]["project"], "Alpha");
    assert_eq!(
        page["compositions"].as_array().expect("first page").len(),
        1
    );
    let mut next = url::form_urlencoded::Serializer::new(String::from("limit=1&"));
    next.append_pair(
        "cursor",
        page["next_cursor"].as_str().expect("second page cursor"),
    );
    let next = format!("{COMPOSITIONS}?{}", next.finish());
    let page = body(&get(&api, &next, Some(&bob)).await, StatusCode::OK);
    assert_eq!(page["total"], 2);
    assert_eq!(page["compositions"][0]["project"], "Tail");
    assert_eq!(
        page["compositions"].as_array().expect("second page").len(),
        1
    );
    assert!(page["next_cursor"].is_null());
    let all = body(&get(&api, COMPOSITIONS, Some(&admin)).await, StatusCode::OK);
    assert_eq!(all["total"], 4);

    let listed = body(&get(&api, PLANS, None).await, StatusCode::OK);
    assert_eq!(listed[0]["installed"]["id"], installed);
    let detail = get(&api, PLAN, None).await;
    assert_eq!(
        body(&detail, StatusCode::OK)["context"]["autorev"]["image"],
        COMMIT
    );
    assert!(!detail.text().contains("domain_id"));
    assert!(!detail.text().contains("local_conf"));
    assert!(!detail.text().contains("not sent"));
    for limit in [0, 501] {
        for path in [
            format!("{PLAN}/units?limit={limit}"),
            format!("{COMPOSITIONS}?limit={limit}"),
        ] {
            get(&api, &path, None)
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
    }
    let path = format!("{PLAN}/units?limit=1");
    let first = body(&get(&api, &path, None).await, StatusCode::OK);
    assert_eq!(first["units"][0]["unit"], "image");
    assert_eq!(first["units"].as_array().expect("first unit page").len(), 1);
    assert_eq!(first["next_cursor"], "image");
    let path = format!("{PLAN}/units?limit=500&cursor=image");
    let second = body(&get(&api, &path, None).await, StatusCode::OK);
    assert_eq!(second["units"][0]["unit"], "other");
    assert_eq!(
        second["units"].as_array().expect("second unit page").len(),
        1
    );
    assert!(second["next_cursor"].is_null());
    let path = format!("{PLAN}/units?cursor=other");
    let last = body(&get(&api, &path, None).await, StatusCode::OK);
    assert_eq!(last["units"], json!([]));
    let unit_path = format!("{PLAN}/units/image");
    let detail = body(&get(&api, &unit_path, None).await, StatusCode::OK);
    assert_eq!(
        detail["reason"]["direct"],
        json!([
            {"kind": "variable", "name": "SRCREV"},
            {"kind": "file", "layer": "Recipes", "path": OTHER_RECIPE},
            {"kind": "dependency", "unit": "other"},
        ])
    );
    assert_eq!(detail["reason"]["root_unit"], "image");
    assert_eq!(
        detail["appends"],
        json!([{"layer": "Recipes", "path": APPEND, "commit": COMMIT}])
    );
    for path in [
        format!("{unit_path}/graph"),
        format!("{unit_path}/sigdiff/do_compile"),
    ] {
        let response = get(&api, &path, None).await;
        assert_eq!(
            body(&response, StatusCode::SERVICE_UNAVAILABLE)["code"],
            "yocto_cache_unavailable"
        );
    }
    let why = api
        .call(
            Method::GET,
            "/source/Alpha/_yocto/why?repository=standard&arch=x86_64&package=image",
            Some(ALICE),
            "",
        )
        .await;
    why.assert_api_wire_xml(StatusCode::OK);
    let document = roxmltree::Document::parse(why.text()).expect("XML unit attribution");
    let attribution = document.root_element();
    assert_eq!(attribution.tag_name().name(), "why");
    let mut direct = attribution
        .children()
        .filter(|node| node.has_tag_name("direct"));
    let expected: [&[(&str, &str)]; 3] = [
        &[("kind", "variable"), ("name", "SRCREV")],
        &[
            ("kind", "file"),
            ("layer", "Recipes"),
            ("path", OTHER_RECIPE),
        ],
        &[("kind", "dependency"), ("unit", "other")],
    ];
    for attributes in expected {
        let node = direct.next().expect("direct cause element");
        assert_eq!(node.attributes().len(), attributes.len());
        for &(name, value) in attributes {
            assert_eq!(node.attribute(name), Some(value));
        }
        assert!(node.children().next().is_none());
    }
    assert!(direct.next().is_none());
    assert_eq!(
        attribution
            .children()
            .find(|node| node.has_tag_name("root"))
            .and_then(|node| node.text()),
        Some("image")
    );
    assert!(attribution.descendants().any(|node| {
        node.has_tag_name("append")
            && node.attribute("layer") == Some("Recipes")
            && node.attribute("path") == Some(APPEND)
            && node.attribute("commit") == Some(COMMIT)
    }));

    // Composition-wide source protection and Layer package source protection are separate gates.
    meta(
        &api,
        "Alpha",
        &format!(
            r#"{MAINTAINER}<person userid="bob" role="reader"/>{SOURCE_PROTECTED}<repository name="standard">{recipes_path}<arch>x86_64</arch></repository>"#
        ),
    )
    .await;
    let protected = get(&api, PLAN, None).await;
    assert_eq!(
        body(&protected, StatusCode::FORBIDDEN)["code"],
        "source_access_no_permission"
    );
    get(&api, PLAN, Some(&alice))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    get(&api, PLAN, Some(&bob))
        .await
        .assert_status(StatusCode::OK);
    meta(
        &api,
        "Recipes",
        &format!(r#"{SOURCE_PROTECTED}<repository name="layer"/>"#),
    )
    .await;
    let protected_package = get(&api, COMPOSITIONS, Some(&bob)).await;
    assert_eq!(
        body(&protected_package, StatusCode::FORBIDDEN)["code"],
        "source_access_no_permission"
    );
    get(&api, COMPOSITIONS, Some(&admin))
        .await
        .assert_status(StatusCode::OK);
    api.close().await;
}
