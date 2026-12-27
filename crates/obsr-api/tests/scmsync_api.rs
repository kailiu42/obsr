#[path = "support/source.rs"]
pub mod support;

use std::{num::NonZeroU32, time::Duration};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header, request::Builder},
};
use obsr_backend::testing::{TestLayerCommit, TestLayerFile};
use obsr_db::source::{
    packages::{PackageRepository, PgPackages},
    projects::{PgProjects, ProjectRepository},
    scm::{
        self, ManagedSource,
        queue::{PgScmQueue, RetryPolicy, ScmClaim, ScmFailure},
    },
};
use obsr_model::{
    scm::ScmUrl,
    xml::{self, PackageMeta, ProjectMeta, package::PackageChild, project::ProjectChild},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use time::OffsetDateTime;

const PROJECT: &str = "/source/Layer";
const META: &str = "/source/Layer/_meta";
const PACKAGE: &str = "/source/Layer/example";
const SYNC_STATUS: &str = "/source/Layer/_yocto/sync";
const SYNC_REQUEST: &str = "/source/Layer/_yocto?cmd=sync";
const UI: &str = "/ui-api/v1/projects/Layer";
const URL: &str = "git@git.example.invalid:layers/meta.git?subdir=meta#main";
const RECIPE: &[u8] = b"SUMMARY = 'test recipe'\n";
const ORDINARY_URL: &str = concat!(
    "https://example.invalid/src.git?subdir=src&lfs=0&arch=x86_64&onlybuild=widget",
    "&trackingbranch=next&buildtype=spec&noobsinfo#main"
);

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(api: &SourceApi, bearer: &str) -> Self {
        let cookie = api.session(bearer).await;
        let session = send(
            api,
            Request::get("/ui-api/v1/session").header(header::COOKIE, &cookie),
            None,
        )
        .await;
        let csrf = document(&session, StatusCode::OK)["csrf_token"]
            .as_str()
            .expect("CSRF token")
            .to_owned();
        Self { cookie, csrf }
    }

    fn request(&self, method: Method, path: &str) -> Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
    }
}

async fn send(api: &SourceApi, req: Builder, body: Option<Value>) -> TestResponse {
    let (req, body) = match body {
        Some(body) => (
            req.header(header::CONTENT_TYPE, "application/json"),
            Body::from(body.to_string()),
        ),
        None => (req, Body::empty()),
    };
    api.send(req.body(body).expect("request")).await
}

fn document(response: &TestResponse, status: StatusCode) -> Value {
    response.assert_status(status);
    serde_json::from_str(response.text()).expect("JSON response")
}

async fn create_layer(api: &SourceApi) {
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    api.call(
        Method::PUT,
        META,
        Some(ADMIN),
        r#"<project><person userid="alice" role="maintainer"/></project>"#,
    )
    .await
    .assert_ok();
    let response = api
        .call(
            Method::POST,
            "/source/Layer/_yocto?cmd=setrole&role=layer",
            Some(ALICE),
            "",
        )
        .await;
    response.assert_status(StatusCode::OK);
}

async fn configure_layer(api: &SourceApi) {
    assert_scmsync(api, None).await;
    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        format!(
            r#"<project><person userid="alice" role="maintainer"/><repository name="layer"/><scmsync>{URL}</scmsync></project>"#
        ),
    )
    .await
    .assert_ok();
    assert_scmsync(api, Some(URL)).await;
}

async fn configured_source(api: &SourceApi) -> Option<ManagedSource> {
    let mut conn = api
        .db()
        .pool()
        .acquire()
        .await
        .expect("database connection");
    let project = PgProjects
        .get_by_name(&mut conn, &"Layer".parse().expect("project name"))
        .await
        .expect("project read")
        .expect("Layer project");
    scm::find_source(&mut conn, project.id, None)
        .await
        .expect("SCM registration read")
}

async fn assert_scmsync(api: &SourceApi, url: Option<&str>) -> TestResponse {
    let response = api.call(Method::GET, META, Some(ALICE), "").await;
    response.assert_status(StatusCode::OK);
    let meta: ProjectMeta = xml::from_str(response.text()).expect("project metadata");
    assert_eq!(
        meta.children.iter().find_map(|child| match child {
            ProjectChild::ScmSync(url) => Some(url.as_str()),
            _ => None,
        }),
        url
    );
    response
}

async fn publish_layer(api: &SourceApi) -> String {
    api.store()
        .publish_layer(
            &"Layer".parse().expect("project name"),
            &[
                TestLayerFile {
                    path: "meta/conf/layer.conf",
                    content: b"BBFILE_COLLECTIONS += 'example'\n",
                    executable: false,
                },
                TestLayerFile {
                    path: "meta/recipes-example/example/example_1.bb",
                    content: RECIPE,
                    executable: false,
                },
            ],
            TestLayerCommit {
                author: "Fixture <fixture@example.invalid>",
                authored_at: OffsetDateTime::UNIX_EPOCH,
                message: "Initial layer snapshot",
            },
        )
        .await
        .commit
        .to_string()
}

async fn get_sync_status(api: &SourceApi, path: &str, token: &str) -> TestResponse {
    let response = api.call(Method::GET, path, Some(token), "").await;
    assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
    response
}

async fn assert_sync_status(api: &SourceApi, path: &str, token: &str, expected: &str) {
    let response = get_sync_status(api, path, token).await;
    response.assert_api_wire_xml(StatusCode::OK);
    assert_eq!(response.text().trim_end(), expected);
}

async fn claim_project_sync(queue: &PgScmQueue, project_id: i64) -> ScmClaim {
    let claim = queue
        .claim(1, Duration::from_secs(60), "scmsync-api-status")
        .await
        .expect("claim project sync")
        .pop()
        .expect("project SCM source is ready");
    assert_eq!(claim.item.project_id, project_id);
    assert_eq!(claim.item.package_id, None);
    claim
}

#[tokio::test]
async fn project_sync_status_tracks_coalescing_retries_and_completion() {
    const PENDING: &str = r#"<sync state="pending"/>"#;
    const RUNNING: &str = r#"<sync state="running"/>"#;
    const IDLE: &str = r#"<sync state="idle"/>"#;

    let api = SourceApi::start().await;
    create_layer(&api).await;
    configure_layer(&api).await;
    assert_sync_status(&api, SYNC_STATUS, ALICE, PENDING).await;

    let commit = publish_layer(&api).await;
    assert_sync_status(&api, SYNC_STATUS, ALICE, IDLE).await;
    let initial = configured_source(&api).await.expect("configured source");

    for _ in 0..3 {
        api.call(Method::POST, SYNC_REQUEST, Some(ALICE), "")
            .await
            .assert_ok();
        assert_sync_status(&api, SYNC_STATUS, ALICE, PENDING).await;
    }
    let same_commit = publish_layer(&api).await;
    assert_sync_status(&api, SYNC_STATUS, ALICE, IDLE).await;
    assert_eq!(same_commit, commit);
    let repeated = configured_source(&api).await.expect("configured source");
    assert_eq!(repeated.synced_at, initial.synced_at);

    let queue = PgScmQueue::new(api.db());
    let terminal = RetryPolicy {
        max_attempts: NonZeroU32::MIN,
        delay: Duration::ZERO,
    };
    let retry_once = RetryPolicy {
        max_attempts: NonZeroU32::new(2).expect("two attempts"),
        delay: Duration::ZERO,
    };

    api.call(Method::POST, SYNC_REQUEST, Some(ALICE), "")
        .await
        .assert_ok();
    let claim = claim_project_sync(&queue, initial.project_id).await;
    assert_sync_status(&api, SYNC_STATUS, ALICE, RUNNING).await;
    api.call(Method::POST, SYNC_REQUEST, Some(ALICE), "")
        .await
        .assert_ok();
    assert_sync_status(&api, SYNC_STATUS, ALICE, RUNNING).await;
    let mut tx = api
        .db()
        .pool()
        .begin()
        .await
        .expect("begin sync completion");
    PgProjects
        .lock(&mut tx, initial.project_id)
        .await
        .expect("lock project before finishing claim");
    scm::queue::finish(
        &mut tx,
        &claim,
        initial.current_commit.as_ref().expect("published commit"),
    )
    .await
    .expect("finish check superseded by a follow-up");
    tx.commit().await.expect("commit sync completion");
    assert_sync_status(&api, SYNC_STATUS, ALICE, PENDING).await;

    let claim = claim_project_sync(&queue, initial.project_id).await;
    api.call(Method::POST, SYNC_REQUEST, Some(ALICE), "")
        .await
        .assert_ok();
    assert_sync_status(&api, SYNC_STATUS, ALICE, RUNNING).await;
    queue
        .fail(&claim, ScmFailure::AccessDenied, &terminal)
        .await
        .expect("settle failure superseded by a follow-up");
    assert_sync_status(&api, SYNC_STATUS, ALICE, PENDING).await;

    let claim = claim_project_sync(&queue, initial.project_id).await;
    assert_sync_status(&api, SYNC_STATUS, ALICE, RUNNING).await;
    queue
        .fail(&claim, ScmFailure::FetchFailed, &retry_once)
        .await
        .expect("schedule retry after transient failure");
    assert_sync_status(&api, SYNC_STATUS, ALICE, PENDING).await;

    let claim = claim_project_sync(&queue, initial.project_id).await;
    assert_sync_status(&api, SYNC_STATUS, ALICE, RUNNING).await;
    queue
        .fail(&claim, ScmFailure::FetchFailed, &retry_once)
        .await
        .expect("exhaust retries");
    assert_sync_status(
        &api,
        SYNC_STATUS,
        ALICE,
        r#"<sync state="failed" code="sync_failed"/>"#,
    )
    .await;
    api.close().await;
}

#[tokio::test]
async fn project_sync_status_uses_source_access_not_trigger_permission() {
    const STATUS: &str = "/source/Protected/_yocto/sync";
    const TRIGGER: &str = "/source/Protected/_yocto?cmd=sync";
    const META: &str = "/source/Protected/_meta";
    const PENDING: &str = r#"<sync state="pending"/>"#;

    let api = SourceApi::start().await;
    let missing = get_sync_status(&api, STATUS, BOB).await;
    missing.assert_error(StatusCode::NOT_FOUND, "unknown_project");

    let restricted = format!("<sourceaccess><disable/></sourceaccess><scmsync>{URL}</scmsync>");
    api.call(
        Method::PUT,
        META,
        Some(ADMIN),
        format!("<project>{restricted}</project>"),
    )
    .await
    .assert_ok();
    get_sync_status(&api, STATUS, BOB)
        .await
        .assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");

    api.call(
        Method::PUT,
        META,
        Some(ADMIN),
        format!(r#"<project>{restricted}<person userid="bob" role="reader"/></project>"#),
    )
    .await
    .assert_ok();
    assert_sync_status(&api, STATUS, BOB, PENDING).await;
    api.call(Method::POST, TRIGGER, Some(BOB), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "permission_denied");

    api.call(
        Method::PUT,
        META,
        Some(ADMIN),
        format!("<project>{restricted}<access><disable/></access></project>"),
    )
    .await
    .assert_ok();
    assert_sync_status(&api, STATUS, ADMIN, PENDING).await;
    let hidden = get_sync_status(&api, STATUS, BOB).await;
    hidden.assert_error(StatusCode::NOT_FOUND, "unknown_project");
    assert_eq!(hidden.body, missing.body);
    api.close().await;
}

#[tokio::test]
async fn scmsync_meta_round_trips_and_ui_tracks_manual_sync() {
    let api = SourceApi::start().await;
    create_layer(&api).await;
    configure_layer(&api).await;
    let project_status = format!("{UI}/scmsync");
    let manual = format!("{project_status}/sync");
    let alice = Browser::login(&api, ALICE).await;
    let bob = Browser::login(&api, BOB).await;
    let commit = publish_layer(&api).await;
    let initial = configured_source(&api).await.expect("configured source");

    let anonymous = send(&api, Request::get(&project_status), None).await;
    let visible = document(&anonymous, StatusCode::OK);
    assert_eq!(visible["source"]["url"], URL);
    assert_eq!(visible["source"]["current_commit"], commit);
    assert_eq!(visible["source"]["state"], "idle");
    assert!(visible["source"]["checked_at"].is_string());
    assert!(visible["source"]["synced_at"].is_string());
    assert_eq!(visible["can_edit"], false);
    assert_eq!(visible["can_sync"], false);
    assert!(visible["source"].get("credential_name").is_none());
    for (method, url, body) in [
        (
            Method::PUT,
            project_status.as_str(),
            Some(json!({"url":null})),
        ),
        (Method::POST, manual.as_str(), None),
    ] {
        send(&api, bob.request(method, url), body)
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }

    let xml = assert_scmsync(&api, Some(URL)).await;
    api.call(Method::PUT, META, Some(ALICE), xml.body.clone())
        .await
        .assert_ok();
    assert_eq!(configured_source(&api).await.as_ref(), Some(&initial));
    let ui_meta = format!("{UI}/meta");
    for (section, body) in [
        (
            "repositories",
            json!({"repositories":[{"name":"layer","archs":[],"paths":[]}]}),
        ),
        (
            "roles",
            json!({"users":[{"login":"alice","role":"maintainer"},{"login":"bob","role":"bugowner"}],"groups":[]}),
        ),
        (
            "flags",
            json!({"flags":[{"kind":"publish","state":"disable"}]}),
        ),
    ] {
        let path = format!("{UI}/{section}");
        let etag_path = if section == "repositories" {
            &ui_meta
        } else {
            &path
        };
        let get = send(&api, alice.request(Method::GET, etag_path), None).await;
        get.assert_status(StatusCode::OK);
        send(
            &api,
            alice
                .request(Method::PUT, &path)
                .header(header::IF_MATCH, &get.headers[header::ETAG]),
            Some(body),
        )
        .await
        .assert_status(StatusCode::OK);
        assert_scmsync(&api, Some(URL)).await;
        assert_eq!(configured_source(&api).await.as_ref(), Some(&initial));
    }

    let before = send(&api, alice.request(Method::GET, &ui_meta), None).await;
    before.assert_status(StatusCode::OK);
    let xml = assert_scmsync(&api, Some(URL)).await;
    for repo in [
        "",
        r#"<repository name="wrong"/>"#,
        r#"<repository name="layer"><arch>x86_64</arch></repository>"#,
    ] {
        let invalid = xml.text().replace(r#"<repository name="layer"/>"#, repo);
        api.call(Method::PUT, META, Some(ALICE), invalid)
            .await
            .assert_error(StatusCode::BAD_REQUEST, "validation_failed");
    }

    for option in ["keepmeta=1", "unused=1", "lfs=0"] {
        let bad_url = format!("https://nonreflected.example.invalid/meta.git?{option}");
        let response = api
            .call(
                Method::PUT,
                META,
                Some(ALICE),
                xml.text().replace(URL, &bad_url),
            )
            .await;
        response.assert_error(StatusCode::BAD_REQUEST, "validation_failed");
        assert!(!response.text().contains("nonreflected.example.invalid"));
    }
    assert_eq!(configured_source(&api).await, Some(initial));

    let pinned = format!("https://new.example.invalid/layers/meta.git?subdir=meta#{commit}");
    let set = send(
        &api,
        alice.request(Method::PUT, &project_status),
        Some(json!({"url":pinned})),
    )
    .await;
    let set = document(&set, StatusCode::OK);
    assert_eq!(set["source"]["state"], "pending");
    assert_eq!(set["source"]["current_commit"], Value::Null);
    assert_eq!(set["source"]["url"], pinned);
    let after = send(&api, alice.request(Method::GET, &ui_meta), None).await;
    after.assert_status(StatusCode::OK);
    assert_ne!(before.headers[header::ETAG], after.headers[header::ETAG]);
    send(
        &api,
        alice
            .request(Method::PUT, &ui_meta)
            .header(header::IF_MATCH, &before.headers[header::ETAG]),
        Some(json!({"content":xml.text()})),
    )
    .await
    .assert_status(StatusCode::PRECONDITION_FAILED);
    assert_scmsync(&api, Some(&pinned)).await;

    let queue = PgScmQueue::new(api.db());
    let claim = queue
        .claim(1, Duration::from_secs(60), "scmsync-test")
        .await
        .expect("claim newly configured source")
        .pop()
        .expect("queued source");
    api.call(Method::POST, "/source/Layer?cmd=lock", Some(ALICE), "")
        .await
        .assert_ok();
    assert_sync_status(&api, SYNC_STATUS, ALICE, r#"<sync state="running"/>"#).await;
    api.call(Method::POST, SYNC_REQUEST, Some(ALICE), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "locked");
    queue
        .fail(
            &claim,
            ScmFailure::ProjectLocked,
            &RetryPolicy {
                max_attempts: NonZeroU32::MIN,
                delay: Duration::ZERO,
            },
        )
        .await
        .expect("settle locked project failure");
    assert_sync_status(
        &api,
        SYNC_STATUS,
        ALICE,
        r#"<sync state="failed" code="project_locked"/>"#,
    )
    .await;
    let failed = send(&api, alice.request(Method::GET, &project_status), None).await;
    let failed = document(&failed, StatusCode::OK);
    assert_eq!(failed["source"]["state"], "failed");
    assert_eq!(
        failed["source"]["last_error"],
        json!({"code":"project_locked","detail":"project is locked"})
    );
    assert_eq!(failed["source"]["sync_required_after_unlock"], true);
    assert_eq!(failed["can_sync"], false);
    send(&api, alice.request(Method::POST, &manual), None)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    api.call(
        Method::POST,
        "/source/Layer?cmd=unlock&comment=resume",
        Some(ALICE),
        "",
    )
    .await
    .assert_ok();
    send(&api, alice.request(Method::POST, &manual), None)
        .await
        .assert_status(StatusCode::ACCEPTED);
    let pending = send(&api, alice.request(Method::GET, &project_status), None).await;
    assert_eq!(
        document(&pending, StatusCode::OK)["source"]["state"],
        "pending"
    );
    api.call(
        Method::POST,
        "/source/Layer/_yocto?cmd=sync",
        Some(ALICE),
        "",
    )
    .await
    .assert_ok();
    let removed = send(
        &api,
        alice.request(Method::PUT, &project_status),
        Some(json!({"url":null})),
    )
    .await;
    assert!(document(&removed, StatusCode::OK)["source"].is_null());
    send(&api, alice.request(Method::POST, &manual), None)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    assert_scmsync(&api, None).await;
    let retained = api
        .call(
            Method::GET,
            "/source/Layer/example/example_1.bb",
            Some(ALICE),
            "",
        )
        .await;
    retained.assert_status(StatusCode::OK);
    assert_eq!(retained.body.as_ref(), RECIPE);
    api.call(Method::DELETE, PACKAGE, Some(ALICE), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");
    api.close().await;
}

#[tokio::test]
async fn ordinary_project_scmsync_registers_from_full_xml_and_is_editable_in_the_ui() {
    const META: &str = "/source/home:alice:sync/_meta";
    const STATUS: &str = "/ui-api/v1/projects/home:alice:sync/scmsync";
    const SYNC: &str = "/ui-api/v1/projects/home:alice:sync/scmsync/sync";
    let api = SourceApi::start().await;
    let alice = Browser::login(&api, ALICE).await;
    let url = ORDINARY_URL.replace('&', "&amp;");
    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        format!(
            r#"<project><title>Sources</title><description>Metadata</description><repository name="test"/><scmsync>{url}</scmsync><url>https://example.invalid</url></project>"#
        ),
    )
    .await
    .assert_ok();
    let xml = api.call(Method::GET, META, Some(ALICE), "").await;
    xml.assert_api_xml(StatusCode::OK, "project.rng");
    assert!(xml.text().contains(&format!("<scmsync>{url}</scmsync>")));
    let status = send(&api, alice.request(Method::GET, STATUS), None).await;
    let status = document(&status, StatusCode::OK);
    assert_eq!(status["source"]["url"], ORDINARY_URL);
    assert_eq!(status["source"]["state"], "pending");
    assert_eq!(status["can_edit"], true);
    assert_eq!(status["can_sync"], true);
    send(&api, alice.request(Method::POST, SYNC), None)
        .await
        .assert_status(StatusCode::ACCEPTED);

    for invalid in [
        format!("<scmsync>{url}</scmsync><scmsync>{url}</scmsync>"),
        "<scmsync>https://do-not-reflect.invalid/repo?keepmeta</scmsync>".to_owned(),
    ] {
        let rejected = api
            .call(
                Method::PUT,
                META,
                Some(ALICE),
                format!("<project><title>Rejected</title>{invalid}</project>"),
            )
            .await;
        rejected.assert_error(StatusCode::BAD_REQUEST, "validation_failed");
        assert!(!rejected.text().contains("do-not-reflect.invalid"));
        let after = api.call(Method::GET, META, Some(ALICE), "").await;
        assert_eq!(after.body, xml.body);
    }
    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        "<project><title>Unmanaged</title></project>",
    )
    .await
    .assert_ok();
    let removed = send(&api, alice.request(Method::GET, STATUS), None).await;
    assert_eq!(
        document(&removed, StatusCode::OK),
        json!({"source":null,"can_edit":true,"can_sync":false})
    );
    let restored = send(
        &api,
        alice.request(Method::PUT, STATUS),
        Some(json!({"url":ORDINARY_URL})),
    )
    .await;
    let restored = document(&restored, StatusCode::OK);
    assert_eq!(restored["source"]["url"], ORDINARY_URL);
    assert_eq!(restored["source"]["state"], "pending");
    assert_eq!(restored["can_edit"], true);
    api.close().await;
}

#[tokio::test]
async fn package_scmsync_is_direct_and_respects_project_ownership() {
    const PROJECT_META: &str = "/source/home:alice:scm/_meta";
    const PACKAGE: &str = "/source/home:alice:scm/widget";
    const META: &str = "/source/home:alice:scm/widget/_meta";
    const FILE: &str = "/source/home:alice:scm/widget/widget.spec";
    const STATUS: &str = "/ui-api/v1/projects/home:alice:scm/packages/widget/scmsync";
    const SIBLING: &str = "/ui-api/v1/projects/home:alice:scm/packages/sibling/scmsync";
    const SYNC: &str = "/ui-api/v1/projects/home:alice:scm/packages/widget/scmsync/sync";
    const FLAGS: &str = "/ui-api/v1/projects/home:alice:scm/packages/widget/flags";
    const PIN: &str = "0123456789abcdef0123456789abcdef01234567";
    let api = SourceApi::start().await;
    let alice = Browser::login(&api, ALICE).await;
    let bob = Browser::login(&api, BOB).await;
    for (path, xml) in [(PROJECT_META, "<project/>"), (META, "<package/>")] {
        api.call(Method::PUT, path, Some(ALICE), xml)
            .await
            .assert_ok();
    }
    api.call(
        Method::PUT,
        &format!("{FILE}?rev=upload"),
        Some(ALICE),
        "original source",
    )
    .await
    .assert_status(StatusCode::OK);
    api.call(
        Method::POST,
        &format!("{PACKAGE}?cmd=commit"),
        Some(ALICE),
        "",
    )
    .await
    .assert_backend_wire_xml(StatusCode::OK);
    let empty = send(&api, alice.request(Method::GET, STATUS), None).await;
    assert_eq!(
        document(&empty, StatusCode::OK),
        json!({"source":null,"can_edit":true,"can_sync":false})
    );
    send(
        &api,
        bob.request(Method::PUT, STATUS),
        Some(json!({"url":ORDINARY_URL})),
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);

    let pinned = ORDINARY_URL.replace("#main", &format!("#{PIN}"));
    let escaped = pinned.replace('&', "&amp;");
    let xml = format!(
        "<package><scmsync>{escaped}</scmsync><title>Recipe &amp; docs</title><description>Package notes</description></package>"
    );
    api.call(Method::PUT, META, Some(ALICE), xml)
        .await
        .assert_ok();
    let meta = api.call(Method::GET, META, Some(ALICE), "").await;
    meta.assert_api_xml(StatusCode::OK, "package.rng");
    assert!(
        meta.text()
            .contains(&format!("<scmsync>{escaped}</scmsync>"))
    );
    let parsed: PackageMeta = xml::from_str_strict(meta.text()).expect("canonical package XML");
    assert!(
        parsed
            .children
            .iter()
            .any(|child| matches!(child, PackageChild::ScmSync(url) if url == &pinned))
    );
    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        format!("<package><scmsync>{escaped}</scmsync><scmsync>{escaped}</scmsync></package>"),
    )
    .await
    .assert_error(StatusCode::BAD_REQUEST, "validation_failed");

    let queue = PgScmQueue::new(api.db());
    let claim = queue
        .claim(1, Duration::from_secs(60), "scmsync-package-test")
        .await
        .expect("claim package source")
        .pop()
        .expect("queued package source");
    api.call(
        Method::POST,
        &format!("{PACKAGE}?cmd=lock"),
        Some(ALICE),
        "",
    )
    .await
    .assert_ok();
    queue
        .fail(
            &claim,
            ScmFailure::PackageLocked,
            &RetryPolicy {
                max_attempts: NonZeroU32::MIN,
                delay: Duration::ZERO,
            },
        )
        .await
        .expect("settle locked package failure");
    let locked = send(&api, alice.request(Method::GET, STATUS), None).await;
    let locked = document(&locked, StatusCode::OK);
    assert_eq!(locked["can_edit"], false);
    assert_eq!(locked["can_sync"], false);
    assert_eq!(locked["source"]["sync_required_after_unlock"], true);
    assert_eq!(
        locked["source"]["last_error"],
        json!({"code":"package_locked","detail":"package is locked"})
    );
    assert!(locked["source"].get("credential_name").is_none());
    send(&api, alice.request(Method::POST, SYNC), None)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    send(
        &api,
        alice.request(Method::PUT, STATUS),
        Some(json!({"url":null})),
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);
    api.call(
        Method::POST,
        &format!("{PACKAGE}?cmd=unlock&comment=resume"),
        Some(ALICE),
        "",
    )
    .await
    .assert_ok();

    let alias = pinned.replace("https://example.invalid", "git+https://EXAMPLE.invalid:443");
    let unchanged = send(
        &api,
        alice.request(Method::PUT, STATUS),
        Some(json!({"url":alias})),
    )
    .await;
    let unchanged = document(&unchanged, StatusCode::OK);
    assert_eq!(unchanged["source"], locked["source"]);
    assert_eq!(unchanged["can_edit"], true);
    assert_eq!(unchanged["can_sync"], true);

    let flags = send(&api, alice.request(Method::GET, FLAGS), None).await;
    flags.assert_status(StatusCode::OK);
    send(
        &api,
        alice
            .request(Method::PUT, FLAGS)
            .header(header::IF_MATCH, &flags.headers[header::ETAG]),
        Some(json!({"flags":[{"kind":"publish","state":"disable"}]})),
    )
    .await
    .assert_status(StatusCode::OK);
    let visible = send(&api, Request::get(STATUS), None).await;
    let visible = document(&visible, StatusCode::OK);
    assert_eq!(visible["source"], unchanged["source"]);
    assert_eq!(visible["can_edit"], false);
    assert_eq!(visible["can_sync"], false);

    let invalid = send(
        &api,
        alice.request(Method::PUT, STATUS),
        Some(json!({"url":"https://do-not-reflect.invalid/?keepmeta"})),
    )
    .await;
    assert_eq!(
        document(&invalid, StatusCode::BAD_REQUEST)["code"],
        "validation_failed"
    );
    assert!(!invalid.text().contains("do-not-reflect.invalid"));
    let unchanged_after_invalid = send(&api, alice.request(Method::GET, STATUS), None).await;
    assert_eq!(
        document(&unchanged_after_invalid, StatusCode::OK),
        unchanged
    );
    send(&api, alice.request(Method::POST, SYNC), None)
        .await
        .assert_status(StatusCode::ACCEPTED);
    let pending = send(&api, alice.request(Method::GET, STATUS), None).await;
    assert_eq!(
        document(&pending, StatusCode::OK)["source"]["state"],
        "pending"
    );

    api.call(
        Method::PUT,
        PROJECT_META,
        Some(ALICE),
        format!("<project><scmsync>{URL}</scmsync></project>"),
    )
    .await
    .assert_ok();
    let blocked = send(&api, alice.request(Method::GET, STATUS), None).await;
    let blocked = document(&blocked, StatusCode::OK);
    assert_eq!(blocked["source"]["url"], pinned);
    assert_eq!(blocked["can_edit"], false);
    assert_eq!(blocked["can_sync"], false);
    send(
        &api,
        alice.request(Method::PUT, STATUS),
        Some(json!({"url":null})),
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);
    let inherited_sync = send(&api, alice.request(Method::POST, SYNC), None).await;
    assert_eq!(
        document(&inherited_sync, StatusCode::BAD_REQUEST)["code"],
        "no_scm_source"
    );
    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        format!("<package><scmsync>{URL}</scmsync></package>"),
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");
    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        "<package><title>Amended</title></package>",
    )
    .await
    .assert_ok();
    let inherited = api.call(Method::GET, META, Some(ALICE), "").await;
    assert!(
        inherited
            .text()
            .contains(&format!("<scmsync>{escaped}</scmsync>"))
    );
    assert!(inherited.text().contains("<title>Amended</title>"));

    api.call(Method::PUT, PROJECT_META, Some(ALICE), "<project/>")
        .await
        .assert_ok();
    let change = send(
        &api,
        alice.request(Method::PUT, STATUS),
        Some(json!({"url":ORDINARY_URL})),
    )
    .await;
    let changed = document(&change, StatusCode::OK);
    assert_eq!(changed["source"]["state"], "pending");
    assert_eq!(changed["source"]["last_error"], Value::Null);
    assert_eq!(changed["source"]["url"], ORDINARY_URL);
    api.call(Method::PUT, FILE, Some(ALICE), "blocked")
        .await
        .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");

    let cleared = send(
        &api,
        alice.request(Method::PUT, STATUS),
        Some(json!({"url":null})),
    )
    .await;
    assert_eq!(
        document(&cleared, StatusCode::OK),
        json!({"source":null,"can_edit":true,"can_sync":false})
    );
    let file = api.call(Method::GET, FILE, Some(ALICE), "").await;
    file.assert_status(StatusCode::OK);
    assert_eq!(file.text(), "original source");
    api.call(Method::PUT, FILE, Some(ALICE), "editable again")
        .await
        .assert_status(StatusCode::OK);

    send(
        &api,
        alice.request(Method::PUT, STATUS),
        Some(json!({"url":ORDINARY_URL})),
    )
    .await
    .assert_status(StatusCode::OK);
    api.call(Method::PUT, META, Some(ALICE), "<package/>")
        .await
        .assert_ok();
    let omitted = send(&api, alice.request(Method::GET, STATUS), None).await;
    assert_eq!(
        document(&omitted, StatusCode::OK),
        document(&empty, StatusCode::OK)
    );

    api.call(
        Method::PUT,
        "/source/home:alice:scm/sibling/_meta",
        Some(ALICE),
        "<package/>",
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        PROJECT_META,
        Some(ALICE),
        format!("<project><scmsync>{URL}</scmsync></project>"),
    )
    .await
    .assert_ok();
    let inherited = send(&api, alice.request(Method::GET, SIBLING), None).await;
    assert_eq!(
        document(&inherited, StatusCode::OK),
        json!({"source":null,"can_edit":false,"can_sync":false})
    );

    api.call(
        Method::PUT,
        PROJECT_META,
        Some(ADMIN),
        "<project><access><disable/></access></project>",
    )
    .await
    .assert_ok();
    for (method, path, body) in [
        (Method::GET, STATUS, None),
        (Method::PUT, STATUS, Some(json!({"url":ORDINARY_URL}))),
        (Method::POST, SYNC, None),
    ] {
        send(&api, bob.request(method, path), body)
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    api.call(
        Method::PUT,
        META,
        Some(BOB),
        format!("<package><scmsync>{URL}</scmsync></package>"),
    )
    .await
    .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    api.close().await;
}

#[tokio::test]
async fn package_maintainer_cannot_configure_or_trigger_scmsync_without_project_permission() {
    const PROJECT_META: &str = "/source/home:alice:managed/_meta";
    const META: &str = "/source/home:alice:managed/pkg/_meta";
    const STATUS: &str = "/ui-api/v1/projects/home:alice:managed/packages/pkg/scmsync";
    const SYNC: &str = "/ui-api/v1/projects/home:alice:managed/packages/pkg/scmsync/sync";
    const MAINTAINER: &str = r#"<person userid="bob" role="maintainer"/>"#;
    const OTHER_URL: &str = "https://example.invalid/other.git";

    let api = SourceApi::start().await;
    let bob = Browser::login(&api, BOB).await;
    let package_meta = |title: &str, scm: &str| {
        format!("<package><title>{title}</title>{MAINTAINER}{scm}</package>")
    };
    api.call(Method::PUT, PROJECT_META, Some(ALICE), "<project/>")
        .await
        .assert_ok();
    api.call(Method::PUT, META, Some(ALICE), package_meta("Original", ""))
        .await
        .assert_ok();
    api.call(Method::PUT, META, Some(BOB), package_meta("Edited", ""))
        .await
        .assert_ok();

    let scmsync = format!("<scmsync>{URL}</scmsync>");
    api.call(
        Method::PUT,
        META,
        Some(BOB),
        package_meta("Edited", &scmsync),
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "update_project_not_authorized");
    let empty = send(&api, bob.request(Method::GET, STATUS), None).await;
    assert_eq!(
        document(&empty, StatusCode::OK),
        json!({"source":null,"can_edit":false,"can_sync":false})
    );
    let queue = PgScmQueue::new(api.db());
    assert!(
        queue
            .claim(1, Duration::from_secs(60), "package-permission-test")
            .await
            .expect("check for queued sources after denied registration")
            .is_empty()
    );

    api.call(
        Method::PUT,
        META,
        Some(ALICE),
        package_meta("Edited", &scmsync),
    )
    .await
    .assert_ok();
    let claim = queue
        .claim(1, Duration::from_secs(60), "package-permission-test")
        .await
        .expect("claim package check")
        .pop()
        .expect("queued package check");
    let response = send(&api, bob.request(Method::GET, STATUS), None).await;
    let running = document(&response, StatusCode::OK);
    assert_eq!(running["source"]["url"], URL);
    assert_eq!(running["source"]["state"], "running");
    assert_eq!(running["can_edit"], false);
    assert_eq!(running["can_sync"], false);

    api.call(
        Method::PUT,
        META,
        Some(BOB),
        package_meta("Edited again", &scmsync),
    )
    .await
    .assert_ok();
    let swap = format!("<scmsync>{OTHER_URL}</scmsync>");
    for replacement in [swap.as_str(), ""] {
        api.call(
            Method::PUT,
            META,
            Some(BOB),
            package_meta("Rejected edit", replacement),
        )
        .await
        .assert_error(StatusCode::FORBIDDEN, "update_project_not_authorized");
    }
    let saved = api.call(Method::GET, META, Some(BOB), "").await;
    saved.assert_status(StatusCode::OK);
    assert!(saved.text().contains("<title>Edited again</title>"));
    assert!(saved.text().contains(&scmsync));

    send(
        &api,
        bob.request(Method::PUT, STATUS),
        Some(json!({"url":OTHER_URL})),
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);
    send(&api, bob.request(Method::POST, SYNC), None)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let after = send(&api, bob.request(Method::GET, STATUS), None).await;
    assert_eq!(document(&after, StatusCode::OK), running);
    let rerun: bool = sqlx::query_scalar("SELECT rerun FROM scm_sources WHERE id = $1")
        .bind(claim.id)
        .fetch_one(api.db().pool())
        .await
        .expect("read package follow-up state");
    assert!(!rerun, "the running package check must not be queued again");
    api.close().await;
}

async fn writes(api: &SourceApi) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM packages WHERE deleted_at IS NULL),
                (SELECT count(*) FROM source_revisions),
                (SELECT count(*) FROM events)",
    )
    .fetch_one(api.db().pool())
    .await
    .expect("observable write counts")
}

#[tokio::test]
async fn layer_source_mutations_are_blocked_without_changing_packages_revisions_or_outbox() {
    let api = SourceApi::start().await;
    create_layer(&api).await;
    configure_layer(&api).await;
    publish_layer(&api).await;
    for (path, body) in [
        ("/source/home:alice:origin/_meta", "<project/>"),
        ("/source/home:alice:origin/base/_meta", "<package/>"),
    ] {
        api.call(Method::PUT, path, Some(ALICE), body)
            .await
            .assert_ok();
    }
    api.call(
        Method::PUT,
        "/source/home:alice:origin/base/ordinary.txt",
        Some(ALICE),
        "source",
    )
    .await
    .assert_status(StatusCode::OK);
    let alice = Browser::login(&api, ALICE).await;
    let before = writes(&api).await;
    let package_scmsync = format!("{UI}/packages/example/scmsync");
    let status = send(&api, alice.request(Method::GET, &package_scmsync), None).await;
    assert_eq!(
        document(&status, StatusCode::OK),
        json!({"source":null,"can_edit":false,"can_sync":false})
    );
    let remove = send(
        &api,
        alice.request(Method::PUT, &package_scmsync),
        Some(json!({"url":null})),
    )
    .await;
    assert_eq!(
        document(&remove, StatusCode::FORBIDDEN)["code"],
        "scmsync_read_only"
    );
    assert_eq!(writes(&api).await, before);
    for (method, path, body) in [
        (
            Method::PUT,
            "/source/Layer/example/example_1.bb",
            "replacement",
        ),
        (Method::DELETE, "/source/Layer/example/example_1.bb", ""),
        (
            Method::PUT,
            "/source/Layer/_project/_service",
            "<services/>",
        ),
        (Method::DELETE, "/source/Layer/_project/_service", ""),
        (Method::POST, "/source/Layer/example?cmd=commit", ""),
        (
            Method::POST,
            "/source/Layer/example?cmd=commitfilelist",
            "<directory/>",
        ),
        (
            Method::POST,
            "/source/Layer/example?cmd=deleteuploadrev",
            "",
        ),
        (Method::POST, "/source/Layer/example?cmd=runservice", ""),
        (Method::POST, "/source/Layer/example?cmd=mergeservice", ""),
        (Method::PUT, "/source/Layer/new/_meta", "<package/>"),
        (Method::DELETE, PACKAGE, ""),
        (Method::POST, "/source/Layer/missing?cmd=undelete", ""),
        (
            Method::POST,
            "/source/Layer?cmd=deletepac&package=example",
            "",
        ),
        (Method::POST, "/source/Layer/example?cmd=deletepac", ""),
        (
            Method::POST,
            "/source/Layer/example?cmd=copy&oproject=home:alice:origin&opackage=base",
            "",
        ),
        (
            Method::POST,
            "/source/Layer/new?cmd=copy&oproject=home:alice:origin&opackage=base",
            "",
        ),
        (
            Method::POST,
            "/source/home:alice:origin/base?cmd=branch&target_project=Layer&target_package=branched",
            "",
        ),
    ] {
        api.call(method, path, Some(ALICE), body)
            .await
            .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");
        assert_eq!(writes(&api).await, before, "{path} wrote despite denial");
    }
    for path in [
        "/source/home:alice:origin/base?cmd=copy&oproject=Layer&opackage=example",
        "/source/Layer/example?cmd=branch",
    ] {
        api.call(Method::POST, path, Some(ALICE), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, "unsupported");
    }
    api.call(
        Method::POST,
        "/source/Layer/example?cmd=commit",
        Some(BOB),
        "",
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "update_package_not_authorized");

    for (method, route, body) in [
        (Method::PUT, "/packages/example/blobs/example_1.bb", None),
        (
            Method::POST,
            "/packages/example/commits",
            Some(json!({"base_rev":0,"upsert":[],"delete":[]})),
        ),
        (Method::POST, "/packages/example/services/runs", None),
        (
            Method::POST,
            "/packages/example/services/merge",
            Some(json!({
                "expectedRev":0,"expectedMark":"00000000000000000000000000000000"
            })),
        ),
        (
            Method::POST,
            "/packages",
            Some(json!({"name":"new","title":"","description":""})),
        ),
        (Method::DELETE, "/packages/example", None),
    ] {
        let response = send(&api, alice.request(method, &format!("{UI}{route}")), body).await;
        assert_eq!(
            document(&response, StatusCode::FORBIDDEN)["code"],
            "scmsync_read_only"
        );
        assert_eq!(writes(&api).await, before, "{route} wrote despite denial");
    }
    let response = send(&api, alice.request(Method::GET, UI), None).await;
    let project = document(&response, StatusCode::OK);
    assert_eq!(project["permissions"]["create_package"], false);
    assert_eq!(project["permissions"]["delete"], true);
    let response = send(
        &api,
        alice.request(Method::GET, &format!("{UI}/packages/example")),
        None,
    )
    .await;
    let package = document(&response, StatusCode::OK);
    assert_eq!(package["permissions"]["edit_meta"], true);
    assert_eq!(package["permissions"]["edit_sources"], false);
    assert_eq!(package["permissions"]["delete"], false);
    let service = send(
        &api,
        alice.request(Method::GET, &format!("{UI}/packages/example/services")),
        None,
    )
    .await;
    let service = document(&service, StatusCode::OK);
    assert_eq!(service["canRun"], false);
    assert_eq!(service["canMerge"], false);

    for protection in ["<access><disable/></access>", "<sourceaccess/>"] {
        api.call(
            Method::PUT,
            "/source/Layer/example/_meta",
            Some(ALICE),
            format!("<package>{protection}</package>"),
        )
        .await
        .assert_error(StatusCode::BAD_REQUEST, "validation_failed");
    }
    assert_eq!(writes(&api).await, before);
    api.call(
        Method::PUT,
        "/source/Layer/example/_meta",
        Some(ALICE),
        "<package><title>Layer recipe</title></package>",
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Layer/_config",
        Some(ALICE),
        "Macros:\n:Macros\n",
    )
    .await
    .assert_backend_ok();
    api.call(Method::DELETE, PROJECT, Some(ALICE), "")
        .await
        .assert_ok();
    api.close().await;
}

#[tokio::test]
async fn scm_registration_protects_only_its_scope_without_a_yocto_role() {
    const STATUS: &str = "/source/home:alice:managed/_yocto/sync";

    let api = SourceApi::start().await;
    api.call(
        Method::PUT,
        "/source/home:alice:managed/_meta",
        Some(ALICE),
        "<project/>",
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/home:alice:managed/pkg/_meta",
        Some(ALICE),
        "<package/>",
    )
    .await
    .assert_ok();
    get_sync_status(&api, STATUS, ALICE)
        .await
        .assert_error(StatusCode::BAD_REQUEST, "no_scm_source");
    let mut tx = api.db().pool().begin().await.expect("fixture transaction");
    let project = PgProjects
        .get_by_name(
            &mut tx,
            &"home:alice:managed".parse().expect("project name"),
        )
        .await
        .expect("project read")
        .expect("managed project");
    let url = ScmUrl::parse("https://git.example.invalid/main.git").expect("Git URL");
    scm::set_source(&mut tx, project.id, None, &url)
        .await
        .expect("register source on existing project");
    tx.commit().await.expect("commit fixture");
    assert_sync_status(&api, STATUS, ALICE, r#"<sync state="pending"/>"#).await;
    api.call(
        Method::POST,
        "/source/home:alice:managed/pkg?cmd=commit",
        Some(ALICE),
        "",
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");
    api.call(
        Method::PUT,
        "/source/home:alice:managed/new/_meta",
        Some(ALICE),
        "<package/>",
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");

    let mut tx = api.db().pool().begin().await.expect("fixture transaction");
    let package = PgPackages
        .get_by_name(&mut tx, project.id, &"pkg".parse().expect("package name"))
        .await
        .expect("package read")
        .expect("managed package");
    scm::remove_source(&mut tx, project.id, None)
        .await
        .expect("remove inherited registration");
    scm::set_source(&mut tx, project.id, Some(package.id), &url)
        .await
        .expect("register package-specific source");
    tx.commit().await.expect("commit fixture");
    get_sync_status(&api, STATUS, ALICE)
        .await
        .assert_error(StatusCode::BAD_REQUEST, "no_scm_source");
    api.call(
        Method::POST,
        "/source/home:alice:managed/pkg?cmd=commit",
        Some(ALICE),
        "",
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");
    api.call(
        Method::PUT,
        "/source/home:alice:managed/new/_meta",
        Some(ALICE),
        "<package/>",
    )
    .await
    .assert_ok();
    api.close().await;
}

#[tokio::test]
async fn bitbake_accepts_scmsync_and_composition_does_not() {
    let api = SourceApi::start().await;
    let alice = Browser::login(&api, ALICE).await;
    for (name, role) in [("engine", "bitbake"), ("image", "composition")] {
        let project = format!("/source/home:alice:{name}");
        let meta = format!("{project}/_meta");
        let sync_status = format!("{project}/_yocto/sync");
        let scmsync = || format!("<project><scmsync>{URL}</scmsync></project>");
        api.call(Method::PUT, &meta, Some(ALICE), "<project/>")
            .await
            .assert_ok();
        if role == "composition" {
            api.call(Method::PUT, &meta, Some(ALICE), scmsync())
                .await
                .assert_ok();
            assert_sync_status(&api, &sync_status, ALICE, r#"<sync state="pending"/>"#).await;
        }
        api.call(
            Method::POST,
            &format!("{project}/_yocto?cmd=setrole&role={role}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_ok();
        get_sync_status(&api, &sync_status, ALICE)
            .await
            .assert_error(StatusCode::BAD_REQUEST, "no_scm_source");
        let status = format!("/ui-api/v1/projects/home:alice:{name}/scmsync");
        let current = send(&api, alice.request(Method::GET, &status), None).await;
        assert_eq!(
            document(&current, StatusCode::OK)["can_edit"],
            role == "bitbake"
        );
        let set = api.call(Method::PUT, &meta, Some(ALICE), scmsync()).await;
        let sync = || async {
            api.call(
                Method::POST,
                &format!("{project}/_yocto?cmd=sync"),
                Some(ALICE),
                "",
            )
            .await
        };
        if role == "bitbake" {
            set.assert_ok();
            sync().await.assert_ok();
            assert_sync_status(&api, &sync_status, ALICE, r#"<sync state="pending"/>"#).await;
            api.call(Method::PUT, &meta, Some(ALICE), "<project/>")
                .await
                .assert_ok();
            get_sync_status(&api, &sync_status, ALICE)
                .await
                .assert_error(StatusCode::BAD_REQUEST, "no_scm_source");
            sync()
                .await
                .assert_error(StatusCode::BAD_REQUEST, "no_scm_source");
            api.call(
                Method::PUT,
                &format!("{project}/new/_meta"),
                Some(ALICE),
                "<package/>",
            )
            .await
            .assert_error(StatusCode::FORBIDDEN, "scmsync_read_only");
        } else {
            set.assert_error(StatusCode::BAD_REQUEST, "unsupported");
            let rejected = send(
                &api,
                alice.request(Method::PUT, &status),
                Some(json!({"url":URL})),
            )
            .await;
            assert_eq!(
                document(&rejected, StatusCode::BAD_REQUEST)["code"],
                "unsupported"
            );
            sync()
                .await
                .assert_error(StatusCode::BAD_REQUEST, "no_scm_source");
        }
    }
    api.close().await;
}
