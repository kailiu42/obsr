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
        queue::{PgScmQueue, RetryPolicy, ScmFailure},
    },
};
use obsr_model::{
    scm::ScmUrl,
    xml::{self, ProjectMeta, project::ProjectChild},
};
use serde_json::{Value, json};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use time::OffsetDateTime;

const PROJECT: &str = "/source/Layer";
const META: &str = "/source/Layer/_meta";
const PACKAGE: &str = "/source/Layer/example";
const UI: &str = "/ui-api/v1/projects/Layer";
const URL: &str = "git@git.example.invalid:layers/meta.git?subdir=meta#main";
const RECIPE: &[u8] = b"SUMMARY = 'test recipe'\n";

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
    for (name, role) in [("engine", "bitbake"), ("image", "composition")] {
        let project = format!("/source/home:alice:{name}");
        let meta = format!("{project}/_meta");
        api.call(Method::PUT, &meta, Some(ALICE), "<project/>")
            .await
            .assert_ok();
        api.call(
            Method::POST,
            &format!("{project}/_yocto?cmd=setrole&role={role}"),
            Some(ALICE),
            "",
        )
        .await
        .assert_ok();
        let scmsync = format!("<project><scmsync>{URL}</scmsync></project>");
        let set = api.call(Method::PUT, &meta, Some(ALICE), scmsync).await;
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
            api.call(Method::PUT, &meta, Some(ALICE), "<project/>")
                .await
                .assert_ok();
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
            sync()
                .await
                .assert_error(StatusCode::BAD_REQUEST, "no_scm_source");
        }
    }
    api.close().await;
}
