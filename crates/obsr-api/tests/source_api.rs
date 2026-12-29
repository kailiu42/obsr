#[path = "support/source.rs"]
pub mod support;

use std::{pin::pin, time::Duration};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_db::source::{
    Visibility,
    packages::{PackageRepository, PgPackages},
    projects::{PgProjects, ProjectRepository},
};
use obsr_model::xml::{
    self, Directory, PackageMeta, ProjectMeta, RevisionList,
    directory::DirectoryItem,
    project::{ProjectChild, ReleaseTrigger, RepositoryChild},
};
use serde_json::Value;
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse, XML_BODY_LIMIT};
use tokio::time::timeout;

const PROJECT: &str = "/source/Core";
const PROJECT_META: &str = "/source/Core/_meta";
const PACKAGE: &str = "/source/Core/sources";
const PACKAGE_META: &str = "/source/Core/sources/_meta";
const CONFIG: &str = "/source/Core/_config";
const DELETE_IF_EMPTY: &str = "/source/Core?cmd=deleteifempty";
const FORCE_DELETE_IF_EMPTY: &str = "/source/Core?cmd=deleteifempty&force=1";
const EMPTY_PROJECT: &str = "<project><title/><description/></project>";
const EMPTY_PACKAGE: &str = "<package/>";

fn directory(response: &TestResponse) -> Directory {
    response.assert_api_xml(StatusCode::OK, "directory.xsd");
    xml::from_str(response.text()).expect("OBS directory")
}

fn names(directory: &Directory) -> Vec<&str> {
    directory
        .items
        .iter()
        .map(|item| match item {
            DirectoryItem::Entry(entry) => entry.name.as_deref().expect("entry name"),
            _ => panic!("expected a name-only list, got {item:?}"),
        })
        .collect()
}

async fn create_core(api: &SourceApi) {
    // Core is an ordinary project, not Alice's home project. Its local role,
    // not the special home rule, must authorize her writes.
    api.call(Method::GET, "/source", Some(ALICE), Body::empty())
        .await
        .assert_api_xml(StatusCode::OK, "directory.xsd");
    api.call(
        Method::PUT,
        PROJECT_META,
        Some(ADMIN),
        r#"<project><person userid="alice" role="maintainer"/></project>"#,
    )
    .await
    .assert_ok();
}

#[tokio::test]
async fn source_reads_and_writes_require_a_bearer() {
    let api = SourceApi::start().await;
    // None of these targets exist: authentication must precede resource lookup,
    // XML parsing, and source command dispatch.
    for (method, path) in [
        (Method::GET, "/source"),
        (Method::GET, PROJECT),
        (Method::DELETE, PROJECT),
        (Method::POST, DELETE_IF_EMPTY),
        (Method::POST, "/source/Core?cmd=undelete"),
        (Method::GET, PROJECT_META),
        (Method::PUT, PROJECT_META),
        (Method::GET, CONFIG),
        (Method::PUT, CONFIG),
        (Method::GET, "/source/Core/_project"),
        (Method::GET, "/source/Core/_project/_config"),
        (Method::GET, "/source/Core/_project/_history"),
        (Method::GET, PACKAGE),
        (Method::DELETE, PACKAGE),
        (Method::POST, "/source/Core/sources?cmd=getprojectservices"),
        (Method::GET, PACKAGE_META),
        (Method::PUT, PACKAGE_META),
        (Method::GET, "/source/Core/sources/_history"),
        (Method::GET, "/source/Core/sources/archive"),
        (Method::PUT, "/source/Core/sources/archive"),
        (Method::DELETE, "/source/Core/sources/archive"),
    ] {
        api.call(method, path, None, Body::empty())
            .await
            .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    }
    api.close().await;
}

#[tokio::test]
async fn source_errors_match_obs_status_receipts() {
    const PROJECT_META_PATH: &str = "/source/home:alice:compat-errors/_meta";
    const PACKAGE_META_PATH: &str = "/source/home:alice:compat-errors/demo/_meta";
    const PACKAGE_XML: &str = r#"<package name="demo" project="home:alice:compat-errors"><title>Source errors</title><description/></package>"#;

    let api = SourceApi::start().await;
    api.call(Method::PUT, PROJECT_META_PATH, Some(ALICE), EMPTY_PROJECT)
        .await
        .assert_ok();
    api.call(Method::PUT, PACKAGE_META_PATH, Some(ALICE), PACKAGE_XML)
        .await
        .assert_ok();

    // Expectations from crates/obsr-compat-qa/recordings/upstream/p1/errors/.
    for (path, token, status, code, summary) in [
        (
            "/source/home:alice:compat-errors",
            None,
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "Authentication Required",
        ),
        (
            "/source/home:alice:compat-errors:missing",
            Some(ALICE),
            StatusCode::NOT_FOUND,
            "unknown_project",
            "Project not found: home:alice:compat-errors:missing",
        ),
        (
            "/source/home:alice:compat-errors/missing",
            Some(ALICE),
            StatusCode::NOT_FOUND,
            "unknown_package",
            "Package not found: home:alice:compat-errors/missing",
        ),
    ] {
        api.call(Method::GET, path, token, "")
            .await
            .assert_error_summary(status, code, summary);
    }
    api.call(
        Method::GET,
        "/source/home:alice:compat-errors/demo/missing.txt",
        Some(ALICE),
        "",
    )
    .await
    .assert_backend_error(StatusCode::NOT_FOUND, "missing.txt: no such file");

    for (method, path, token, body, status, code, summary) in [
        (
            Method::PUT,
            PACKAGE_META_PATH,
            ALICE,
            "<not-a-package/>",
            StatusCode::BAD_REQUEST,
            "validation_failed",
            "package validation error: 1:0: ERROR: Expecting element package, got not-a-package",
        ),
        (
            Method::PUT,
            PROJECT_META_PATH,
            ALICE,
            r#"<project name="home:alice:compat-errors:other"><title/><description/></project>"#,
            StatusCode::BAD_REQUEST,
            "project_name_mismatch",
            "project name in xml data does not match resource path component",
        ),
        (
            Method::PUT,
            PACKAGE_META_PATH,
            ALICE,
            r#"<package name="other" project="home:alice:compat-errors"><title/><description/></package>"#,
            StatusCode::BAD_REQUEST,
            "package_name_mismatch",
            "package name in xml data does not match resource path component",
        ),
        (
            Method::GET,
            "/source/home:alice:compat-errors?view=not-a-view",
            ALICE,
            "",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
            "'not-a-view' is not a valid 'view' parameter value.",
        ),
        (
            Method::POST,
            "/source/home:alice:compat-errors?cmd=not-a-command",
            ALICE,
            "",
            StatusCode::NOT_FOUND,
            "illegal_request",
            "invalid_command",
        ),
        (
            Method::PUT,
            PACKAGE_META_PATH,
            BOB,
            PACKAGE_XML,
            StatusCode::FORBIDDEN,
            "update_project_not_authorized",
            "You are not authorized to update this project",
        ),
        (
            Method::PUT,
            "/source/home:alice:compat-errors/demo/forbidden.txt",
            BOB,
            "not allowed",
            StatusCode::FORBIDDEN,
            "put_file_no_permission",
            "Insufficient permissions to store file in package demo, project home:alice:compat-errors",
        ),
        (
            Method::DELETE,
            "/source/home:alice:compat-errors/demo",
            BOB,
            "",
            StatusCode::FORBIDDEN,
            "delete_package_no_permission",
            "no permission to delete package demo in project home:alice:compat-errors",
        ),
    ] {
        api.call(method, path, Some(token), body)
            .await
            .assert_error_summary(status, code, summary);
    }
    api.close().await;
}

#[tokio::test]
async fn listing_deletion_and_restoration_obey_scope_and_deleted_presence() {
    let api = SourceApi::start().await;
    create_core(&api).await;
    for (method, path, body, code) in [
        (
            Method::GET,
            "/source?deleted=0",
            "",
            "no_permission_for_deleted",
        ),
        (
            Method::PUT,
            "/source/New/_meta",
            EMPTY_PROJECT,
            "create_project_no_permission",
        ),
        (
            Method::PUT,
            PROJECT_META,
            EMPTY_PROJECT,
            "change_project_no_permission",
        ),
        (Method::DELETE, PROJECT, "", "delete_project_no_permission"),
        (
            Method::POST,
            DELETE_IF_EMPTY,
            "",
            "delete_project_no_permission",
        ),
        (
            Method::POST,
            "/source/Core?cmd=lock&comment=test",
            "",
            "cmd_execution_no_permission",
        ),
        (
            Method::POST,
            "/source/Core?cmd=undelete",
            "",
            "cmd_execution_no_permission",
        ),
        (
            Method::PUT,
            PACKAGE_META,
            EMPTY_PACKAGE,
            "update_project_not_authorized",
        ),
        (
            Method::POST,
            "/source/Core/sources?cmd=undelete",
            "",
            "create_package_not_authorized",
        ),
    ] {
        api.call(method, path, Some(BOB), body)
            .await
            .assert_error(StatusCode::FORBIDDEN, code);
    }
    let projects = directory(&api.call(Method::GET, "/source", Some(BOB), "").await);
    assert_eq!(projects.count, None);
    assert_eq!(names(&projects), ["Core"]);
    for (method, path, code) in [
        (Method::DELETE, "/source/Missing", "unknown_project"),
        (Method::POST, "/source/Missing?cmd=lock", "unknown_project"),
        (
            Method::POST,
            "/source/Missing?cmd=deleteifempty",
            "unknown_project",
        ),
        (
            Method::POST,
            "/source/Missing?cmd=undelete",
            "unknown_project",
        ),
        (Method::PUT, "/source/Missing/_config", "not_found"),
        (Method::DELETE, "/source/Core/missing", "unknown_package"),
        (
            Method::POST,
            "/source/Core/missing?cmd=lock",
            "unknown_package",
        ),
        (
            Method::POST,
            "/source/Core/missing?cmd=undelete",
            "unknown_package",
        ),
    ] {
        api.call(method, path, Some(ADMIN), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, code);
    }

    api.call(Method::PUT, PACKAGE_META, Some(ALICE), EMPTY_PACKAGE)
        .await
        .assert_ok();
    let packages = directory(&api.call(Method::GET, PROJECT, Some(BOB), "").await);
    assert_eq!(packages.count, Some(1));
    assert_eq!(names(&packages), ["sources"]);
    api.call(Method::DELETE, "/source/Core/_project", Some(BOB), "")
        .await
        .assert_error_summary(
            StatusCode::FORBIDDEN,
            "delete_package_no_permission",
            "_project package can not be deleted.",
        );
    for (method, path, body, code) in [
        (Method::DELETE, PACKAGE, "", "delete_package_no_permission"),
        (
            Method::PUT,
            PACKAGE_META,
            EMPTY_PACKAGE,
            "update_project_not_authorized",
        ),
        (
            Method::POST,
            "/source/Core/sources?cmd=lock&comment=test",
            "",
            "update_package_not_authorized",
        ),
    ] {
        api.call(method, path, Some(BOB), body)
            .await
            .assert_error(StatusCode::FORBIDDEN, code);
    }

    api.call(Method::DELETE, PACKAGE, Some(ALICE), "")
        .await
        .assert_ok();
    for path in [PACKAGE, PACKAGE_META] {
        api.call(Method::GET, path, Some(BOB), "")
            .await
            .assert_error(StatusCode::NOT_FOUND, "unknown_package");
    }
    let live = directory(
        &api.call(Method::GET, "/source/Core?deleted=0", Some(ALICE), "")
            .await,
    );
    assert_eq!(live.count, None);
    assert!(live.items.is_empty());
    let deleted = directory(
        &api.call(Method::GET, "/source/Core?deleted=1", Some(ALICE), "")
            .await,
    );
    assert_eq!(deleted.count, None);
    assert_eq!(names(&deleted), ["sources"]);
    let restore_package = "/source/Core/sources?cmd=undelete";
    api.call(Method::POST, restore_package, Some(ALICE), "")
        .await
        .assert_ok();
    api.call(Method::GET, PACKAGE_META, Some(BOB), "")
        .await
        .assert_api_xml(StatusCode::OK, "package.rng");

    // Restoring an archived incarnation over a replacement must not overwrite it.
    api.call(Method::DELETE, PACKAGE, Some(ALICE), "")
        .await
        .assert_ok();
    api.call(
        Method::PUT,
        PACKAGE_META,
        Some(ALICE),
        "<package><title>Replacement</title></package>",
    )
    .await
    .assert_ok();
    api.call(Method::POST, restore_package, Some(ALICE), "")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "package_exists");
    let replacement = api.call(Method::GET, PACKAGE_META, Some(BOB), "").await;
    replacement.assert_api_xml(StatusCode::OK, "package.rng");
    assert!(replacement.text().contains("<title>Replacement</title>"));

    let project = "/source/home:alice";
    let meta = "/source/home:alice/_meta";
    let restore_project = "/source/home:alice?cmd=undelete";
    api.call(Method::PUT, meta, Some(ALICE), EMPTY_PROJECT)
        .await
        .assert_ok();
    api.call(Method::DELETE, project, Some(ALICE), "")
        .await
        .assert_ok();
    api.call(Method::GET, project, Some(ALICE), "")
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    let all = directory(
        &api.call(Method::GET, "/source?deleted=1", Some(ADMIN), "")
            .await,
    );
    assert_eq!(all.count, None);
    assert!(names(&all).contains(&"home:alice"));
    let current = directory(
        &api.call(Method::GET, "/source?deleted=0", Some(ADMIN), "")
            .await,
    );
    assert_eq!(current.count, None);
    assert_eq!(names(&current), ["Core"]);
    api.call(Method::POST, restore_project, Some(ALICE), "")
        .await
        .assert_ok();
    let restored = api.call(Method::GET, meta, Some(ALICE), "").await;
    restored.assert_api_xml(StatusCode::OK, "project.rng");
    let restored: ProjectMeta = xml::from_str(restored.text()).expect("restored project metadata");
    assert!(restored.children.iter().any(|child| matches!(
        child,
        xml::project::ProjectChild::Person(person)
            if person.user_id.as_str() == "alice" && person.role == obsr_model::types::LocalRole::Maintainer
    )));

    api.call(Method::DELETE, project, Some(ALICE), "")
        .await
        .assert_ok();
    api.call(Method::PUT, meta, Some(ALICE), EMPTY_PROJECT)
        .await
        .assert_ok();
    api.call(Method::POST, restore_project, Some(ALICE), "")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "project_exists");
    api.close().await;
}

#[tokio::test]
async fn delete_if_empty_checks_current_packages_without_changing_recursive_delete() {
    let api = SourceApi::start().await;
    create_core(&api).await;
    api.call(
        Method::POST,
        "/source/Core?cmd=lock&comment=lock",
        Some(ALICE),
        "",
    )
    .await
    .assert_ok();
    for command in [DELETE_IF_EMPTY, FORCE_DELETE_IF_EMPTY] {
        api.call(Method::POST, command, Some(ALICE), "")
            .await
            .assert_error(StatusCode::FORBIDDEN, "delete_project_no_permission");
    }
    api.call(
        Method::POST,
        "/source/Core?cmd=unlock&comment=unlock",
        Some(ALICE),
        "",
    )
    .await
    .assert_ok();

    api.call(Method::POST, DELETE_IF_EMPTY, Some(ALICE), "")
        .await
        .assert_ok();
    api.call(Method::GET, PROJECT, Some(ALICE), "")
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_project");

    create_core(&api).await;
    let empty = directory(&api.call(Method::GET, PROJECT, Some(ALICE), "").await);
    assert!(empty.items.is_empty(), "the replacement must start empty");
    api.call(Method::PUT, PACKAGE_META, Some(ALICE), EMPTY_PACKAGE)
        .await
        .assert_ok();

    for command in [DELETE_IF_EMPTY, FORCE_DELETE_IF_EMPTY] {
        api.call(Method::POST, command, Some(ALICE), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, "project_not_empty");
        let packages = directory(&api.call(Method::GET, PROJECT, Some(ALICE), "").await);
        assert_eq!(names(&packages), ["sources"], "{command}");
        api.call(Method::GET, PACKAGE_META, Some(ALICE), "")
            .await
            .assert_api_xml(StatusCode::OK, "package.rng");
    }

    let project = "Core".parse().expect("valid project name");
    let mut conn = api.db().pool().acquire().await.expect("acquire connection");
    let live = PgProjects
        .get_by_name(&mut conn, &project)
        .await
        .expect("look up replacement project")
        .expect("replacement project is live");
    api.call(Method::DELETE, PROJECT, Some(ALICE), "")
        .await
        .assert_ok();
    api.call(Method::GET, PROJECT, Some(ALICE), "")
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_project");
    // An inaccessible project alone would also hide an unarchived package.
    let packages = PgPackages
        .list(&mut conn, live.id, Visibility::IncludeDeleted)
        .await
        .expect("list packages of archived project");
    let [package] = packages.as_slice() else {
        panic!("expected the original package, got {packages:?}");
    };
    assert_eq!(package.name.as_str(), "sources");
    assert!(
        package.deleted_at.is_some(),
        "DELETE must archive the package"
    );
    drop(conn);
    api.close().await;
}

#[tokio::test]
async fn delete_if_empty_cannot_delete_a_replacement_after_authorizing_the_original() {
    let api = SourceApi::start().await;
    create_core(&api).await;
    let project = "Core".parse().expect("valid project name");
    let pool = api.db().pool();
    let mut replace = pool.begin().await.expect("begin project replacement");
    let original = PgProjects
        .get_by_name(&mut replace, &project)
        .await
        .expect("look up original project")
        .expect("original project is live");
    PgProjects
        .soft_delete(&mut replace, original.id)
        .await
        .expect("archive original project");
    let replacement = PgProjects
        .create(&mut replace, &project)
        .await
        .expect("stage same-name replacement");
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *replace)
        .await
        .expect("identify replacement transaction");

    // Authorization sees the still-committed original; deletion must wait for
    // its row lock. Publish the replacement only once that wait is observable.
    let response = timeout(Duration::from_secs(5), async {
        let mut request = pin!(api.call(Method::POST, DELETE_IF_EMPTY, Some(ALICE), ""));
        tokio::select! {
            response = &mut request => {
                panic!("conditional deletion did not wait for the original project: {}", response.text());
            }
            () = async {
                while !sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks
                     WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(blocker)
                .fetch_one(&mut *replace)
                .await
                .expect("observe deletion waiting for the replacement transaction")
                {
                    // Each round trip lets the request proceed toward the lock.
                }
            } => {}
        }
        replace.commit().await.expect("publish replacement project");
        request.await
    })
    .await
    .expect("complete conditional deletion after project replacement");
    response.assert_error(StatusCode::NOT_FOUND, "unknown_project");

    let mut conn = pool.acquire().await.expect("acquire connection");
    let live = PgProjects
        .get_by_name(&mut conn, &project)
        .await
        .expect("look up replacement after conditional deletion")
        .expect("replacement project remains live");
    assert_eq!(live.id, replacement.id);
    drop(conn);
    api.close().await;
}

#[tokio::test]
async fn hidden_project_responses_are_identical_to_missing_project_responses() {
    let api = SourceApi::start().await;
    let paths = [
        ("/source/Shadow", "unknown_project"),
        ("/source/Shadow?view=not-a-view", "unknown_project"),
        ("/source/Shadow/_meta", "unknown_project"),
        ("/source/Shadow/_config", "not_found"),
        ("/source/Shadow/_project", "unknown_project"),
        ("/source/Shadow/_project/_history", "unknown_project"),
        ("/source/Shadow/sources", "unknown_project"),
        ("/source/Shadow/sources?rev=999", "unknown_project"),
        ("/source/Shadow/sources/_meta", "unknown_project"),
        ("/source/Shadow/sources/_meta?rev=999", "unknown_project"),
        ("/source/Shadow/sources/_history", "unknown_project"),
        ("/source/Shadow/sources/archive", "unknown_project"),
    ];
    let mut missing = Vec::with_capacity(paths.len());
    for (path, code) in paths {
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        response.assert_error(StatusCode::NOT_FOUND, code);
        missing.push(response.body);
    }
    let delete_if_empty = "/source/Shadow?cmd=deleteifempty";
    let missing_delete = api.call(Method::POST, delete_if_empty, Some(BOB), "").await;
    missing_delete.assert_error(StatusCode::NOT_FOUND, "unknown_project");
    api.call(
        Method::PUT,
        "/source/Shadow/_meta",
        Some(ADMIN),
        "<project><access><disable/></access></project>",
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Shadow/sources/_meta",
        Some(ADMIN),
        EMPTY_PACKAGE,
    )
    .await
    .assert_ok();
    let admin = directory(&api.call(Method::GET, "/source", Some(ADMIN), "").await);
    assert!(names(&admin).contains(&"Shadow"));
    let bob = directory(&api.call(Method::GET, "/source", Some(BOB), "").await);
    assert!(!names(&bob).contains(&"Shadow"));

    for ((path, code), missing) in paths.into_iter().zip(missing) {
        let response = api.call(Method::GET, path, Some(BOB), "").await;
        response.assert_error(StatusCode::NOT_FOUND, code);
        assert_eq!(
            response.body, missing,
            "GET {path} discloses project existence"
        );
    }
    let hidden_delete = api.call(Method::POST, delete_if_empty, Some(BOB), "").await;
    hidden_delete.assert_error(StatusCode::NOT_FOUND, "unknown_project");
    assert_eq!(
        hidden_delete.body, missing_delete.body,
        "POST {delete_if_empty} discloses project existence"
    );
    api.call(
        Method::PUT,
        "/source/Shadow/_meta",
        Some(BOB),
        EMPTY_PROJECT,
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "create_project_no_permission");

    // A home owner can pass creation authorization but still cannot learn
    // about or replace a hidden project on which they do not have a role.
    let shadow_home = "/source/home:bob/_meta";
    api.call(
        Method::PUT,
        shadow_home,
        Some(ADMIN),
        "<project><access><disable/></access></project>",
    )
    .await
    .assert_ok();
    api.call(Method::PUT, shadow_home, Some(BOB), EMPTY_PROJECT)
        .await
        .assert_error(StatusCode::FORBIDDEN, "create_project_no_permission");
    api.close().await;
}

#[tokio::test]
async fn config_and_meta_revisions_preserve_the_original_values_and_actor() {
    let api = SourceApi::start().await;
    create_core(&api).await;
    let empty = api.call(Method::GET, CONFIG, Some(BOB), "").await;
    empty.assert_status(StatusCode::OK);
    assert!(
        empty.headers[header::CONTENT_TYPE]
            .to_str()
            .expect("text type")
            .starts_with("text/plain")
    );
    assert!(empty.body.is_empty());
    api.call(Method::PUT, CONFIG, Some(BOB), "Macros:\n")
        .await
        .assert_error(StatusCode::FORBIDDEN, "update_project_not_authorized");
    api.call(Method::GET, "/source/Missing/_config", Some(BOB), "")
        .await
        .assert_error(StatusCode::NOT_FOUND, "not_found");

    for text in [
        "Macros:\n%demo one\n:Macros\n",
        "Macros:\n%demo two\n:Macros\n",
    ] {
        api.call(
            Method::PUT,
            "/source/Core/_config?comment=prjconf&user=bob",
            Some(ALICE),
            text,
        )
        .await
        .assert_backend_ok();
    }
    let latest = api.call(Method::GET, CONFIG, Some(BOB), "").await;
    latest.assert_status(StatusCode::OK);
    assert_eq!(latest.text(), "Macros:\n%demo two\n:Macros\n");
    for path in [
        "/source/Core/_config?rev=1",
        "/source/Core/_project/_config?rev=1",
    ] {
        let old = api.call(Method::GET, path, Some(BOB), "").await;
        old.assert_status(StatusCode::OK);
        assert_eq!(old.text(), "Macros:\n%demo one\n:Macros\n");
    }
    let fake = api
        .call(Method::GET, "/source/Core/_project", Some(BOB), "")
        .await;
    fake.assert_backend_xml(StatusCode::OK, "directory.xsd");
    let directory: Directory = xml::from_str(fake.text()).expect("config directory");
    assert_eq!(names(&directory), ["_config"]);
    let history = api
        .call(
            Method::GET,
            "/source/Core/_project/_history?limit=1",
            Some(BOB),
            "",
        )
        .await;
    // OBS emits an empty vrev for prjconf, which the source-history RNG rejects.
    history.assert_backend_wire_xml(StatusCode::OK);
    assert!(history.text().contains(r#"vrev="""#), "{}", history.text());
    assert!(
        history.text().contains("<version></version>"),
        "{}",
        history.text()
    );
    assert!(!history.text().contains("<requestid"), "{}", history.text());
    let config = xml::from_str::<RevisionList>(history.text())
        .expect("config history")
        .revisions;
    let [head] = config.as_slice() else {
        panic!("unexpected config revisions: {config:?}")
    };
    assert_eq!(head.rev.get(), 2);
    assert_eq!(head.user.as_str(), "alice");
    assert_eq!(head.comment.as_deref(), Some("prjconf"));

    for (uri, title) in [
        (
            "/source/Core/sources/_meta?comment=initial&user=bob",
            "Original",
        ),
        (
            "/source/Core/sources/_meta?comment=changed&user=bob",
            "Updated",
        ),
    ] {
        api.call(
            Method::PUT,
            uri,
            Some(ALICE),
            format!("<package><title>{title}</title></package>"),
        )
        .await
        .assert_ok();
    }
    let current = api.call(Method::GET, PACKAGE_META, Some(BOB), "").await;
    current.assert_api_xml(StatusCode::OK, "package.rng");
    let saved = api
        .call(
            Method::GET,
            "/source/Core/sources/_meta?meta=1",
            Some(BOB),
            "",
        )
        .await;
    saved.assert_backend_xml(StatusCode::OK, "package.rng");
    assert_eq!(
        current.body, saved.body,
        "rendered XML must be stored, not raw request text"
    );
    let initial = api
        .call(
            Method::GET,
            "/source/Core/sources/_meta?rev=1",
            Some(BOB),
            "",
        )
        .await;
    initial.assert_backend_xml(StatusCode::OK, "package.rng");
    assert!(
        initial.text().contains("<title>Original</title>"),
        "{}",
        initial.text()
    );
    let history = api
        .call(
            Method::GET,
            "/source/Core/sources/_history?meta=1&limit=1",
            Some(BOB),
            "",
        )
        .await;
    history.assert_backend_wire_xml(StatusCode::OK);
    assert!(history.text().contains(r#"vrev="""#), "{}", history.text());
    assert!(
        history.text().contains("<version></version>"),
        "{}",
        history.text()
    );
    assert!(!history.text().contains("<requestid"), "{}", history.text());
    let meta = xml::from_str::<RevisionList>(history.text())
        .expect("meta history")
        .revisions;
    let [head] = meta.as_slice() else {
        panic!("unexpected meta revisions: {meta:?}")
    };
    assert_eq!(head.rev.get(), 2);
    assert_eq!(head.user.as_str(), "alice");
    assert_eq!(head.comment.as_deref(), Some("changed"));

    let fake = api
        .call(Method::GET, "/source/Core/_project?meta=1", Some(BOB), "")
        .await;
    fake.assert_backend_xml(StatusCode::OK, "directory.xsd");
    let directory: Directory = xml::from_str(fake.text()).expect("project metadata directory");
    assert_eq!(names(&directory), ["_meta"]);
    let direct = api.call(Method::GET, PROJECT_META, Some(BOB), "").await;
    direct.assert_api_xml(StatusCode::OK, "project.rng");
    let stored = api
        .call(
            Method::GET,
            "/source/Core/_project/_meta?meta=1",
            Some(BOB),
            "",
        )
        .await;
    stored.assert_backend_xml(StatusCode::OK, "project.rng");
    assert_eq!(direct.body, stored.body);

    let oversized = format!(
        "<package><title>{}</title></package>",
        "x".repeat(XML_BODY_LIMIT)
    );
    api.call(Method::PUT, PACKAGE_META, Some(ALICE), oversized)
        .await
        .assert_error(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large");
    api.close().await;
}

#[tokio::test]
async fn commands_distinguish_unsupported_unknown_and_conflicting_operations() {
    let api = SourceApi::start().await;
    create_core(&api).await;
    api.call(Method::PUT, PACKAGE_META, Some(ALICE), EMPTY_PACKAGE)
        .await
        .assert_ok();
    for (method, path, status, code) in [
        (
            Method::GET,
            "/source?deleted=yes",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            Method::GET,
            "/source/Core?expand=true",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            Method::GET,
            "/source/Core?view=bogus",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            Method::GET,
            "/source/Core/sources?deleted=0",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            Method::GET,
            "/source/Core/sources?emptylink=1",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            Method::GET,
            "/source/Core/sources?view=info",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            Method::GET,
            "/source/Core/sources/_history?deleted=1",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            Method::POST,
            PROJECT,
            StatusCode::BAD_REQUEST,
            "missing_parameter",
        ),
        (
            Method::POST,
            "/source/Core?cmd=bogus",
            StatusCode::NOT_FOUND,
            "illegal_request",
        ),
        (
            Method::POST,
            "/source/Core?cmd=showlinked",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            Method::POST,
            "/source/Core/sources?cmd=bogus",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            Method::POST,
            "/source/Core/sources?cmd=diff&filelimit=-1",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            Method::POST,
            "/source/Core/sources?cmd=branch&force=yes",
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
        ),
        (
            Method::POST,
            "/source/Core/sources?cmd=showlinked",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            Method::POST,
            "/source/Core/sources?cmd=runservice",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            Method::POST,
            "/source/Core?cmd=unlock&comment=unlock",
            StatusCode::BAD_REQUEST,
            "not_locked",
        ),
        (
            Method::POST,
            "/source/Core/sources?cmd=unlock&comment=unlock",
            StatusCode::BAD_REQUEST,
            "not_locked",
        ),
    ] {
        api.call(method, path, Some(ALICE), "")
            .await
            .assert_error(status, code);
    }
    let services = api
        .call(
            Method::POST,
            "/source/Core/sources?cmd=getprojectservices",
            Some(BOB),
            "",
        )
        .await;
    services.assert_backend_wire_xml(StatusCode::OK);
    assert_eq!(services.text().trim_end(), "<services/>");
    api.call(
        Method::POST,
        "/source/Core/missing?cmd=getprojectservices",
        Some(BOB),
        "",
    )
    .await
    .assert_error(StatusCode::NOT_FOUND, "unknown_package");

    for (lock, unlock, meta, body, denied) in [
        (
            "/source/Core/sources?cmd=lock&comment=lock",
            "/source/Core/sources?cmd=unlock",
            PACKAGE_META,
            EMPTY_PACKAGE,
            "update_project_not_authorized",
        ),
        (
            "/source/Core?cmd=lock&comment=lock",
            "/source/Core?cmd=unlock",
            PROJECT_META,
            EMPTY_PROJECT,
            "change_project_no_permission",
        ),
    ] {
        api.call(Method::POST, lock, Some(ALICE), "")
            .await
            .assert_ok();
        api.call(Method::PUT, meta, Some(ADMIN), body)
            .await
            .assert_error(StatusCode::FORBIDDEN, denied);
        api.call(Method::POST, unlock, Some(ALICE), "")
            .await
            .assert_error(StatusCode::BAD_REQUEST, "missing_parameter");
        api.call(
            Method::POST,
            &format!("{unlock}&comment=unlocked"),
            Some(ALICE),
            "",
        )
        .await
        .assert_ok();
    }
    api.call(Method::PUT, PACKAGE_META, Some(ALICE), EMPTY_PACKAGE)
        .await
        .assert_ok();
    api.close().await;
}

#[tokio::test]
async fn metadata_check_writes_follow_the_gate_and_xml_replacement_semantics() {
    let api = SourceApi::start().await;
    let enabled = api
        .replica(&api.trigger_config(None))
        .with_check_writes(true)
        .router();

    for (path, root) in [(PROJECT_META, "project"), (PACKAGE_META, "package")] {
        let check = r#"<check><disable/><enable arch="x86_64"/></check>"#;
        let input = format!("<{root}>{check}</{root}>");
        api.call(Method::PUT, path, Some(ADMIN), input.clone())
            .await
            .assert_error(StatusCode::CONFLICT, "check_writes_disabled");
        SourceApi::call_on(&enabled, Method::GET, path, Some(ADMIN), "")
            .await
            .assert_status(StatusCode::NOT_FOUND);
        SourceApi::call_on(&enabled, Method::PUT, path, Some(ADMIN), input)
            .await
            .assert_ok();

        let original = api.call(Method::GET, path, Some(ADMIN), "").await;
        original.assert_status(StatusCode::OK);
        let tag = &original.headers[header::ETAG];
        let tag_text = tag.to_str().expect("strong metadata ETag");
        assert!(tag_text.starts_with('"') && tag_text.ends_with('"'));
        assert_eq!(tag_text.len(), 45);

        let request = |tag: &axum::http::HeaderValue, body: String| {
            Request::builder()
                .method(Method::PUT)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
                .header(header::IF_MATCH, tag)
                .body(Body::from(body))
                .unwrap()
        };
        let updated = format!(
            "<{root}><title>Updated</title><binarydownload><enable/></binarydownload>\
             {check}<useforbuild><enable/></useforbuild></{root}>"
        );
        api.send(request(tag, updated)).await.assert_ok();
        let current = api.call(Method::GET, path, Some(ADMIN), "").await;
        let current_tag = &current.headers[header::ETAG];
        assert_ne!(tag, current_tag);
        let body = current.text();
        let check_xml = "  <check>\n    <disable/>\n    <enable arch=\"x86_64\"/>\n  </check>";
        let check_position = body.find(check_xml).expect("check rules in order");
        assert!(body.contains("<title>Updated</title>"));
        assert!(body.find("<useforbuild>").expect("useforbuild flag") < check_position);
        assert!(check_position < body.find("<binarydownload>").expect("binarydownload flag"));

        let omitted = format!("<{root}/>");
        let stale = api.send(request(tag, omitted.clone())).await;
        stale.assert_error(StatusCode::PRECONDITION_FAILED, "precondition_failed");
        assert_eq!(&stale.headers[header::ETAG], current_tag);
        for check in [
            "",
            "<check/>",
            r#"<check><enable arch="x86_64"/><disable/></check>"#,
            r#"<check><enable/><enable arch="x86_64"/></check>"#,
        ] {
            api.send(request(current_tag, format!("<{root}>{check}</{root}>")))
                .await
                .assert_error(StatusCode::CONFLICT, "check_writes_disabled");
        }
        let rejected = api.call(Method::GET, path, Some(ADMIN), "").await;
        assert_eq!(rejected.body, current.body);
        assert_eq!(&rejected.headers[header::ETAG], current_tag);

        let historical_path = if root == "project" {
            "/source/Core/_project/_meta?meta=1&rev=2"
        } else {
            "/source/Core/sources/_meta?meta=1&rev=2"
        };
        SourceApi::call_on(&enabled, Method::PUT, path, Some(ADMIN), omitted)
            .await
            .assert_ok();
        let cleared = api.call(Method::GET, path, Some(ADMIN), "").await;
        cleared.assert_status(StatusCode::OK);
        assert!(!cleared.text().contains("<check"));
        assert!(!cleared.text().contains("<title>Updated</title>"));
        assert_ne!(&cleared.headers[header::ETAG], current_tag);

        let historical = api
            .call(Method::GET, historical_path, Some(ADMIN), "")
            .await;
        historical.assert_backend_wire_xml(StatusCode::OK);
        assert_eq!(historical.body, current.body);
        assert_eq!(historical.headers[header::ETAG].as_bytes().len(), 34);
    }
    drop(enabled);
    api.close().await;
}

#[tokio::test]
async fn metadata_rejects_malformed_and_duplicate_check_rules() {
    let api = SourceApi::configured(None, |api, _| api.with_check_writes(true)).await;
    create_core(&api).await;
    api.call(Method::PUT, PACKAGE_META, Some(ADMIN), EMPTY_PACKAGE)
        .await
        .assert_ok();

    for (path, root) in [(PROJECT_META, "project"), (PACKAGE_META, "package")] {
        let original = api.call(Method::GET, path, Some(ADMIN), "").await;
        for check in [
            "<check/><check/>",
            r#"<check bogus="attribute"/>"#,
            "<check>text</check>",
            "<check><other/></check>",
            "<check><enable>text</enable></check>",
            "<check><enable><disable/></enable></check>",
            r#"<check><enable bogus="attribute"/></check>"#,
            r#"<check><disable arch=""/></check>"#,
            r#"<check><enable repository="bad/name"/></check>"#,
            "<check><enable/><disable/></check>",
            r#"<check><enable arch="x86_64" repository="standard"/><disable repository="standard" arch="x86_64"/></check>"#,
        ] {
            api.call(
                Method::PUT,
                path,
                Some(ADMIN),
                format!("<{root}>{check}</{root}>"),
            )
            .await
            .assert_error(StatusCode::BAD_REQUEST, "validation_failed");
        }
        let current = api.call(Method::GET, path, Some(ADMIN), "").await;
        assert_eq!(current.body, original.body);
        assert_eq!(
            current.headers[header::ETAG],
            original.headers[header::ETAG]
        );
        api.call(
            Method::PUT,
            path,
            Some(ADMIN),
            original
                .text()
                .replace(&format!("</{root}>"), &format!("<check/></{root}>")),
        )
        .await
        .assert_ok();
        let empty = api.call(Method::GET, path, Some(ADMIN), "").await;
        assert_eq!(empty.body, original.body);
        assert_eq!(empty.headers[header::ETAG], original.headers[header::ETAG]);
    }
    api.close().await;
}

#[tokio::test]
async fn metadata_is_validated_before_writes_and_rendered_in_obs_order() {
    let api = SourceApi::start().await;
    create_core(&api).await;
    let empty = api.call(Method::GET, PROJECT, Some(BOB), "").await;
    empty.assert_api_xml(StatusCode::OK, "directory.xsd");
    assert_eq!(empty.text().trim_end(), r#"<directory count="0"/>"#);
    api.call(
        Method::PUT,
        "/source/Base/_meta",
        Some(ADMIN),
        r#"<project>
  <repository name="standard"><arch>x86_64</arch></repository>
  <repository name="backup"><arch>x86_64</arch></repository>
</project>"#,
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Base/devel/_meta",
        Some(ADMIN),
        EMPTY_PACKAGE,
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Hidden/_meta",
        Some(ADMIN),
        r#"<project><access><disable/></access><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await
    .assert_ok();
    api.call(
        Method::PUT,
        "/source/Hidden/devel/_meta",
        Some(ADMIN),
        EMPTY_PACKAGE,
    )
    .await
    .assert_ok();

    let repo = |contents: &str| {
        format!(r#"<project><repository name="standard">{contents}</repository></project>"#)
    };
    for (target, body, status, code) in [
        (
            PROJECT_META,
            "<project>".to_owned(),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            PROJECT_META,
            r#"<project name="Other"/>"#.to_owned(),
            StatusCode::BAD_REQUEST,
            "project_name_mismatch",
        ),
        (
            PROJECT_META,
            "<project><unrecognized/></project>".to_owned(),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            PROJECT_META,
            r#"<project><link project="Hidden"/></project>"#.to_owned(),
            StatusCode::NOT_FOUND,
            "unknown_project",
        ),
        (
            PROJECT_META,
            r#"<project><devel project="Hidden"/></project>"#.to_owned(),
            StatusCode::NOT_FOUND,
            "unknown_project",
        ),
        (
            PROJECT_META,
            repo(r#"<path project="Hidden" repository="standard"/>"#),
            StatusCode::NOT_FOUND,
            "repository_access_failure",
        ),
        (
            PROJECT_META,
            repo(r#"<hostsystem project="Hidden" repository="standard"/>"#),
            StatusCode::NOT_FOUND,
            "repository_access_failure",
        ),
        (
            PROJECT_META,
            repo(r#"<path project="Base" repository="missing"/>"#),
            StatusCode::NOT_FOUND,
            "repository_access_failure",
        ),
        (
            PROJECT_META,
            repo("<arch>mystery</arch>"),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            PROJECT_META,
            r#"<project><person userid="ghost" role="maintainer"/></project>"#.to_owned(),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            PROJECT_META,
            r#"<project><group groupid="ghost" role="maintainer"/></project>"#.to_owned(),
            StatusCode::BAD_REQUEST,
            "relationship_save",
        ),
        (
            PROJECT_META,
            "<project><access><disable/></access></project>".to_owned(),
            StatusCode::FORBIDDEN,
            "change_project_protection_level",
        ),
        (
            PACKAGE_META,
            r#"<package name="Other"/>"#.to_owned(),
            StatusCode::BAD_REQUEST,
            "package_name_mismatch",
        ),
        (
            PACKAGE_META,
            r#"<package project="Other"/>"#.to_owned(),
            StatusCode::BAD_REQUEST,
            "project_name_mismatch",
        ),
        (
            PACKAGE_META,
            r#"<package><devel project="Hidden" package="devel"/></package>"#.to_owned(),
            StatusCode::NOT_FOUND,
            "unknown_package",
        ),
        (
            PACKAGE_META,
            r#"<package><devel project="Base" package="missing"/></package>"#.to_owned(),
            StatusCode::NOT_FOUND,
            "unknown_package",
        ),
    ] {
        api.call(Method::PUT, target, Some(ALICE), body)
            .await
            .assert_error(status, code);
    }
    for element in [
        "<mountproject>Base</mountproject>",
        "<remoteurl>https://example.test</remoteurl>",
        "<remoteproject>Base</remoteproject>",
        r#"<maintenance><maintains project="Base"/></maintenance>"#,
        "<config>Macros:</config>",
    ] {
        api.call(
            Method::PUT,
            PROJECT_META,
            Some(ALICE),
            format!("<project>{element}</project>"),
        )
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unsupported");
    }
    for element in [
        r#"<download arch="x86_64" url="https://example.test" repotype="rpmmd"/>"#,
        r#"<base project="Base" repository="standard"/>"#,
        "<crosshostarch>x86_64</crosshostarch>",
    ] {
        api.call(Method::PUT, PROJECT_META, Some(ALICE), repo(element))
            .await
            .assert_error(StatusCode::BAD_REQUEST, "unsupported");
    }
    for element in ["<enable/>", "<disable/>"] {
        api.call(
            Method::PUT,
            PACKAGE_META,
            Some(ALICE),
            format!("<package>{element}</package>"),
        )
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unsupported");
    }

    for (path, input) in [
        (PROJECT_META, include_str!("data/project-input.xml")),
        (PACKAGE_META, include_str!("data/package-input.xml")),
    ] {
        api.call(Method::PUT, path, Some(ALICE), input)
            .await
            .assert_ok();
    }
    let project = api.call(Method::GET, PROJECT_META, Some(BOB), "").await;
    project.assert_api_xml(StatusCode::OK, "project.rng");
    assert_eq!(
        xml::from_str_strict::<ProjectMeta>(project.text()).expect("rendered project meta"),
        xml::from_str_strict::<ProjectMeta>(include_str!("data/project-golden.xml"))
            .expect("golden project meta")
    );
    let package = api.call(Method::GET, PACKAGE_META, Some(BOB), "").await;
    package.assert_api_xml(StatusCode::OK, "package.rng");
    assert_eq!(
        xml::from_str_strict::<PackageMeta>(package.text()).expect("rendered package meta"),
        xml::from_str_strict::<PackageMeta>(include_str!("data/package-golden.xml"))
            .expect("golden package meta")
    );
    api.call(Method::GET, "/source/Core?expand=1", Some(BOB), "")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unsupported");
    api.close().await;
}

fn assert_release_targets(response: &TestResponse, expected: &[(&str, &str, &str)]) {
    response.assert_api_xml(StatusCode::OK, "project.rng");
    let meta: ProjectMeta = xml::from_str_strict(response.text()).expect("project meta");
    let mut actual = Vec::new();
    for child in &meta.children {
        if let ProjectChild::Repository(repo) = child {
            for child in &repo.children {
                if let RepositoryChild::ReleaseTarget(target) = child {
                    assert_eq!(target.trigger, Some(ReleaseTrigger::Manual));
                    actual.push((
                        repo.name.as_str(),
                        target.project.as_str(),
                        target.repository.as_str(),
                    ));
                }
            }
        }
    }
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn manual_release_targets_round_trip_and_follow_repository_replacements() {
    const BASE_META: &str = "/source/Base/_meta";
    const UI_META: &str = "/ui-api/v1/projects/Core/meta";
    const UI_REPOS: &str = "/ui-api/v1/projects/Core/repositories";
    const FOREIGN: &str =
        r#"<releasetarget project="Base" repository="standard" trigger="manual"/>"#;
    const LOCAL: &str = r#"<releasetarget project="Core" repository="local" trigger="manual"/>"#;

    let api = SourceApi::start().await;
    let cookie = api.session(ALICE).await;
    api.call(
        Method::PUT,
        BASE_META,
        Some(ADMIN),
        r#"<project><repository name="standard"/><repository name="retired"/></project>"#,
    )
    .await
    .assert_ok();
    let payload = |first, second| {
        format!(
            r#"<project><person userid="alice" role="maintainer"/>
              <person userid="admin" role="maintainer"/>
              <repository name="standard">{first}{second}<arch>x86_64</arch></repository>
              <repository name="local"/>
              <repository name="retired">
                <releasetarget project="Base" repository="retired" trigger="manual"/>
              </repository>
            </project>"#
        )
    };
    api.call(
        Method::PUT,
        PROJECT_META,
        Some(ADMIN),
        payload(FOREIGN, LOCAL),
    )
    .await
    .assert_ok();
    assert_release_targets(
        &api.call(Method::GET, PROJECT_META, Some(BOB), "").await,
        &[
            ("standard", "Base", "standard"),
            ("standard", "Core", "local"),
            ("retired", "Base", "retired"),
        ],
    );

    let browser_get = |path: &str| {
        Request::get(path)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("browser request")
    };
    let session = api.send(browser_get("/ui-api/v1/session")).await;
    session.assert_status(StatusCode::OK);
    let session: Value = serde_json::from_str(session.text()).expect("browser session");
    let csrf = session["csrf_token"].as_str().expect("CSRF token");
    let original = api.send(browser_get(UI_META)).await;
    original.assert_status(StatusCode::OK);
    let old_tag = &original.headers[header::ETAG];

    api.call(
        Method::PUT,
        PROJECT_META,
        Some(ALICE),
        payload(LOCAL, FOREIGN),
    )
    .await
    .assert_ok();
    let reordered = api.send(browser_get(UI_META)).await;
    reordered.assert_status(StatusCode::OK);
    let new_tag = &reordered.headers[header::ETAG];
    assert_ne!(new_tag, old_tag, "target order must affect the ETag");

    let replace = |tag: &axum::http::HeaderValue| {
        Request::put(UI_REPOS)
            .header(header::COOKIE, &cookie)
            .header(header::IF_MATCH, tag)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-csrf-token", csrf)
            .body(Body::from(
                r#"{"repositories":[
                    {"name":"standard","archs":["x86_64"],"paths":[]},
                    {"name":"local","archs":["x86_64"],"paths":[]}
                ]}"#,
            ))
            .expect("conditional repository replacement")
    };
    api.send(replace(old_tag))
        .await
        .assert_status(StatusCode::PRECONDITION_FAILED);
    api.send(replace(new_tag))
        .await
        .assert_status(StatusCode::OK);
    assert_release_targets(
        &api.call(Method::GET, PROJECT_META, Some(BOB), "").await,
        &[
            ("standard", "Core", "local"),
            ("standard", "Base", "standard"),
        ],
    );
    // The old destination can be dropped now that its source repository is gone.
    api.call(
        Method::PUT,
        BASE_META,
        Some(ADMIN),
        r#"<project><person userid="admin" role="maintainer"/><repository name="standard"/></project>"#,
    )
    .await
    .assert_ok();

    api.call(
        Method::PUT,
        PROJECT_META,
        Some(ALICE),
        r#"<project><person userid="alice" role="maintainer"/><repository name="standard"/><repository name="local"/></project>"#,
    )
    .await
    .assert_ok();
    assert_release_targets(
        &api.call(Method::GET, PROJECT_META, Some(BOB), "").await,
        &[],
    );
    api.call(Method::PUT, BASE_META, Some(ADMIN), EMPTY_PROJECT)
        .await
        .assert_ok();
    api.close().await;
}

#[tokio::test]
async fn project_metadata_rejects_invalid_manual_release_targets() {
    let api = SourceApi::start().await;
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    for (path, body) in [
        (
            PROJECT_META,
            r#"<project><person userid="alice" role="maintainer"/><repository name="local"/></project>"#,
        ),
        (
            "/source/Base/_meta",
            r#"<project><repository name="local"/></project>"#,
        ),
        (
            "/source/Hidden/_meta",
            r#"<project><access><disable/></access><repository name="local"/></project>"#,
        ),
        (
            "/source/Maintenance/_meta",
            r#"<project kind="maintenance_release"><repository name="local"/></project>"#,
        ),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), body)
            .await
            .assert_ok();
    }
    let original = api.call(Method::GET, PROJECT_META, Some(ALICE), "").await;
    original.assert_status(StatusCode::OK);
    let manual = |project, repository| {
        format!(
            r#"<releasetarget project="{project}" repository="{repository}" trigger="manual"/>"#
        )
    };
    let valid = manual("Base", "local");
    for (kind, targets, status, code) in [
        (
            "",
            r#"<releasetarget project="Base" repository="local"/>"#.to_owned(),
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "",
            r#"<releasetarget project="Base" repository="local" trigger="maintenance"/>"#
                .to_owned(),
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "",
            r#"<releasetarget project="Base" repository="local" trigger="obsgendiff"/>"#.to_owned(),
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "",
            r#"<releasetarget project="Base" repository="local" trigger="other"/>"#.to_owned(),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            r#" kind="maintenance_incident""#,
            valid.clone(),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            "",
            manual("Maintenance", "local"),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            "",
            manual("Core", "standard"),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            "",
            format!("{valid}{valid}"),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            "",
            manual("Core", "local"),
            StatusCode::NOT_FOUND,
            "repository_access_failure",
        ),
        (
            "",
            manual("Base", "missing"),
            StatusCode::NOT_FOUND,
            "repository_access_failure",
        ),
        (
            "",
            manual("Missing", "local"),
            StatusCode::NOT_FOUND,
            "repository_access_failure",
        ),
        (
            "",
            manual("Hidden", "local"),
            StatusCode::NOT_FOUND,
            "repository_access_failure",
        ),
    ] {
        api.call(
            Method::PUT,
            PROJECT_META,
            Some(ALICE),
            format!(
                r#"<project{kind}><repository name="standard">{targets}</repository></project>"#
            ),
        )
        .await
        .assert_error(status, code);
    }
    let current = api.call(Method::GET, PROJECT_META, Some(ALICE), "").await;
    current.assert_status(StatusCode::OK);
    assert_eq!(current.text(), original.text());
    api.close().await;
}
