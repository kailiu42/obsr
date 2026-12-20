use std::{fmt::Write as _, time::Duration};

use axum::{
    body::{Body, Bytes},
    http::{Method, StatusCode},
};
use md5::{Digest, Md5};
use obsr_db::{
    source::{
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectRepository},
        revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry},
        services::{self, Outcome, Receipt, RunSelector, RunState},
    },
    tasks::PgTaskQueue,
};
use obsr_model::xml::{self, Directory, RevisionList, directory::DirectoryItem};
use sha2::Sha256;

use super::support::{ADMIN, ALICE, SourceApi, TestResponse};

const PROJECT: &str = "/source/home:alice:special";
const PACKAGE: &str = "/source/home:alice:special/consumer";
const AGGREGATE: &str = "/source/home:alice:special/consumer/_aggregate";
const MULTIBUILD: &str = "/source/home:alice:special/consumer/_multibuild";
const HISTORY: &str = "/source/home:alice:special/consumer/_history";
const ORIGIN: &str = "/source/Origin/_meta";
const PRODUCER: &str = "/source/Origin/input/_meta";
const STANDARD: &str = r#"<repository name="standard"><arch>x86_64</arch></repository>"#;
const UPSTREAM: &str = r#"<repository name="upstream"><arch>x86_64</arch></repository>"#;
const SAME_NAME: &str = r#"<aggregatelist><aggregate project="Origin">
  <package>input:debug</package><nosources/>
</aggregate></aggregatelist>"#;
const MAPPED: &str = r#"<aggregatelist resign="true"><aggregate project="Origin">
  <package>input:debug</package><nosources/>
  <repository source="upstream" target="standard"/>
</aggregate></aggregatelist>"#;
const DUPLICATES_NO_BASE: &str = r#"<multibuild buildemptyflavor="false">
  <flavor>debug</flavor><flavor>minimal</flavor><flavor>debug</flavor>
</multibuild>"#;

async fn fixture() -> SourceApi {
    let api = SourceApi::start().await;
    put(
        &api,
        &format!("{PROJECT}/_meta"),
        format!("<project>{STANDARD}</project>"),
    )
    .await
    .assert_ok();
    put(&api, &format!("{PACKAGE}/_meta"), "<package/>")
        .await
        .assert_ok();
    api
}

async fn origin(api: &SourceApi, repositories: &str) {
    api.call(
        Method::PUT,
        ORIGIN,
        Some(ADMIN),
        format!("<project>{repositories}</project>"),
    )
    .await
    .assert_ok();
}

async fn put(api: &SourceApi, path: &str, body: impl Into<Body>) -> TestResponse {
    api.call(Method::PUT, path, Some(ALICE), body).await
}

async fn get(api: &SourceApi, path: &str) -> TestResponse {
    api.call(Method::GET, path, Some(ALICE), "").await
}

async fn post(api: &SourceApi, path: &str) -> TestResponse {
    api.call(Method::POST, path, Some(ALICE), "").await
}

async fn assert_file(api: &SourceApi, path: &str, body: &str) {
    let response = get(api, path).await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.text(), body, "{path}");
}

async fn revisions(api: &SourceApi) -> Vec<u64> {
    let response = get(api, HISTORY).await;
    response.assert_backend_xml(StatusCode::OK, "revisionlist.rng");
    let history: RevisionList = xml::from_str(response.text()).expect("revision history");
    history
        .revisions
        .iter()
        .map(|entry| entry.rev.get())
        .collect()
}

async fn assert_no_upload(api: &SourceApi, project: &str, package: &str) {
    let mut conn = api
        .db()
        .pool()
        .acquire()
        .await
        .expect("connect to source DB");
    let project_id = PgProjects
        .get_by_name(&mut conn, &project.parse().expect("project name"))
        .await
        .expect("read project")
        .expect("live project")
        .id;
    let package_id = PgPackages
        .get_by_name(
            &mut conn,
            project_id,
            &package.parse().expect("package name"),
        )
        .await
        .expect("read package")
        .expect("live package")
        .id;
    assert!(
        PgSources
            .get_upload(&mut conn, package_id)
            .await
            .expect("read staged upload")
            .is_none(),
        "{project}/{package} must not gain a staged upload after denial"
    );
}

fn md5(contents: &str) -> String {
    format!(
        "{:032x}",
        u128::from_be_bytes(Md5::digest(contents.as_bytes()).into())
    )
}

#[tokio::test]
async fn aggregate_resolves_same_name_and_explicit_repositories_for_physical_base() {
    let api = fixture().await;
    origin(&api, &format!("{STANDARD}{UPSTREAM}")).await;
    api.call(Method::PUT, PRODUCER, Some(ADMIN), "<package/>")
        .await
        .assert_ok();
    // An aggregate selects the base's binary producer. It does not need a
    // numbered source revision, build result, or metadata for `input:debug`.
    put(&api, AGGREGATE, SAME_NAME)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    assert_file(&api, AGGREGATE, SAME_NAME).await;

    origin(&api, UPSTREAM).await;
    put(&api, AGGREGATE, SAME_NAME)
        .await
        .assert_error(StatusCode::BAD_REQUEST, "validation_failed");
    for manifest in [
        MAPPED.replace(r#"source="upstream""#, r#"source="missing""#),
        MAPPED.replace(r#"target="standard""#, r#"target="missing""#),
    ] {
        put(&api, AGGREGATE, manifest)
            .await
            .assert_error(StatusCode::BAD_REQUEST, "validation_failed");
    }
    assert_file(&api, AGGREGATE, SAME_NAME).await;
    assert_eq!(revisions(&api).await, [1]);

    put(&api, AGGREGATE, MAPPED)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    assert_file(&api, AGGREGATE, MAPPED).await;
    assert_eq!(revisions(&api).await, [1, 2]);
    api.close().await;
}

#[tokio::test]
async fn aggregate_writes_recheck_binary_permission_before_publishing_any_tree() {
    let api = fixture().await;
    origin(&api, UPSTREAM).await;
    api.call(Method::PUT, PRODUCER, Some(ADMIN), "<package/>")
        .await
        .assert_ok();
    let note = format!("{PACKAGE}/keep.txt");
    put(&api, &note, "keep me")
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    put(&api, AGGREGATE, MAPPED)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    put(
        &api,
        &format!("{PACKAGE}/staged.txt?rev=upload"),
        "staged only",
    )
    .await
    .assert_backend_wire_xml(StatusCode::OK);

    api.call(
        Method::PUT,
        PRODUCER,
        Some(ADMIN),
        "<package><binarydownload><disable/></binarydownload></package>",
    )
    .await
    .assert_ok();
    get(&api, PRODUCER)
        .await
        .assert_api_xml(StatusCode::OK, "package.rng");

    let replacement = Bytes::from(format!("{MAPPED}\n"));
    for suffix in ["", "?rev=repository", "?rev=upload"] {
        put(&api, &format!("{AGGREGATE}{suffix}"), replacement.clone())
            .await
            .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    }
    api.call(
        Method::POST,
        &format!("{PACKAGE}?cmd=commit"),
        Some(ALICE),
        "",
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    let filelist = Bytes::from(format!(
        r#"<directory><entry name="_aggregate" md5="{}"/></directory>"#,
        md5(MAPPED)
    ));
    for options in ["", "&rev=upload", "&withvalidate=1"] {
        api.call(
            Method::POST,
            &format!("{PACKAGE}?cmd=commitfilelist{options}"),
            Some(ALICE),
            filelist.clone(),
        )
        .await
        .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    }
    api.call(Method::DELETE, &note, Some(ALICE), "")
        .await
        .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");

    assert_eq!(revisions(&api).await, [1, 2]);
    assert_file(&api, AGGREGATE, MAPPED).await;
    assert_file(&api, &note, "keep me").await;
    assert_file(
        &api,
        &format!("{PACKAGE}/staged.txt?rev=upload"),
        "staged only",
    )
    .await;
    // Removing the denied control is a repair; the resulting tree has no
    // aggregate dependency to authorize.
    api.call(Method::DELETE, AGGREGATE, Some(ALICE), "")
        .await
        .assert_ok();
    get(&api, AGGREGATE)
        .await
        .assert_backend_error(StatusCode::NOT_FOUND, "_aggregate: no such file");
    // Reusing the stored object is denied even when the current head no
    // longer has an aggregate to check.
    api.call(
        Method::POST,
        &format!("{PACKAGE}?cmd=commitfilelist"),
        Some(ALICE),
        filelist,
    )
    .await
    .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    assert_eq!(revisions(&api).await, [1, 2, 3]);
    api.close().await;
}

#[tokio::test]
async fn collaboration_rejects_aggregate_restore_and_transfer_after_binary_read_revocation() {
    const DEST: &str = "home:alice:aggregate-destination";
    const NEW: &str = "home:alice:aggregate-new";
    const COPY_ORIGIN: &str = "oproject=home:alice:special&opackage=consumer&orev=2";
    let api = fixture().await;
    // The extra repository makes a force branch plan a project metadata change.
    put(
        &api,
        &format!("{PROJECT}/_meta"),
        format!("<project>{STANDARD}{UPSTREAM}</project>"),
    )
    .await
    .assert_ok();
    origin(&api, UPSTREAM).await;
    api.call(Method::PUT, PRODUCER, Some(ADMIN), "<package/>")
        .await
        .assert_ok();
    put(&api, &format!("{PACKAGE}/note"), "clean source")
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    put(&api, AGGREGATE, MAPPED)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    api.call(Method::DELETE, AGGREGATE, Some(ALICE), "")
        .await
        .assert_ok();
    assert_eq!(revisions(&api).await, [1, 2, 3]);
    assert_file(&api, &format!("{AGGREGATE}?rev=2"), MAPPED).await;

    let destination = format!("/source/{DEST}/existing");
    let project_meta = format!("/source/{DEST}/_meta");
    let package_meta = format!("{destination}/_meta");
    let history = format!("{destination}/_history");
    put(
        &api,
        &project_meta,
        format!("<project>{STANDARD}</project>"),
    )
    .await
    .assert_ok();
    put(
        &api,
        &package_meta,
        "<package><title>Keep me</title></package>",
    )
    .await
    .assert_ok();
    put(&api, &format!("{destination}/note"), "keep destination")
        .await
        .assert_backend_wire_xml(StatusCode::OK);

    api.call(
        Method::PUT,
        PRODUCER,
        Some(ADMIN),
        "<package><binarydownload><disable/></binarydownload></package>",
    )
    .await
    .assert_ok();
    get(&api, PRODUCER)
        .await
        .assert_api_xml(StatusCode::OK, "package.rng");

    let unchanged = [HISTORY, history.as_str(), &project_meta, &package_meta];
    let mut before = Vec::with_capacity(unchanged.len());
    for path in unchanged {
        let response = get(&api, path).await;
        response.assert_status(StatusCode::OK);
        before.push(response.body);
    }
    let branch = format!("{PACKAGE}?cmd=branch&rev=2&add_repositories=1");
    for command in [
        format!("{PACKAGE}?cmd=copy&orev=2"),
        format!("{destination}?cmd=copy&{COPY_ORIGIN}"),
        format!("/source/{DEST}/new-copy?cmd=copy&{COPY_ORIGIN}"),
        format!("{branch}&target_project={DEST}&target_package=existing&force=1"),
        format!("{branch}&target_project={DEST}&target_package=new-branch"),
        format!("{branch}&target_project={NEW}&target_package=new-branch"),
    ] {
        post(&api, &command).await.assert_error_summary(
            StatusCode::FORBIDDEN,
            "download_binary_no_permission",
            "No permission to download aggregate inputs",
        );
    }
    for (path, expected) in unchanged.into_iter().zip(before) {
        let after = get(&api, path).await;
        after.assert_status(StatusCode::OK);
        assert_eq!(after.body, expected, "{path} changed after denial");
    }
    assert_file(&api, &format!("{destination}/note"), "keep destination").await;
    assert_no_upload(&api, "home:alice:special", "consumer").await;
    assert_no_upload(&api, DEST, "existing").await;
    for path in [
        format!("/source/{DEST}/new-copy/_meta"),
        format!("/source/{DEST}/new-branch/_meta"),
        format!("/source/{NEW}/_meta"),
    ] {
        api.call(Method::GET, &path, Some(ADMIN), "")
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    api.close().await;
}

#[tokio::test]
async fn collaboration_allows_mapped_aggregate_with_inherited_branch_repositories() {
    const DEST: &str = "home:alice:aggregate-allowed";
    let api = fixture().await;
    origin(&api, UPSTREAM).await;
    api.call(Method::PUT, PRODUCER, Some(ADMIN), "<package/>")
        .await
        .assert_ok();
    put(&api, AGGREGATE, MAPPED)
        .await
        .assert_backend_wire_xml(StatusCode::OK);

    let project_meta = format!("/source/{DEST}/_meta");
    // The explicit mapping to standard is legal only after inheritance.
    put(
        &api,
        &project_meta,
        format!("<project>{UPSTREAM}</project>"),
    )
    .await
    .assert_ok();
    post(
        &api,
        &format!(
            "{PACKAGE}?cmd=branch&target_project={DEST}&target_package=branch&add_repositories=1"
        ),
    )
    .await
    .assert_api_wire_xml(StatusCode::OK);
    let meta = get(&api, &project_meta).await;
    meta.assert_api_xml(StatusCode::OK, "project.rng");
    assert!(
        meta.text()
            .contains(r#"<path project="home:alice:special" repository="standard""#),
        "branch did not inherit the mapped repository: {}",
        meta.text()
    );
    assert_file(
        &api,
        &format!("/source/{DEST}/branch/_aggregate?expand=1"),
        MAPPED,
    )
    .await;

    post(
        &api,
        &format!("/source/{DEST}/copy?cmd=copy&oproject=home:alice:special&opackage=consumer"),
    )
    .await
    .assert_backend_wire_xml(StatusCode::OK);
    assert_file(&api, &format!("/source/{DEST}/copy/_aggregate"), MAPPED).await;

    let local = "<aggregatelist><aggregate><package>input</package></aggregate></aggregatelist>";
    put(&api, &format!("{PROJECT}/input/_meta"), "<package/>")
        .await
        .assert_ok();
    put(&api, AGGREGATE, local)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    let copy_local =
        format!("/source/{DEST}/local?cmd=copy&oproject=home:alice:special&opackage=consumer");
    post(&api, &copy_local)
        .await
        .assert_error(StatusCode::FORBIDDEN, "download_binary_no_permission");
    put(&api, &format!("/source/{DEST}/input/_meta"), "<package/>")
        .await
        .assert_ok();
    post(&api, &copy_local)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    assert_file(&api, &format!("/source/{DEST}/local/_aggregate"), local).await;
    api.close().await;
}

#[tokio::test]
async fn multibuild_keeps_authored_declarations_and_never_creates_flavored_source_packages() {
    let api = fixture().await;
    put(&api, MULTIBUILD, DUPLICATES_NO_BASE)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    for (file, manifest) in [
        (
            MULTIBUILD,
            "<multibuild><flavor>debug</flavor><package>minimal</package></multibuild>",
        ),
        (MULTIBUILD, "<multibuild><flavor/></multibuild>"),
        (AGGREGATE, "<aggregate/>"),
    ] {
        for suffix in ["", "?rev=repository", "?rev=upload"] {
            put(&api, &format!("{file}{suffix}"), manifest)
                .await
                .assert_error(StatusCode::BAD_REQUEST, "validation_failed");
        }
    }
    assert_eq!(revisions(&api).await, [1]);
    assert_file(&api, MULTIBUILD, DUPLICATES_NO_BASE).await;

    let response = get(&api, PROJECT).await;
    response.assert_api_xml(StatusCode::OK, "directory.xsd");
    let listing: Directory = xml::from_str(response.text()).expect("source package listing");
    assert!(matches!(
        listing.items.as_slice(),
        [DirectoryItem::Entry(entry)] if entry.name.as_deref() == Some("consumer")
    ));
    let pseudo_package = format!("{PACKAGE}:debug/_meta");
    get(&api, &pseudo_package)
        .await
        .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");
    put(&api, &pseudo_package, "<package/>")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "invalid_parameter");

    let with_base = r#"<multibuild buildemptyflavor="true"><package>legacy</package></multibuild>"#;
    put(&api, MULTIBUILD, with_base)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    assert_file(&api, MULTIBUILD, with_base).await;
    api.call(Method::DELETE, MULTIBUILD, Some(ALICE), "")
        .await
        .assert_ok();
    get(&api, MULTIBUILD)
        .await
        .assert_backend_error(StatusCode::NOT_FOUND, "_multibuild: no such file");
    assert_file(&api, &format!("{MULTIBUILD}?rev=1"), DUPLICATES_NO_BASE).await;
    assert_eq!(revisions(&api).await, [1, 2, 3]);
    api.close().await;
}

#[tokio::test]
async fn multibuild_reads_the_published_service_tree_only_when_selected() {
    const WORKER: &str = "special-file-service-worker";
    const AUTHORED: &str = "<multibuild><flavor>authored</flavor></multibuild>";
    let api = fixture().await;
    put(
        &api,
        &format!("{PROJECT}/_project/_service"),
        r#"<services><service name="set_version"><param name="version">1</param></service></services>"#,
    )
    .await
    .assert_backend_ok();
    put(&api, MULTIBUILD, AUTHORED)
        .await
        .assert_backend_wire_xml(StatusCode::OK);
    put(
        &api,
        &format!("{MULTIBUILD}?rev=repository"),
        DUPLICATES_NO_BASE,
    )
    .await
    .assert_backend_wire_xml(StatusCode::OK);
    let mut claims = PgTaskQueue::new(api.db())
        .claim(services::QUEUE, 2, Duration::from_secs(60), WORKER)
        .await
        .expect("claim the queued service run");
    assert_eq!(claims.len(), 1);
    let claim = claims.pop().expect("one runnable service");
    let id = serde_json::from_value(claim.item.payload["run_id"].clone()).expect("service run ID");
    let mut tx = api
        .db()
        .pool()
        .begin()
        .await
        .expect("begin service settlement");
    let run = services::get(&mut tx, RunSelector::Id(id))
        .await
        .expect("read service run")
        .expect("claimed run");
    let mut sha256 = String::with_capacity(64);
    for byte in Sha256::digest(DUPLICATES_NO_BASE.as_bytes()) {
        write!(sha256, "{byte:02x}").expect("write SHA-256 hex");
    }
    let files = [
        TreeEntry::Pseudo {
            kind: PseudoEntry::LService,
            md5: run.srcmd5.as_str().parse().expect("base tree digest"),
        },
        TreeEntry::File {
            name: "_multibuild".parse().expect("manifest file name"),
            md5: md5(DUPLICATES_NO_BASE).parse().expect("generated MD5"),
            sha256: sha256.parse().expect("generated SHA-256"),
            size: DUPLICATES_NO_BASE.len() as u64,
        },
    ];
    let state = services::finish(
        &mut tx,
        Receipt {
            run_id: run.id,
            mark: &run.mark,
            plan_digest: &run.plan_digest,
            task_id: claim.id,
            attempt: claim.attempt,
            owner: WORKER,
        },
        Outcome::Success(&files),
    )
    .await
    .expect("settle the claimed service run");
    assert_eq!(state, RunState::Succeeded);
    tx.commit().await.expect("publish service output");

    assert_file(&api, MULTIBUILD, AUTHORED).await;
    assert_file(&api, &format!("{MULTIBUILD}?rev=1"), AUTHORED).await;
    assert_file(&api, &format!("{MULTIBUILD}?expand=1"), DUPLICATES_NO_BASE).await;
    assert_file(
        &api,
        &format!("{MULTIBUILD}?rev={}", run.mark),
        DUPLICATES_NO_BASE,
    )
    .await;
    assert_eq!(revisions(&api).await, [1]);
    api.close().await;
}
