use std::{fmt::Write as _, time::Duration};

use axum::{
    body::{Body, Bytes},
    http::{Method, StatusCode},
};
use md5::{Digest, Md5};
use obsr_db::{
    source::{
        revisions::{PseudoEntry, TreeEntry},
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
