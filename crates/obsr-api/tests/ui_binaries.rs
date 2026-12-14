#[path = "support/build_reads.rs"]
pub mod build_reads;
#[path = "support/real_builds.rs"]
pub mod real_builds;
#[path = "support/source.rs"]
pub mod support;
pub use support::ui_session;

use std::sync::Arc;

use anyhow::{Context, Result};
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use build_reads::{FakeBuildReads, TestFile};
use obsr_db::build::{
    binaries::{BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, PgBinaries},
    resolve_target,
};
use obsr_model::types::{Attempt, JobId, MultibuildName, Producer, Prpa};
use real_builds::Build;
use serde_json::{Value, json};
use support::{ADMIN, BOB, SourceApi, TestResponse};
use time::OffsetDateTime;
use tower::ServiceExt;

const LIST: &str =
    "/ui-api/v1/projects/Core/packages/app:debug/repositories/standard/x86_64/binaries";
const FILE: &str =
    "/ui-api/v1/projects/Core/packages/app:debug/repositories/standard/x86_64/binaries/app.rpm";

async fn get(
    api: &SourceApi,
    path: &str,
    cookie: Option<&str>,
    range: Option<&str>,
) -> TestResponse {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    if let Some(range) = range {
        request = request.header(header::RANGE, range);
    }
    api.send(request.body(Body::empty()).expect("request"))
        .await
}

fn problem(reply: &TestResponse, status: StatusCode) {
    reply.assert_status(status);
    assert_eq!(
        reply.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_slice(&reply.body).expect("problem JSON");
    assert_eq!(body["status"], status.as_u16());
}

async fn fixture() -> (SourceApi, Arc<FakeBuildReads>) {
    let fake = Arc::new(FakeBuildReads::default());
    let api = SourceApi::configured(None, |api, _| api.with_build_reads(fake.clone())).await;
    for (path, meta) in [
        (
            "/source/Core/_meta",
            r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Core/app/_meta", "<package/>"),
        (
            "/source/Core/private/_meta",
            "<package><access><disable/></access></package>",
        ),
        (
            "/source/Hidden/_meta",
            r#"<project><access><disable/></access><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Hidden/app/_meta", "<package/>"),
        (
            "/source/Restricted/_meta",
            r#"<project><binarydownload><disable/></binarydownload><repository name="standard"><arch>x86_64</arch></repository></project>"#,
        ),
        ("/source/Restricted/app/_meta", "<package/>"),
    ] {
        api.call(Method::PUT, path, Some(ADMIN), meta)
            .await
            .assert_ok();
    }
    (api, fake)
}

async fn seed(api: &SourceApi, fake: &FakeBuildReads, names: &[&str]) {
    let target: Prpa = "Core/standard/x86_64".parse().expect("target");
    let package: MultibuildName = "app:debug".parse().expect("flavor");
    let files: Vec<_> = names
        .iter()
        .map(|name| BinaryFile {
            filename: name.parse().expect("filename"),
            kind: BinaryKind::Other,
            sha256: "0".repeat(64).parse().expect("checksum"),
            size: 6,
            mtime: OffsetDateTime::from_unix_timestamp(123).expect("mtime"),
            origin: BinaryOrigin::Job {
                id: JobId::new(3),
                attempt: Attempt::new(1),
            },
        })
        .collect();
    let mut tx = api.db().pool().begin().await.expect("seed transaction");
    let resolved = resolve_target(&mut tx, &target)
        .await
        .expect("resolve target")
        .expect("target exists");
    let producer = Producer::Package(package.clone());
    PgBinaries
        .replace_package_results(&mut tx, &resolved, &producer, &files, None)
        .await
        .expect("index binaries");
    let indexed = PgBinaries
        .list_package(&mut tx, &resolved, &producer)
        .await
        .expect("indexed binaries");
    tx.rollback().await.expect("discard seed index");
    for file in files {
        fake.set_file(
            target.clone(),
            Some(package.clone()),
            file.filename,
            b"abcdef",
        );
    }
    fake.set_binaries(target, package, indexed);
}

#[tokio::test]
async fn flavor_list_filters_control_files_and_downloads_ranges() {
    let (api, fake) = fixture().await;
    seed(
        &api,
        &fake,
        &["app.rpm", "_buildenv", "_statistics", "artifact.xml"],
    )
    .await;
    let list = get(&api, LIST, None, None).await;
    list.assert_status(StatusCode::OK);
    let mut entries: Vec<Value> = serde_json::from_slice(&list.body).expect("binary list");
    entries.sort_by(|a, b| a["filename"].as_str().cmp(&b["filename"].as_str()));
    assert_eq!(
        entries,
        vec![
            json!({"filename":"app.rpm", "size":6, "mtime":123}),
            json!({"filename":"artifact.xml", "size":6, "mtime":123})
        ]
    );
    let ordinary = get(&api, &LIST.replace("app:debug", "app"), None, None).await;
    ordinary.assert_status(StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&ordinary.body).expect("list"),
        json!([])
    );

    for (range, status, expected) in [
        (None, StatusCode::OK, b"abcdef".as_slice()),
        (
            Some("bytes=1-3"),
            StatusCode::PARTIAL_CONTENT,
            b"bcd".as_slice(),
        ),
    ] {
        let reply = get(&api, FILE, None, range).await;
        reply.assert_status(status);
        assert_eq!(reply.headers[header::CONTENT_TYPE], "application/x-rpm");
        assert_eq!(
            reply.headers[header::CONTENT_LENGTH]
                .to_str()
                .expect("length"),
            expected.len().to_string()
        );
        assert_eq!(reply.headers[header::ACCEPT_RANGES], "bytes");
        assert_eq!(reply.headers[header::ETAG], TestFile::ETAG);
        assert_eq!(
            reply.headers[header::LAST_MODIFIED],
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );
        assert_eq!(reply.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(reply.headers[header::CONTENT_SECURITY_POLICY], "sandbox");
        if range.is_some() {
            assert_eq!(reply.headers[header::CONTENT_RANGE], "bytes 1-3/6");
        } else {
            assert!(!reply.headers.contains_key(header::CONTENT_RANGE));
        }
        assert_eq!(reply.body.as_ref(), expected);
    }
    let reply = get(&api, FILE, None, Some("bytes=6-")).await;
    problem(&reply, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(reply.headers[header::CONTENT_RANGE], "bytes */6");
    api.close().await;
}

#[tokio::test]
async fn visibility_download_permission_and_invalid_paths() {
    let (api, fake) = fixture().await;
    seed(&api, &fake, &["app.rpm"]).await;
    let bob = api.session(BOB).await;
    let admin = api.session(ADMIN).await;
    let restricted = LIST.replace("Core", "Restricted");
    let restricted_file = FILE.replace("Core", "Restricted");
    fake.set_file(
        "Restricted/standard/x86_64"
            .parse()
            .expect("restricted target"),
        Some("app:debug".parse().expect("flavor")),
        "app.rpm".parse().expect("filename"),
        b"restricted",
    );
    get(&api, &restricted, Some(&bob), None)
        .await
        .assert_status(StatusCode::OK);
    problem(
        &get(&api, &restricted_file, Some(&bob), None).await,
        StatusCode::FORBIDDEN,
    );
    let allowed = get(&api, &restricted_file, Some(&admin), None).await;
    allowed.assert_status(StatusCode::OK);
    assert_eq!(allowed.body.as_ref(), b"restricted");
    // C8: a package-level access flag does not hide a visible project's package.
    let visible = LIST.replace("app:debug", "private");
    get(&api, &visible, Some(&bob), None)
        .await
        .assert_status(StatusCode::OK);
    for path in [
        LIST.replace("Core", "Hidden"),
        FILE.replace("Core", "Hidden"),
        FILE.replace("app:debug", "private"),
        LIST.replace("Core", "Missing"),
        LIST.replace("app:debug", "missing:debug"),
        FILE.replace("app:debug", "missing:debug"),
        LIST.replace("standard", "missing"),
        FILE.replace("x86_64", "aarch64"),
        FILE.replace("app.rpm", "missing.rpm"),
    ] {
        problem(
            &get(&api, &path, Some(&bob), None).await,
            StatusCode::NOT_FOUND,
        );
    }
    for path in [
        FILE.replace("app.rpm", "_buildenv"),
        FILE.replace("app.rpm", "_log"),
        FILE.replace("app.rpm", "bad%2Fname"),
        LIST.replace("app:debug", "_repository"),
        LIST.replace("app:debug", "bad%2Fname"),
    ] {
        problem(
            &get(&api, &path, Some(&bob), None).await,
            StatusCode::BAD_REQUEST,
        );
    }
    api.close().await;
}

#[tokio::test]
async fn protected_flavor_only_lists_and_serves_artifacts_the_caller_can_read() {
    let (api, fake) = fixture().await;
    api.call(
        Method::PUT,
        "/source/Core/app/_meta",
        Some(ADMIN),
        "<package><sourceaccess><disable/></sourceaccess></package>",
    )
    .await
    .assert_ok();
    let public = [
        "app.rpm",
        "app_1_amd64.deb",
        "app-1-x86_64.pkg.tar.zst.sig",
        "demo.orig-1-1-x86_64.pkg.tar.zst",
        "demo.orig-1-1-x86_64.pkg.tar.zst.sig",
        "image.tar.gz",
        "report.xml",
    ];
    let protected = [
        "app-dbgsym_1_amd64.ddeb",
        "app_1_amd64.changes",
        "app_1_amd64.buildinfo",
        "app_1.tar.gz",
        "app_1.orig-docs.tar.xz",
        "demo_1.orig-docs.tar.xz",
        "app_1.orig.tar.gz.asc",
        "app_1-1.debian.tar.xz",
        "app_1-1.diff.gz",
        "app-1-1.src.rpm",
        "app-1-1.nosrc.rpm",
        "app-debuginfo-1-1.x86_64.rpm",
        "app-debugsource-1-1.x86_64.rpm",
    ];
    let mut all: Vec<_> = public.into_iter().chain(protected).collect();
    // Deliberately no .dsc in this build: .ddeb and source archives remain private.
    seed(&api, &fake, &all).await;
    let bob = api.session(BOB).await;
    let admin = api.session(ADMIN).await;
    all.sort_unstable();
    let mut public_list = public;
    public_list.sort_unstable();
    for (cookie, expected) in [
        (None, public_list.as_slice()),
        (Some(bob.as_str()), public_list.as_slice()),
        (Some(admin.as_str()), all.as_slice()),
    ] {
        let list = get(&api, LIST, cookie, None).await;
        list.assert_status(StatusCode::OK);
        let entries: Vec<Value> = serde_json::from_slice(&list.body).expect("binary list");
        let mut names: Vec<_> = entries
            .iter()
            .map(|entry| entry["filename"].as_str().expect("filename"))
            .collect();
        names.sort_unstable();
        assert_eq!(names, expected);
    }

    let missing = get(&api, &format!("{LIST}/missing.rpm"), Some(&bob), None).await;
    problem(&missing, StatusCode::NOT_FOUND);
    for name in protected {
        let path = format!("{LIST}/{name}");
        let denied = get(&api, &path, Some(&bob), Some("bytes=6-")).await;
        problem(&denied, StatusCode::NOT_FOUND);
        assert_eq!(denied.body, missing.body, "{name}");
    }
    for (name, cookie) in [("app.rpm", None), (protected[0], Some(admin.as_str()))] {
        let reply = get(&api, &format!("{LIST}/{name}"), cookie, Some("bytes=1-3")).await;
        reply.assert_status(StatusCode::PARTIAL_CONTENT);
        assert_eq!(reply.body.as_ref(), b"bcd", "{name}");
    }
    api.close().await;
}

#[tokio::test]
async fn browser_reads_index_and_streams_real_shard_bytes() -> Result<()> {
    let build = Build::start().await?;
    let router = build.replica(&ui_session::config(), None)?;
    let job = build.lease.job;
    let file = BinaryFile {
        filename: "artifact.rpm".parse()?,
        kind: BinaryKind::Other,
        sha256: "0".repeat(64).parse()?,
        size: 8,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin: BinaryOrigin::Job {
            id: job.id,
            attempt: job.attempt,
        },
    };
    build.repo.put_binary(
        &build.prpa,
        &build.package,
        &file.filename,
        b"artifact".as_slice(),
    );
    let mut tx = build.db.db().pool().begin().await?;
    let target = resolve_target(&mut tx, &build.prpa)
        .await?
        .context("target")?;
    PgBinaries
        .replace_package_results(
            &mut tx,
            &target,
            &Producer::Package(build.package.clone()),
            &[file],
            None,
        )
        .await?;
    tx.commit().await?;
    let list = "/ui-api/v1/projects/Factory/packages/hello/repositories/standard/x86_64/binaries";
    let response = router
        .clone()
        .oneshot(Request::get(list).body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024).await?;
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!([{"filename":"artifact.rpm", "size":8, "mtime":0}])
    );
    let response = router
        .oneshot(
            Request::get(format!("{list}/artifact.rpm"))
                .header(header::RANGE, "bytes=2-4")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 2-4/8");
    assert_eq!(to_bytes(response.into_body(), 1024).await?.as_ref(), b"tif");
    build.close().await;
    Ok(())
}
