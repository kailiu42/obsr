//! HTTP contracts across PostgreSQL, Valkey and the repository shard boundary.

#[path = "support/build_artifacts.rs"]
pub mod build_artifacts;
#[path = "support/real_builds.rs"]
pub mod real_builds;
#[path = "support/source.rs"]
pub mod support;

#[path = "build_backend/ui_controls.rs"]
mod ui_controls;

use std::{
    fmt::Write as _,
    fs,
    future::Future,
    num::NonZeroU32,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header, request::Builder},
};
use build_artifacts::{newc, newc_members};
use futures_util::StreamExt;
use obsr_backend::{Backend, LogSelect};
use obsr_db::{
    auth::users::{PgUsers, Suspension, UserRepository},
    build::{
        binaries::{
            BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository,
            FullChange, FullEntry, PgBinaries,
        },
        jobs::{BuildJobRepository, PgBuildJobs},
        meta::{BuildMetaContents, meta_md5},
        resolve_target,
        success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository},
    },
    events::EventConsumer,
    pool::Db,
    testing::TestRedis,
};
use obsr_model::{
    events::{EventPayload, RepoAbortV1, RepoAbortV2, RepoRebuildV1},
    types::{Attempt, BuildOutcome, JobId, Producer, Prpa},
    xml::{self, BinaryList, ResultList, WireValue, WorkerStatus, result::ResultEntry},
};
use real_builds::Build;
use sha2::{Digest, Sha256};
use support::{ADMIN, BOB, SourceApi, TestResponse, TriggerRing};
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use tokio::{sync::Notify, time::timeout};
use tower::ServiceExt;
use url::form_urlencoded;
use wiremock::{
    Mock, MockBuilder, MockServer, ResponseTemplate,
    matchers::{header as has_header, method, path, query_param},
};

const PACKAGE: &str = "/build/Factory/standard/x86_64/hello";
const REPOSITORY: &str = "/build/Factory/standard/x86_64/_repository";
const TARGET: &str = "Factory/standard/x86_64";
const SHARD_PACKAGE: &str = "/v1/repo/Factory/standard/x86_64/hello";
const SHARD_REPOSITORY: &str = "/v1/repo/Factory/standard/x86_64/_repository";
const SHARD_TOKEN: &str = "repo-test-service";
const MTIME: i64 = 1_700_000_000;
const LAST_MODIFIED: &str = "Tue, 14 Nov 2023 22:13:20 GMT";
const JOB: BinaryOrigin = BinaryOrigin::Job {
    id: JobId::new(42),
    attempt: Attempt::new(1),
};

async fn request(router: &Router, builder: Builder, status: StatusCode) -> Result<Bytes> {
    let (_, bytes) = request_with_body(router, builder, Body::empty(), status).await?;
    Ok(bytes)
}

async fn request_with_body(
    router: &Router,
    builder: Builder,
    body: Body,
    status: StatusCode,
) -> Result<(HeaderMap, Bytes)> {
    let request = builder
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(body)?;
    let (parts, body) = router.clone().oneshot(request).await?.into_parts();
    let bytes = to_bytes(body, 1 << 20).await?;
    assert_eq!(parts.status, status, "{}", String::from_utf8_lossy(&bytes));
    Ok((parts.headers, bytes))
}

async fn get(router: &Router, path: &str) -> Result<Bytes> {
    request(router, Request::get(path), StatusCode::OK).await
}

#[tokio::test]
async fn result_versrel_reports_only_successes_retained_after_wipe() -> Result<()> {
    let build = Build::start().await?;
    let (_idp, config) = SourceApi::identity().await;
    let router = build.replica(&config, None)?;
    let mut tx = build.db.db().pool().begin().await?;
    let target = resolve_target(&mut tx, &build.prpa)
        .await?
        .context("target")?;
    let wiped = "disabled".parse()?;
    let srcmd5 = "0123456789abcdef0123456789abcdef";
    for (package, job, versrel) in [(&build.package, 42, "1-2"), (&wiped, 43, "3-4")] {
        sqlx::query(
            "INSERT INTO build_history (
                repository_id, arch, package_name, job_id, attempt, versrel, bcnt, srcmd5, finished_at
             ) VALUES ($1, $2, $3, $4, 1, $5, 1, $6, statement_timestamp())",
        )
        .bind(target.repository_id)
        .bind(build.prpa.arch().as_str())
        .bind(package.as_str())
        .bind(job)
        .bind(versrel)
        .bind(srcmd5)
        .execute(&mut *tx)
        .await?;
        let meta = format!("{srcmd5}  {package}\n");
        PgSuccessMeta
            .put(
                &mut tx,
                &target,
                package,
                &SuccessMeta {
                    srcmd5: srcmd5.parse()?,
                    meta_md5: meta_md5(&meta),
                    contents: BuildMetaContents::Inline(meta),
                    job_id: JobId::new(job),
                    job_attempt: Attempt::new(1),
                },
            )
            .await?;
    }
    // Wiping removes successful metadata but keeps successful build history.
    PgSuccessMeta
        .delete_many(&mut tx, &target, std::slice::from_ref(&wiped))
        .await?;
    tx.commit().await?;

    for (suffix, retained) in [("", None), ("?view=versrel", Some("1-2"))] {
        let body = get(&router, &format!("/build/Factory/_result{suffix}")).await?;
        let list: ResultList = xml::from_str(std::str::from_utf8(&body)?)?;
        let [result] = list.results.as_slice() else {
            anyhow::bail!("expected one repository result for {suffix}");
        };
        let versions: Vec<_> = result
            .entries
            .iter()
            .filter_map(|entry| match entry {
                ResultEntry::Status(status) => {
                    Some((status.package.as_ref()?.as_str(), status.versrel.as_deref()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            versions,
            [("disabled", None), ("hello", retained)],
            "{suffix}"
        );
    }
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn live_staged_and_imported_bytes_share_offsets_and_history() -> Result<()> {
    let (build, valkey, (_idp, config)) =
        tokio::join!(Build::start(), TestRedis::start(), SourceApi::identity());
    let build = build?;
    let redis = valkey.redis();
    let router = build.replica(&config, Some(redis))?;
    let workers = get(&router, "/worker/_status").await?;
    let snapshot: WorkerStatus = xml::from_str(std::str::from_utf8(&workers)?)?;
    assert_eq!(snapshot.building[0].worker_id, "worker");
    assert_eq!(snapshot.building[0].package.value(), Some(&build.package));
    let job = build.lease.job;
    redis
        .append_log(&job.id.to_string(), job.attempt.get(), 0, b"live")
        .await?;
    let path = format!("{PACKAGE}/_log?nostream=1&start=");
    assert_eq!(get(&router, &format!("{path}1")).await?.as_ref(), b"ive");
    let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let complete = b"live\nfinished\n".as_slice();
    build.repo.put_job_log(job, complete, modified);
    let mut tx = build.db.db().pool().begin().await?;
    PgBuildJobs
        .commit_result(&mut tx, build.lease, &BuildOutcome::Succeeded, &[])
        .await?;
    tx.commit().await?;
    assert_eq!(
        get(&router, &format!("{path}4")).await?.as_ref(),
        &complete[4..]
    );
    build.repo.put_package_log(
        &build.prpa,
        &build.package,
        LogSelect::Last,
        complete,
        modified,
    );
    let mut tx = build.db.db().pool().begin().await?;
    PgBuildJobs.mark_imported(&mut tx, job).await?;
    tx.commit().await?;
    build.repo.remove_job_log(job);
    assert_eq!(get(&router, &format!("{path}0")).await?.as_ref(), complete);
    for path in [
        format!("{PACKAGE}/_history"),
        "/build/Factory/standard/x86_64/_jobhistory".into(),
        "/build/Factory/_jobhistory?package=hello".into(),
    ] {
        let bytes = get(&router, &path).await?;
        support::xml::well_formed(&bytes);
        let text = std::str::from_utf8(&bytes)?;
        assert!(text.contains("0123456789abcdef0123456789abcdef"), "{text}");
    }
    valkey.close().await;
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn binary_index_and_shard_ranges_agree() -> Result<()> {
    let build = Build::start().await?;
    let (_idp, config) = SourceApi::identity().await;
    let router = build.replica(&config, None)?;
    let job = build.lease.job;
    let file = BinaryFile {
        filename: "rpmlint.log".parse()?,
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
    let list = get(&router, PACKAGE).await?;
    assert_listing(
        std::str::from_utf8(&list)?,
        &[("rpmlint.log", b"artifact", 0)],
    )?;
    let range = |value| Request::get(format!("{PACKAGE}/rpmlint.log")).header(header::RANGE, value);
    for (selector, content_range, expected) in [
        ("bytes=0-2", "bytes 0-2/8", b"art"),
        ("bytes=-3", "bytes 5-7/8", b"act"),
    ] {
        let (headers, body) = request_with_body(
            &router,
            range(selector),
            Body::empty(),
            StatusCode::PARTIAL_CONTENT,
        )
        .await?;
        assert_eq!(headers[header::CONTENT_RANGE], content_range);
        assert_eq!(headers[header::CONTENT_LENGTH], "3");
        assert_eq!(headers[header::ACCEPT_RANGES], "bytes");
        assert_eq!(body.as_ref(), expected);
    }
    let error = request(
        &router,
        range("bytes=8-"),
        StatusCode::RANGE_NOT_SATISFIABLE,
    )
    .await?;
    support::xml::validate(&error, "status.rng");
    build.close().await;
    Ok(())
}

async fn sharded_api(shard: &MockServer) -> Result<(SourceApi, NamedTempFile)> {
    let token = NamedTempFile::new()?;
    fs::write(token.path(), SHARD_TOKEN)?;
    let api = SourceApi::configured(Some(&shard.uri()), |api, db| {
        api.with_build_reads(Arc::new(
            Backend::connect(db.clone(), token.path()).expect("connect to repository shard"),
        ))
    })
    .await;
    for (uri, meta) in [
        (
            "/source/Factory/_meta",
            r#"<project>
                <repository name="standard"><arch>x86_64</arch></repository>
                <repository name="updates"><arch>x86_64</arch></repository>
            </project>"#,
        ),
        (
            "/source/Factory/hello/_meta",
            "<package><sourceaccess><disable/></sourceaccess></package>",
        ),
        ("/source/Factory/disabled/_meta", "<package/>"),
    ] {
        api.call(Method::PUT, uri, Some(ADMIN), meta)
            .await
            .assert_status(StatusCode::OK);
    }
    Ok((api, token))
}

fn binary(
    filename: &str,
    header_name: Option<&str>,
    bytes: &[u8],
    origin: BinaryOrigin,
) -> Result<BinaryFile> {
    let kind = if let Some(name) = header_name {
        BinaryKind::Package(Box::new(BinaryPackage {
            name: name.into(),
            epoch: 0,
            version: "1".into(),
            release: "1".into(),
            arch: "x86_64".parse()?,
            hdrmd5: "0123456789abcdef0123456789abcdef".parse()?,
            deps: BinaryDeps::default(),
        }))
    } else {
        BinaryKind::Other
    };
    Ok(BinaryFile {
        filename: filename.parse()?,
        kind,
        sha256: sha256(bytes).parse()?,
        size: bytes.len().try_into()?,
        mtime: OffsetDateTime::from_unix_timestamp(MTIME)?,
        origin,
    })
}

async fn index(
    db: &Db,
    prpa: &Prpa,
    producer: &Producer,
    files: &[BinaryFile],
    selections: &[(&str, &str)],
) -> Result<()> {
    let mut tx = db.pool().begin().await?;
    let target = resolve_target(&mut tx, prpa).await?.context("target")?;
    let generation = PgBinaries
        .replace_package_results(&mut tx, &target, producer, files, None)
        .await?;
    let mut changes = Vec::with_capacity(selections.len());
    for &(canonical, filename) in selections {
        let binary = PgBinaries
            .find_file(&mut tx, &target, producer, &filename.parse()?)
            .await?
            .with_context(|| format!("indexed file {filename}"))?;
        changes.push(FullChange::Select(FullEntry {
            name: canonical.parse()?,
            binary_id: binary.id,
        }));
    }
    if !changes.is_empty() {
        PgBinaries
            .update_full_entries(&mut tx, &target, &changes, generation)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

fn assert_listing(text: &str, expected: &[(&str, &[u8], u64)]) -> Result<()> {
    let list: BinaryList = xml::from_str(text)?;
    assert_eq!(list.binaries.len(), expected.len(), "{text}");
    for (row, &(filename, bytes, mtime)) in list.binaries.iter().zip(expected) {
        assert_eq!(row.filename.as_str(), filename, "{text}");
        assert_eq!(row.size, Some(WireValue::Value(bytes.len().try_into()?)));
        assert_eq!(row.mtime, Some(WireValue::Value(mtime)));
    }
    Ok(())
}

fn assert_cpio(response: &TestResponse, expected: &[(&str, &[u8])]) {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/x-cpio");
    if !expected.is_empty() {
        assert!(!response.headers.contains_key(header::CONTENT_LENGTH));
    }
    assert!(!response.headers.contains_key(header::ACCEPT_RANGES));
    assert_eq!(newc_members(&response.body), expected);
}

fn query_matches(request: &wiremock::Request, key: &str, expected: &[impl AsRef<str>]) -> bool {
    request
        .url
        .query_pairs()
        .filter_map(|(name, value)| (name == key).then_some(value))
        .eq(expected.iter().map(AsRef::as_ref))
}

#[tokio::test]
async fn cpio_downloads_filter_indexed_members_and_preserve_repository_selectors() -> Result<()> {
    let shard = MockServer::start().await;
    let (api, _token) = sharded_api(&shard).await?;
    let target = TARGET.parse()?;
    let name = "hello-1-1-x86_64.pkg.tar.zst";
    let signature = "hello-1-1-x86_64.pkg.tar.zst.sig";
    let debug = "hello-dbgsym_1_amd64.ddeb";
    let buildenv = "_buildenv";
    let statistics = "_statistics";
    let full = "hello.pkg.tar.zst";
    let package = b"package\0\xff".as_slice();
    let signed = b"signature\0\x80".as_slice();
    let buildenv_xml = br#"<buildenv>
  <package name="gcc" version="14.2.1" release="1" arch="x86_64"/>
</buildenv>"#
        .as_slice();
    let statistics_xml = br"<buildstatistics>
  <times><total>12</total><build>9</build></times>
</buildstatistics>"
        .as_slice();
    let world = b"world rpm".as_slice();
    index(
        api.db(),
        &target,
        &Producer::Package("hello".parse()?),
        &[
            binary(name, Some("hello"), package, JOB)?,
            binary(signature, None, signed, JOB)?,
            binary(debug, Some("hello-dbgsym"), b"private debug", JOB)?,
            binary(buildenv, None, buildenv_xml, JOB)?,
            binary(statistics, None, statistics_xml, JOB)?,
        ],
        &[(full, name), ("hello-dbgsym.ddeb", debug)],
    )
    .await?;
    index(
        api.db(),
        &target,
        &Producer::Package("disabled".parse()?),
        &[binary("world-1-1.x86_64.rpm", Some("world"), world, JOB)?],
        &[("world.rpm", "world-1-1.x86_64.rpm")],
    )
    .await?;
    let matched_members = [
        ("world.rpm", world),
        (full, package),
        ("world.rpm", world),
        (".errors", b"missing: not available\n".as_slice()),
    ];
    let repository_members = [(full, package), ("world.rpm", world)];
    let package_members = [
        (buildenv, buildenv_xml),
        (statistics, statistics_xml),
        (name, package),
        (signature, signed),
    ];
    let requested_package_members = [(name, package), (signature, signed)];
    let ordinary_only = [(name, package)];
    let metadata_only = [(statistics, statistics_xml)];
    let shard_archives = [
        (
            SHARD_REPOSITORY,
            &["world", "hello", "world", "missing"][..],
            &["m+debug", "n", "m+debug"][..],
            matched_members.as_slice(),
        ),
        (
            SHARD_REPOSITORY,
            &["hello", "world"][..],
            &[][..],
            repository_members.as_slice(),
        ),
        (
            SHARD_PACKAGE,
            &[name, signature, name][..],
            &[][..],
            requested_package_members.as_slice(),
        ),
        (
            SHARD_PACKAGE,
            &[buildenv, statistics, name, signature][..],
            &[][..],
            package_members.as_slice(),
        ),
        (
            SHARD_PACKAGE,
            &[name][..],
            &[][..],
            ordinary_only.as_slice(),
        ),
        (
            SHARD_PACKAGE,
            &[statistics][..],
            &[][..],
            metadata_only.as_slice(),
        ),
    ];
    for &(route, binaries, modules, members) in &shard_archives {
        let binaries = binaries.to_vec();
        let modules = modules.to_vec();
        Mock::given(method("GET"))
            .and(path(route))
            .and(has_header("authorization", format!("Bearer {SHARD_TOKEN}")))
            .and(query_param("view", "cpio"))
            .and(move |request: &wiremock::Request| {
                query_matches(request, "binary", &binaries)
                    && query_matches(request, "module", &modules)
                    && !request.headers.contains_key("range")
            })
            .respond_with(ResponseTemplate::new(200).set_body_bytes(newc(members).to_vec()))
            .expect(1)
            .mount(&shard)
            .await;
    }

    for (uri, storage, members) in [
        (PACKAGE, SHARD_PACKAGE, package_members.as_slice()),
        (REPOSITORY, SHARD_REPOSITORY, repository_members.as_slice()),
    ] {
        let list = api.call(Method::GET, uri, Some(BOB), "").await;
        list.assert_backend_wire_xml(StatusCode::OK);
        let expected: Vec<_> = members
            .iter()
            .map(|&(name, data)| (name, data, MTIME.cast_unsigned()))
            .collect();
        assert_listing(list.text(), &expected)?;
        for &(filename, bytes) in members {
            Mock::given(method("GET"))
                .and(path(format!("{storage}/{filename}")))
                .respond_with(binary_response(filename, bytes))
                .expect(1)
                .mount(&shard)
                .await;
            let file = api
                .call(Method::GET, &format!("{uri}/{filename}"), Some(BOB), "")
                .await;
            file.assert_status(StatusCode::OK);
            assert_eq!(file.body.as_ref(), bytes, "{uri}/{filename}");
        }
    }
    for (uri, members) in [
        (
            format!(
                "{REPOSITORY}?view=cpio&binary=world&binary=hello-dbgsym&binary=hello&binary=world&binary=missing&module=m%2Bdebug&module=n&module=m%2Bdebug"
            ),
            matched_members.as_slice(),
        ),
        (
            format!("{REPOSITORY}?view=cpio"),
            repository_members.as_slice(),
        ),
        (
            format!(
                "{PACKAGE}?view=cpio&binary={name}&binary={debug}&binary={signature}&binary={name}&module=m"
            ),
            requested_package_members.as_slice(),
        ),
        (format!("{PACKAGE}?view=cpio"), package_members.as_slice()),
        (
            format!("{PACKAGE}?view=cpio&binary={name}"),
            ordinary_only.as_slice(),
        ),
        (
            format!("{PACKAGE}?view=cpio&binary={statistics}"),
            metadata_only.as_slice(),
        ),
        (
            format!("{REPOSITORY}?view=cpio&binary=hello-dbgsym"),
            &[][..],
        ),
        (format!("{PACKAGE}?view=cpio&binary={debug}"), &[][..]),
    ] {
        let response = api
            .send(
                Request::get(uri.as_str())
                    .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
                    .header(header::RANGE, "bytes=0-1")
                    .body(Body::empty())?,
            )
            .await;
        assert_cpio(&response, members);
    }
    for hidden in [
        format!("{PACKAGE}/{debug}"),
        format!("{REPOSITORY}/hello-dbgsym.ddeb"),
    ] {
        api.call(Method::GET, &hidden, Some(BOB), "")
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    let calls = shard
        .received_requests()
        .await
        .context("recorded repository shard requests")?;
    assert_eq!(
        calls.len(),
        shard_archives.len() + package_members.len() + repository_members.len(),
        "neither hidden files nor empty selections reach the shard"
    );
    api.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_downloads_follow_selected_filenames_and_reject_stale_bytes() -> Result<()> {
    let shard = MockServer::start().await;
    let (api, _token) = sharded_api(&shard).await?;
    let standard = TARGET.parse()?;
    let updates = "Factory/updates/x86_64".parse()?;
    let producer = Producer::Package("hello".parse()?);
    let filename = "hello-1-1.x86_64.rpm";
    let canonical = "hello-bin.rpm";
    let upload = "uploaded-2-1.x86_64.rpm";
    let unselected = "uploaded-1-1.x86_64.rpm";
    let old = b"old binary";
    let new = b"new binary";
    let sibling = b"updates binary";
    let uploaded = b"selected upload";

    index(
        api.db(),
        &standard,
        &producer,
        &[binary(filename, Some("hello-bin"), old, JOB)?],
        &[(canonical, filename)],
    )
    .await?;
    index(
        api.db(),
        &updates,
        &producer,
        &[binary(filename, Some("hello-bin"), sibling, JOB)?],
        &[(canonical, filename)],
    )
    .await?;
    index(
        api.db(),
        &standard,
        &Producer::Volatile,
        &[
            binary(upload, Some("uploaded"), uploaded, BinaryOrigin::Upload)?,
            binary(
                unselected,
                Some("uploaded"),
                b"older upload",
                BinaryOrigin::Upload,
            )?,
            binary(canonical, Some("hello-bin"), old, BinaryOrigin::Upload)?,
        ],
        &[("uploaded.rpm", upload)],
    )
    .await?;
    let list = api.call(Method::GET, REPOSITORY, Some(BOB), "").await;
    list.assert_backend_wire_xml(StatusCode::OK);
    assert_listing(
        list.text(),
        &[
            (canonical, old, MTIME.cast_unsigned()),
            (upload, uploaded, MTIME.cast_unsigned()),
        ],
    )?;

    // Older directly uploaded paths are served by the storage route, but not
    // published in this target's selected set.
    Mock::given(method("GET"))
        .and(path(format!("{SHARD_REPOSITORY}/{unselected}")))
        .respond_with(binary_response(unselected, b"older upload"))
        .expect(0)
        .mount(&shard)
        .await;
    api.call(
        Method::GET,
        &format!("{REPOSITORY}/{unselected}"),
        Some(ADMIN),
        "",
    )
    .await
    .assert_status(StatusCode::NOT_FOUND);

    for (public, storage, resolved, bytes) in [
        (
            format!("{REPOSITORY}/uploaded"),
            format!("{SHARD_REPOSITORY}/{upload}"),
            upload,
            uploaded.as_slice(),
        ),
        (
            format!("/build/Factory/updates/x86_64/_repository/{canonical}"),
            format!("/v1/repo/Factory/updates/x86_64/_repository/{canonical}"),
            canonical,
            sibling.as_slice(),
        ),
    ] {
        let mounted = Mock::given(method("GET"))
            .and(path(storage))
            .respond_with(binary_response(resolved, bytes))
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        assert_rpm(&api.call(Method::GET, &public, Some(BOB), "").await, bytes);
        drop(mounted);
    }

    let alias = format!("{REPOSITORY}/hello-bin");
    let selected = format!("{SHARD_REPOSITORY}/{canonical}");
    let old_generation = Mock::given(method("GET"))
        .and(path(selected.as_str()))
        .respond_with(binary_response(canonical, old))
        .expect(2)
        .mount_as_scoped(&shard)
        .await;
    assert_rpm(&api.call(Method::GET, &alias, Some(BOB), "").await, old);

    index(
        api.db(),
        &standard,
        &producer,
        &[binary(filename, Some("hello-bin"), new, JOB)?],
        &[(canonical, filename)],
    )
    .await?;
    api.call(Method::GET, &alias, Some(BOB), "")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    drop(old_generation);

    for template in [
        binary_response("other-generation.rpm", new),
        binary_response(canonical, &new[..3]).insert_header("etag", etag(new)),
    ] {
        let mounted = Mock::given(method("GET"))
            .and(path(selected.as_str()))
            .respond_with(template)
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        api.call(Method::GET, &alias, Some(BOB), "")
            .await
            .assert_status(StatusCode::NOT_FOUND);
        drop(mounted);
    }

    Mock::given(method("GET"))
        .and(path(selected.as_str()))
        .and(has_header("range", "bytes=-3"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("obsr-binary-name", canonical)
                .insert_header("etag", etag(new))
                .insert_header("content-range", "bytes 7-9/10")
                .set_body_bytes(&new[7..]),
        )
        .expect(1)
        .mount(&shard)
        .await;
    let range = api
        .send(
            Request::get(alias.as_str())
                .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
                .header(header::RANGE, "bytes=-3")
                .body(Body::empty())?,
        )
        .await;
    range.assert_status(StatusCode::PARTIAL_CONTENT);
    assert_eq!(range.headers[header::CONTENT_RANGE], "bytes 7-9/10");
    assert_eq!(range.headers[header::ETAG], etag(new));
    assert_eq!(range.body.as_ref(), &new[7..]);
    api.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_cpio_rejects_bytes_after_selected_producer_switches() -> Result<()> {
    let shard = MockServer::start().await;
    let (api, _token) = sharded_api(&shard).await?;
    let target = TARGET.parse()?;
    let name = "hello-debuginfo";
    let canonical = "hello-debuginfo.rpm";
    let filename = "hello-debuginfo-1-1.x86_64.rpm";
    let restricted_producer = Producer::Package("hello".parse()?);
    let restricted_bytes = b"restricted debug bytes";
    index(
        api.db(),
        &target,
        &Producer::Package("disabled".parse()?),
        &[binary(filename, Some(name), b"public debug bytes", JOB)?],
        &[(canonical, filename)],
    )
    .await?;
    let restricted_file = binary(filename, Some(name), restricted_bytes, JOB)?;

    let requested = Arc::new(Notify::new());
    let shard_requested = Arc::clone(&requested);
    let (release, released) = mpsc::channel::<ResponseTemplate>();
    let released = Mutex::new(released);
    Mock::given(method("GET"))
        .and(path(SHARD_REPOSITORY))
        .and(query_param("view", "cpio"))
        .and(query_param("binary", name))
        .respond_with(move |_: &wiremock::Request| {
            // The route has selected the public producer. Hold back the shard's
            // response until PostgreSQL selects the restricted one instead.
            shard_requested.notify_one();
            released
                .lock()
                .expect("shard response gate")
                .recv()
                .unwrap_or_else(|_| ResponseTemplate::new(500))
        })
        .expect(1)
        .mount(&shard)
        .await;

    let db = api.db();
    let uri = format!("{REPOSITORY}?view=cpio&binary={name}");
    let request = async { Ok(api.call(Method::GET, &uri, Some(BOB), "").await) };
    let switch = async move {
        requested.notified().await;
        index(
            db,
            &target,
            &restricted_producer,
            &[restricted_file],
            &[(canonical, filename)],
        )
        .await?;
        release
            .send(
                ResponseTemplate::new(200)
                    .set_body_bytes(newc(&[(canonical, restricted_bytes)]).to_vec()),
            )
            .context("release shard response after producer switch")
    };
    let (response, ()) = timeout(Duration::from_secs(5), async {
        tokio::try_join!(request, switch)
    })
    .await
    .context("waiting for repository cpio and producer switch")??;
    assert_cpio(
        &response,
        &[(".errors", b"hello-debuginfo: not available\n")],
    );
    api.close().await;
    Ok(())
}

const CPIO_BATCH: usize = 64;
const CPIO_MODULES: [&str; 3] = ["m+debug", "n", "m+debug"];
const CPIO_RACE_TIMEOUT: Duration = Duration::from_secs(5);
const EARLY: (&str, &str, &[u8]) = ("early", "early.rpm", b"early bytes");
const EARLY_SELECTORS: [&str; CPIO_BATCH] = [EARLY.0; CPIO_BATCH];
const EARLY_MEMBERS: [(&str, &[u8]); CPIO_BATCH] = [(EARLY.1, EARLY.2); CPIO_BATCH];

async fn index_cpio(
    api: &SourceApi,
    producer: &str,
    members: &[(&str, &str, &[u8])],
) -> Result<()> {
    let files: Vec<_> = members
        .iter()
        .map(|&(selector, name, bytes)| binary(name, Some(selector), bytes, JOB))
        .collect::<Result<_>>()?;
    let selections: Vec<_> = members.iter().map(|&(_, name, _)| (name, name)).collect();
    index(
        api.db(),
        &TARGET.parse()?,
        &Producer::Package(producer.parse()?),
        &files,
        &selections,
    )
    .await
}

fn cpio_request<'a>(selectors: impl IntoIterator<Item = &'a str>) -> Result<Request<Body>> {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("view", "cpio")
        .extend_pairs(selectors.into_iter().map(|name| ("binary", name)))
        .extend_pairs(CPIO_MODULES.map(|module| ("module", module)))
        .finish();
    Ok(Request::get(format!("{REPOSITORY}?{query}"))
        .header(header::AUTHORIZATION, format!("Bearer {BOB}"))
        .body(Body::empty())?)
}

fn cpio_shard_get(selectors: &[&str]) -> MockBuilder {
    let selectors: Vec<_> = selectors.iter().map(|&name| name.to_owned()).collect();
    Mock::given(method("GET"))
        .and(path(SHARD_REPOSITORY))
        .and(has_header("authorization", format!("Bearer {SHARD_TOKEN}")))
        .and(query_param("view", "cpio"))
        .and(move |request: &wiremock::Request| {
            query_matches(request, "binary", &selectors)
                && query_matches(request, "module", &CPIO_MODULES)
        })
}

fn shard_archive(members: &[(&str, &[u8])]) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_bytes(newc(members).to_vec())
}

async fn expect_cpio_get(shard: &MockServer, selectors: &[&str], members: &[(&str, &[u8])]) {
    cpio_shard_get(selectors)
        .respond_with(shard_archive(members))
        .expect(1)
        .mount(shard)
        .await;
}

async fn assert_cpio_gets(shard: &MockServer, expected: &[&[&str]]) -> Result<()> {
    let calls = shard
        .received_requests()
        .await
        .context("recorded repository shard requests")?;
    assert_eq!(calls.len(), expected.len(), "repository shard GET count");
    for (call, &selectors) in calls.iter().zip(expected) {
        assert!(
            query_matches(call, "binary", selectors),
            "expected shard selectors {selectors:?}, got {}",
            call.url
        );
    }
    Ok(())
}

struct CpioGate {
    requested: Arc<Notify>,
    release: mpsc::Sender<ResponseTemplate>,
}

impl CpioGate {
    async fn mount(shard: &MockServer, selectors: &[&str]) -> Self {
        let requested = Arc::new(Notify::new());
        let entered = Arc::clone(&requested);
        let (release, released) = mpsc::channel::<ResponseTemplate>();
        let released = Mutex::new(released);
        cpio_shard_get(selectors)
            .respond_with(move |_: &wiremock::Request| {
                entered.notify_one();
                released
                    .lock()
                    .expect("shard response gate")
                    .recv_timeout(CPIO_RACE_TIMEOUT)
                    .unwrap_or_else(|_| ResponseTemplate::new(500))
            })
            .expect(1)
            .mount(shard)
            .await;
        Self { requested, release }
    }

    fn respond(self, members: &[(&str, &[u8])]) -> Result<()> {
        self.release
            .send(shard_archive(members))
            .context("release gated repository shard GET")
    }
}

async fn cpio_race_fixture(
    shard: &MockServer,
    tail: &[(&str, &str, &[u8])],
) -> Result<(SourceApi, NamedTempFile)> {
    let (api, token) = sharded_api(shard).await?;
    api.call(
        Method::PUT,
        "/source/Factory/alternate/_meta",
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_status(StatusCode::OK);
    index_cpio(&api, "hello", &[EARLY]).await?;
    index_cpio(&api, "disabled", tail).await?;
    expect_cpio_get(shard, &EARLY_SELECTORS, &EARLY_MEMBERS).await;
    Ok((api, token))
}

async fn request_cpio_during(
    api: &SourceApi,
    tail: &[&str],
    update: impl Future<Output = Result<()>>,
) -> Result<TestResponse> {
    let request = cpio_request(EARLY_SELECTORS.into_iter().chain(tail.iter().copied()))?;
    let (response, ()) = timeout(CPIO_RACE_TIMEOUT, async {
        tokio::try_join!(async { Ok(api.send(request).await) }, update)
    })
    .await
    .context("repository cpio and concurrent index updates")??;
    Ok(response)
}

#[tokio::test]
async fn repository_cpio_keeps_65_members_after_an_unrelated_update() -> Result<()> {
    let shard = MockServer::start().await;
    let (api, _token) = sharded_api(&shard).await?;
    let names: Vec<_> = (0..=CPIO_BATCH).map(|i| format!("batch-{i:02}")).collect();
    let filenames: Vec<_> = names.iter().map(|name| format!("{name}.rpm")).collect();
    let catalog: Vec<_> = names
        .iter()
        .zip(&filenames)
        .map(|(name, filename)| (name.as_str(), filename.as_str(), name.as_bytes()))
        .collect();
    index_cpio(&api, "hello", &catalog).await?;
    let selectors: Vec<_> = catalog.iter().map(|&(name, _, _)| name).collect();
    let expected: Vec<_> = catalog
        .iter()
        .map(|&(_, filename, bytes)| (filename, bytes))
        .collect();
    let (first, tail) = selectors.split_at(CPIO_BATCH);
    expect_cpio_get(&shard, first, &expected[..CPIO_BATCH]).await;
    cpio_shard_get(tail)
        .respond_with(shard_archive(&expected[CPIO_BATCH..]))
        .expect(2)
        .mount(&shard)
        .await;

    let response = api.send_raw(cpio_request(selectors.iter().copied())?).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/x-cpio"
    );
    let mut body = response.into_body().into_data_stream();
    let mut archive = body.next().await.context("first archive data")??.to_vec();
    assert_cpio_gets(&shard, &[first]).await?;
    // Commit the 66th member before polling the stream into its second batch.
    index_cpio(
        &api,
        "disabled",
        &[("new-extra", "new-extra.rpm", b"extra")],
    )
    .await?;
    while let Some(chunk) = body.next().await {
        archive.extend_from_slice(&chunk?);
    }
    assert_eq!(newc_members(&archive), expected);
    assert_cpio_gets(&shard, &[first, tail, tail]).await?;
    api.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_cpio_reopens_only_unchanged_members_in_request_order() -> Result<()> {
    let shard = MockServer::start().await;
    let initial = [
        ("unchanged", "unchanged.rpm", b"unchanged".as_slice()),
        ("swapped", "swapped.rpm", b"same bytes".as_slice()),
        ("still", "still.rpm", b"still bytes".as_slice()),
        ("changed", "changed.rpm", b"original".as_slice()),
    ];
    let (api, _token) = cpio_race_fixture(&shard, &initial).await?;
    let tail = [
        "unchanged",
        "early",
        "swapped",
        "missing",
        "still",
        "changed",
        "appeared",
        "swapped",
    ];
    let gate = CpioGate::mount(&shard, &tail).await;
    let first_retry = ["unchanged", "early"];
    let second_retry = ["still"];
    let first_members = [("unchanged.rpm", initial[0].2), (EARLY.1, EARLY.2)];
    let second_members = [("still.rpm", initial[2].2)];
    expect_cpio_get(&shard, &first_retry, &first_members).await;
    expect_cpio_get(&shard, &second_retry, &second_members).await;

    let response = request_cpio_during(&api, &tail, async {
        gate.requested.notified().await;
        // One filename changes producer without changing bytes; the other
        // keeps its producer and size but changes digest.
        let replacement = ("changed", "changed.rpm", b"replaced".as_slice());
        let appeared = ("appeared", "appeared.rpm", b"new member".as_slice());
        index_cpio(
            &api,
            "disabled",
            &[initial[0], initial[1], initial[2], replacement, appeared],
        )
        .await?;
        index_cpio(&api, "alternate", &[initial[1]]).await?;
        gate.respond(&[
            first_members[0],
            first_members[1],
            (initial[1].1, initial[1].2),
            second_members[0],
            (replacement.1, replacement.2),
            (appeared.1, appeared.2),
            (initial[1].1, initial[1].2),
            (".errors", b"missing: not available\n"),
        ])
    })
    .await?;
    let mut expected = EARLY_MEMBERS.to_vec();
    expected.extend(first_members);
    expected.extend(second_members);
    expected.push((
        ".errors",
        b"swapped: not available\nmissing: not available\nchanged: not available\nappeared: not available\nswapped: not available\n",
    ));
    assert_cpio(&response, &expected);
    assert_cpio_gets(
        &shard,
        &[&EARLY_SELECTORS, &tail, &first_retry, &second_retry],
    )
    .await?;
    api.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_cpio_does_not_reopen_after_account_access_is_revoked() -> Result<()> {
    let shard = MockServer::start().await;
    let member = ("late", "late.rpm", b"late bytes".as_slice());
    let (api, _token) = cpio_race_fixture(&shard, &[member]).await?;
    let tail = [member.0];
    let gate = CpioGate::mount(&shard, &tail).await;

    let response = request_cpio_during(&api, &tail, async {
        gate.requested.notified().await;
        // Change the persisted account without refreshing the request's Subject.
        let mut tx = api.db().pool().begin().await?;
        let bob = PgUsers
            .get_by_login(&mut tx, &"bob".parse()?)
            .await?
            .context("authenticated download account")?;
        PgUsers
            .set_suspended(&mut tx, bob.id, Suspension::Suspend)
            .await?;
        tx.commit().await?;
        index_cpio(&api, "alternate", &[("bump", "bump.rpm", b"not requested")]).await?;
        gate.respond(&[(member.1, member.2)])
    })
    .await?;
    let mut expected = EARLY_MEMBERS.to_vec();
    expected.push((".errors", b"late: not available\n"));
    assert_cpio(&response, &expected);
    assert_cpio_gets(&shard, &[&EARLY_SELECTORS, &tail]).await?;
    api.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_cpio_drops_a_reopened_segment_on_a_second_generation_change() -> Result<()> {
    let shard = MockServer::start().await;
    let safe = ("safe", "safe.rpm", b"safe bytes".as_slice());
    let changed = ("changed", "changed.rpm", b"original".as_slice());
    let original = ("racy", "racy.rpm", b"bytes from A".as_slice());
    let (api, _token) = cpio_race_fixture(&shard, &[safe, changed, original]).await?;
    let tail = [safe.0, changed.0, original.0];
    let first = CpioGate::mount(&shard, &tail).await;
    let safe_retry = [safe.0];
    let racy_retry = [original.0];
    expect_cpio_get(&shard, &safe_retry, &[(safe.1, safe.2)]).await;
    let reopened = CpioGate::mount(&shard, &racy_retry).await;

    let response = request_cpio_during(&api, &tail, async {
        first.requested.notified().await;
        let changed = (changed.0, changed.1, b"replaced".as_slice());
        let selected = [safe, changed, original];
        index_cpio(&api, "disabled", &selected).await?;
        first.respond(&[
            (safe.1, safe.2),
            (changed.1, changed.2),
            (original.1, original.2),
        ])?;

        reopened.requested.notified().await;
        // The reopen may have pinned B even though the index has returned to
        // the identical original row A by the time response headers arrive.
        let replacement = (original.0, original.1, b"bytes from B".as_slice());
        index_cpio(&api, "alternate", &[replacement]).await?;
        index_cpio(&api, "disabled", &selected).await?;
        reopened.respond(&[(replacement.1, replacement.2)])
    })
    .await?;
    let mut expected = EARLY_MEMBERS.to_vec();
    expected.extend([
        (safe.1, safe.2),
        (".errors", b"changed: not available\nracy: not available\n"),
    ]);
    assert_cpio(&response, &expected);
    assert_cpio_gets(&shard, &[&EARLY_SELECTORS, &tail, &safe_retry, &racy_retry]).await?;
    api.close().await;
    Ok(())
}

fn binary_response(resolved: &str, bytes: &[u8]) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("obsr-binary-name", resolved)
        .insert_header("etag", etag(bytes))
        .insert_header("last-modified", LAST_MODIFIED)
        .set_body_bytes(bytes)
}

fn etag(bytes: &[u8]) -> String {
    format!("\"{}\"", sha256(bytes))
}

fn sha256(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").expect("write SHA-256 hex");
    }
    hex
}

fn assert_rpm(response: &TestResponse, expected: &[u8]) {
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CONTENT_TYPE], "application/x-rpm");
    assert_eq!(
        response.headers[header::CONTENT_LENGTH],
        expected.len().to_string()
    );
    assert_eq!(response.headers[header::ETAG], etag(expected));
    assert_eq!(response.headers[header::LAST_MODIFIED], LAST_MODIFIED);
    assert_eq!(response.body.as_ref(), expected);
}

#[tokio::test]
async fn build_config_includes_source_config_even_for_missing_repository() -> Result<()> {
    let build = Build::start().await?;
    let (_idp, config) = SourceApi::identity().await;
    let router = build.replica(&config, None)?;
    let project_config = "Prefer: obsr-e2e-buildconfig\n";
    request_with_body(
        &router,
        Request::put("/source/Factory/_config"),
        Body::from(project_config),
        StatusCode::OK,
    )
    .await?;

    for repository in ["standard", "missing"] {
        let (headers, body) = request_with_body(
            &router,
            Request::get(format!("/build/Factory/{repository}/_buildconfig")),
            Body::empty(),
            StatusCode::OK,
        )
        .await?;
        assert_eq!(headers[header::CONTENT_TYPE], "text/plain", "{repository}");
        let config = std::str::from_utf8(&body)?;
        assert!(config.contains(project_config), "{repository}: {config}");
        assert!(config.contains("\nMacros:\n"), "{repository}: {config}");
    }
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn commands_append_scoped_scheduler_events() -> Result<()> {
    let build = Build::start().await?;
    let (_idp, config) = SourceApi::identity().await;
    let router = build.replica(&config, None)?;
    for (cmd, kind, version, mode) in [
        ("rebuild", RepoRebuildV1::TYPE, RepoRebuildV1::VERSION, None),
        ("abortbuild", RepoAbortV1::TYPE, RepoAbortV1::VERSION, None),
        (
            "restartbuild",
            RepoAbortV2::TYPE,
            RepoAbortV2::VERSION,
            Some("restart"),
        ),
    ] {
        // Abort and restart share an event kind and advance the same cursor.
        let consumer =
            EventConsumer::register(build.db.db().pool(), kind, Some(&[kind.to_owned()])).await?;
        let url = format!("/build/Factory?cmd={cmd}&package=hello");
        let response = request(&router, Request::post(url), StatusCode::OK).await?;
        support::xml::validate(&response, "status.rng");
        let event = scheduler_event(&consumer, kind, version)
            .await
            .with_context(|| format!("{cmd} did not emit a {kind} scheduler event"))?;
        assert_eq!(event["project"], "Factory");
        assert_eq!(event["package"], "hello");
        assert_eq!(event["repository"], "standard");
        assert_eq!(event["arch"], "x86_64");
        if let Some(mode) = mode {
            assert_eq!(event["mode"], mode, "{cmd}");
        }
    }
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn operation_token_appends_the_scoped_scheduler_rebuild_event() -> Result<()> {
    let build = Build::start().await?;
    let (_idp, config) = SourceApi::identity_with_keys(TriggerRing {
        active: "current",
        keys: &[("current", [0x42; 32])],
    })
    .await;
    let router = build.replica(&config, None)?;
    let (_, token) = SourceApi::call_on(
        &router,
        Method::POST,
        "/person/admin/token?operation=rebuild",
        Some(ADMIN),
        Body::empty(),
    )
    .await
    .issued_trigger_token();
    let kind = RepoRebuildV1::TYPE;
    let consumer =
        EventConsumer::register(build.db.db().pool(), kind, Some(&[kind.to_owned()])).await?;
    let rejected = SourceApi::send_to(
        &router,
        Request::post("/trigger/rebuild?project=Factory&package=hello:debug&repository=missing")
            .header(header::AUTHORIZATION, format!("Token {token}"))
            .body(Body::empty())?,
    )
    .await;
    assert!(
        !rejected.text().contains(&token),
        "rejected rebuild echoed the credential"
    );
    rejected.assert_error(StatusCode::NOT_FOUND, "unknown_repository");
    let response = SourceApi::send_to(
        &router,
        Request::post(
            "/trigger/rebuild?project=Factory&package=hello:debug\
             &filter_source_repository=standard&architecture=x86_64",
        )
        .header(header::AUTHORIZATION, format!("Token {token}"))
        .body(Body::empty())?,
    )
    .await;
    assert!(
        !response.text().contains(&token),
        "rebuild echoed the credential"
    );
    response.assert_ok();

    let event = scheduler_event(&consumer, kind, RepoRebuildV1::VERSION).await?;
    assert!(
        !event.to_string().contains(&token),
        "scheduler event contains the credential"
    );
    assert_eq!(event["project"], "Factory");
    assert_eq!(event["repository"], "standard");
    assert_eq!(event["arch"], "x86_64");
    assert_eq!(event["package"], "hello:debug");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1")
        .bind(kind)
        .fetch_one(build.db.db().pool())
        .await?;
    assert_eq!(count, 1, "rejected selection must not emit a rebuild");
    build.close().await;
    Ok(())
}

async fn scheduler_event(
    consumer: &EventConsumer,
    kind: &str,
    version: u16,
) -> Result<serde_json::Value> {
    // Concurrent test transactions can hold back the outbox snapshot xmin.
    timeout(Duration::from_secs(5), async {
        loop {
            let batch = consumer.begin(NonZeroU32::MIN).await?;
            if let Some(event) = batch.events().first() {
                assert_eq!(event.kind, kind);
                assert_eq!(u16::try_from(event.version), Ok(version), "{kind}");
                let payload = event.payload.clone();
                batch.commit().await?;
                return Ok(payload);
            }
            batch.commit().await?;
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .with_context(|| format!("no {kind} scheduler event"))?
}
