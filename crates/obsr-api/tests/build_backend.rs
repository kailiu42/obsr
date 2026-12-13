//! HTTP contracts across PostgreSQL, Valkey and the repository shard boundary.

#[path = "support/real_builds.rs"]
pub mod real_builds;
#[path = "support/source.rs"]
pub mod support;

use std::{
    num::NonZeroU32,
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Request, StatusCode, header, request::Builder},
};
use obsr_backend::LogSelect;
use obsr_db::{
    build::{
        binaries::{BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, PgBinaries},
        jobs::{BuildJobRepository, PgBuildJobs},
        meta::{BuildMetaContents, meta_md5},
        resolve_target,
        success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository},
    },
    events::EventConsumer,
    testing::TestRedis,
};
use obsr_model::{
    events::{EventPayload, RepoAbortV1, RepoAbortV2, RepoRebuildV1},
    types::{Attempt, BuildOutcome, JobId, Producer},
    xml::{self, ResultList, WorkerStatus, result::ResultEntry},
};
use real_builds::Build;
use support::{ADMIN, SourceApi};
use time::OffsetDateTime;
use tower::ServiceExt;

const PACKAGE: &str = "/build/Factory/standard/x86_64/hello";
const REPOSITORY: &str = "/build/Factory/standard/x86_64/_repository";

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
    let list = std::str::from_utf8(&list)?;
    assert!(list.contains("filename=\"rpmlint.log\""), "{list}");
    assert!(list.contains("size=\"8\""));
    let range = |value| Request::get(format!("{PACKAGE}/rpmlint.log")).header(header::RANGE, value);
    assert_eq!(
        request(&router, range("bytes=2-4"), StatusCode::PARTIAL_CONTENT)
            .await?
            .as_ref(),
        b"tif"
    );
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

#[tokio::test]
async fn cpio_downloads_stream_shard_bytes_and_preserve_repeated_selectors() -> Result<()> {
    let build = Build::start().await?;
    let (_idp, config) = SourceApi::identity().await;
    let router = build.replica(&config, None)?;
    let repository_archive = b"repository archive\0\xff".as_slice();
    let package_archive = b"package archive\0\x80".as_slice();
    build
        .repo
        .put_repository_cpio(&build.prpa, repository_archive);
    build
        .repo
        .put_package_cpio(&build.prpa, &build.package, package_archive);

    for (path, archive) in [
        (
            format!(
                "{REPOSITORY}?view=cpio&binary=hello&binary=world&binary=hello&module=m%2Bdebug&module=n&module=m%2Bdebug"
            ),
            repository_archive,
        ),
        (
            format!(
                "{PACKAGE}?view=cpio&binary=hello.rpm&binary=other.rpm&binary=hello.rpm&module=m"
            ),
            package_archive,
        ),
    ] {
        let (headers, body) = request_with_body(
            &router,
            Request::get(path.as_str()).header(header::RANGE, "bytes=0-1"),
            Body::empty(),
            StatusCode::OK,
        )
        .await?;
        assert_eq!(
            headers[header::CONTENT_TYPE],
            "application/x-cpio",
            "{path}"
        );
        assert!(!headers.contains_key(header::CONTENT_LENGTH), "{path}");
        assert!(!headers.contains_key(header::ACCEPT_RANGES), "{path}");
        assert_eq!(body.as_ref(), archive, "{path}");
    }

    let queries = build.repo.repository_cpio_queries(&build.prpa);
    let [query] = queries.as_slice() else {
        anyhow::bail!("expected one repository cpio query, got {queries:?}");
    };
    assert_eq!(query.binaries, ["hello", "world", "hello"]);
    assert_eq!(query.modules, ["m+debug", "n", "m+debug"]);

    let queries = build.repo.package_cpio_queries(&build.prpa, &build.package);
    let [query] = queries.as_slice() else {
        anyhow::bail!("expected one package cpio query, got {queries:?}");
    };
    assert_eq!(query.binaries, ["hello.rpm", "other.rpm", "hello.rpm"]);
    assert!(query.modules.is_empty(), "{query:?}");
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn repository_alias_uses_resolved_filename_for_content_type() -> Result<()> {
    let build = Build::start().await?;
    let (_idp, config) = SourceApi::identity().await;
    let router = build.replica(&config, None)?;
    let rpm = b"hello rpm bytes".as_slice();
    build
        .repo
        .put_repository_alias(&build.prpa, &"hello".parse()?, &"hello.rpm".parse()?, rpm);

    let (headers, body) = request_with_body(
        &router,
        Request::get(format!("{REPOSITORY}/hello")),
        Body::empty(),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(headers[header::CONTENT_TYPE], "application/x-rpm");
    assert_eq!(body.as_ref(), rpm);
    build.close().await;
    Ok(())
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
        // Concurrent test transactions can hold back the outbox snapshot xmin.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let batch = consumer.begin(NonZeroU32::MIN).await?;
                if let Some(event) = batch.events().first() {
                    assert_eq!(event.kind, kind, "{cmd}");
                    assert_eq!(u16::try_from(event.version), Ok(version), "{cmd}");
                    assert_eq!(event.payload["project"], "Factory");
                    assert_eq!(event.payload["package"], "hello");
                    assert_eq!(event.payload["repository"], "standard");
                    assert_eq!(event.payload["arch"], "x86_64");
                    if let Some(mode) = mode {
                        assert_eq!(event.payload["mode"], mode, "{cmd}");
                    }
                    return batch.commit().await;
                }
                batch.commit().await?;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .with_context(|| format!("{cmd} did not emit a {kind} scheduler event"))??;
    }
    build.close().await;
    Ok(())
}
