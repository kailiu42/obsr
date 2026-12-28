use std::error::Error;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::stream;
use obsr_backend::testing::{TestRepoShard, TestSourceStore};
use obsr_backend::{
    Backend, BackendErrorKind, BuildResults, ByteRange, ContentRange, Download, LogSelect,
    LogService, RepositoryBinaries, RepositoryUploadOptions, RepositoryVersion, UploadStream,
};
use obsr_db::build::jobs::JobAttempt;
use obsr_db::testing::{TestDb, TestRedis};
use obsr_model::types::{Attempt, FileName, JobId};
use obsr_storage_client::ClientError;
use obsr_storage_client::v1::CpioQuery;
use reqwest::StatusCode;

use super::repository_downloads::cpio_bytes;
use super::{ARTIFACT, Fixture, LIVE_LOG_TEST_LOCK, REPOSITORY_NAME, body};

const ARCHIVE: &[u8] = b"archived";

async fn start() -> (Fixture, TestRepoShard) {
    let db = TestDb::start().await;
    let source = TestSourceStore::start(db.db()).await;
    let repo = TestRepoShard::start(db.db()).await;
    assert_eq!(
        source.repo_shard_id(),
        repo.shard_id(),
        "starting the repo fixture replaces the placeholder without changing its ID"
    );
    let backend =
        Backend::connect(db.db().clone(), repo.token_path()).expect("connect to test repository");
    let fixture = Fixture::with_registered_shards(db, backend, None).await;
    (fixture, repo)
}

async fn assert_download(download: Download, expected: &[u8], range: Option<ContentRange>) {
    assert_eq!(download.len, expected.len() as u64);
    assert_eq!(download.content_range, range);
    assert_eq!(body(download).await, expected);
}

#[tokio::test]
async fn reads_exact_attempt_log_without_staged_or_latest_fallback() {
    let (fixture, repo) = start().await;
    let backend = &fixture.backend;
    let prpa = &fixture.prpa;
    let package = &fixture.package;
    let job = JobAttempt {
        id: JobId::new(42),
        attempt: Attempt::new(1),
    };
    let staged = JobAttempt {
        attempt: Attempt::new(2),
        ..job
    };
    let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    repo.put_attempt_log(prpa, package, job, ARCHIVE, modified);
    repo.put_job_log(staged, b"staged".as_slice(), modified);
    repo.put_package_log(
        prpa,
        package,
        LogSelect::Last,
        b"latest".as_slice(),
        modified,
    );

    let entry = backend
        .attempt_log_entry(prpa, package, job)
        .await
        .expect("read exact attempt metadata");
    assert_eq!(entry.len, ARCHIVE.len() as u64);
    assert_eq!(entry.last_modified, Some(modified));

    let download = backend
        .attempt_log(prpa, package, job, 1, 3)
        .await
        .expect("read exact attempt bytes");
    assert_download(
        download,
        b"rch",
        Some(ContentRange {
            start: 1,
            end: 3,
            complete_length: entry.len,
        }),
    )
    .await;

    let err = backend
        .attempt_log(prpa, package, job, 1, entry.len)
        .await
        .expect_err("do not clip the requested range");
    assert_eq!(
        err.kind(),
        BackendErrorKind::RangeNotSatisfiable {
            complete_length: Some(entry.len),
        }
    );

    let head_err = backend
        .attempt_log_entry(prpa, package, staged)
        .await
        .expect_err("do not use alternate metadata for an unarchived attempt");
    let get_err = backend
        .attempt_log(prpa, package, staged, 1, 3)
        .await
        .expect_err("do not serve staged or latest bytes for an unarchived attempt");
    assert_eq!(head_err.kind(), BackendErrorKind::NotFound);
    assert_eq!(get_err.kind(), BackendErrorKind::NotFound);
    fixture.db.close().await;
}

#[tokio::test]
async fn reads_archived_logs_with_ranges_and_requires_the_repository_token() {
    let (fixture, repo) = start().await;
    let Fixture {
        db,
        backend,
        prpa,
        package,
        ..
    } = fixture;
    let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    for (which, expected) in [
        (LogSelect::Last, ARCHIVE),
        (LogSelect::LastSucceeded, b"successful"),
    ] {
        repo.put_package_log(&prpa, &package, which, expected, modified);
        let log = backend
            .archived_log(&prpa, &package, which, None)
            .await
            .expect("read selected archive");
        assert_download(log, expected, None).await;
    }

    for (requested, start, end, expected) in [
        (
            ByteRange::Inclusive { start: 1, end: 3 },
            1,
            3,
            b"rch".as_slice(),
        ),
        (ByteRange::From(5), 5, 7, b"ved"),
        (ByteRange::Suffix(2), 6, 7, b"ed"),
    ] {
        let log = backend
            .archived_log(&prpa, &package, LogSelect::Last, Some(requested))
            .await
            .expect("read a range from the archive");
        let selected = ContentRange {
            start,
            end,
            complete_length: ARCHIVE.len() as u64,
        };
        assert_download(log, expected, Some(selected)).await;
    }
    let error = backend
        .archived_log(
            &prpa,
            &package,
            LogSelect::Last,
            Some(ByteRange::From(ARCHIVE.len() as u64)),
        )
        .await
        .expect_err("read starting at the end of the archive");
    assert_eq!(
        error.kind(),
        BackendErrorKind::RangeNotSatisfiable {
            complete_length: Some(ARCHIVE.len() as u64),
        }
    );
    let entry = backend
        .archived_log_entry(&prpa, &package, LogSelect::Last)
        .await
        .expect("read archive metadata with HEAD");
    assert_eq!(entry.len, ARCHIVE.len() as u64);
    assert_eq!(entry.last_modified, Some(modified));

    let token_dir = tempfile::tempdir().expect("create service token directory");
    let token = token_dir.path().join("token");
    let late_token = Backend::connect(db.db().clone(), token.as_path())
        .expect("connect before the token file is created");
    std::fs::copy(repo.token_path(), &token).expect("publish valid service token after connecting");
    let log = late_token
        .archived_log(&prpa, &package, LogSelect::Last, None)
        .await
        .expect("read with the newly available token file");
    assert_download(log, ARCHIVE, None).await;

    std::fs::write(token, "wrong-repository-token").expect("write mismatched service token");
    let error = late_token
        .archived_log(&prpa, &package, LogSelect::Last, None)
        .await
        .expect_err("an incorrect service token must not read an existing archive");
    assert_eq!(error.kind(), BackendErrorKind::Internal);
    let Some(ClientError::Http(response)) = error
        .source()
        .and_then(|cause| cause.downcast_ref::<ClientError>())
    else {
        panic!("expected a storage HTTP error, got {error:?}");
    };
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    repo.remove_package_log(&prpa, &package, LogSelect::Last);
    let error = backend
        .archived_log(&prpa, &package, LogSelect::Last, None)
        .await
        .expect_err("an absent archive must not return another selection");
    assert_eq!(error.kind(), BackendErrorKind::NotFound);
    db.close().await;
}

#[tokio::test]
async fn reads_package_and_repository_binaries_with_ranges() {
    let (fixture, repo) = start().await;
    let Fixture {
        db,
        backend,
        prpa,
        package,
        ..
    } = fixture;
    let artifact: FileName = ARTIFACT.parse().expect("artifact filename");
    let repository: FileName = REPOSITORY_NAME.parse().expect("repository filename");
    repo.put_binary(&prpa, &package, &artifact, b"artifact".as_slice());
    repo.put_repository_binary(&prpa, &repository, b"selected".as_slice());

    let partial = ContentRange {
        start: 3,
        end: 7,
        complete_length: 8,
    };
    for (range, selected, artifact_bytes, repository_bytes) in [
        (None, None, b"artifact".as_slice(), b"selected".as_slice()),
        (Some(ByteRange::From(3)), Some(partial), b"ifact", b"ected"),
    ] {
        let file = backend
            .open_binary(&prpa, &package, &artifact, range)
            .await
            .expect("read package artifact");
        assert_eq!(
            file.etag.as_deref(),
            Some("\"8e5b948a454515dbabfc7eb718daa52f\"")
        );
        assert_download(file, artifact_bytes, selected).await;

        let file = backend
            .open_repository_file(&prpa, &repository, range)
            .await
            .expect("read repository selection");
        assert_eq!(file.name, repository);
        assert_eq!(
            file.download.etag.as_deref(),
            Some("\"ef7de3f485174ff47f061ad27d83d0ee\"")
        );
        assert_download(file.download, repository_bytes, selected).await;
    }

    let alias = "sample".parse().expect("repository alias");
    let resolved = "café + build%.rpm"
        .parse()
        .expect("original upload filename");
    repo.put_repository_alias(&prpa, &alias, &resolved, b"uploaded".as_slice());
    let file = backend
        .open_repository_file(&prpa, &alias, Some(ByteRange::From(3)))
        .await
        .expect("read repository alias");
    assert_eq!(file.name, resolved);
    assert_download(file.download, b"oaded", Some(partial)).await;
    db.close().await;
}

#[tokio::test]
async fn serializes_conditional_and_unconditional_upload_changes() -> anyhow::Result<()> {
    let (fixture, repo) = start().await;
    let Fixture {
        db, backend, prpa, ..
    } = fixture;
    let build: FileName = ARTIFACT.parse()?;
    repo.put_repository_binary(&prpa, &build, b"built".as_slice());

    let initial = backend.repository_uploads(&prpa).await?;
    assert_eq!(initial.version, RepositoryVersion::EMPTY);
    assert!(initial.files.is_empty(), "build results are not uploads");

    let first = "first.rpm".parse()?;
    let second = "second.rpm".parse()?;
    let upload =
        |bytes| -> UploadStream { Box::pin(stream::iter([Ok(Bytes::from_static(bytes))])) };
    let (first_result, second_result) = tokio::join!(
        backend.put_repository_binary_if(
            &prpa,
            &first,
            upload(b"first"),
            RepositoryUploadOptions::default(),
            initial.version,
        ),
        backend.put_repository_binary_if(
            &prpa,
            &second,
            upload(b"second"),
            RepositoryUploadOptions::default(),
            initial.version,
        ),
    );
    let (winner, change, stale) = match (first_result, second_result) {
        (Ok(change), Err(stale)) => (first, change, stale),
        (Err(stale), Ok(change)) => (second, change, stale),
        results => anyhow::bail!("exactly one conditional upload should succeed: {results:?}"),
    };
    let version = change.version.expect("a successful write has a version");
    assert_eq!(
        stale.kind(),
        BackendErrorKind::PreconditionFailed { current: version }
    );
    let current = backend.repository_uploads(&prpa).await?;
    assert_eq!(current.version, version);
    assert!(matches!(current.files.as_slice(), [file] if file.name == winner));

    let mut options = RepositoryUploadOptions::default();
    options.wipe = true;
    let legacy: FileName = "legacy.rpm".parse()?;
    let replaced = backend
        .put_repository_binary(&prpa, &legacy, upload(b"legacy"), options)
        .await?;
    let current = backend.repository_uploads(&prpa).await?;
    assert_eq!(
        current.version.to_string(),
        "\"501e92addca70e9dd68c3b90bc8c33595541c3c1a029df4ae175b1ff8f20cdf0\"",
    );
    assert_eq!(replaced.version, Some(current.version));
    let [file] = current.files.as_slice() else {
        anyhow::bail!("wipe must leave only the uploaded file");
    };
    assert_eq!(file.name, legacy);
    assert_eq!(
        file.sha256.as_str(),
        "c49fea7425fa7f8699897a97c159c6690267d9003bb78c53fafa8fc15c325d84",
    );
    assert_eq!(file.size, 6);
    let download = backend.open_repository_file(&prpa, &legacy, None).await?;
    assert_download(download.download, b"legacy", None).await;

    let stale = backend
        .delete_repository_binary_if(&prpa, &legacy, version)
        .await
        .expect_err("the unconditional write invalidated the previous snapshot");
    assert_eq!(
        stale.kind(),
        BackendErrorKind::PreconditionFailed {
            current: current.version
        }
    );
    let removed = backend.delete_repository_binary(&prpa, &legacy).await?;
    assert_eq!(removed.version, Some(initial.version));
    assert_eq!(backend.repository_uploads(&prpa).await?, initial);
    let download = backend.open_repository_file(&prpa, &build, None).await?;
    assert_download(download.download, b"built", None).await;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn serves_cpio_bytes_and_records_filters_separately_by_scope() {
    let (fixture, repo) = start().await;
    let Fixture {
        db,
        backend,
        prpa,
        package,
        ..
    } = fixture;
    repo.put_repository_cpio(&prpa, b"repository archive".as_slice());
    repo.put_package_cpio(&prpa, &package, b"package archive".as_slice());

    let binaries = ["sample", "sample"].map(str::to_owned);
    let modules = ["module+a", "module b"].map(str::to_owned);
    let archive = backend
        .open_repository_cpio(&prpa, &binaries, &modules)
        .await
        .expect("open repository archive");
    assert_eq!(cpio_bytes(archive).await, b"repository archive");
    assert_eq!(
        repo.repository_cpio_queries(&prpa),
        [CpioQuery {
            binaries: binaries.into(),
            modules: modules.into(),
        }],
    );

    let files = [ARTIFACT.parse().expect("artifact filename")];
    let archive = backend
        .open_package_cpio(&prpa, &package, &files)
        .await
        .expect("open package archive");
    assert_eq!(cpio_bytes(archive).await, b"package archive");
    assert_eq!(
        repo.package_cpio_queries(&prpa, &package),
        [CpioQuery {
            binaries: vec![ARTIFACT.to_owned()],
            modules: vec![],
        }],
    );
    db.close().await;
}

#[tokio::test]
async fn lists_published_files_and_revalidates_their_etags() -> anyhow::Result<()> {
    use obsr_backend::{PublishedDownload, PublishedRepos};

    let (fixture, repo) = start().await;
    let backend = &fixture.backend;
    let prp = fixture.prpa.prp();
    let path = ["x86_64".parse()?, "pkg+1%23.rpm".parse()?];
    repo.put_published(prp, &path, ARCHIVE, UNIX_EPOCH);
    let root = backend.list(prp, &[]).await?;
    assert!(matches!(&root[..], [dir] if dir.directory && dir.name == "x86_64"));
    let files = backend.list(prp, &path[..1]).await?;
    assert!(matches!(&files[..], [entry] if !entry.directory && entry.name == path[1].as_str()));
    let PublishedDownload::File(download) = backend
        .open(prp, &path, Some(ByteRange::Suffix(3)), None)
        .await?
    else {
        anyhow::bail!("expected file")
    };
    assert_eq!(download.last_modified, Some(UNIX_EPOCH));
    let etag = download.etag.clone().expect("published ETag");
    assert_eq!(body(download).await, b"ved");
    assert!(matches!(
        backend.open(prp, &path, None, Some(&etag)).await?,
        PublishedDownload::NotModified { etag: current } if current == etag
    ));
    fixture.db.close().await;
    Ok(())
}

#[tokio::test]
async fn switches_from_live_to_staged_then_archived_log() {
    let _guard = LIVE_LOG_TEST_LOCK.lock().await;
    let (mut fixture, repo) = start().await;
    let valkey = TestRedis::start().await;
    let redis = valkey.redis();
    fixture.backend = fixture.backend.with_redis(redis.clone());
    fixture.enqueue_jobs(&[&fixture.package]).await;
    let lease = fixture.claim_job("worker").await;
    let job = lease.job;
    let prpa = &fixture.prpa;
    let package = &fixture.package;
    let backend = &fixture.backend;
    let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    repo.put_package_log(prpa, package, LogSelect::Last, ARCHIVE, modified);
    redis
        .append_log(&job.id.to_string(), job.attempt.get(), 0, b"building")
        .await
        .expect("write live build output");
    let live = backend
        .live_log(prpa, package, 0, 100)
        .await
        .expect("query active attempt")
        .expect("active attempt has a live log");
    assert_eq!(live.job, job);
    assert_eq!(live.data, b"building");

    fixture.settle_job(lease).await;
    let staged = b"staged".as_slice();
    let staged_modified = modified + Duration::from_secs(1);
    repo.put_job_log(job, staged, staged_modified);
    assert!(
        backend
            .live_log(prpa, package, 0, 100)
            .await
            .expect("query settled attempt")
            .is_none(),
        "settlement ends the live log even while Valkey retains it"
    );
    let log = backend
        .archived_log(prpa, package, LogSelect::Last, None)
        .await
        .expect("read staged job log");
    assert_download(log, staged, None).await;
    let entry = backend
        .archived_log_entry(prpa, package, LogSelect::Last)
        .await
        .expect("read staged job metadata with HEAD");
    assert_eq!(entry.len, staged.len() as u64);
    assert_eq!(entry.last_modified, Some(staged_modified));

    repo.remove_job_log(job);
    let log = backend
        .archived_log(prpa, package, LogSelect::Last, None)
        .await
        .expect("fall back to the archive after the staged log is retired");
    assert_download(log, ARCHIVE, None).await;
    valkey.close().await;
    fixture.db.close().await;
}
