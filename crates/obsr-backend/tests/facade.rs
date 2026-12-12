use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use futures_util::TryStreamExt;
use obsr_backend::{
    Backend, BackendErrorKind, BuildResults, ByteRange, ContentRange, Download, LogSelect,
    LogService,
};
use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryRepository, FullEntry, PgBinaries};
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobSelector, JobAttempt, NewBuildJob, PgBuildJobQueue, PgBuildJobs,
};
use obsr_db::build::{SchedulerEpoch, Target, resolve_target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::LeaderElector;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{Attempt, BuildOutcome, FileName, JobId, MultibuildName, Prpa};
use obsr_source::placement::PgShardCatalog;
use obsr_storage_client::{ServiceToken, ShardRouter, StorageClient};
use time::OffsetDateTime;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TARGET: &str = "Factory/standard/x86_64";
const PACKAGE: &str = "sample:flavor";
const ARTIFACT: &str = "sample-1-1.x86_64.rpm";
const REPOSITORY_NAME: &str = "sample.rpm";
const ARTIFACT_PATH: &str = "/v1/repo/Factory/standard/x86_64/sample:flavor/sample-1-1.x86_64.rpm";
const REPOSITORY_PATH: &str = "/v1/repo/Factory/standard/x86_64/_repository/sample.rpm";
const ARCHIVE_PATH: &str = "/v1/repo/Factory/standard/x86_64/sample:flavor/_log";

#[tokio::test]
async fn lists_pg_results_and_streams_package_ranges_and_full_repository_files() {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let name: FileName = REPOSITORY_NAME.parse().expect("repository binary name");
    let file = BinaryFile {
        filename: ARTIFACT.parse().expect("artifact name"),
        kind: BinaryKind::Other,
        sha256: "d5bb4f50cf9e3d667fd4aa6a48545d51426e292f9bb06b906ebbd7a942ad5179"
            .parse()
            .expect("valid checksum"),
        size: 6,
        mtime: OffsetDateTime::UNIX_EPOCH,
        job_id: JobId::new(3),
        job_attempt: Attempt::new(1),
    };
    let mut tx = fixture.db.db().pool().begin().await.expect("index write");
    let generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &fixture.target,
            &fixture.package,
            std::slice::from_ref(&file),
            Some(0),
        )
        .await
        .expect("index artifact");
    let stored = PgBinaries
        .list_package(&mut tx, &fixture.target, &fixture.package)
        .await
        .expect("read staged index");
    PgBinaries
        .set_full_entries(
            &mut tx,
            &fixture.target,
            &[FullEntry {
                name: name.clone(),
                binary_id: stored[0].id,
            }],
            generation,
        )
        .await
        .expect("select repository alias");
    tx.commit().await.expect("publish index");

    let listed = fixture
        .backend
        .list_binaries(&fixture.prpa, &fixture.package)
        .await
        .expect("list package files through facade");
    assert!(listed.iter().map(|row| &row.file).eq([&file]));
    let selected = fixture
        .backend
        .list_repository(&fixture.prpa)
        .await
        .expect("list repository selections through facade");
    assert!(
        matches!(selected.as_slice(), [entry] if entry.name == name && entry.binary == listed[0])
    );

    Mock::given(method("GET"))
        .and(path(REPOSITORY_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_string("binary"))
        .expect(1)
        .mount(&shard)
        .await;
    let full = fixture
        .backend
        .open_repository_binary(&fixture.prpa, &name, None)
        .await
        .expect("retrieve repository selection");
    assert_eq!(full.content_range, None);
    assert_eq!(body(full).await, b"binary");

    Mock::given(method("GET"))
        .and(path(ARTIFACT_PATH))
        .and(header("range", "bytes=9-"))
        .respond_with(ResponseTemplate::new(416).insert_header("content-range", "bytes */6"))
        .expect(1)
        .mount(&shard)
        .await;
    let error = fixture
        .backend
        .open_binary(
            &fixture.prpa,
            &fixture.package,
            &file.filename,
            Some(ByteRange::From(9)),
        )
        .await
        .expect_err("an out-of-bounds range must not return bytes");
    assert_eq!(
        error.kind(),
        BackendErrorKind::RangeNotSatisfiable {
            complete_length: Some(6),
        }
    );

    Mock::given(method("GET"))
        .and(path(ARTIFACT_PATH))
        .and(header("range", "bytes=1-3"))
        .respond_with(
            ResponseTemplate::new(206)
                .set_body_string("ina")
                .insert_header("content-range", "bytes 1-3/6")
                .insert_header("etag", "\"binary\""),
        )
        .expect(1)
        .mount(&shard)
        .await;
    let partial = fixture
        .backend
        .open_binary(
            &fixture.prpa,
            &fixture.package,
            &file.filename,
            Some("bytes=1-3".parse().expect("facade byte range")),
        )
        .await
        .expect("open partial package artifact");
    drop(fixture.backend);
    assert_eq!(partial.len, 3);
    assert_eq!(
        partial.content_range,
        Some(ContentRange {
            start: 1,
            end: 3,
            complete_length: 6,
        })
    );
    assert_eq!(partial.etag.as_deref(), Some("\"binary\""));
    assert_eq!(body(partial).await, b"ina");
    fixture.db.close().await;
}

#[tokio::test]
async fn prefers_committed_job_log_and_falls_back_to_archive_only_when_it_disappears() {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let job = fixture.commit_job().await;
    let staged_path = format!("/v1/jobs/{}/{}/_log", job.id.get(), job.attempt.get());
    {
        let _staged = Mock::given(method("GET"))
            .and(path(staged_path.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string("staged"))
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        Mock::given(method("GET"))
            .and(path(ARCHIVE_PATH))
            .and(query_param("which", "succeeded"))
            .respond_with(ResponseTemplate::new(200).set_body_string("success"))
            .expect(1)
            .mount(&shard)
            .await;
        for (which, expected) in [
            (LogSelect::Last, b"staged".as_slice()),
            (LogSelect::LastSucceeded, b"success".as_slice()),
        ] {
            let log = fixture
                .backend
                .archived_log(&fixture.prpa, &fixture.package, which, None)
                .await
                .expect("open selected log");
            assert_eq!(body(log).await, expected, "wrong log for {which:?}");
        }
    }
    {
        let _unavailable = Mock::given(method("GET"))
            .and(path(staged_path.as_str()))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount_as_scoped(&shard)
            .await;
        let error = fixture
            .backend
            .archived_log(&fixture.prpa, &fixture.package, LogSelect::Last, None)
            .await
            .expect_err("a shard failure must not be hidden by falling back");
        assert_eq!(error.kind(), BackendErrorKind::Unavailable);
    }

    // PostgreSQL still selects the attempt, but the staged endpoint reports it retired.
    for verb in ["GET", "HEAD"] {
        Mock::given(method(verb))
            .and(path(staged_path.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&shard)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(ARCHIVE_PATH))
        .and(query_param("which", "last"))
        .and(header("range", "bytes=2-"))
        .respond_with(
            ResponseTemplate::new(206)
                .set_body_string("chive")
                .insert_header("content-range", "bytes 2-6/7"),
        )
        .expect(1)
        .mount(&shard)
        .await;
    Mock::given(method("HEAD"))
        .and(path(ARCHIVE_PATH))
        .and(query_param("which", "last"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-length", "7")
                .insert_header("last-modified", "Thu, 01 Jan 1970 00:00:00 GMT"),
        )
        .expect(1)
        .mount(&shard)
        .await;
    let log = fixture
        .backend
        .archived_log(
            &fixture.prpa,
            &fixture.package,
            LogSelect::Last,
            Some(ByteRange::From(2)),
        )
        .await
        .expect("read archive after staged log disappears");
    assert_eq!(body(log).await, b"chive");
    let entry = fixture
        .backend
        .archived_log_entry(&fixture.prpa, &fixture.package, LogSelect::Last)
        .await
        .expect("read metadata of the replacement archive");
    assert_eq!(entry.len, 7);
    assert_eq!(entry.last_modified, Some(UNIX_EPOCH));
    fixture.db.close().await;
}

async fn body(download: Download) -> Vec<u8> {
    download
        .body
        .try_collect::<Vec<_>>()
        .await
        .expect("read complete download body")
        .concat()
}

struct Fixture {
    db: TestDb,
    backend: Backend,
    _token: tempfile::NamedTempFile,
    prpa: Prpa,
    target: Target,
    package: MultibuildName,
}

impl Fixture {
    async fn start(shard: &MockServer) -> Self {
        let db = TestDb::start().await;
        let prpa: Prpa = TARGET.parse().expect("repository target");
        let mut tx = db.db().pool().begin().await.expect("start fixture setup");
        for (kind, url) in [
            (ShardKind::Src, "http://source.test".to_owned()),
            (ShardKind::Repo, shard.uri()),
        ] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "main",
                        internal_url: &url,
                        external_url: &url,
                        default: ShardDefault::Promote,
                    },
                )
                .await
                .expect("register fixture shard");
        }
        let project = PgProjects
            .create(&mut tx, prpa.project())
            .await
            .expect("create target project");
        PgProjects
            .replace_meta(
                &mut tx,
                project.id,
                &ProjectMetaSpec {
                    children: ProjectMetaChildren {
                        repositories: vec![RepositorySpec {
                            name: prpa.repository().clone(),
                            rebuild: None,
                            block: None,
                            linked_build: None,
                            paths: Vec::new(),
                            architectures: vec![prpa.arch().clone()],
                        }],
                        ..ProjectMetaChildren::default()
                    },
                    ..ProjectMetaSpec::default()
                },
            )
            .await
            .expect("configure target repository and architecture");
        let target = resolve_target(&mut tx, &prpa)
            .await
            .expect("resolve fixture target")
            .expect("configured target");
        tx.commit().await.expect("publish fixture target");
        let token = tempfile::NamedTempFile::new().expect("service token file");
        std::fs::write(token.path(), "facade-test-token").expect("write service token");
        let client = StorageClient::new(
            ShardRouter::new(Arc::new(PgShardCatalog::new(db.db().clone()))),
            ServiceToken::new(token.path()),
        )
        .expect("create storage client");
        Self {
            backend: Backend::new(db.db().clone(), client),
            db,
            _token: token,
            prpa,
            target,
            package: PACKAGE.parse().expect("multibuild package"),
        }
    }

    async fn commit_job(&self) -> JobAttempt {
        let arch = self.prpa.arch();
        let leader = LeaderElector::new(self.db.db())
            .acquire(&SchedulerEpoch::election_name(arch), "facade-test")
            .await
            .expect("start scheduler leader")
            .expect("become scheduler leader");
        let mut tx = self.db.db().pool().begin().await.expect("schedule job");
        PgBuildJobs
            .create(
                &mut tx,
                &SchedulerEpoch {
                    arch: arch.clone(),
                    epoch: leader.epoch(),
                },
                NewBuildJob {
                    target: &self.target,
                    package_name: &self.package,
                    job_name: self.package.as_str(),
                    srcmd5: &"0123456789abcdef0123456789abcdef"
                        .parse()
                        .expect("source checksum"),
                    meta: "",
                    meta_md5: &obsr_db::build::meta::meta_md5(""),
                    verifymd5: None,
                    rev: None,
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo: "<buildinfo/>",
                    constraints: None,
                    sign: false,
                    dispatch_score: 0.0,
                },
            )
            .await
            .expect("enqueue build job");
        tx.commit().await.expect("publish queued job");
        let lease = PgBuildJobQueue::new(self.db.db())
            .claim(
                &BuildJobSelector {
                    arch: arch.clone(),
                    host_arch: arch.clone(),
                    session_id: "session".into(),
                },
                1,
                Duration::from_secs(30),
                "worker",
            )
            .await
            .expect("claim scheduled job")
            .pop()
            .expect("ready job")
            .item
            .lease;
        let mut tx = self.db.db().pool().begin().await.expect("settle job");
        PgBuildJobs
            .commit_result(&mut tx, lease, &BuildOutcome::Failed, &[])
            .await
            .expect("record committed attempt");
        tx.commit().await.expect("publish committed attempt");
        lease.job
    }
}
