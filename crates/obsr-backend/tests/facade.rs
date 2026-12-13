use std::net::TcpListener;
use std::time::{Duration, UNIX_EPOCH};

use futures_util::TryStreamExt;
use obsr_backend::{
    Backend, BackendErrorKind, BuildResults, ByteRange, ContentRange, Download, LogSelect,
    LogService, WorkerStatusService,
};
use obsr_db::build::binaries::{
    BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, FullEntry, PgBinaries,
};
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobSelector, JobAttempt, JobLease, NewBuildJob, PgBuildJobQueue,
    PgBuildJobs,
};
use obsr_db::build::workers::{PgWorkers, WorkerAvailability, WorkerHello, WorkerRepository};
use obsr_db::build::{SchedulerEpoch, Target, resolve_target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::LeaderElector;
use obsr_db::redis::{Redis, RedisOptions};
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_db::testing::{TestDb, TestRedis};
use obsr_model::types::{Attempt, BuildOutcome, FileName, JobId, MultibuildName, Producer, Prpa};
use redis::aio::MultiplexedConnection;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "facade/build_control.rs"]
mod build_control;
#[path = "facade/published.rs"]
mod published;
#[cfg(feature = "testing")]
#[path = "facade/repo_shard.rs"]
mod repo_shard;
#[path = "facade/repository_binaries.rs"]
mod repository_binaries;

const TARGET: &str = "Factory/standard/x86_64";
const PACKAGE: &str = "sample:flavor";
const ARTIFACT: &str = "sample-1-1.x86_64.rpm";
const REPOSITORY_NAME: &str = "sample.rpm";
const ARTIFACT_PATH: &str = "/v1/repo/Factory/standard/x86_64/sample:flavor/sample-1-1.x86_64.rpm";
const REPOSITORY_PATH: &str = "/v1/repo/Factory/standard/x86_64/_repository/sample.rpm";
const ARCHIVE_PATH: &str = "/v1/repo/Factory/standard/x86_64/sample:flavor/_log";

// INFO counters are server-wide when live log tests share an external Valkey.
static LIVE_LOG_TEST_LOCK: Mutex<()> = Mutex::const_new(());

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
        origin: BinaryOrigin::Job {
            id: JobId::new(3),
            attempt: Attempt::new(1),
        },
    };
    let producer = Producer::Package(fixture.package.clone());
    let mut tx = fixture.db.db().pool().begin().await.expect("index write");
    let generation = PgBinaries
        .replace_package_results(
            &mut tx,
            &fixture.target,
            &producer,
            std::slice::from_ref(&file),
            Some(0),
        )
        .await
        .expect("index artifact");
    let stored = PgBinaries
        .list_package(&mut tx, &fixture.target, &producer)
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

#[tokio::test]
async fn live_log_preserves_attempt_and_offsets_until_the_job_settles() {
    let _guard = LIVE_LOG_TEST_LOCK.lock().await;
    let shard = MockServer::start().await;
    let mut fixture = Fixture::start(&shard).await;
    let valkey = TestRedis::start().await;
    let redis = valkey.redis();
    fixture.enqueue_jobs(&[&fixture.package]).await;
    let lease = fixture.claim_job("worker").await;
    let job = lease.job.id.to_string();
    for (offset, bytes) in [(0, b"abcd".as_slice()), (4, b"efgh"), (10, b"klm")] {
        redis
            .append_log(&job, lease.job.attempt.get(), offset, bytes)
            .await
            .expect("write live log chunk");
    }
    let end = redis
        .log_end(&job, lease.job.attempt.get())
        .await
        .expect("read end of the live stream");
    assert_eq!(end, Some(13));

    let assert_empty = async |backend: &Backend, start, limit, expected_end| {
        let log = backend
            .live_log(&fixture.prpa, &fixture.package, start, limit)
            .await
            .expect("query active attempt")
            .expect("an active attempt must not fall back to the archive");
        assert_eq!(log.job, lease.job);
        assert_eq!(log.offset, start);
        assert!(log.data.is_empty(), "read from {start} with limit {limit}");
        assert_eq!(
            log.end, expected_end,
            "read from {start} with limit {limit}"
        );
    };
    assert_empty(&fixture.backend, 2, 4, None).await;
    fixture.backend = fixture.backend.with_redis(redis.clone());

    for (start, limit, offset, bytes) in [
        (2, 4, 2, b"cdef".as_slice()),
        (4, 8, 4, b"efgh"),
        (8, 2, 10, b"kl"),
        (11, 8, 11, b"lm"),
    ] {
        let log = fixture
            .backend
            .live_log(&fixture.prpa, &fixture.package, start, limit)
            .await
            .expect("query active attempt")
            .expect("read available bytes from active attempt");
        assert_eq!(log.job, lease.job);
        assert_eq!(log.offset, offset, "read starting at {start}");
        assert_eq!(log.data, bytes, "read starting at {start}");
        assert_eq!(log.end, end, "read starting at {start}");
    }
    assert_empty(&fixture.backend, 13, 4, end).await;
    assert_empty(&fixture.backend, 15, 4, end).await;
    assert_empty(&fixture.backend, 2, 0, end).await;

    // Keep the port reserved without answering any Valkey commands.
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve unresponsive address");
    let address = listener.local_addr().expect("bound listener address");
    let unavailable = Redis::new(
        format!("redis://{address}/").as_str(),
        RedisOptions {
            command_timeout: Duration::from_millis(50),
            ..RedisOptions::default()
        },
    )
    .expect("configure unresponsive live log client");
    let offline_backend = fixture.backend.clone().with_redis(unavailable);
    assert_empty(&offline_backend, 2, 4, None).await;
    drop(listener);

    let expiring = Redis::new(
        valkey.url(),
        RedisOptions {
            key_prefix: valkey.key_prefix().to_owned(),
            log_ttl: Duration::from_millis(1),
            ..RedisOptions::default()
        },
    )
    .expect("configure short live log retention");
    assert!(
        expiring
            .finish_log(&job, lease.job.attempt.get())
            .await
            .expect("set live log expiration")
    );
    timeout(Duration::from_secs(2), async {
        while redis
            .log_end(&job, lease.job.attempt.get())
            .await
            .expect("check whether the live stream expired")
            .is_some()
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("live stream expires");
    assert_empty(&fixture.backend, 2, 4, None).await;

    redis
        .append_log(&job, lease.job.attempt.get(), 0, b"retained")
        .await
        .expect("restore bytes before settlement");
    fixture.settle_job(lease).await;
    assert!(
        fixture
            .backend
            .live_log(&fixture.prpa, &fixture.package, 0, 4)
            .await
            .expect("query settled attempt")
            .is_none(),
        "a retained stream for a committed attempt is not a live log"
    );

    fixture.db.db().pool().close().await;
    assert!(
        fixture
            .backend
            .live_log(&fixture.prpa, &fixture.package, 0, 0)
            .await
            .is_err(),
        "a closed PostgreSQL pool must not allow an archive fallback"
    );
    valkey.close().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn live_log_reads_near_the_tail_with_bounded_valkey_commands() {
    const CHUNKS: usize = 2_000;
    const CHUNK_BYTES: usize = 16;
    const LOG_BYTES: usize = CHUNKS * CHUNK_BYTES;

    let _guard = LIVE_LOG_TEST_LOCK.lock().await;
    let shard = MockServer::start().await;
    let mut fixture = Fixture::start(&shard).await;
    let valkey = TestRedis::start().await;
    let redis = valkey.redis();
    fixture.enqueue_jobs(&[&fixture.package]).await;
    let lease = fixture.claim_job("worker").await;
    let job = lease.job.id.to_string();

    let mut expected = Vec::with_capacity(LOG_BYTES);
    for index in 0..CHUNKS {
        let bytes = (index as u128).to_le_bytes();
        redis
            .append_log(&job, lease.job.attempt.get(), expected.len() as u64, &bytes)
            .await
            .expect("write live log chunk");
        expected.extend_from_slice(&bytes);
    }
    fixture.backend = fixture.backend.with_redis(redis.clone());

    let mut connection = redis::Client::open(valkey.url())
        .expect("configure Valkey commandstats client")
        .get_multiplexed_async_connection()
        .await
        .expect("connect to Valkey for commandstats");
    for (start, limit, max_calls) in [(LOG_BYTES - 40, 4096, 2), (0, LOG_BYTES, 20), (0, 40, 3)] {
        let before = stream_range_calls(&mut connection).await;
        let log = fixture
            .backend
            .live_log(&fixture.prpa, &fixture.package, start as u64, limit)
            .await
            .expect("query active attempt")
            .expect("read available bytes from active attempt");
        let calls = stream_range_calls(&mut connection).await - before;

        assert_eq!(log.job, lease.job);
        assert_eq!(log.offset, start as u64, "read starting at {start}");
        let read_end = start + limit.min(LOG_BYTES - start);
        assert_eq!(
            log.data,
            expected[start..read_end],
            "read starting at {start}"
        );
        assert_eq!(log.end, Some(LOG_BYTES as u64), "read starting at {start}");
        assert!(
            calls <= max_calls,
            "read from {start} with limit {limit} used {calls} range commands; expected at most {max_calls}"
        );
    }

    valkey.close().await;
    fixture.db.close().await;
}

async fn stream_range_calls(connection: &mut MultiplexedConnection) -> u64 {
    let stats: String = redis::cmd("INFO")
        .arg("commandstats")
        .query_async(connection)
        .await
        .expect("read Valkey commandstats");
    stats
        .lines()
        .filter_map(|line| {
            let (command, fields) = line.split_once(':')?;
            if !matches!(command, "cmdstat_xrange" | "cmdstat_xrevrange") {
                return None;
            }
            let count = fields
                .split(',')
                .find_map(|field| field.strip_prefix("calls="))
                .expect("Valkey commandstats includes the call count");
            Some(
                count
                    .parse::<u64>()
                    .expect("parse Valkey command call count"),
            )
        })
        .sum()
}

#[tokio::test]
async fn worker_status_combines_heartbeats_slots_assignments_and_queue_counts() {
    let shard = MockServer::start().await;
    let mut fixture = Fixture::start(&shard).await;
    let valkey = TestRedis::start().await;
    let mut tx = fixture
        .db
        .db()
        .pool()
        .begin()
        .await
        .expect("register workers");
    for (worker_id, slots) in [
        ("away", 1),
        ("busy", 1),
        ("down", 1),
        ("idle", 1),
        ("partial", 2),
    ] {
        PgWorkers
            .register(
                &mut tx,
                &WorkerHello {
                    worker_id: worker_id.to_owned(),
                    pool: "default".to_owned(),
                    host_arch: fixture.prpa.arch().clone(),
                    build_arches: vec![fixture.prpa.arch().clone()],
                    hardware: None,
                    sandbox: "kvm".to_owned(),
                    host_labels: Vec::new(),
                    linux: None,
                    worker_version: "test".to_owned(),
                    protocol_revision: 1,
                    slots,
                },
                "facade-worker-pool",
            )
            .await
            .expect("store worker registration");
    }
    PgWorkers
        .set_disabled(
            &mut tx,
            "away",
            WorkerAvailability::Disabled { reason: None },
        )
        .await
        .expect("disable a connected worker");
    tx.commit().await.expect("publish worker registrations");

    let partial = "partial:flavor".parse().expect("second build package");
    let waiting = "waiting".parse().expect("waiting package");
    fixture
        .enqueue_jobs(&[&fixture.package, &partial, &waiting])
        .await;
    let started = fixture.claim_job("busy").await;
    let mut tx = fixture.db.db().pool().begin().await.expect("start build");
    PgBuildJobs
        .mark_started(&mut tx, started)
        .await
        .expect("mark claimed build started");
    tx.commit().await.expect("publish job start");
    fixture.claim_job("partial").await;

    for worker in ["away", "busy", "idle", "partial"] {
        valkey
            .redis()
            .set_heartbeat(worker, "{}")
            .await
            .expect("mark worker present");
    }

    fixture.backend = fixture.backend.with_redis(valkey.redis().clone());
    let status = fixture
        .backend
        .worker_status()
        .await
        .expect("read worker status");
    assert_eq!(
        status.clients,
        Some(3),
        "count a partially busy worker once"
    );
    assert_eq!(
        status
            .idle
            .iter()
            .map(|worker| worker.worker_id.as_str())
            .collect::<Vec<_>>(),
        ["idle", "partial"]
    );
    assert_eq!(status.building.len(), 2);
    for (building, (worker, package)) in status
        .building
        .iter()
        .zip([("busy", &fixture.package), ("partial", &partial)])
    {
        assert_eq!(building.worker_id, worker);
        assert_eq!(building.package.value(), Some(package));
        assert_eq!(building.project.value(), Some(fixture.prpa.project()));
        assert_eq!(building.repository.value(), Some(fixture.prpa.repository()));
        assert_eq!(&building.arch, fixture.prpa.arch());
        assert_eq!(&building.host_arch, fixture.prpa.arch());
        assert!(building.start_time > 0, "missing assignment timestamp");
        assert!(building.uri.is_none(), "do not expose internal worker URLs");
    }
    assert_eq!(
        status
            .down
            .iter()
            .map(|worker| worker.worker_id.as_str())
            .collect::<Vec<_>>(),
        ["down"]
    );
    assert_eq!(
        status
            .away
            .iter()
            .map(|worker| worker.worker_id.as_str())
            .collect::<Vec<_>>(),
        ["away"]
    );
    assert_eq!(
        status.waiting,
        [obsr_model::xml::worker::WorkerJobCount {
            arch: fixture.prpa.arch().clone(),
            jobs: 1,
        }]
    );
    valkey.close().await;
    fixture.db.close().await;
}

struct Fixture {
    db: TestDb,
    backend: Backend,
    _token: Option<tempfile::NamedTempFile>,
    prpa: Prpa,
    target: Target,
    package: MultibuildName,
}

impl Fixture {
    async fn start(shard: &MockServer) -> Self {
        let db = TestDb::start().await;
        let mut tx = db.db().pool().begin().await.expect("start shard setup");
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
        tx.commit().await.expect("publish fixture shards");
        let token = tempfile::NamedTempFile::new().expect("service token file");
        std::fs::write(token.path(), "facade-test-token").expect("write service token");
        let backend =
            Backend::connect(db.db().clone(), token.path()).expect("connect fixture backend");
        Self::with_registered_shards(db, backend, Some(token)).await
    }

    async fn with_registered_shards(
        db: TestDb,
        backend: Backend,
        token: Option<tempfile::NamedTempFile>,
    ) -> Self {
        let prpa: Prpa = TARGET.parse().expect("repository target");
        let mut tx = db.db().pool().begin().await.expect("start target setup");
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
        Self {
            db,
            backend,
            _token: token,
            prpa,
            target,
            package: PACKAGE.parse().expect("multibuild package"),
        }
    }

    async fn commit_job(&self) -> JobAttempt {
        self.enqueue_jobs(&[&self.package]).await;
        let lease = self.claim_job("worker").await;
        self.settle_job(lease).await;
        lease.job
    }

    async fn enqueue_jobs(&self, packages: &[&MultibuildName]) {
        let arch = self.prpa.arch();
        let leader = LeaderElector::new(self.db.db())
            .acquire(&SchedulerEpoch::election_name(arch), "facade-test")
            .await
            .expect("start scheduler leader")
            .expect("become scheduler leader");
        let mut tx = self.db.db().pool().begin().await.expect("schedule job");
        let epoch = SchedulerEpoch {
            arch: arch.clone(),
            epoch: leader.epoch(),
        };
        let srcmd5 = "0123456789abcdef0123456789abcdef"
            .parse()
            .expect("source checksum");
        let meta_md5 = obsr_db::build::meta::meta_md5("");
        for &package in packages {
            PgBuildJobs
                .create(
                    &mut tx,
                    &epoch,
                    NewBuildJob {
                        target: &self.target,
                        package_name: package,
                        job_name: package.as_str(),
                        srcmd5: &srcmd5,
                        meta: "",
                        meta_md5: &meta_md5,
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
        }
        tx.commit().await.expect("publish queued job");
    }

    async fn claim_job(&self, worker: &str) -> JobLease {
        let arch = self.prpa.arch();
        PgBuildJobQueue::new(self.db.db())
            .claim(
                &BuildJobSelector {
                    arch: arch.clone(),
                    host_arch: arch.clone(),
                    session_id: format!("session-{worker}"),
                },
                1,
                Duration::from_secs(30),
                worker,
            )
            .await
            .expect("claim scheduled job")
            .pop()
            .expect("ready job")
            .item
            .lease
    }

    async fn settle_job(&self, lease: JobLease) {
        let mut tx = self.db.db().pool().begin().await.expect("settle job");
        PgBuildJobs
            .commit_result(&mut tx, lease, &BuildOutcome::Failed, &[])
            .await
            .expect("record committed attempt");
        tx.commit().await.expect("publish committed attempt");
    }
}
