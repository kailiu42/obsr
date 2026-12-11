use std::num::NonZeroU32;
use std::os::unix::fs::MetadataExt as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use md5::{Digest as _, Md5};
use obsr_db::build::binaries::{BinaryKind, BinaryRepository as _, PgBinaries};
use obsr_db::build::jobs::{
    BuildJobRepository as _, BuildJobSelector, BuildJobState, JobLease, NewBuildJob,
    PgBuildJobQueue, PgBuildJobs,
};
use obsr_db::build::meta::{BuildMetaContents, BuildMetaRepository as _, PgBuildMeta};
use obsr_db::build::{SchedulerEpoch, Target, resolve_target};
use obsr_db::dispatch::DispatchQueue as _;
use obsr_db::events::EventConsumer;
use obsr_db::leader::LeaderElector;
use obsr_db::pool::Db;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository as _};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind as PgShardKind,
    StorageShardRepository as _,
};
use obsr_db::testing::{TestDb, expire_build_job_lease};
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions, layout::RepoLayout};
use obsr_model::types::{BuildOutcome, MultibuildName, Prpa};
use obsr_proto::capability::{CapabilityKeyring, CapabilitySigner, CapabilityToken};
use obsr_proto::dataplane::{UPLOAD_CONTENT_TYPE, UPLOAD_OFFSET};
use obsr_proto::worker::v1::{BinaryGrant, CapabilityClaims};
use obsr_solv::Pool;
use obsr_storage_client::server::auth::{
    AuthError, CallerAuthenticator, ServiceTokenVerifier, Verification,
};
use obsr_storage_client::v1::{CommitFile, CommitRequest, CommitResponse};
use obsr_storage_client::{ShardEndpoint, ShardId, ShardKind};
use sha2::Sha256;
use tempfile::TempDir;
use tower::ServiceExt as _;

use super::{Repostore, VolumeSettings, importer};

const PROJECT: &str = "Test:Core";
const PACKAGE: &str = "pkg";
const REPO: &str = "standard";
const ARCH: &str = "x86_64";
const REPO_URL: &str = "/v1/repo/Test:Core/standard/x86_64";
const SRC: &str = "0123456789abcdef0123456789abcdef";
const VERIFY: &str = "fedcba9876543210fedcba9876543210";
const SERVICE: &str = "fixture-service";
const RPM_1: &[u8] = include_bytes!("../tests/data/fixture-1.rpm");
const RPM_2: &[u8] = include_bytes!("../tests/data/fixture-2.rpm");
const RPM_NAME: &str = "obsr-repostore-fixture";
const FULL_NAME: &str = "obsr-repostore-fixture.rpm";

struct InternalService;

impl ServiceTokenVerifier for InternalService {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
        Box::pin(async move {
            if bearer == SERVICE {
                Ok(())
            } else {
                Err(AuthError::InvalidToken)
            }
        })
    }
}

struct Fixture {
    test: TestDb,
    dir: TempDir,
    store: Repostore,
    app: Router,
    target: Target,
    package: MultibuildName,
}

impl Fixture {
    async fn start() -> anyhow::Result<Self> {
        let test = TestDb::start().await;
        let mut tx = test.db().pool().begin().await?;
        let internal_url = "http://repo.test";
        let external_url = "https://gateway.test/repos/main";
        for (kind, internal, external) in [
            (
                PgShardKind::Src,
                "http://src.test",
                "https://gateway.test/src/main",
            ),
            (PgShardKind::Repo, internal_url, external_url),
        ] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "main",
                        internal_url: internal,
                        external_url: external,
                        default: ShardDefault::Promote,
                    },
                )
                .await?;
        }
        let project = PgProjects.create(&mut tx, &PROJECT.parse()?).await?;
        PgProjects
            .replace_meta(
                &mut tx,
                project.id,
                &ProjectMetaSpec {
                    children: ProjectMetaChildren {
                        repositories: vec![RepositorySpec {
                            name: REPO.parse()?,
                            rebuild: None,
                            block: None,
                            linked_build: None,
                            paths: vec![],
                            architectures: vec![ARCH.parse()?],
                        }],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await?;
        PgPackages
            .create(&mut tx, project.id, &PACKAGE.parse()?)
            .await?;
        let prpa = Prpa::new(PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
        let target = resolve_target(&mut tx, &prpa)
            .await?
            .expect("configured target");
        tx.commit().await?;
        let dir = tempfile::tempdir()?;
        let volume = Volume::open(
            dir.path(),
            VolumeIdentity::new("repo", "main"),
            VolumeOptions::default(),
        )
        .await?;
        let keys = CapabilityKeyring::from_pem_entries([(
            "fixture",
            concat!(
                "-----BEGIN PUBLIC KEY-----\n",
                "MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n",
                "-----END PUBLIC KEY-----\n",
            ),
        )])?;
        let store = Repostore::open(
            volume,
            &ShardEndpoint {
                kind: ShardKind::Repository,
                id: ShardId(project.repo_shard_id),
                name: "main".into(),
                internal_url: internal_url.parse()?,
                external_url: external_url.parse()?,
            },
            test.db().clone(),
            CallerAuthenticator::new(keys, InternalService),
            VolumeSettings {
                root: dir.path().to_owned(),
                max_object_bytes: 12 * 1024 * 1024,
            },
        )
        .await?;
        let app = store.router();
        Ok(Self {
            test,
            dir,
            store,
            app,
            target,
            package: PACKAGE.parse()?,
        })
    }

    fn db(&self) -> &Db {
        self.test.db()
    }

    async fn schedule(&self) -> anyhow::Result<JobLease> {
        let db = self.db();
        let arch = &self.target.arch;
        let leadership = LeaderElector::new(db)
            .acquire(&SchedulerEpoch::election_name(arch), "repostore-test")
            .await?
            .expect("own scheduler leadership");
        let mut tx = db.pool().begin().await?;
        let id = PgBuildJobs
            .create(
                &mut tx,
                &SchedulerEpoch {
                    arch: arch.clone(),
                    epoch: leadership.epoch(),
                },
                NewBuildJob {
                    target: &self.target,
                    package_name: &self.package,
                    job_name: "repostore-fixture",
                    srcmd5: &SRC.parse()?,
                    verifymd5: Some(&VERIFY.parse()?),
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
            .await?;
        tx.commit().await?;
        let lease = PgBuildJobQueue::new(db)
            .claim(
                &BuildJobSelector {
                    arch: arch.clone(),
                    host_arch: arch.clone(),
                    session_id: "session".into(),
                },
                1,
                Duration::from_secs(300),
                "worker",
            )
            .await?
            .pop()
            .expect("scheduled fixture job")
            .item
            .lease;
        assert_eq!(lease.job.id, id);
        Ok(lease)
    }

    async fn state(&self, lease: JobLease) -> anyhow::Result<BuildJobState> {
        let mut connection = self.db().pool().acquire().await?;
        Ok(PgBuildJobs
            .locate(&mut connection, lease.job.id)
            .await?
            .expect("locate the scheduled job")
            .state)
    }

    async fn commit(
        &self,
        lease: JobLease,
        outcome: BuildOutcome,
        files: Vec<CommitFile>,
    ) -> Response {
        send(
            &self.app,
            Method::POST,
            &format!("/v1/jobs/{}/{}/commit", lease.job.id, lease.job.attempt),
            SERVICE,
            &[("content-type", "application/json")],
            serde_json::to_vec(&CommitRequest {
                lease_id: lease.lease_id,
                outcome,
                files,
            })
            .expect("encode commit"),
        )
        .await
    }

    async fn stage(&self, lease: JobLease, files: &[(&str, &'static [u8])]) -> Vec<CommitFile> {
        let token = capability(lease, 0, 0);
        let mut manifest = Vec::with_capacity(files.len());
        for &(name, body) in files {
            let response = patch(
                &self.app,
                &upload_path(lease, name),
                token.as_str(),
                "0",
                body,
            )
            .await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT, "staging {name}");
            manifest.push(file(name, body));
        }
        manifest
    }

    async fn stage_rpm(&self, lease: JobLease, rpm: &'static [u8]) -> Vec<CommitFile> {
        self.stage(
            lease,
            &[
                ("payload.rpm", rpm),
                ("meta", b"0123456789abcdef0123456789abcdef  pkg\n"),
                ("logfile", b"build ok\n"),
            ],
        )
        .await
    }

    async fn close(self) {
        drop(self.app);
        drop(self.store);
        self.test.close().await;
    }
}

fn capability(lease: JobLease, age: u64, attempt_offset: u32) -> CapabilityToken {
    // Deterministic test-only Ed25519 key, using the OBSR capability test vector.
    let mut der = [0; 48];
    der[..16].copy_from_slice(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20");
    for (byte, value) in der[16..].iter_mut().zip(0..32) {
        *byte = value;
    }
    let label = ["PRIVATE", "KEY"].join(" ");
    let pem = format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    );
    let signer = CapabilitySigner::from_pkcs8_pem("fixture", &pem).expect("test key");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("valid clock")
        .as_secs()
        - age;
    signer
        .issue(&CapabilityClaims {
            job_id: u64::try_from(lease.job.id.get()).expect("positive job"),
            attempt: lease.job.attempt.get() + attempt_offset,
            lease_id: lease.lease_id.get(),
            worker_id: "worker".into(),
            issued_at: now,
            not_after: now + 300,
            sources: vec![],
            binaries: vec![BinaryGrant {
                project: PROJECT.into(),
                repository: REPO.into(),
                arch: ARCH.into(),
            }],
        })
        .expect("valid capability")
}

fn upload_path(lease: JobLease, name: &str) -> String {
    format!(
        "/repos/main/v1/worker/incoming/{}/{}/{name}",
        lease.job.id, lease.job.attempt
    )
}

fn file(name: &str, body: &[u8]) -> CommitFile {
    use std::fmt::Write as _;
    let hex = |bytes: &[u8]| {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(out, "{byte:02x}").expect("append to string");
        }
        out
    };
    CommitFile {
        name: name.to_owned(),
        size: u64::try_from(body.len()).expect("valid size"),
        md5: hex(&Md5::digest(body)).parse().expect("MD5"),
        sha256: hex(&Sha256::digest(body)).parse().expect("SHA-256"),
    }
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    token: &str,
    headers: &[(&str, &str)],
    body: impl Into<Body>,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    app.clone()
        .oneshot(request.body(body.into()).expect("request"))
        .await
        .expect("router")
}

async fn patch(
    app: &Router,
    path: &str,
    token: &str,
    offset: &str,
    body: impl Into<Body>,
) -> Response {
    send(
        app,
        Method::PATCH,
        path,
        token,
        &[
            (UPLOAD_OFFSET, offset),
            ("content-type", UPLOAD_CONTENT_TYPE),
        ],
        body,
    )
    .await
}

async fn bytes(response: Response) -> Bytes {
    to_bytes(response.into_body(), 256 * 1024)
        .await
        .expect("response body")
}

async fn settlement(response: Response) -> CommitResponse {
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_slice(&bytes(response).await).expect("commit response")
}

#[tokio::test]
async fn resume_commit_and_fence_an_expired_attempt() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let lease = fixture.schedule().await?;
    let token = capability(lease, 0, 0);
    let path = upload_path(lease, "logfile");
    let head = || {
        send(
            &fixture.app,
            Method::HEAD,
            &path,
            token.as_str(),
            &[],
            Body::empty(),
        )
    };
    assert_eq!(head().await.status(), StatusCode::NOT_FOUND);
    for (age, attempt_offset, expected) in [
        (1000, 0, StatusCode::UNAUTHORIZED),
        (0, 1, StatusCode::FORBIDDEN),
    ] {
        let invalid = capability(lease, age, attempt_offset);
        assert_eq!(
            patch(&fixture.app, &path, invalid.as_str(), "0", "bad")
                .await
                .status(),
            expected
        );
    }
    let too_large = vec![b'x'; obsr_storage_client::v1::MAX_UPLOAD_CHUNK_BYTES + 1];
    assert_eq!(
        patch(&fixture.app, &path, token.as_str(), "0", too_large)
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let first = patch(&fixture.app, &path, token.as_str(), "0", "Hello ").await;
    assert_eq!(first.status(), StatusCode::NO_CONTENT);
    let resumed = head().await;
    assert_eq!(resumed.status(), StatusCode::OK);
    assert_eq!(resumed.headers()[UPLOAD_OFFSET], "6");
    let conflict = patch(&fixture.app, &path, token.as_str(), "0", "invalid").await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(conflict.headers()[UPLOAD_OFFSET], "6");
    assert_eq!(
        patch(&fixture.app, &path, token.as_str(), "6", "log\n")
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let correct = file("logfile", b"Hello log\n");
    let other = file("logfile", b"Hello bad\n");
    for bad in [
        CommitFile {
            size: correct.size + 1,
            ..correct.clone()
        },
        CommitFile {
            sha256: other.sha256.clone(),
            ..correct.clone()
        },
        CommitFile {
            md5: other.md5.clone(),
            ..correct.clone()
        },
    ] {
        assert_eq!(
            settlement(fixture.commit(lease, BuildOutcome::Failed, vec![bad]).await).await,
            CommitResponse::Mismatch {
                mismatched: vec!["logfile".to_owned()]
            }
        );
        assert_eq!(fixture.state(lease).await?, BuildJobState::Dispatched);
    }
    assert_eq!(
        settlement(
            fixture
                .commit(lease, BuildOutcome::Failed, vec![correct.clone()])
                .await
        )
        .await,
        CommitResponse::Accepted,
    );
    let conflicting = fixture
        .commit(lease, BuildOutcome::Failed, vec![other])
        .await;
    assert_eq!(conflicting.status(), StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(conflicting).await)?["error"],
        "conflict"
    );
    assert_eq!(
        settlement(
            fixture
                .commit(lease, BuildOutcome::Failed, vec![correct])
                .await
        )
        .await,
        CommitResponse::AlreadyCommitted,
    );
    assert_eq!(
        patch(&fixture.app, &path, token.as_str(), "10", "extra")
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert!(importer::import_one(&fixture.store.state).await?);
    assert_eq!(
        patch(&fixture.app, &path, token.as_str(), "0", "late")
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let mut conn = fixture.db().pool().acquire().await?;
    let fake = PgBuildMeta
        .get(&mut conn, &fixture.target, &fixture.package)
        .await?
        .expect("fake meta")
        .metadata;
    assert!(fake.is_fake);
    assert_eq!(fake.srcmd5.as_str(), VERIFY);
    assert!(
        matches!(fake.contents, BuildMetaContents::Inline(meta) if meta.starts_with(&format!("{VERIFY}  {PACKAGE}\n")))
    );
    drop(conn);

    let expired = fixture.schedule().await?;
    let files = fixture.stage(expired, &[("logfile", b"expired")]).await;
    assert!(expire_build_job_lease(fixture.db().pool(), expired.job.id).await?);
    let denied = fixture.commit(expired, BuildOutcome::Failed, files).await;
    assert_eq!(denied.status(), StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(denied).await)?["error"],
        "fenced"
    );
    let sealed = RepoLayout::job_attempt(expired.job.id, expired.job.attempt)?;
    assert!(!fixture.dir.path().join(sealed.as_str()).exists());
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn rpm_import_updates_full_and_serves_consistent_ranged_representations() -> anyhow::Result<()>
{
    let fixture = Fixture::start().await?;
    let mut last_tag = None;
    for (rpm, expected_version) in [(RPM_1, "1"), (RPM_2, "2")] {
        let lease = fixture.schedule().await?;
        let manifest = fixture.stage_rpm(lease, rpm).await;
        assert_eq!(
            settlement(
                fixture
                    .commit(lease, BuildOutcome::Succeeded, manifest)
                    .await
            )
            .await,
            CommitResponse::Accepted
        );
        let staged_log = send(
            &fixture.app,
            Method::GET,
            &format!("/v1/jobs/{}/{}/_log", lease.job.id, lease.job.attempt),
            SERVICE,
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(staged_log.status(), StatusCode::OK);
        assert_eq!(bytes(staged_log).await, "build ok\n");
        assert!(importer::import_one(&fixture.store.state).await?);
        assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
        let mut conn = fixture.db().pool().acquire().await?;
        let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
        let [entry] = full.as_slice() else {
            panic!("expected one :full entry, got {full:?}")
        };
        assert_eq!(entry.name.as_str(), FULL_NAME);
        let BinaryKind::Package(pkg) = &entry.binary.file.kind else {
            panic!("RPM indexed as a non-package file")
        };
        assert_eq!(pkg.name.as_str(), RPM_NAME);
        assert_eq!(entry.binary.file.sha256, file("payload.rpm", rpm).sha256);
        assert_eq!(entry.binary.file.job_id, lease.job.id);
        drop(conn);

        let repo = fixture.target.repository_id;
        let arch = &fixture.target.arch;
        let full_path = RepoLayout::full(repo, arch)?.join(FULL_NAME)?;
        let package_path =
            RepoLayout::package(repo, arch, &fixture.package)?.join("payload.rpm")?;
        assert_eq!(
            std::fs::metadata(fixture.dir.path().join(full_path.as_str()))?.ino(),
            std::fs::metadata(fixture.dir.path().join(package_path.as_str()))?.ino(),
        );
        let solv_path = format!("{REPO_URL}/_full.solv");
        let response = send(
            &fixture.app,
            Method::GET,
            &solv_path,
            SERVICE,
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let tag = response.headers()[header::ETAG].to_str()?.to_owned();
        assert_ne!(
            last_tag.as_ref(),
            Some(&tag),
            "changed RPM must change generation"
        );
        let mut pool = Pool::new();
        let solv = pool.repo_from_solv("check", &bytes(response).await)?;
        let entries: Vec<_> = pool
            .packages(solv)
            .map(|id| pool.pkg(id).expect("pkg"))
            .collect();
        let [selected] = entries.as_slice() else {
            panic!("expected one package in :full.solv")
        };
        assert_eq!(selected.name(), RPM_NAME);
        let selected = selected.data();
        assert_eq!(selected.version, expected_version);
        assert_eq!(selected.release.as_deref(), Some("1"));
        assert!(
            selected
                .provides
                .iter()
                .any(|provide| provide.starts_with("obsr-fixture-virtual"))
        );
        assert!(
            selected
                .requires
                .iter()
                .any(|require| require.starts_with("obsr-fixture-dependency"))
        );
        assert_eq!(
            send(
                &fixture.app,
                Method::GET,
                &solv_path,
                SERVICE,
                &[("if-none-match", &tag)],
                Body::empty()
            )
            .await
            .status(),
            StatusCode::NOT_MODIFIED
        );
        last_tag = Some(tag);

        let ranged = send(
            &fixture.app,
            Method::GET,
            &format!("{REPO_URL}/_repository/{FULL_NAME}"),
            SERVICE,
            &[("range", "bytes=2-5")],
            Body::empty(),
        )
        .await;
        assert_eq!(ranged.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(bytes(ranged).await, &rpm[2..=5]);
        let binary_path = format!("{REPO_URL}/{PACKAGE}/payload.rpm");
        let entire = send(
            &fixture.app,
            Method::GET,
            &binary_path,
            SERVICE,
            &[("range", "bytes=2-5"), ("if-range", "\"obsolete\"")],
            Body::empty(),
        )
        .await;
        assert_eq!(entire.status(), StatusCode::OK);
        assert!(entire.headers().contains_key("repr-digest"));
        assert_eq!(bytes(entire).await, rpm);
        let head = send(
            &fixture.app,
            Method::HEAD,
            &binary_path,
            SERVICE,
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            head.headers()[header::CONTENT_LENGTH],
            rpm.len().to_string()
        );
        assert!(bytes(head).await.is_empty());
        let unsatisfiable = send(
            &fixture.app,
            Method::GET,
            &format!("{REPO_URL}/{PACKAGE}/payload.rpm"),
            SERVICE,
            &[("range", "bytes=999999999-")],
            Body::empty(),
        )
        .await;
        assert_eq!(unsatisfiable.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        let worker_token = capability(lease, 0, 0);
        let worker_path =
            format!("/repos/main/v1/worker/repo/Test:Core/standard/x86_64/{PACKAGE}/payload.rpm");
        let allowed = send(
            &fixture.app,
            Method::HEAD,
            &worker_path,
            worker_token.as_str(),
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(allowed.status(), StatusCode::OK);
        let outside_grant = worker_path.replace("/standard/", "/other/");
        let denied = send(
            &fixture.app,
            Method::GET,
            &outside_grant,
            worker_token.as_str(),
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let log = send(
            &fixture.app,
            Method::GET,
            &format!("{REPO_URL}/{PACKAGE}/_log?which=succeeded"),
            SERVICE,
            &[("range", "bytes=0-4")],
            Body::empty(),
        )
        .await;
        assert_eq!(log.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(bytes(log).await, "build");
    }
    let events = EventConsumer::register(
        fixture.db().pool(),
        "repostore-tests",
        Some(&["build.finished".into()]),
    )
    .await?;
    let batch = events
        .begin(NonZeroU32::new(4).expect("positive limit"))
        .await?;
    assert_eq!(batch.events().len(), 2);
    drop(batch);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn failed_retry_and_generated_requirements_preserve_the_successful_binary()
-> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let initial = fixture.schedule().await?;
    let files = fixture.stage_rpm(initial, RPM_1).await;
    assert_eq!(
        settlement(
            fixture
                .commit(initial, BuildOutcome::Succeeded, files)
                .await
        )
        .await,
        CommitResponse::Accepted
    );
    assert!(importer::import_one(&fixture.store.state).await?);

    for (outcome, uploaded) in [
        (
            BuildOutcome::Failed,
            &[("logfile", b"failed\n".as_slice())][..],
        ),
        (
            BuildOutcome::Unchanged,
            &[
                ("logfile", b"unchanged\n".as_slice()),
                (
                    "meta",
                    b"0123456789abcdef0123456789abcdef  pkg\n".as_slice(),
                ),
            ],
        ),
        (
            BuildOutcome::GenBuildReqs,
            &[
                ("logfile", b"requirements\n".as_slice()),
                ("_generated_buildreqs", b"BuildRequires: demo\n".as_slice()),
            ],
        ),
    ] {
        let lease = fixture.schedule().await?;
        let manifest = fixture.stage(lease, uploaded).await;
        assert_eq!(
            settlement(fixture.commit(lease, outcome.clone(), manifest).await).await,
            CommitResponse::Accepted
        );
        assert!(importer::import_one(&fixture.store.state).await?);
        assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
        let mut conn = fixture.db().pool().acquire().await?;
        let package_meta = PgBuildMeta
            .get(&mut conn, &fixture.target, &fixture.package)
            .await?
            .expect("metadata");
        let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].binary.file.job_id, initial.job.id);
        let last = send(
            &fixture.app,
            Method::GET,
            &format!("{REPO_URL}/{PACKAGE}/_log"),
            SERVICE,
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(last.status(), StatusCode::OK);
        let last = bytes(last).await;
        match outcome {
            BuildOutcome::Failed => {
                assert!(package_meta.metadata.is_fake);
                assert_eq!(package_meta.metadata.consecutive_failures, 1);
                assert_eq!(last, "failed\n");
            }
            BuildOutcome::Unchanged | BuildOutcome::GenBuildReqs => {
                assert!(!package_meta.metadata.is_fake);
                assert_eq!(package_meta.metadata.consecutive_failures, 0);
                assert!(last.starts_with(b"build ok\n"));
                assert!(std::str::from_utf8(&last)?.contains("returned same result, skipped"));
            }
            _ => unreachable!("only replay outcomes exercised"),
        }
    }
    let requirements = send(
        &fixture.app,
        Method::GET,
        &format!("{REPO_URL}/{PACKAGE}/_generated_buildreqs"),
        SERVICE,
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(requirements.status(), StatusCode::OK);
    assert_eq!(bytes(requirements).await, "BuildRequires: demo\n");
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn import_recovers_after_each_durable_boundary() -> anyhow::Result<()> {
    use importer::CrashPoint::{PackageExchanged, PgCommitted, Prepared};
    let fixture = Fixture::start().await?;
    for point in [Prepared, PgCommitted, PackageExchanged] {
        let lease = fixture.schedule().await?;
        let files = fixture.stage_rpm(lease, RPM_1).await;
        assert_eq!(
            settlement(fixture.commit(lease, BuildOutcome::Succeeded, files).await).await,
            CommitResponse::Accepted
        );
        importer::interrupt_import(&fixture.store.state, point).await?;
        importer::recover(&fixture.store.state).await?;
        if fixture.state(lease).await? == BuildJobState::Finished {
            assert!(importer::import_one(&fixture.store.state).await?);
        }
        assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
        let mut conn = fixture.db().pool().acquire().await?;
        let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].binary.file.job_id, lease.job.id);
        let marker = RepoLayout::package_job(
            fixture.target.repository_id,
            &fixture.target.arch,
            &fixture.package,
        )?;
        let marker = std::fs::read_to_string(fixture.dir.path().join(marker.as_str()))?;
        assert_eq!(
            marker.trim(),
            format!("{}/{}", lease.job.id, lease.job.attempt)
        );
        let sealed = RepoLayout::job_attempt(lease.job.id, lease.job.attempt)?;
        assert!(!fixture.dir.path().join(sealed.as_str()).exists());
        let response = send(
            &fixture.app,
            Method::GET,
            &format!("{REPO_URL}/_repository/{FULL_NAME}"),
            SERVICE,
            &[],
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(bytes(response).await, RPM_1);
    }
    fixture.close().await;
    Ok(())
}
