mod attempt_logs;
mod cpio_view;
mod followup;
mod full_formats;
mod meta;
mod published;
#[path = "../tests/repository.rs"]
mod repository;
mod scc;
#[path = "../tests/signing.rs"]
mod signing;
mod transfer;
mod wipe;
mod yocto;

use std::num::{NonZeroU32, NonZeroU64};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use md5::{Digest as _, Md5};
use obsr_db::build::binaries::{BinaryKind, BinaryRepository as _, PgBinaries};
use obsr_db::build::jobs::{
    BuildJobRepository as _, BuildJobSelector, BuildJobState, JobAttempt, JobLease, NewBuildJob,
    PgBuildJobQueue, PgBuildJobs,
};
use obsr_db::build::meta::{BuildMetaContents, BuildMetaRepository as _, PgBuildMeta, meta_md5};
use obsr_db::build::provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch};
use obsr_db::build::telemetry::package_history;
use obsr_db::build::{SchedulerEpoch, Target, resolve_target};
use obsr_db::dispatch::DispatchQueue as _;
use obsr_db::events::{EventBatch, EventConsumer};
use obsr_db::leader::LeaderElector;
use obsr_db::pool::Db;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository as _};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind as PgShardKind, ShardMatcher,
    ShardRule, StorageShardRepository as _,
};
use obsr_db::testing::{TestDb, expire_build_job_lease};
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions, layout::RepoLayout};
use obsr_model::events::{BuildFinishedV1, EventPayload as _};
use obsr_model::types::{
    BuildOutcome, FailureClass, FailureResolution, JobId, MultibuildName, Prpa, ResourceTelemetry,
    ResourceVector, RetryState, RevSpec,
};
use obsr_proto::capability::{CapabilityKeyring, CapabilitySigner, CapabilityToken};
use obsr_proto::dataplane::{REPR_DIGEST, UPLOAD_CONTENT_TYPE, UPLOAD_OFFSET};
use obsr_proto::worker::v1::{BinaryGrant, CapabilityClaims};
use obsr_solv::Pool;
use obsr_storage_client::server::auth::{
    AuthError, CallerAuthenticator, ServiceTokenVerifier, Verification,
};
use obsr_storage_client::v1::{
    CommitFile, CommitRequest, CommitResponse, OBSR_BINARY_NAME, OBSR_FULL_GENERATION,
    encode_repr_digest,
};
use obsr_storage_client::{ShardEndpoint, ShardId, ShardKind};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::time::{sleep, timeout};
use tower::ServiceExt as _;

use super::{EvidenceSettings, Repostore, VolumeSettings, importer};

const PROJECT: &str = "Test:Core";
const PACKAGE: &str = "pkg";
const REPO: &str = "standard";
const ARCH: &str = "x86_64";
const REPO_URL: &str = "/v1/repo/Test:Core/standard/x86_64";
const REMOTE_PROJECT: &str = "Test:Remote";
const REMOTE_REPO_URL: &str = "/v1/repo/Test:Remote/standard/x86_64";
const SRC: &str = "0123456789abcdef0123456789abcdef";
const VERIFY: &str = "fedcba9876543210fedcba9876543210";
const SERVICE: &str = "fixture-service";
const RPM_1: &[u8] = include_bytes!("../tests/data/fixture-1.rpm");
const RPM_2: &[u8] = include_bytes!("../tests/data/fixture-2.rpm");
const RPM_NAME: &str = "obsr-repostore-fixture";
const FULL_NAME: &str = "obsr-repostore-fixture.rpm";
const FIRST_LOG: &[u8] = b"first build ok\n";
const SECOND_LOG: &[u8] = b"later build ok\n";
const VIEW_TIMEOUT: Duration = Duration::from_secs(30);
const EVENT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OBJECT_BYTES: u64 = 12 * 1024 * 1024;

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
    workspace: TempDir,
    store: Repostore,
    app: Router,
    target: Target,
    package: MultibuildName,
    package_id: i64,
}

impl Fixture {
    async fn start() -> anyhow::Result<Self> {
        Self::start_with_max_object_bytes(MAX_OBJECT_BYTES).await
    }

    async fn start_with_max_object_bytes(max_object_bytes: u64) -> anyhow::Result<Self> {
        Self::start_with_settings(max_object_bytes, None, Default::default()).await
    }

    async fn start_with_evidence(max_bytes: NonZeroU64) -> anyhow::Result<Self> {
        Self::start_with_settings(MAX_OBJECT_BYTES, Some(max_bytes), Default::default()).await
    }

    async fn start_with_settings(
        max_object_bytes: u64,
        evidence_max_bytes: Option<NonZeroU64>,
        pesign: obsr_config::components::PesignPolicy,
    ) -> anyhow::Result<Self> {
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
        let remote = PgStorageShards
            .register_shard(
                &mut tx,
                NewStorageShard {
                    kind: PgShardKind::Repo,
                    name: "remote",
                    internal_url: "http://repo-remote.test",
                    external_url: "https://gateway.test/repos/remote",
                    default: ShardDefault::Keep,
                },
            )
            .await?;
        PgStorageShards
            .replace_rules(
                &mut tx,
                PgShardKind::Repo,
                &[ShardRule {
                    matcher: ShardMatcher::Prefix(REMOTE_PROJECT),
                    shard_id: remote.id,
                }],
            )
            .await?;
        let project = PgProjects.create(&mut tx, &PROJECT.parse()?).await?;
        let remote_project = PgProjects.create(&mut tx, &REMOTE_PROJECT.parse()?).await?;
        let spec = ProjectMetaSpec {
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
        };
        for id in [project.id, remote_project.id] {
            PgProjects.replace_meta(&mut tx, id, &spec).await?;
        }
        let package = PgPackages
            .create(&mut tx, project.id, &PACKAGE.parse()?)
            .await?;
        let prpa = Prpa::new(PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
        let target = resolve_target(&mut tx, &prpa)
            .await?
            .expect("configured target");
        tx.commit().await?;
        let workspace = tempfile::tempdir()?;
        let dir = tempfile::tempdir_in(workspace.path())?;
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
                max_object_bytes,
                pesign,
                plan_cache: None,
                evidence: evidence_max_bytes.map(|max_bytes| EvidenceSettings {
                    root: workspace.path().join("evidence"),
                    max_bytes,
                }),
            },
        )
        .await?;
        let app = store.router();
        Ok(Self {
            test,
            dir,
            workspace,
            store,
            app,
            target,
            package: PACKAGE.parse()?,
            package_id: package.id,
        })
    }

    fn db(&self) -> &Db {
        self.test.db()
    }

    fn evidence_root(&self) -> PathBuf {
        self.workspace.path().join("evidence")
    }

    fn archived_attempt(&self, lease: JobLease) -> PathBuf {
        self.evidence_root()
            .join(lease.job.id.to_string())
            .join(lease.job.attempt.to_string())
    }

    fn assert_evidence(&self, lease: JobLease, submitted: &[(&str, &[u8])]) -> anyhow::Result<()> {
        let archive = self.archived_attempt(lease);
        let mut submitted = submitted.to_vec();
        submitted.sort_unstable_by_key(|&(name, _)| name);
        let files: Vec<_> = submitted
            .into_iter()
            .map(|(name, body)| {
                assert_eq!(
                    std::fs::read(archive.join("files").join(name))?,
                    body,
                    "{name}",
                );
                Ok(serde_json::json!({
                    "name": name,
                    "size": body.len(),
                    "sha256": hex::encode(Sha256::digest(body)),
                }))
            })
            .collect::<anyhow::Result<_>>()?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(archive.join("manifest.json"))?)?;
        assert_eq!(
            manifest,
            serde_json::json!({
                "version": 1,
                "job_id": lease.job.id.get(),
                "attempt": lease.job.attempt.get(),
                "files": files,
            }),
        );
        Ok(())
    }

    async fn schedule(&self) -> anyhow::Result<JobLease> {
        self.schedule_with_meta(&format!("{VERIFY}  {PACKAGE}\n{SRC}  dependency\n"))
            .await
    }

    async fn schedule_with_meta(&self, meta: &str) -> anyhow::Result<JobLease> {
        self.schedule_job(meta, false, "<buildinfo/>").await
    }

    async fn schedule_job(
        &self,
        meta: &str,
        sign: bool,
        buildinfo: &str,
    ) -> anyhow::Result<JobLease> {
        self.schedule_job_from_revision(meta, sign, buildinfo, None)
            .await
    }

    async fn schedule_job_from_revision(
        &self,
        meta: &str,
        sign: bool,
        buildinfo: &str,
        rev: Option<&RevSpec>,
    ) -> anyhow::Result<JobLease> {
        let db = self.db();
        let arch = &self.target.arch;
        let leadership = LeaderElector::new(db)
            .acquire(&SchedulerEpoch::election_name(arch), "repostore-test")
            .await?
            .expect("own scheduler leadership");
        let mut tx = db.pool().begin().await?;
        let id = PgBuildJobs
            .create_with_producer(
                &mut tx,
                &SchedulerEpoch {
                    arch: arch.clone(),
                    epoch: leadership.epoch(),
                },
                NewBuildJob {
                    recipe_type: None,
                    recipe_max_jobs: None,
                    target: &self.target,
                    package_name: &self.package,
                    job_name: "repostore-fixture",
                    srcmd5: &SRC.parse()?,
                    meta,
                    meta_md5: &meta_md5(meta),
                    verifymd5: Some(&VERIFY.parse()?),
                    rev,
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo,
                    sign,
                    dispatch_score: 0.0,
                },
                self.package_id,
            )
            .await?;
        tx.commit().await?;
        let lease = self.claim().await?;
        assert_eq!(lease.job.id, id);
        Ok(lease)
    }

    async fn claim(&self) -> anyhow::Result<JobLease> {
        self.claim_using(PgBuildJobQueue::new(self.db())).await
    }

    async fn claim_using(&self, queue: PgBuildJobQueue) -> anyhow::Result<JobLease> {
        let arch = &self.target.arch;
        Ok(queue
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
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
            .lease)
    }

    async fn assert_provenance(
        &self,
        conn: &mut sqlx::PgConnection,
        job: JobAttempt,
        files: &[(i64, &CommitFile)],
    ) -> anyhow::Result<()> {
        let evidence: Vec<_> = files
            .iter()
            .map(|(id, file)| BinaryEvidence {
                binary_id: *id,
                target: &self.target,
                producer: &self.package,
                sha256: &file.sha256,
                size: file.size,
                job: Some(job),
            })
            .collect();
        let matched = PgBinaryProvenance.verify(conn, &evidence).await?;
        assert_eq!(
            matched,
            vec![
                ProvenanceMatch::Verified {
                    package_id: self.package_id,
                    job,
                };
                files.len()
            ],
            "provenance for indexed files: {evidence:?}",
        );
        Ok(())
    }

    async fn make_legacy(&self, job: JobId) -> anyhow::Result<()> {
        let result =
            sqlx::query("UPDATE build_jobs SET meta = NULL, meta_md5 = NULL WHERE id = $1")
                .bind(job.get())
                .execute(self.db().pool())
                .await?;
        assert_eq!(result.rows_affected(), 1);
        Ok(())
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
        self.commit_with_resolution(lease, outcome, files, None, None)
            .await
    }

    async fn commit_with_resolution(
        &self,
        lease: JobLease,
        outcome: BuildOutcome,
        files: Vec<CommitFile>,
        telemetry: Option<ResourceTelemetry>,
        resolution: Option<FailureResolution>,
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
                telemetry,
                resolution,
                yocto_output: None,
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

    async fn commit_rpm(&self, rpm: &'static [u8], log: &'static [u8]) -> anyhow::Result<JobLease> {
        let lease = self.schedule().await?;
        let files = self
            .stage(
                lease,
                &[
                    ("payload.rpm", rpm),
                    ("meta", b"0123456789abcdef0123456789abcdef  pkg\n"),
                    ("logfile", log),
                ],
            )
            .await;
        assert_eq!(
            settlement(self.commit(lease, BuildOutcome::Succeeded, files).await).await,
            CommitResponse::Accepted,
        );
        Ok(lease)
    }

    async fn download(&self, path: &str) -> Response {
        send(&self.app, Method::GET, path, SERVICE, &[], Body::empty()).await
    }

    fn journal_dir(&self, lease: JobLease) -> anyhow::Result<PathBuf> {
        let tmp = RepoLayout::tmp(self.target.repository_id, &self.target.arch)?;
        let attempt = tmp.join(&format!("{}.{}", lease.job.id, lease.job.attempt))?;
        Ok(self.dir.path().join(attempt.as_str()))
    }

    async fn generation(&self) -> anyhow::Result<i64> {
        let mut conn = self.db().pool().acquire().await?;
        Ok(PgBinaries.full_generation(&mut conn, &self.target).await?)
    }

    async fn rpm_validators(&self) -> anyhow::Result<(String, String)> {
        let mut conn = self.db().pool().acquire().await?;
        let entries = PgBinaries.list_full(&mut conn, &self.target).await?;
        let [entry] = entries.as_slice() else {
            panic!("expected one :full entry, got {entries:?}");
        };
        let sha = entry.binary.file.sha256.as_str();
        let mut digest = [0; 32];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&sha[2 * i..2 * i + 2], 16)?;
        }
        Ok((format!("\"{sha}\""), encode_repr_digest(&digest)))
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
            binaries: vec![BinaryGrant {
                project: PROJECT.into(),
                repository: REPO.into(),
                arch: ARCH.into(),
            }],
            ..CapabilityClaims::default()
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

fn large_meta(srcmd5: &str, dependency: &str) -> String {
    use std::fmt::Write as _;

    const DEPENDENCY_BYTES: usize = 70 * 1024;
    let mut meta = String::with_capacity(DEPENDENCY_BYTES + srcmd5.len() + PACKAGE.len() + 3);
    writeln!(meta, "{srcmd5}  {PACKAGE}").expect("append metadata header");
    let line = format!("{SRC}  dependency/{dependency}\n");
    for _ in 0..DEPENDENCY_BYTES / line.len() {
        meta.push_str(&line);
    }
    meta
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
async fn telemetry_is_archived_on_acceptance_but_excluded_from_the_seal() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let lease = fixture.schedule().await?;
    let files = fixture.stage(lease, &[("logfile", FIRST_LOG)]).await;
    let first = ResourceTelemetry {
        main_wall_ms: Some(75),
        failure_class: Some(FailureClass::DiskStrong),
        evidence: Some("first observation".into()),
        ..ResourceTelemetry::default()
    };
    let retry = ResourceTelemetry {
        main_wall_ms: Some(100),
        evidence: Some("retry observation".into()),
        ..ResourceTelemetry::default()
    };
    for (telemetry, expected) in [
        (first.clone(), CommitResponse::Accepted),
        (retry, CommitResponse::AlreadyCommitted),
    ] {
        let response = fixture
            .commit_with_resolution(
                lease,
                BuildOutcome::Failed,
                files.clone(),
                Some(telemetry),
                None,
            )
            .await;
        assert_eq!(settlement(response).await, expected);
    }
    let manifest_path = RepoLayout::job_manifest(lease.job.id, lease.job.attempt)?;
    let manifest = std::fs::read(fixture.dir.path().join(manifest_path.as_str()))?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest)?;
    assert_eq!(
        manifest,
        serde_json::json!({"lease_id": lease.lease_id, "outcome": "failed", "files": files}),
    );
    let mut connection = fixture.db().pool().acquire().await?;
    let rows = package_history(&mut connection, &fixture.target, &fixture.package, 10).await?;
    let [row] = rows.as_slice() else {
        panic!("expected one observation for the accepted attempt, got {rows:?}");
    };
    assert_eq!(row.job, lease.job);
    assert_eq!(row.outcome, BuildOutcome::Failed);
    assert_eq!(row.observations, first);
    drop(connection);
    assert!(importer::import_package(&fixture.store.state).await?);
    assert!(!fixture.evidence_root().try_exists()?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn resource_retry_discards_the_seal_and_a_duplicate_finishes_interrupted_cleanup()
-> anyhow::Result<()> {
    let fixture = Fixture::start_with_evidence(NonZeroU64::new(4096).unwrap()).await?;
    let first = fixture.schedule().await?;
    let files = fixture.stage(first, &[("logfile", FIRST_LOG)]).await;
    let retry = FailureResolution::Retry {
        state: RetryState {
            resource_retries: 1,
            ..RetryState::default()
        },
        floor: ResourceVector {
            cpu_millis: 2_000,
            memory_bytes: 4 << 30,
            disk_bytes: 8 << 30,
        },
        jobs_cap: NonZeroU32::new(2).expect("nonzero jobs cap"),
        reason: "increase memory".into(),
    };
    let response = fixture
        .commit_with_resolution(
            first,
            BuildOutcome::Failed,
            files.clone(),
            None,
            Some(retry.clone()),
        )
        .await;
    assert_eq!(settlement(response).await, CommitResponse::Requeued);
    assert_eq!(fixture.state(first).await?, BuildJobState::Scheduled);
    let sealed = RepoLayout::job_attempt(first.job.id, first.job.attempt)?;
    let sealed = fixture.dir.path().join(sealed.as_str());
    let incoming = RepoLayout::incoming_attempt(first.job.id, first.job.attempt)?;
    let incoming = fixture.dir.path().join(incoming.as_str());
    assert!(!sealed.exists());
    assert!(!incoming.exists());
    assert!(!fixture.archived_attempt(first).try_exists()?);
    assert!(!importer::import_package(&fixture.store.state).await?);

    // Model an interruption after settlement but before removal of the sealed tree.
    std::fs::create_dir_all(sealed.join("files"))?;
    std::fs::write(sealed.join("files/logfile"), FIRST_LOG)?;
    for _ in 0..2 {
        assert_eq!(
            settlement(
                fixture
                    .commit(first, BuildOutcome::Failed, files.clone())
                    .await
            )
            .await,
            CommitResponse::AlreadyCommitted,
        );
        assert!(!sealed.exists());
        assert!(!incoming.exists());
        assert!(!fixture.archived_attempt(first).try_exists()?);
    }

    let second = fixture.claim().await?;
    assert_eq!(second.job.id, first.job.id);
    assert_eq!(second.job.attempt.get(), first.job.attempt.get() + 1);
    let stale = fixture.commit(first, BuildOutcome::Failed, files).await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(stale).await)?["error"],
        "fenced"
    );
    let files = fixture.stage(second, &[("logfile", SECOND_LOG)]).await;
    // The same retry decision cannot spend the already-consumed allowance again.
    let response = fixture
        .commit_with_resolution(
            second,
            BuildOutcome::Failed,
            files.clone(),
            None,
            Some(retry),
        )
        .await;
    assert_eq!(settlement(response).await, CommitResponse::Accepted);
    assert_eq!(fixture.state(second).await?, BuildJobState::Finished);
    assert_eq!(
        settlement(
            fixture
                .commit(second, BuildOutcome::Failed, files.clone())
                .await
        )
        .await,
        CommitResponse::AlreadyCommitted,
    );
    let manifest = RepoLayout::job_manifest(second.job.id, second.job.attempt)?;
    let manifest = std::fs::read(fixture.dir.path().join(manifest.as_str()))?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&manifest)?,
        serde_json::json!({"lease_id": second.lease_id, "outcome": "failed", "files": files}),
    );
    assert!(importer::import_package(&fixture.store.state).await?);
    assert!(!fixture.archived_attempt(first).try_exists()?);
    fixture.assert_evidence(second, &[("logfile", SECOND_LOG)])?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn resume_commit_and_fence_an_expired_attempt() -> anyhow::Result<()> {
    let fixture = Fixture::start_with_evidence(NonZeroU64::new(4096).unwrap()).await?;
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
        assert!(!fixture.archived_attempt(lease).try_exists()?);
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
    assert!(importer::import_package(&fixture.store.state).await?);
    fixture.assert_evidence(lease, &[("logfile", b"Hello log\n")])?;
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
    assert!(!fixture.archived_attempt(expired).try_exists()?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn evidence_budget_evicts_old_attempts_without_affecting_import() -> anyhow::Result<()> {
    const OLD_LOG: &[u8] = &[b'a'; 1100];
    const NEW_LOG: &[u8] = &[b'b'; 1100];
    const OVERSIZED_LOG: &[u8] = &[b'x'; 2049];

    let fixture = Fixture::start_with_evidence(NonZeroU64::new(2048).unwrap()).await?;
    let mut previous = None;
    for log in [OLD_LOG, NEW_LOG] {
        let lease = fixture.schedule().await?;
        let files = fixture.stage(lease, &[("logfile", log)]).await;
        assert_eq!(
            settlement(fixture.commit(lease, BuildOutcome::Failed, files).await).await,
            CommitResponse::Accepted,
        );
        assert!(importer::import_package(&fixture.store.state).await?);
        fixture.assert_evidence(lease, &[("logfile", log)])?;
        if let Some(old) = previous.replace(lease) {
            assert!(!fixture.archived_attempt(old).try_exists()?);
        }
    }
    let latest = previous.context("second accepted attempt")?;
    let oversized = fixture.commit_rpm(RPM_1, OVERSIZED_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_eq!(fixture.state(oversized).await?, BuildJobState::Done);
    assert!(!fixture.archived_attempt(oversized).try_exists()?);
    fixture.assert_evidence(latest, &[("logfile", NEW_LOG)])?;

    let published = fixture
        .download(&format!("{REPO_URL}/_repository/{FULL_NAME}"))
        .await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(bytes(published).await, RPM_1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn sensitive_evidence_is_not_staged_and_does_not_fence_settlement() -> anyhow::Result<()> {
    let fixture = Fixture::start_with_evidence(NonZeroU64::new(4096).unwrap()).await?;
    for (name, content) in [
        ("logfile", b"PASSWORD=synthetic-value\n".as_slice()),
        ("_buildenv", b"-----BEGIN PRIVATE KEY-----\nsynthetic\n"),
        ("nested/ticket.json", b"ordinary bytes\n"),
    ] {
        let lease = fixture.schedule().await?;
        let mut submitted = vec![(name, content)];
        if name != "logfile" {
            submitted.push(("logfile", FIRST_LOG));
        }
        let files = fixture.stage(lease, &submitted).await;
        assert_eq!(
            settlement(fixture.commit(lease, BuildOutcome::Failed, files).await).await,
            CommitResponse::Accepted
        );
        assert!(importer::import_package(&fixture.store.state).await?);
        assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
        assert!(!fixture.archived_attempt(lease).try_exists()?);
        assert!(
            !fixture
                .evidence_root()
                .join(".archive/pending")
                .try_exists()?
        );
    }

    let lease = fixture.schedule().await?;
    let submitted = [("logfile", FIRST_LOG), ("_buildenv", b"LC_ALL=C\n")];
    let files = fixture.stage(lease, &submitted).await;
    assert_eq!(
        settlement(fixture.commit(lease, BuildOutcome::Failed, files).await).await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&fixture.store.state).await?);
    fixture.assert_evidence(lease, &submitted)?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn unarchivable_and_bad_host_commits_follow_normal_settlement() -> anyhow::Result<()> {
    let fixture = Fixture::start_with_evidence(NonZeroU64::new(4096).unwrap()).await?;
    let lease = fixture.schedule().await?;
    let occupied_job = fixture.evidence_root().join(lease.job.id.to_string());
    std::fs::write(&occupied_job, b"not an archive directory")?;
    let files = fixture.stage(lease, &[("logfile", FIRST_LOG)]).await;
    assert_eq!(
        settlement(fixture.commit(lease, BuildOutcome::Failed, files).await).await,
        CommitResponse::Accepted,
    );
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
    assert_eq!(std::fs::read(&occupied_job)?, b"not an archive directory");
    std::fs::remove_file(occupied_job)?;

    let bad_host = fixture.schedule().await?;
    let files = fixture.stage(bad_host, &[("logfile", SECOND_LOG)]).await;
    assert_eq!(
        settlement(fixture.commit(bad_host, BuildOutcome::BadHost, files).await).await,
        CommitResponse::Accepted,
    );
    assert_eq!(fixture.state(bad_host).await?, BuildJobState::Scheduled);
    assert!(!fixture.archived_attempt(bad_host).try_exists()?);
    assert!(!importer::import_package(&fixture.store.state).await?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn handover_during_commit_preserves_upload_for_same_attempt() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let old = fixture.schedule().await?;
    let job = old.job;
    let artifacts: [(&str, &[u8]); 2] = [("logfile", FIRST_LOG), ("payload.rpm", RPM_1)];
    let manifest = fixture.stage(old, &artifacts).await;
    let sealed = fixture
        .dir
        .path()
        .join(RepoLayout::job_attempt(job.id, job.attempt)?.as_str());

    // An uncommitted handover is invisible to the initial lookup but blocks
    // settlement on the row lock. Publish it only after the old lease seals.
    let mut tx = fixture.db().pool().begin().await?;
    let new = PgBuildJobs
        .hand_over(&mut tx, old, "reconnected", Duration::from_secs(300))
        .await?
        .lease;
    assert_eq!(new.job, job);
    assert_ne!(new.lease_id, old.lease_id);
    let denied = {
        let commit = fixture.commit(old, BuildOutcome::Succeeded, manifest.clone());
        tokio::pin!(commit);
        tokio::select! {
            response = &mut commit => {
                anyhow::bail!("old lease completed before handover: {}", response.status());
            }
            observed = timeout(VIEW_TIMEOUT, async {
                while !sealed.try_exists()? {
                    sleep(Duration::from_millis(5)).await;
                }
                Ok::<_, std::io::Error>(())
            }) => observed.context("old lease did not seal its upload")??,
        }
        tx.commit().await?;
        timeout(VIEW_TIMEOUT, commit.as_mut()).await?
    };
    assert_eq!(denied.status(), StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(denied).await)?["error"],
        "fenced"
    );
    for (name, data) in artifacts {
        let path = RepoLayout::incoming_file(job.id, job.attempt, name)?;
        assert_eq!(
            tokio::fs::read(fixture.dir.path().join(path.as_str())).await?,
            data
        );
    }

    for expected in [CommitResponse::Accepted, CommitResponse::AlreadyCommitted] {
        assert_eq!(
            settlement(
                fixture
                    .commit(new, BuildOutcome::Succeeded, manifest.clone())
                    .await
            )
            .await,
            expected
        );
    }
    let denied = fixture.commit(old, BuildOutcome::Succeeded, manifest).await;
    assert_eq!(denied.status(), StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(denied).await)?["error"],
        "fenced"
    );
    for (name, data) in artifacts {
        assert_eq!(
            tokio::fs::read(sealed.join("files").join(name)).await?,
            data
        );
    }
    let (state, result, attempt) = sqlx::query_as::<_, (String, String, i32)>(
        "SELECT state, result, attempt FROM build_jobs WHERE id = $1",
    )
    .bind(job.id.get())
    .fetch_one(fixture.db().pool())
    .await?;
    assert_eq!(state, "finished");
    assert_eq!(result, BuildOutcome::Succeeded.as_str());
    assert_eq!(u32::try_from(attempt)?, job.attempt.get());
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn recovery_keeps_sealed_upload_if_incoming_is_occupied() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let lease = fixture.schedule().await?;
    let JobAttempt { id, attempt } = lease.job;
    let manifest = fixture.stage(lease, &[("logfile", FIRST_LOG)]).await;
    let state = &fixture.store.state;
    let volume = &state.volume;
    let incoming = RepoLayout::incoming_attempt(id, attempt)?;
    let sealed_files = RepoLayout::job_files(id, attempt)?;
    let logfile = RepoLayout::incoming_file(id, attempt, "logfile")?;
    volume.rename_tree(&incoming, &sealed_files).await?;
    // A conflict on disk must not destroy either copy, even though the
    // upload API does not normally create incoming while a seal exists.
    volume
        .append_at(&logfile, 0, vec![Bytes::from_static(SECOND_LOG)])
        .await?;

    let error = importer::recover(state)
        .await
        .expect_err("occupied incoming");
    assert!(
        matches!(
            error.downcast_ref::<obsr_filestore::StoreError>(),
            Some(obsr_filestore::StoreError::AlreadyExists)
        ),
        "{error:#}"
    );
    assert_eq!(
        tokio::fs::read(fixture.dir.path().join(logfile.as_str())).await?,
        SECOND_LOG
    );

    volume.remove_tree(&incoming).await?;
    importer::recover(state).await?;
    assert_eq!(
        tokio::fs::read(fixture.dir.path().join(logfile.as_str())).await?,
        FIRST_LOG
    );
    assert_eq!(
        settlement(
            fixture
                .commit(lease, BuildOutcome::Succeeded, manifest)
                .await
        )
        .await,
        CommitResponse::Accepted
    );
    fixture.close().await;
    Ok(())
}

/// Autovacuum ANALYZE or transactions in other databases can hold back the
/// cluster-wide snapshot xmin, delaying delivery even after import commits.
async fn visible_events(
    consumer: &EventConsumer,
    expected: usize,
) -> anyhow::Result<EventBatch<'_>> {
    // Leave room for duplicates so the exact count assertion can catch them.
    let limit = NonZeroU32::new(u32::try_from(expected + 2)?).expect("positive limit");
    let mut visible = 0;
    timeout(EVENT_TIMEOUT, async {
        loop {
            let batch = consumer.begin(limit).await?;
            visible = batch.events().len();
            if visible >= expected {
                return Ok(batch);
            }
            // Keep the visible prefix eligible for the next read.
            batch.rollback().await?;
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .with_context(|| {
        format!("only {visible} of {expected} build.finished events became visible within {EVENT_TIMEOUT:?}")
    })?
}

#[tokio::test]
async fn rpm_import_updates_full_and_serves_consistent_ranged_representations() -> anyhow::Result<()>
{
    let fixture = Fixture::start().await?;
    let mut last_tag = None;
    let mut leases = Vec::with_capacity(2);
    for (rpm, expected_version) in [(RPM_1, "1"), (RPM_2, "2")] {
        let lease = fixture.schedule().await?;
        leases.push(lease);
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
        assert!(importer::import_package(&fixture.store.state).await?);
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
        let expected = file("payload.rpm", rpm);
        assert_eq!(entry.binary.file.sha256, expected.sha256);
        assert_eq!(entry.binary.file.origin.job_id(), Some(lease.job.id));
        fixture
            .assert_provenance(&mut conn, lease.job, &[(entry.binary.id, &expected)])
            .await?;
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
        assert_eq!(ranged.headers()[OBSR_BINARY_NAME], FULL_NAME);
        assert_eq!(bytes(ranged).await, &rpm[2..=5]);
        assert_built_package_name_download(&fixture, rpm).await?;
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
        Some(&[BuildFinishedV1::TYPE.into()]),
    )
    .await?;
    let batch = visible_events(&events, 2).await?;
    assert_eq!(batch.events().len(), 2);
    for (event, lease) in batch.events().iter().zip(leases) {
        assert_eq!(event.kind, BuildFinishedV1::TYPE);
        let payload = serde_json::from_value::<BuildFinishedV1>(event.payload.clone())?;
        assert_eq!(
            (payload.job_id, payload.attempt, payload.outcome),
            (lease.job.id, lease.job.attempt, BuildOutcome::Succeeded)
        );
    }
    batch.rollback().await?;
    fixture.close().await;
    Ok(())
}

async fn assert_built_package_name_download(fixture: &Fixture, rpm: &[u8]) -> anyhow::Result<()> {
    let path = format!("{REPO_URL}/_repository/{RPM_NAME}");
    let download = fixture.download(&path).await;
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.headers()[OBSR_BINARY_NAME], FULL_NAME);
    let etag = download.headers()[header::ETAG].to_str()?.to_owned();
    assert_eq!(bytes(download).await, rpm);

    for (method, headers, status, body) in [
        (Method::HEAD, &[][..], StatusCode::OK, &[][..]),
        (
            Method::GET,
            &[("range", "bytes=2-5")][..],
            StatusCode::PARTIAL_CONTENT,
            &rpm[2..=5],
        ),
        (
            Method::GET,
            &[("if-none-match", etag.as_str()), ("range", "bytes=2-5")][..],
            StatusCode::NOT_MODIFIED,
            &[][..],
        ),
    ] {
        let response = send(
            &fixture.app,
            method.clone(),
            &path,
            SERVICE,
            headers,
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), status, "{method} {headers:?}");
        assert_eq!(response.headers()[OBSR_BINARY_NAME], FULL_NAME);
        assert_eq!(response.headers()[header::ETAG], etag);
        match status {
            StatusCode::OK => {
                assert_eq!(
                    response.headers()[header::CONTENT_LENGTH],
                    rpm.len().to_string()
                );
            }
            StatusCode::PARTIAL_CONTENT => {
                assert_eq!(
                    response.headers()[header::CONTENT_RANGE],
                    format!("bytes 2-5/{}", rpm.len())
                );
            }
            _ => {}
        }
        assert_eq!(bytes(response).await, body);
    }
    assert_eq!(
        fixture
            .download(&format!("{REPO_URL}/{PACKAGE}/{RPM_NAME}"))
            .await
            .status(),
        StatusCode::NOT_FOUND,
        "package downloads require the producer's exact filename"
    );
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
    assert!(importer::import_package(&fixture.store.state).await?);
    let original_binary = {
        let mut conn = fixture.db().pool().acquire().await?;
        let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
        full[0].binary.id
    };

    let (id, arch, pkg) = (
        fixture.target.repository_id,
        &fixture.target.arch,
        &fixture.package,
    );
    let job_marker = RepoLayout::package_job(id, arch, pkg)?;
    let job_marker = fixture.dir.path().join(job_marker.as_str());
    let success_marker = RepoLayout::package_success_job(id, arch, pkg)?;
    let success_marker = fixture.dir.path().join(success_marker.as_str());
    let successful = format!("{}/{}", initial.job.id, initial.job.attempt);
    assert_eq!(std::fs::read_to_string(&success_marker)?, successful);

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
        let state = &fixture.store.state;
        match outcome {
            BuildOutcome::Failed => {
                importer::interrupt_import(state, importer::CrashPoint::PackageExchanged).await?;
                importer::recover(state).await?;
            }
            BuildOutcome::Unchanged => {
                // A pre-upgrade view already records the failed job in `.job`.
                // It must recover provenance from successful metadata instead.
                std::fs::remove_file(&success_marker)?;
                importer::interrupt_import(state, importer::CrashPoint::PgCommitted).await?;
                importer::recover(state).await?;
            }
            _ => assert!(importer::import_package(state).await?),
        }
        assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
        if outcome != BuildOutcome::GenBuildReqs {
            assert_eq!(
                std::fs::read_to_string(&job_marker)?,
                format!("{}/{}", lease.job.id, lease.job.attempt),
            );
        }
        assert_eq!(std::fs::read_to_string(&success_marker)?, successful);
        let mut conn = fixture.db().pool().acquire().await?;
        let package_meta = PgBuildMeta
            .get(&mut conn, &fixture.target, &fixture.package)
            .await?
            .expect("metadata");
        let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].binary.id, original_binary);
        assert_eq!(full[0].binary.file.origin.job_id(), Some(initial.job.id));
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

    let empty = fixture.schedule().await?;
    let files = fixture
        .stage(
            empty,
            &[
                ("meta", b"0123456789abcdef0123456789abcdef  pkg\n"),
                ("logfile", b"build produced no packages\n"),
            ],
        )
        .await;
    assert_eq!(
        settlement(fixture.commit(empty, BuildOutcome::Succeeded, files).await).await,
        CommitResponse::Accepted,
    );
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_eq!(fixture.state(empty).await?, BuildJobState::Done);
    let mut conn = fixture.db().pool().acquire().await?;
    assert!(
        PgBinaries
            .list_package(&mut conn, &fixture.target, &fixture.package.clone().into())
            .await?
            .is_empty()
    );
    assert!(
        PgBinaries
            .list_full(&mut conn, &fixture.target)
            .await?
            .is_empty()
    );
    fixture
        .assert_provenance(
            &mut conn,
            initial.job,
            &[(original_binary, &file("payload.rpm", RPM_1))],
        )
        .await?;
    drop(conn);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn import_recovers_after_each_durable_boundary() -> anyhow::Result<()> {
    use importer::CrashPoint::{PackageExchanged, PgCommitted, Prepared};
    let fixture = Fixture::start().await?;
    let (id, arch, pkg) = (
        fixture.target.repository_id,
        &fixture.target.arch,
        &fixture.package,
    );
    let last = RepoLayout::meta(id, arch, pkg)?;
    let success = RepoLayout::success_meta(id, arch, pkg)?;
    for (i, point) in [Prepared, PgCommitted, PackageExchanged]
        .into_iter()
        .enumerate()
    {
        let meta = large_meta(VERIFY, &format!("version-{i}"));
        let lease = fixture.schedule_with_meta(&meta).await?;
        let files = fixture.stage_rpm(lease, RPM_1).await;
        assert_eq!(
            settlement(fixture.commit(lease, BuildOutcome::Succeeded, files).await).await,
            CommitResponse::Accepted
        );
        importer::interrupt_import(&fixture.store.state, point).await?;
        importer::recover(&fixture.store.state).await?;
        if fixture.state(lease).await? == BuildJobState::Finished {
            assert!(importer::import_package(&fixture.store.state).await?);
        }
        assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
        let mut conn = fixture.db().pool().acquire().await?;
        let full = PgBinaries.list_full(&mut conn, &fixture.target).await?;
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].binary.file.origin.job_id(), Some(lease.job.id));
        drop(conn);
        let expected = format!("{}/{}", lease.job.id, lease.job.attempt);
        for marker in [
            RepoLayout::package_job(id, arch, pkg)?,
            RepoLayout::package_success_job(id, arch, pkg)?,
        ] {
            assert_eq!(
                std::fs::read_to_string(fixture.dir.path().join(marker.as_str()))?,
                expected,
            );
        }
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
        for path in [&last, &success] {
            assert_eq!(
                std::fs::read_to_string(fixture.dir.path().join(path.as_str()))?,
                meta
            );
        }
    }
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn import_recovery_waits_for_an_in_flight_commit() -> anyhow::Result<()> {
    use std::{fs, io};

    use crate::writer::WriterInFlight;

    let fixture = Fixture::start().await?;
    let state = &fixture.store.state;
    let target = &fixture.target;
    let (repo, arch) = (target.repository_id, &target.arch);
    let package = RepoLayout::package(repo, arch, &fixture.package)?;
    let [package_rpm, package_job, full_rpm, full_solv, full_gen] = [
        package.join("payload.rpm")?,
        RepoLayout::package_job(repo, arch, &fixture.package)?,
        RepoLayout::full(repo, arch)?.join(FULL_NAME)?,
        RepoLayout::full_solv(repo, arch)?,
        RepoLayout::full_generation(repo, arch)?,
    ]
    .map(|path| fixture.dir.path().join(path.as_str()));
    let package_dir = fixture.dir.path().join(package.as_str());
    let snapshot = || -> io::Result<_> {
        let files = [&package_rpm, &package_job, &full_rpm, &full_solv, &full_gen]
            .into_iter()
            .map(|path| match fs::read(path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok((package_dir.try_exists()?, files))
    };
    let package_url = format!("{REPO_URL}/{PACKAGE}/payload.rpm");
    let repository_url = format!("{REPO_URL}/_repository/{FULL_NAME}");
    let solv_url = format!("{REPO_URL}/_full.solv");

    // Exercise both a first import (no generation row) and a replacement.
    for (commit, rpm, log, version) in [
        (true, RPM_1, FIRST_LOG, "1"),
        (false, RPM_2, SECOND_LOG, "2"),
    ] {
        let before_generation = fixture.generation().await?;
        let before_volume = snapshot()?;
        let lease = fixture.commit_rpm(rpm, log).await?;
        let journal = fixture.journal_dir(lease)?;
        let writer = importer::pending_import(state).await?;

        timeout(VIEW_TIMEOUT, async {
            {
                let _import = state.import_lock(target).lock_owned().await;
                let error = importer::recovery::repair_target(state, target)
                    .await
                    .expect_err("target repair accepted an unresolved writer");
                assert!(error.is::<WriterInFlight>(), "{error:#}");
            }
            importer::recover(state).await?;
            assert_eq!(
                fixture.download(&package_url).await.status(),
                StatusCode::SERVICE_UNAVAILABLE,
            );
            let _view = state.view_lock(target).read_owned().await;
            assert!(
                state.is_unsettled(target),
                "target settled before commit outcome"
            );
            assert!(
                journal.join("prepared.json").is_file(),
                "intent was removed"
            );
            assert_eq!(fixture.generation().await?, before_generation);
            assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
            assert!(
                snapshot()? == before_volume,
                "in-flight repair changed the volume"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("recovery blocked on an unresolved import writer")??;

        if commit {
            writer.commit().await?;
        } else {
            writer.rollback().await?;
        }
        importer::recover(state).await?;
        assert!(!journal.try_exists()?, "recovery did not retire the intent");
        {
            let _view = state.view_lock(target).read_owned().await;
            assert!(!state.is_unsettled(target), "recovery left the view fenced");
        }
        if !commit {
            assert_eq!(fixture.generation().await?, before_generation);
            assert_eq!(fixture.state(lease).await?, BuildJobState::Finished);
            assert!(
                snapshot()? == before_volume,
                "rollback repair changed the volume"
            );
            assert!(
                importer::import_package(state).await?,
                "sealed input could not be reimported"
            );
        }

        assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
        let generation = fixture.generation().await?;
        assert!(
            generation > before_generation,
            "new RPM did not advance :full"
        );
        assert_eq!(fs::read(&full_rpm)?, rpm);
        // Check before the GET, which can itself repair a stale solver cache.
        assert_eq!(
            fs::read_to_string(&full_gen)?.trim(),
            generation.to_string()
        );
        let validators = fixture.rpm_validators().await?;
        assert_rpm(fixture.download(&package_url).await, &validators, rpm).await;
        assert_rpm(fixture.download(&repository_url).await, &validators, rpm).await;
        assert_full_solv(fixture.download(&solv_url).await, generation, version).await?;
        let mut conn = fixture.db().pool().acquire().await?;
        let full = PgBinaries.list_full(&mut conn, target).await?;
        let [entry] = full.as_slice() else {
            panic!("expected one :full entry, got {full:?}");
        };
        assert_eq!(entry.binary.file.origin.job_id(), Some(lease.job.id));
    }
    fixture.close().await;
    Ok(())
}

async fn assert_rpm(response: Response, validators: &(String, String), rpm: &[u8]) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::ETAG], validators.0);
    assert_eq!(response.headers()[REPR_DIGEST], validators.1);
    assert_eq!(bytes(response).await, rpm);
}

async fn assert_full_solv(
    response: Response,
    generation: i64,
    version: &str,
) -> anyhow::Result<()> {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::ETAG],
        format!("\"{generation}\"")
    );
    assert_eq!(
        response.headers()[OBSR_FULL_GENERATION],
        generation.to_string()
    );
    let mut pool = Pool::new();
    let solv = pool.repo_from_solv("check", &bytes(response).await)?;
    let mut entries = pool.packages(solv);
    let id = entries.next().expect("the selected RPM is in :full.solv");
    let package = pool.pkg(id).expect("selected package");
    assert_eq!(package.name(), RPM_NAME);
    assert_eq!(package.data().version, version);
    assert!(
        entries.next().is_none(),
        "only the selected RPM is published"
    );
    Ok(())
}

#[tokio::test]
async fn downloads_proceed_while_same_target_import_is_prepared() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let old = fixture.rpm_validators().await?;
    let generation = fixture.generation().await?;

    let lease = fixture.commit_rpm(RPM_2, SECOND_LOG).await?;
    let pending = importer::begin_import(&fixture.store.state).await?;
    let path = format!("{REPO_URL}/{PACKAGE}/payload.rpm");
    timeout(VIEW_TIMEOUT, async {
        for (method, headers, status, body) in [
            (Method::GET, &[][..], StatusCode::OK, RPM_1),
            (Method::HEAD, &[][..], StatusCode::OK, b"".as_slice()),
            (
                Method::GET,
                &[("range", "bytes=2-5")][..],
                StatusCode::PARTIAL_CONTENT,
                &RPM_1[2..=5],
            ),
        ] {
            let response = send(&fixture.app, method, &path, SERVICE, headers, Body::empty()).await;
            assert_eq!(response.status(), status, "prepared import: {headers:?}");
            assert_eq!(response.headers()[header::ETAG], old.0);
            if status == StatusCode::OK {
                assert_eq!(
                    response.headers()[header::CONTENT_LENGTH],
                    RPM_1.len().to_string()
                );
                assert_eq!(response.headers()[REPR_DIGEST], old.1);
            }
            assert_eq!(bytes(response).await, body);
        }
        assert_rpm(
            fixture
                .download(&format!("{REPO_URL}/_repository/{FULL_NAME}"))
                .await,
            &old,
            RPM_1,
        )
        .await;
        assert_full_solv(
            fixture.download(&format!("{REPO_URL}/_full.solv")).await,
            generation,
            "1",
        )
        .await?;
        let log = fixture
            .download(&format!("{REPO_URL}/{PACKAGE}/_log?which=succeeded"))
            .await;
        assert_eq!(log.status(), StatusCode::OK);
        assert_eq!(bytes(log).await, FIRST_LOG);
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("downloads waited for a prepared import")??;
    assert!(fixture.journal_dir(lease)?.join("prepared.json").is_file());

    pending.publish().await?;
    let new = fixture.rpm_validators().await?;
    assert_rpm(fixture.download(&path).await, &new, RPM_2).await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn publish_waits_only_for_selection_not_streaming() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let path = format!("{REPO_URL}/{PACKAGE}/payload.rpm");
    let old = fixture.download(&path).await;
    assert_eq!(old.status(), StatusCode::OK);
    fixture.commit_rpm(RPM_2, SECOND_LOG).await?;

    // Leave the first response body unread until after its path has been replaced.
    timeout(VIEW_TIMEOUT, async {
        importer::begin_import(&fixture.store.state)
            .await?
            .publish()
            .await
    })
    .await
    .context("publication waited for a download body to be consumed")??;

    let new = fixture.download(&path).await;
    assert_eq!(new.status(), StatusCode::OK);
    assert_eq!(bytes(new).await, RPM_2);
    assert_eq!(bytes(old).await, RPM_1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn failed_publication_is_repaired_by_next_download() -> anyhow::Result<()> {
    use importer::CrashPoint::{PackageExchanged, PgCommitted};

    // A size check cannot distinguish the pre-exchange file from the newly indexed RPM.
    assert_eq!(RPM_1.len(), RPM_2.len());
    let fixture = Fixture::start().await?;
    fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let package = format!("{REPO_URL}/{PACKAGE}/payload.rpm");
    let repository = format!("{REPO_URL}/_repository/{FULL_NAME}");
    let solv = format!("{REPO_URL}/_full.solv");
    let state = &fixture.store.state;

    for (point, rpm, version) in [(PgCommitted, RPM_2, "2"), (PackageExchanged, RPM_1, "1")] {
        let lease = fixture.commit_rpm(rpm, SECOND_LOG).await?;
        importer::interrupt_import(state, point).await?;
        let journal = fixture.journal_dir(lease)?;
        assert!(journal.join("prepared.json").is_file());
        let generation = fixture.generation().await?;
        let validators = fixture.rpm_validators().await?;

        timeout(VIEW_TIMEOUT, async {
            // After the exchange the package inode is current, but solv is still stale.
            // Make solv itself trigger recovery in this case.
            if matches!(point, PackageExchanged) {
                assert_full_solv(fixture.download(&solv).await, generation, version).await?;
            }
            assert_rpm(fixture.download(&package).await, &validators, rpm).await;
            if matches!(point, PgCommitted) {
                assert_full_solv(fixture.download(&solv).await, generation, version).await?;
            }
            assert_rpm(fixture.download(&repository).await, &validators, rpm).await;
            let lock = state.view_lock(&fixture.target);
            let _guard = lock.read().await;
            assert!(
                !state.is_unsettled(&fixture.target),
                "replay left an unsettled view"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("download waited indefinitely on interrupted publication")??;
        assert!(
            !journal.try_exists()?,
            "replay did not clean up {journal:?}"
        );
    }

    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn log_validators_change_on_reimport_and_control_ranges() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    fixture.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let path = format!("{REPO_URL}/{PACKAGE}/_log?which=succeeded");
    let initial = fixture.download(&path).await;
    assert_eq!(initial.status(), StatusCode::OK);
    let old_tag = initial.headers()[header::ETAG].to_str()?.to_owned();
    assert!(!initial.headers().contains_key(REPR_DIGEST));
    assert_eq!(bytes(initial).await, FIRST_LOG);

    let repeated = fixture.download(&path).await;
    assert_eq!(repeated.status(), StatusCode::OK);
    assert_eq!(repeated.headers()[header::ETAG], old_tag);
    assert!(!repeated.headers().contains_key(REPR_DIGEST));
    assert_eq!(bytes(repeated).await, FIRST_LOG);

    fixture.commit_rpm(RPM_2, SECOND_LOG).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    let replaced = fixture.download(&path).await;
    assert_eq!(replaced.status(), StatusCode::OK);
    let new_tag = replaced.headers()[header::ETAG].to_str()?.to_owned();
    assert_ne!(
        new_tag, old_tag,
        "replacement must invalidate the log validator"
    );
    assert!(!replaced.headers().contains_key(REPR_DIGEST));
    assert_eq!(bytes(replaced).await, SECOND_LOG);

    for (tag, status, body) in [
        (old_tag.as_str(), StatusCode::OK, SECOND_LOG),
        (
            new_tag.as_str(),
            StatusCode::PARTIAL_CONTENT,
            &SECOND_LOG[..5],
        ),
    ] {
        let response = send(
            &fixture.app,
            Method::GET,
            &path,
            SERVICE,
            &[("range", "bytes=0-4"), ("if-range", tag)],
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), status, "If-Range: {tag}");
        assert_eq!(response.headers()[header::ETAG], new_tag);
        assert!(!response.headers().contains_key(REPR_DIGEST));
        assert_eq!(bytes(response).await, body);
    }

    fixture.close().await;
    Ok(())
}
