//! Two sealed, independently importable successful builds on one real shard.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use axum::body::{Body, to_bytes};
use axum::http::Request;
use md5::{Digest as _, Md5};
use obsr_db::build::binaries::{BinaryKind, BinaryRepository as _, PgBinaries};
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobSelector, CancelMode, JobAttempt, NewBuildJob, PgBuildJobQueue,
    PgBuildJobs,
};
use obsr_db::build::meta::meta_md5;
use obsr_db::build::{SchedulerEpoch, Target, resolve_target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::pool::Db;
use obsr_db::sign::{
    NewSigningKey, PgSigningKeys, SignedFormat, SigningKeyRepository as _, WrappedSecret,
};
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind as PgShardKind,
    StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_filestore::{VolumeIdentity, VolumeOptions, layout::RepoLayout};
use obsr_model::types::{BuildOutcome, MultibuildName, Prpa};
use obsr_proto::capability::CapabilityKeyring;
use obsr_repostore::signing::steps;
use obsr_repostore::{Repostore, VolumeSettings};
use obsr_storage_client::server::auth::{
    AuthError, CallerAuthenticator, ServiceTokenVerifier, Verification,
};
use obsr_storage_client::sign::testing::TestSigner;
use obsr_storage_client::v1::{CommitFile, CommitRequest, CommitResponse};
use obsr_storage_client::{ShardEndpoint, ShardId, ShardKind};
use sha2::Sha256;
use sqlx::PgTransaction;
use tempfile::TempDir;
use tower::ServiceExt;

pub(super) const PROJECT: &str = "Test:Signing";
const ARCH: &str = "x86_64";
const REPO: &str = "standard";
const CHECKSUM: &str = "0123456789abcdef0123456789abcdef";
const SERVICE: &str = "fixture-service";
type PackageFile = (&'static str, &'static [u8]);
static RPMS: [PackageFile; 2] = [
    ("first.rpm", include_bytes!("../data/fixture-1.rpm")),
    ("second.rpm", include_bytes!("../data/fixture-2.rpm")),
];
const ARCH_PACKAGE: &str = "widget-1-1-x86_64.pkg.tar.gz";
const SIDECAR: &str = "widget-1-1-x86_64.pkg.tar.gz.sig";
const ARCH_PACKAGES: [PackageFile; 1] = [(
    ARCH_PACKAGE,
    include_bytes!("../data/widget-1-1-x86_64.pkg.tar.gz"),
)];
const APK_PACKAGE: &str = "alpine-keys-2.5-r0.apk";
const APKS: [PackageFile; 1] = [(
    APK_PACKAGE,
    include_bytes!("../data/alpine-keys-2.5-r0.apk"),
)];
const APK_BUILDINFO: &str = concat!(
    "<buildinfo><buildtime>1700000011</buildtime>",
    "<config>Type: apk\nBinarytype: apk\nRepotype: apk\n</config></buildinfo>",
);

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

pub(super) struct Job {
    pub attempt: JobAttempt,
    pub package: MultibuildName,
    pub task: i64,
    pub files: &'static [PackageFile],
    pub ticks: u8,
    pub linked_attempt: i32,
}

impl Job {
    pub fn format(&self) -> Option<SignedFormat> {
        match self.files[0].0 {
            ARCH_PACKAGE => Some(SignedFormat::Arch),
            APK_PACKAGE => Some(SignedFormat::Apk),
            _ => None,
        }
    }

    pub fn output_name(&self) -> &'static str {
        match self.format() {
            Some(SignedFormat::Arch) => SIDECAR,
            Some(SignedFormat::Apk) => APK_PACKAGE,
            None => unreachable!("RPM tasks do not have private signing outputs"),
        }
    }

    pub fn attempts(&self, root: &Path) -> Result<BTreeMap<i32, bool>> {
        let first = RepoLayout::signed_attempt(self.attempt.id, self.attempt.attempt, 1)?;
        let path = root.join(first.as_str());
        let path = path.parent().context("missing signed output parent")?;
        let mut outputs = BTreeMap::new();
        if !path.try_exists()? {
            return Ok(outputs);
        }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_dir(),
                "not an attempt directory: {entry:?}"
            );
            let name = entry.file_name();
            let attempt: i32 = name.to_str().context("non-UTF-8 attempt")?.parse()?;
            ensure!(attempt > 0, "invalid output attempt {attempt}");
            let mut written = false;
            for file in fs::read_dir(entry.path())? {
                let file = file?;
                ensure!(
                    file.file_name() == self.output_name() && file.file_type()?.is_file(),
                    "unexpected signed output: {file:?}"
                );
                written = true;
            }
            outputs.insert(attempt, written);
        }
        Ok(outputs)
    }

    pub fn output_path(&self, root: &Path, attempt: i32) -> Result<std::path::PathBuf> {
        let file = RepoLayout::signed_file(
            self.attempt.id,
            self.attempt.attempt,
            attempt,
            self.output_name(),
        )?;
        Ok(root.join(file.as_str()))
    }
}

pub(super) struct Fixture {
    pub jobs: [Job; 2],
    pub target: Target,
    pub shard: i64,
    pub dir: TempDir,
    pub pg: TestDb,
    store: Option<Repostore>,
    leader: Leadership,
}

impl Fixture {
    pub async fn start(private_format: SignedFormat) -> Result<Self> {
        let pg = TestDb::start().await;
        let db = pg.db();
        let mut tx = db.pool().begin().await?;
        for (kind, internal_url, external_url) in [
            (
                PgShardKind::Src,
                "http://src.test",
                "https://gateway.test/src/main",
            ),
            (
                PgShardKind::Repo,
                "http://repo.test",
                "https://gateway.test/repos/main",
            ),
        ] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "main",
                        internal_url,
                        external_url,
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
        for name in ["alpha", "beta"] {
            PgPackages
                .create(&mut tx, project.id, &name.parse()?)
                .await?;
        }
        let prpa = Prpa::new(PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
        let target = resolve_target(&mut tx, &prpa).await?.context("target")?;
        tx.commit().await?;
        let leader = LeaderElector::new(db)
            .acquire(&SchedulerEpoch::election_name(&target.arch), "sign-mbt")
            .await?
            .context("scheduler leadership")?;
        let epoch = SchedulerEpoch {
            arch: target.arch.clone(),
            epoch: leader.epoch(),
        };
        let dir = tempfile::tempdir()?;
        let shard = project.repo_shard_id;
        let store = open(db, dir.path(), shard).await?;
        let seed = async |name: &str, files: &'static [PackageFile]| {
            commit(db, dir.path(), &store, &target, &epoch, name, files).await
        };
        let jobs = [
            seed("alpha", &RPMS).await?,
            seed(
                "beta",
                match private_format {
                    SignedFormat::Arch => &ARCH_PACKAGES,
                    SignedFormat::Apk => &APKS,
                },
            )
            .await?,
        ];
        Ok(Self {
            jobs,
            target,
            shard,
            dir,
            pg,
            store: Some(store),
            leader,
        })
    }

    pub fn store(&self) -> &Repostore {
        self.store.as_ref().expect("store is open between steps")
    }

    pub async fn install_key(&self, signer: &TestSigner, fingerprint: &str) -> Result<()> {
        let mut tx = self.pg.db().pool().begin().await?;
        PgSigningKeys
            .create_or_replace(
                &mut tx,
                None,
                &NewSigningKey {
                    fingerprint,
                    algorithm: "RSA",
                    key_size: 2048,
                    user_id: "OBSR test signing key <signer@example.invalid>",
                    public_key: signer.public_key(),
                    ssl_certificate: None,
                    expires_at: None,
                },
                &WrappedSecret::new("fixture".into(), vec![1]),
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn recover(&mut self, i: usize) -> Result<()> {
        drop(self.store.take());
        let orphan = self.dir.path().join(format!(".tmp/sign-mbt-{i}"));
        fs::write(&orphan, b"interrupted signature")?;
        self.store = Some(open(self.pg.db(), self.dir.path(), self.shard).await?);
        ensure!(!orphan.try_exists()?, "staging survived restart");
        Ok(())
    }

    pub async fn cancel(&self, j: usize) -> Result<()> {
        let mut tx = self.pg.db().pool().begin().await?;
        PgBuildJobs
            .cancel(
                &mut tx,
                &SchedulerEpoch {
                    arch: self.target.arch.clone(),
                    epoch: self.leader.epoch(),
                },
                self.jobs[j - 1].attempt,
                CancelMode::Kill,
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn import(&mut self, j: usize) -> Result<()> {
        let lock = self.isolate(j).await?;
        let job = &self.jobs[j - 1];
        let files = RepoLayout::job_files(job.attempt.id, job.attempt.attempt)?;
        let files = self.dir.path().join(files.as_str());
        let target = &self.target;
        let view = RepoLayout::package(target.repository_id, &target.arch, &job.package)?;
        let view = self.dir.path().join(view.as_str());
        // The importer removes the sealed tree. Retain inode identities
        // across the call so a copied/replaced package cannot pass as linked.
        let mut inodes = [0; RPMS.len()];
        for (index, &(name, _)) in job.files.iter().enumerate() {
            inodes[index] = fs::metadata(files.join(name))?.ino();
        }
        let mut companions = BTreeMap::new();
        if job.format().is_some() {
            for (attempt, written) in job.attempts(self.dir.path())? {
                if written {
                    let previous = companions.insert(
                        fs::metadata(job.output_path(self.dir.path(), attempt)?)?.ino(),
                        attempt,
                    );
                    ensure!(previous.is_none(), "attempts shared a signature inode");
                }
            }
        }
        ensure!(steps::import_one(self.store()).await?);
        lock.rollback().await?;
        for (index, &(name, _)) in job.files.iter().enumerate() {
            let path = view.join(name);
            if job.format() != Some(SignedFormat::Apk) && path.try_exists()? {
                ensure!(
                    fs::metadata(path)?.ino() == inodes[index],
                    "not linked: {name}"
                );
            }
        }
        if let Some(format) = job.format()
            && let path = view.join(job.output_name())
            && path.try_exists()?
        {
            let attempt = *companions
                .get(&fs::symlink_metadata(&path)?.ino())
                .context("import did not link a private output")?;
            let mut conn = self.pg.db().pool().acquire().await?;
            let entries = PgBinaries
                .list_package(&mut conn, target, &job.package.clone().into())
                .await?;
            match (format, entries.as_slice()) {
                (SignedFormat::Arch, [package, signature]) => {
                    ensure!(
                        package.file.filename.as_str() == ARCH_PACKAGE
                            && matches!(package.file.kind, BinaryKind::Package(_))
                    );
                    ensure!(
                        signature.file.filename.as_str() == SIDECAR
                            && matches!(signature.file.kind, BinaryKind::Other)
                    );
                    let full = PgBinaries.list_full(&mut conn, target).await?;
                    ensure!(
                        full.iter()
                            .all(|entry| entry.binary.file.filename.as_str() != SIDECAR)
                    );
                }
                (SignedFormat::Apk, [package]) => {
                    ensure!(
                        package.file.filename.as_str() == APK_PACKAGE
                            && matches!(package.file.kind, BinaryKind::Package(_))
                    );
                    ensure!(!inodes.contains(&fs::symlink_metadata(path)?.ino()));
                }
                _ => anyhow::bail!("unexpected winning outputs: {entries:?}"),
            }
            self.jobs[j - 1].linked_attempt = attempt;
        }
        Ok(())
    }

    // Force the model's choice without modifying either queue. All three
    // production selectors use SKIP LOCKED, including the batched reaper.
    pub async fn isolate(&self, j: usize) -> Result<PgTransaction<'static>> {
        let mut tx = self.pg.db().pool().begin().await?;
        sqlx::query(
            "SELECT j.id FROM build_jobs j JOIN sign_tasks t ON j.id = t.job_id
             WHERE j.id <> $1 FOR UPDATE OF j, t",
        )
        .bind(self.jobs[j - 1].attempt.id.get())
        .fetch_one(&mut *tx)
        .await?;
        Ok(tx)
    }

    pub async fn close(self) {
        drop((self.store, self.leader));
        self.pg.close().await;
    }
}

async fn open(db: &Db, root: &Path, shard: i64) -> Result<Repostore> {
    let volume = steps::recover(
        root,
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
    Repostore::open(
        volume,
        &ShardEndpoint {
            kind: ShardKind::Repository,
            id: ShardId(shard),
            name: "main".into(),
            internal_url: "http://repo.test".parse()?,
            external_url: "https://gateway.test/repos/main".parse()?,
        },
        db.clone(),
        CallerAuthenticator::new(keys, InternalService),
        VolumeSettings {
            root: root.to_owned(),
            max_object_bytes: 12 * 1024 * 1024,
            evidence: None,
            pesign: Default::default(),
            plan_cache: None,
        },
    )
    .await
}

async fn commit(
    db: &Db,
    root: &Path,
    store: &Repostore,
    target: &Target,
    epoch: &SchedulerEpoch,
    name: &str,
    packages: &'static [PackageFile],
) -> Result<Job> {
    let package = name.parse()?;
    let meta = format!("{CHECKSUM}  {name}\n");
    let mut tx = db.pool().begin().await?;
    let id = PgBuildJobs
        .create(
            &mut tx,
            epoch,
            NewBuildJob {
                recipe_type: None,
                recipe_max_jobs: None,
                target,
                package_name: &package,
                job_name: name,
                srcmd5: &CHECKSUM.parse()?,
                meta: &meta,
                meta_md5: &meta_md5(&meta),
                verifymd5: None,
                rev: None,
                versrel: "1-1",
                bcnt: 1,
                reason: None,
                buildinfo: if packages[0].0 == APK_PACKAGE {
                    APK_BUILDINFO
                } else {
                    "<buildinfo><buildtime>1700000011</buildtime></buildinfo>"
                },
                sign: true,
                dispatch_score: 0.0,
            },
        )
        .await?;
    tx.commit().await?;
    let lease = PgBuildJobQueue::new(db)
        .claim(
            &BuildJobSelector {
                worker_incarnation: None,
                arch: target.arch.clone(),
                host_arch: target.arch.clone(),
                session_id: "session".into(),
            },
            1,
            Duration::from_secs(300),
            "worker",
        )
        .await?
        .pop()
        .context("scheduled job")?
        .item
        .lease;
    ensure!(lease.job.id == id, "claimed another build");
    let incoming = root.join(RepoLayout::incoming_attempt(id, lease.job.attempt)?.as_str());
    fs::create_dir_all(&incoming)?;
    let mut files = Vec::new();
    for (name, bytes) in packages.iter().copied().chain([
        ("meta", meta.as_bytes()),
        ("logfile", b"build ok\n".as_slice()),
    ]) {
        fs::write(incoming.join(name), bytes)?;
        files.push(CommitFile {
            name: name.to_owned(),
            size: bytes.len() as u64,
            md5: hex(&Md5::digest(bytes)).parse()?,
            sha256: hex(&Sha256::digest(bytes)).parse()?,
        });
    }
    let response = store
        .router()
        .oneshot(
            Request::post(format!("/v1/jobs/{id}/{}/commit", lease.job.attempt))
                .header("authorization", format!("Bearer {SERVICE}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&CommitRequest {
                    lease_id: lease.lease_id,
                    outcome: BuildOutcome::Succeeded,
                    files,
                    telemetry: None,
                    resolution: None,
                    yocto_output: None,
                })?))?,
        )
        .await?;
    ensure!(
        response.status().is_success(),
        "commit: {}",
        response.status()
    );
    let body = to_bytes(response.into_body(), 4096).await?;
    ensure!(
        serde_json::from_slice::<CommitResponse>(&body)? == CommitResponse::Accepted,
        "commit rejected: {body:?}"
    );
    // Match the bounded model's retry horizon, not the production default.
    let task =
        sqlx::query_scalar("UPDATE sign_tasks SET max_attempts = 2 WHERE job_id = $1 RETURNING id")
            .bind(id.get())
            .fetch_one(db.pool())
            .await?;
    Ok(Job {
        attempt: lease.job,
        package,
        task,
        files: packages,
        ticks: 0,
        linked_attempt: 0,
    })
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("append to string");
    }
    out
}
