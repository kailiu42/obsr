use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::{Digest as _, Md5};
use obsr_config::components::{SignerConfig, SignerSettings};
use obsr_config::{EnvSource, FileSource, LoadOptions, load};
use obsr_db::build::jobs::{
    BuildJobRepository as _, BuildJobSelector, CommitStatus, JobAttempt, NewBuildJob,
    PgBuildJobQueue, PgBuildJobs, ResultFile,
};
use obsr_db::build::meta::meta_md5;
use obsr_db::build::{SchedulerEpoch, Target, resolve_target};
use obsr_db::dispatch::DispatchQueue as _;
use obsr_db::leader::LeaderElector;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository as _};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind as DbShardKind,
    StorageShardRepository as _,
};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions, layout::RepoLayout};
use obsr_model::types::{BuildOutcome, MultibuildName, Prpa};
use obsr_proto::capability::CapabilityKeyring;
use obsr_repostore::{Repostore, VolumeSettings};
use obsr_signer::{Signer, SignerAuthLayer};
use obsr_storage_client::server::auth::{
    AuthError, CallerAuthenticator, ServiceTokenVerifier, Verification,
};
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::v1::{CommitFile, CommitRequest};
use obsr_storage_client::{ShardEndpoint, ShardId, ShardKind};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::{fs, time};
use tokio_util::sync::CancellationToken;

#[path = "fixture/token_review.rs"]
mod token_review;

use token_review::{ADMIN_ACCOUNT, AUDIENCE, SIGNING_ACCOUNT, TokenReview};

pub(super) const PROJECT: &str = "Test:Signing";
const PACKAGE: &str = "package";
const REPO: &str = "standard";
const ARCH: &str = "x86_64";
const SRCMD5: &str = "0123456789abcdef0123456789abcdef";
const REPO_INTERNAL: &str = "http://repo.internal.test";
const REPO_EXTERNAL: &str = "https://repo.external.test";
const DEADLINE: Duration = Duration::from_secs(20);

pub(super) struct Fixture {
    db: TestDb,
    dir: TempDir,
    store: Repostore,
    review: TokenReview,
    target: Target,
    package: MultibuildName,
}

pub(super) struct RunningSigner {
    pub(super) admin: SignClient,
    pub(super) client: SignClient,
    server: Server,
}

#[derive(Debug, sqlx::FromRow)]
pub(super) struct State {
    pub(super) task_state: String,
    pub(super) job_state: String,
    pub(super) fingerprint: Option<String>,
    last_error: Option<String>,
}

impl Fixture {
    pub(super) async fn start() -> Result<Self> {
        let db = TestDb::start().await;
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("repo");
        fs::create_dir(&root).await?;
        let volume = Volume::open(
            &root,
            VolumeIdentity::new("repo", "main"),
            VolumeOptions::default(),
        )
        .await?;
        let mut tx = db.db().pool().begin().await?;
        for (kind, internal_url, external_url) in [
            (
                DbShardKind::Src,
                "http://src.internal.test",
                "https://src.external.test",
            ),
            (DbShardKind::Repo, REPO_INTERNAL, REPO_EXTERNAL),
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
        PgPackages
            .create(&mut tx, project.id, &PACKAGE.parse()?)
            .await?;
        let prpa = Prpa::new(PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
        let target = resolve_target(&mut tx, &prpa)
            .await?
            .context("resolve the signing job's repository target")?;
        tx.commit().await?;
        let keys = CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0])?;
        let store = Repostore::open(
            volume,
            &ShardEndpoint {
                kind: ShardKind::Repository,
                id: ShardId(project.repo_shard_id),
                name: "main".into(),
                internal_url: REPO_INTERNAL.parse()?,
                external_url: REPO_EXTERNAL.parse()?,
            },
            db.db().clone(),
            CallerAuthenticator::new(keys, DenyHttp),
            VolumeSettings {
                root,
                max_object_bytes: 12 * 1024 * 1024,
            },
        )
        .await?;
        let review = TokenReview::start(dir.path()).await?;
        Ok(Self {
            db,
            dir,
            store,
            review,
            target,
            package: PACKAGE.parse()?,
        })
    }

    pub(super) async fn signer(&self, name: &str, kek: [u8; 32]) -> Result<RunningSigner> {
        let dir = self.dir.path().join(name);
        fs::create_dir(&dir).await?;
        let settings = self.signer_settings(&dir, kek).await?;
        let signer = Signer::from_settings(self.db.db().clone(), &settings)?;
        ensure!(signer.is_ready().await, "signer fixture not ready");
        let auth = SignerAuthLayer::from_settings(&settings).await?;
        let listener = TcpListener::bind(settings.listen).await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let admin = SignClient::new(&endpoint, self.review.admin_token.clone())?;
        let client = SignClient::new(&endpoint, self.review.signing_token.clone())?;
        let server = Server::spawn(|shutdown| async move {
            signer
                .serve(listener, auth, shutdown.cancelled_owned())
                .await?;
            Ok(())
        });
        Ok(RunningSigner {
            admin,
            client,
            server,
        })
    }

    async fn signer_settings(&self, dir: &Path, kek: [u8; 32]) -> Result<SignerSettings> {
        let kek_file = dir.join("kek");
        let mut key = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&kek_file)?;
        write!(key, "{}", STANDARD.encode(kek))?;
        let config_file = dir.join("signer.yaml");
        fs::write(
            &config_file,
            format!(
                "\
database: {{url: 'postgres://obsr@localhost/obsr', max_connections: 8, min_connections: 1, acquire_timeout: 5s}}
signer:
  listen: '127.0.0.1:0'
  key_backend: {{type: envelope, kek_file: {kek_file}}}
  max_concurrency: 4
  key_cache_ttl: 5m
  service_auth:
    audience: {AUDIENCE}
    allowed_service_accounts: ['{SIGNING_ACCOUNT}']
    token_review:
      api_server: '{endpoint}'
      ca_file: {ca_file}
      token_file: {review_token}
  key_admin_service_accounts: ['{ADMIN_ACCOUNT}']
",
                endpoint = self.review.endpoint,
                kek_file = serde_json::to_string(&kek_file)?,
                ca_file = serde_json::to_string(&self.review.ca_file)?,
                review_token = serde_json::to_string(&self.review.review_token)?,
            ),
        )
        .await?;
        let config = load::<SignerConfig>(&LoadOptions {
            file: FileSource::Path(config_file),
            env: EnvSource::Vars(Default::default()),
            ..LoadOptions::default()
        })?;
        Ok(config.signer)
    }

    /// Seeds a real committed build at the worker-to-signing boundary.
    pub(super) async fn queue(&self, rpms: &[(&str, &[u8])]) -> Result<JobAttempt> {
        let db = self.db.db();
        let arch = &self.target.arch;
        let leader = LeaderElector::new(db)
            .acquire(&SchedulerEpoch::election_name(arch), "signing-e2e")
            .await?
            .context("acquire scheduling leadership")?;
        let mut tx = db.pool().begin().await?;
        let meta = format!("{SRCMD5}  {PACKAGE}\n");
        let id = PgBuildJobs
            .create(
                &mut tx,
                &SchedulerEpoch {
                    arch: arch.clone(),
                    epoch: leader.epoch(),
                },
                NewBuildJob {
                    target: &self.target,
                    package_name: &self.package,
                    job_name: "signing-e2e",
                    srcmd5: &SRCMD5.parse()?,
                    meta: &meta,
                    meta_md5: &meta_md5(&meta),
                    verifymd5: None,
                    rev: None,
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo: "<buildinfo><buildtime>1700000000</buildtime></buildinfo>",
                    constraints: None,
                    sign: true,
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
                    session_id: "signing-e2e".into(),
                },
                1,
                Duration::from_secs(60),
                "worker",
            )
            .await?
            .pop()
            .context("claim the build to be signed")?
            .item
            .lease;
        assert_eq!(lease.job.id, id, "claim the scheduled job");

        let dir = self.sealed_files(lease.job)?;
        fs::create_dir_all(&dir).await?;
        let mut files = Vec::with_capacity(rpms.len() + 1);
        for &(name, contents) in rpms.iter().chain(&[("logfile", &b"build passed\n"[..])]) {
            fs::write(dir.join(name), contents).await?;
            files.push(CommitFile {
                name: name.into(),
                size: contents.len().try_into()?,
                md5: hex(&Md5::digest(contents)).parse()?,
                sha256: hex(&Sha256::digest(contents)).parse()?,
            });
        }
        let request = CommitRequest {
            lease_id: lease.lease_id,
            outcome: BuildOutcome::Succeeded,
            files,
        };
        let manifest = RepoLayout::job_manifest(lease.job.id, lease.job.attempt)?;
        fs::write(
            self.repo_root().join(manifest.as_str()),
            serde_json::to_vec(&request)?,
        )
        .await?;
        let files: Vec<_> = request
            .files
            .into_iter()
            .map(
                |CommitFile {
                     name,
                     size,
                     md5,
                     sha256,
                 }| ResultFile {
                    name,
                    size,
                    md5,
                    sha256,
                },
            )
            .collect();
        let mut tx = db.pool().begin().await?;
        let status = PgBuildJobs
            .commit_result(&mut tx, lease, &request.outcome, &files)
            .await?;
        assert_eq!(
            status,
            CommitStatus::Accepted,
            "commit and enqueue the build to sign"
        );
        tx.commit().await?;
        Ok(lease.job)
    }

    fn repo_root(&self) -> PathBuf {
        self.dir.path().join("repo")
    }

    pub(super) fn sealed_files(&self, job: JobAttempt) -> Result<PathBuf> {
        Ok(self
            .repo_root()
            .join(RepoLayout::job_files(job.id, job.attempt)?.as_str()))
    }

    async fn state(&self, job: JobAttempt) -> Result<State> {
        Ok(sqlx::query_as(
            "SELECT t.state AS task_state, j.state AS job_state, t.key_fingerprint AS fingerprint,
                    t.last_error
             FROM sign_tasks t JOIN build_jobs j ON j.id = t.job_id WHERE t.job_id = $1",
        )
        .bind(job.id.get())
        .fetch_one(self.db.db().pool())
        .await?)
    }

    pub(super) async fn run_executor(
        &self,
        client: &SignClient,
        job: JobAttempt,
        expected: &str,
    ) -> Result<State> {
        let shutdown = CancellationToken::new();
        let observe = async {
            let result = time::timeout(DEADLINE, async {
                loop {
                    let state = self.state(job).await?;
                    if state.task_state == expected {
                        break Ok(());
                    }
                    if !matches!(state.task_state.as_str(), "pending" | "running") {
                        bail!(
                            "expected signing task {expected}, found {}: {}",
                            state.task_state,
                            state.last_error.as_deref().unwrap_or("no diagnostic")
                        );
                    }
                    time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
            shutdown.cancel();
            result.with_context(|| format!("waiting for signing task to reach {expected}"))?
        };
        time::timeout(DEADLINE * 2, async {
            tokio::try_join!(self.store.run_signing(client, &shutdown), observe)
        })
        .await
        .context("drain signing executor")??;
        // Graceful shutdown waits for the in-flight file operation, not just the
        // claim commit. Observe the durable outcome after that operation returns.
        self.state(job).await
    }

    pub(super) async fn close(self) -> Result<()> {
        self.review.server.stop().await?;
        drop(self.store);
        self.db.close().await;
        Ok(())
    }
}

impl RunningSigner {
    pub(super) async fn stop(self) -> Result<()> {
        let Self {
            admin,
            client,
            server,
        } = self;
        drop(admin);
        drop(client);
        server.stop().await
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(value, "{byte:02x}").expect("append to a string");
    }
    value
}

struct Server {
    shutdown: CancellationToken,
    task: JoinHandle<Result<()>>,
}

impl Server {
    fn spawn<Fut>(serve: impl FnOnce(CancellationToken) -> Fut) -> Self
    where
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve(shutdown.clone()));
        Self { shutdown, task }
    }

    async fn stop(mut self) -> Result<()> {
        self.shutdown.cancel();
        time::timeout(DEADLINE, &mut self.task)
            .await
            .context("stop fixture server")??
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// The test starts at the committed build boundary; the HTTP upload surface is
// intentionally unused.
struct DenyHttp;

impl ServiceTokenVerifier for DenyHttp {
    fn verify<'a>(&'a self, _: &'a str) -> Verification<'a> {
        Box::pin(async { Err(AuthError::Forbidden) })
    }
}
