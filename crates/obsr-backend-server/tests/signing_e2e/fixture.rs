use std::future::Future;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use axum::body::Body;
use axum::http::{Request, header};
use axum::response::Response;
use obsr_db::build::jobs::JobAttempt;
use obsr_db::build::resolve_target;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository as _};
use obsr_db::storage::{NewStorageShard, ShardDefault, ShardKind as DbShardKind};
use obsr_db::testing::TestDb;
use obsr_model::types::Prpa;
use obsr_repostore::Repostore;
use obsr_storage_client::sign::SignClient;
use tempfile::TempDir;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

use crate::build_fixture::Build;
use crate::fixture_server::DEADLINE;
use crate::signer_fixture::{RunningSigner, SignerFixture};
use crate::storage_fixture::{authenticator, open_repo, register_shard};

#[path = "fixture/apt.rs"]
mod apt;
#[path = "fixture/arch.rs"]
mod arch;
#[path = "fixture/transfer.rs"]
mod transfer;

pub(super) const PROJECT: &str = "Test:Signing";
pub(super) const PACKAGE: &str = "package";
const REPO: &str = "standard";
const ARCH: &str = "x86_64";
const REPO_INTERNAL: &str = "http://repo.internal.test";
const REPO_EXTERNAL: &str = "https://repo.external.test";
const REPO_TOKEN: &str = "test-repostore-service-token";

pub(super) struct Fixture {
    db: TestDb,
    dir: TempDir,
    store: Repostore,
    pub(super) signing: SignerFixture,
    pub(super) build: Build,
}

#[derive(Debug, sqlx::FromRow)]
pub(super) struct State {
    pub(super) task_state: String,
    pub(super) job_state: String,
    pub(super) fingerprint: Option<String>,
    pub(super) attempt: i32,
    pub(super) deferrals: i32,
    last_error: Option<String>,
}

impl Fixture {
    pub(super) async fn start() -> Result<Self> {
        Self::start_with_policy(Default::default()).await
    }

    pub(super) async fn start_with_policy(
        pesign: obsr_config::components::PesignPolicy,
    ) -> Result<Self> {
        let db = TestDb::start().await;
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("repo");
        let mut tx = db.db().pool().begin().await?;
        register_shard(
            &mut tx,
            NewStorageShard {
                kind: DbShardKind::Src,
                name: "main",
                internal_url: "http://src.internal.test",
                external_url: "https://src.external.test",
                default: ShardDefault::Promote,
            },
        )
        .await?;
        let endpoint = register_shard(
            &mut tx,
            NewStorageShard {
                kind: DbShardKind::Repo,
                name: "main",
                internal_url: REPO_INTERNAL,
                external_url: REPO_EXTERNAL,
                default: ShardDefault::Promote,
            },
        )
        .await?;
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
        let package = PgPackages
            .create(&mut tx, project.id, &PACKAGE.parse()?)
            .await?;
        let prpa = Prpa::new(PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
        let target = resolve_target(&mut tx, &prpa)
            .await?
            .context("resolve the signing job's repository target")?;
        tx.commit().await?;
        let store = open_repo(
            &root,
            &endpoint,
            db.db(),
            authenticator(REPO_TOKEN)?,
            pesign,
        )
        .await?;
        let signing = SignerFixture::new(db.db(), dir.path()).await?;
        let build = Build::new(db.db(), root, target, PACKAGE.parse()?, package.id);
        Ok(Self {
            db,
            dir,
            store,
            signing,
            build,
        })
    }

    pub(super) async fn create_project(&self, name: &str) -> Result<()> {
        let mut tx = self.db.db().pool().begin().await?;
        PgProjects.create(&mut tx, &name.parse()?).await?;
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn signer(&self, name: &str, kek: [u8; 32]) -> Result<RunningSigner> {
        let (signer, _) = self
            .signing
            .start(name, kek, ([127, 0, 0, 1], 0).into())
            .await?;
        Ok(signer)
    }

    /// Seeds a real committed build at the worker-to-signing boundary.
    pub(super) async fn queue(&self, artifacts: &[(&str, &[u8])]) -> Result<JobAttempt> {
        let leader = self.build.scheduling_leadership().await?;
        self.build.commit(artifacts, true, &leader, None).await
    }

    async fn state(&self, job: JobAttempt) -> Result<State> {
        Ok(sqlx::query_as(
            "SELECT t.state AS task_state, j.state AS job_state, t.key_fingerprint AS fingerprint,
                    t.attempt, t.deferrals, t.last_error
             FROM sign_tasks t JOIN build_jobs j ON j.id = t.job_id
             WHERE t.job_id = $1 AND t.job_attempt = $2",
        )
        .bind(job.id.get())
        .bind(i32::try_from(job.attempt.get())?)
        .fetch_one(self.db.db().pool())
        .await?)
    }

    pub(super) async fn due(&self, job: JobAttempt) -> Result<()> {
        let updated = sqlx::query(
            "UPDATE sign_tasks SET run_at = now()
             WHERE job_id = $1 AND job_attempt = $2 AND state = 'pending' AND deferrals > 0",
        )
        .bind(job.id.get())
        .bind(i32::try_from(job.attempt.get())?)
        .execute(self.db.db().pool())
        .await?;
        ensure!(updated.rows_affected() == 1, "expected one deferred task");
        Ok(())
    }

    pub(super) async fn download(&self, name: &str) -> Result<Response> {
        let request = Request::builder()
            .uri(format!("/v1/repo/{PROJECT}/{REPO}/{ARCH}/{PACKAGE}/{name}"))
            .header(header::AUTHORIZATION, format!("Bearer {REPO_TOKEN}"))
            .body(Body::empty())?;
        Ok(self.store.router().oneshot(request).await?)
    }

    pub(super) async fn wait_for_state(
        &self,
        job: JobAttempt,
        expected: &str,
        ready: impl Fn(&State) -> bool,
    ) -> Result<State> {
        time::timeout(DEADLINE, async {
            loop {
                let state = self.state(job).await?;
                if ready(&state) {
                    return Ok(state);
                }
                if matches!(state.task_state.as_str(), "failed" | "cancelled")
                    || matches!(state.job_state.as_str(), "failed" | "cancelled")
                {
                    bail!(
                        "expected {expected}, found task {} and job {}: {}",
                        state.task_state,
                        state.job_state,
                        state.last_error.as_deref().unwrap_or("no diagnostic")
                    );
                }
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .with_context(|| format!("waiting for {expected}"))?
    }

    pub(super) async fn run_executor(&self, client: &SignClient, job: JobAttempt) -> Result<State> {
        self.with_executor(
            client,
            self.wait_for_state(job, "signing success", |state| {
                state.task_state == "succeeded"
            }),
        )
        .await
    }

    pub(super) async fn with_executor<T>(
        &self,
        client: &SignClient,
        observe: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let shutdown = CancellationToken::new();
        let observe = async {
            let result = observe.await;
            shutdown.cancel();
            result
        };
        let ((), result) = time::timeout(DEADLINE * 3, async {
            tokio::try_join!(self.store.run_signing(client, &shutdown), observe)
        })
        .await
        .context("drain signing executor")??;
        Ok(result)
    }

    pub(super) async fn import(&self, job: JobAttempt) -> Result<()> {
        self.build.import(&self.store, job).await
    }

    pub(super) async fn close(self) -> Result<()> {
        self.signing.stop().await?;
        drop(self.store);
        self.db.close().await;
        Ok(())
    }
}
