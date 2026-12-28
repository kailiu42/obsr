use std::{
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{Request, StatusCode, request::Builder},
};
use obsr_api::Api;
use obsr_backend::{
    Backend, LogSelect,
    source::BackendSourceService,
    testing::{TestRepoShard, TestSourceStore},
};
use obsr_config::components::ApiConfig;
use obsr_db::{
    build::{
        SchedulerEpoch,
        jobs::{
            BuildJobRepository, BuildJobSelector, JobLease, NewBuildJob, PgBuildJobQueue,
            PgBuildJobs,
        },
        meta::meta_md5,
        prpa_state::{
            PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
        },
        resolve_target,
    },
    config::{ConfigurationRepository, PgConfiguration},
    dispatch::DispatchQueue,
    leader::LeaderElector,
    pool::Db,
    redis::Redis,
    source::{
        meta::{ProjectMetaChildren, RepositorySpec},
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectMetaSpec, ProjectRepository},
    },
    testing::TestDb,
};
use obsr_model::types::{BuildOutcome, MultibuildName, PackageCode, Prpa, RepoStateCode};
use serde_json::Value;
use tower::ServiceExt;

pub const RESULTS: &str = "/ui-api/v1/projects/Factory/results";
pub const LOG: &str = "/ui-api/v1/projects/Factory/packages/hello/repositories/standard/x86_64/log";

pub struct Build {
    pub db: TestDb,
    source: TestSourceStore,
    pub repo: TestRepoShard,
    pub prpa: Prpa,
    pub package: MultibuildName,
    pub lease: JobLease,
}

impl Build {
    pub async fn start() -> Result<Self> {
        let db = TestDb::start().await;
        let source = TestSourceStore::start(db.db()).await;
        let repo = TestRepoShard::start(db.db()).await;
        let prpa = "Factory/standard/x86_64".parse()?;
        let package = "hello".parse()?;
        schedule(db.db(), &prpa, &package).await?;
        let lease = PgBuildJobQueue::new(db.db())
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
                    arch: prpa.arch().clone(),
                    host_arch: prpa.arch().clone(),
                    session_id: "session-worker".into(),
                },
                1,
                Duration::from_secs(60),
                "worker",
            )
            .await?
            .pop()
            .context("claim the scheduled build")?
            .item
            .lease;
        let mut tx = db.db().pool().begin().await?;
        PgBuildJobs.mark_started(&mut tx, lease).await?;
        tx.commit().await?;
        Ok(Self {
            db,
            source,
            repo,
            prpa,
            package,
            lease,
        })
    }

    pub fn replica(&self, config: &ApiConfig, redis: Option<&Redis>) -> Result<Router> {
        let db = self.db.db();
        let sources = BackendSourceService::connect(db.clone(), self.source.token_path())?;
        let mut backend = Backend::connect(db.clone(), self.repo.token_path())?;
        if let Some(redis) = redis {
            backend = backend.with_redis(redis.clone());
        }
        let backend = Arc::new(backend);
        Ok(
            Api::new(config, db.pool().clone(), redis.cloned(), Arc::new(sources))?
                .with_build_reads(backend.clone())
                .with_workers(backend.clone())
                .with_build_control(backend)
                .router(),
        )
    }

    pub async fn archive(&self, bytes: &'static [u8]) -> Result<()> {
        self.repo.put_package_log(
            &self.prpa,
            &self.package,
            LogSelect::Last,
            bytes,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        );
        let mut tx = self.db.db().pool().begin().await?;
        PgBuildJobs
            .commit_result(&mut tx, self.lease, &BuildOutcome::Failed, &[])
            .await?;
        PgBuildJobs.mark_imported(&mut tx, self.lease.job).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn close(self) {
        drop((self.source, self.repo));
        self.db.close().await;
    }
}

async fn schedule(db: &Db, prpa: &Prpa, package: &MultibuildName) -> Result<()> {
    let leader = LeaderElector::new(db)
        .acquire(&SchedulerEpoch::election_name(prpa.arch()), "ui-build-test")
        .await?
        .context("acquire scheduler leadership")?;
    let epoch = SchedulerEpoch {
        arch: prpa.arch().clone(),
        epoch: leader.epoch(),
    };
    let mut tx = db.pool().begin().await?;
    let mut settings = PgConfiguration.get(&mut tx).await?;
    settings.anonymous = true;
    PgConfiguration.update(&mut tx, &settings).await?;
    let project = PgProjects.create(&mut tx, prpa.project()).await?;
    PgProjects
        .replace_meta(
            &mut tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: prpa.repository().clone(),
                        architectures: vec![prpa.arch().clone()],
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: Vec::new(),
                    }],
                    ..ProjectMetaChildren::default()
                },
                ..ProjectMetaSpec::default()
            },
        )
        .await?;
    for name in [package.as_str(), "disabled"] {
        PgPackages
            .create(&mut tx, project.id, &name.parse()?)
            .await?;
    }
    let target = resolve_target(&mut tx, prpa)
        .await?
        .context("repository target")?;
    PgPrpaState
        .store_if_changed(
            &mut tx,
            &epoch,
            &target,
            &PrpaStateUpdate {
                state: RepoStateCode::Scheduling,
                details: Some("checking dependencies".into()),
                dirty: true,
                packstatus: PackStatusSnapshot {
                    format: 1,
                    packages: [
                        (
                            package.clone(),
                            PackageStatus {
                                code: PackageCode::Scheduled,
                                details: None,
                            },
                        ),
                        (
                            "disabled".parse()?,
                            PackageStatus {
                                code: PackageCode::Disabled,
                                details: Some("disabled by project".into()),
                            },
                        ),
                    ]
                    .into(),
                },
                lastcheck: None,
            },
        )
        .await?;
    PgBuildJobs
        .create(
            &mut tx,
            &epoch,
            NewBuildJob {
                recipe_type: None,
                recipe_max_jobs: None,
                target: &target,
                package_name: package,
                job_name: package.as_str(),
                srcmd5: &"0123456789abcdef0123456789abcdef".parse()?,
                meta: "",
                meta_md5: &meta_md5(""),
                verifymd5: None,
                rev: None,
                versrel: "1-1",
                bcnt: 1,
                reason: None,
                buildinfo: "<buildinfo/>",
                sign: false,
                dispatch_score: 0.0,
            },
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn bytes(router: &Router, request: Builder) -> Result<Bytes> {
    let response = router.clone().oneshot(request.body(Body::empty())?).await?;
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, 1 << 20).await?;
    assert_eq!(
        parts.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&body)
    );
    Ok(body)
}

pub async fn json(router: &Router, uri: &str) -> Result<Value> {
    let body = bytes(router, Request::get(uri)).await?;
    Ok(serde_json::from_slice(&body)?)
}

pub fn row<'a>(matrix: &'a Value, package: &str) -> &'a Value {
    matrix["rows"]
        .as_array()
        .expect("matrix rows")
        .iter()
        .find(|row| row["package"] == package)
        .unwrap_or_else(|| panic!("missing {package} in {matrix}"))
}
