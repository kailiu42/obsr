use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest as _, Md5};
use obsr_db::build::jobs::{
    BuildJobRepository as _, BuildJobSelector, BuildJobState, CommitStatus, JobAttempt, JobLease,
    NewBuildJob, PgBuildJobQueue, PgBuildJobs, ResultFile,
};
use obsr_db::build::meta::meta_md5;
use obsr_db::build::{SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue as _;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::pool::Db;
use obsr_filestore::layout::RepoLayout;
use obsr_model::types::{BuildOutcome, MultibuildName, RevSpec, SrcMd5};
use obsr_repostore::Repostore;
use obsr_storage_client::v1::{CommitFile, CommitRequest};
use sha2::Sha256;
use tokio::{fs, time};
use tokio_util::sync::CancellationToken;

use crate::fixture_server::DEADLINE;

const SRCMD5: &str = "0123456789abcdef0123456789abcdef";
const JOB_NAME: &str = "signing-e2e";

pub(crate) struct Build {
    pub(crate) db: Db,
    root: PathBuf,
    pub(crate) target: Target,
    pub(crate) package: MultibuildName,
    pub(crate) package_id: i64,
}

impl Build {
    pub(crate) fn new(
        db: &Db,
        root: PathBuf,
        target: Target,
        package: MultibuildName,
        package_id: i64,
    ) -> Self {
        Self {
            db: db.clone(),
            root,
            target,
            package,
            package_id,
        }
    }

    pub(crate) async fn scheduling_leadership(&self) -> Result<Leadership> {
        LeaderElector::new(&self.db)
            .acquire(&SchedulerEpoch::election_name(&self.target.arch), JOB_NAME)
            .await?
            .context("acquire scheduling leadership")
    }

    pub(crate) async fn commit(
        &self,
        artifacts: &[(&str, &[u8])],
        sign: bool,
        leader: &Leadership,
        source: Option<(&SrcMd5, &RevSpec)>,
    ) -> Result<JobAttempt> {
        let (lease, meta) = self.schedule(sign, leader, source).await?;
        self.submit(lease, artifacts, &meta, b"build passed\n")
            .await
    }

    pub(crate) async fn schedule(
        &self,
        sign: bool,
        leader: &Leadership,
        source: Option<(&SrcMd5, &RevSpec)>,
    ) -> Result<(JobLease, String)> {
        let arch = &self.target.arch;
        let mut tx = self.db.pool().begin().await?;
        let fixture_srcmd5 = SRCMD5.parse()?;
        let (srcmd5, rev) =
            source.map_or((&fixture_srcmd5, None), |(srcmd5, rev)| (srcmd5, Some(rev)));
        let meta = format!("{srcmd5}  {}\n", self.package);
        let id = PgBuildJobs
            .create_with_producer(
                &mut tx,
                &SchedulerEpoch {
                    arch: arch.clone(),
                    epoch: leader.epoch(),
                },
                NewBuildJob {
                    recipe_type: None,
                    recipe_max_jobs: None,
                    target: &self.target,
                    package_name: &self.package,
                    job_name: JOB_NAME,
                    srcmd5,
                    meta: &meta,
                    meta_md5: &meta_md5(&meta),
                    verifymd5: None,
                    rev,
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo: "<buildinfo><buildtime>1700000000</buildtime></buildinfo>",
                    sign,
                    dispatch_score: 0.0,
                },
                self.package_id,
            )
            .await?;
        tx.commit().await?;
        let lease = PgBuildJobQueue::new(&self.db)
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
                    arch: arch.clone(),
                    host_arch: arch.clone(),
                    session_id: JOB_NAME.into(),
                },
                1,
                Duration::from_secs(60),
                "worker",
            )
            .await?
            .pop()
            .context("claim the committed build")?
            .item
            .lease;
        ensure!(lease.job.id == id, "claimed a different job than scheduled");
        Ok((lease, meta))
    }

    pub(crate) async fn submit(
        &self,
        lease: JobLease,
        artifacts: &[(&str, &[u8])],
        meta: &str,
        log: &[u8],
    ) -> Result<JobAttempt> {
        let dir = self.sealed_files(lease.job)?;
        fs::create_dir_all(&dir).await?;
        let metadata = [("meta", meta.as_bytes()), ("logfile", log)];
        let mut files = Vec::with_capacity(artifacts.len() + metadata.len());
        for &(name, contents) in artifacts.iter().chain(&metadata) {
            fs::write(dir.join(name), contents).await?;
            files.push(CommitFile {
                name: name.into(),
                size: contents.len().try_into()?,
                md5: hex(&Md5::digest(contents)).parse()?,
                sha256: hex(&Sha256::digest(contents)).parse()?,
            });
        }
        files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let request = CommitRequest {
            lease_id: lease.lease_id,
            outcome: BuildOutcome::Succeeded,
            files,
            telemetry: None,
            resolution: None,
            yocto_output: None,
        };
        let manifest = RepoLayout::job_manifest(lease.job.id, lease.job.attempt)?;
        fs::write(
            self.root.join(manifest.as_str()),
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
        let mut tx = self.db.pool().begin().await?;
        let status = PgBuildJobs
            .commit_result(&mut tx, lease, &request.outcome, &files)
            .await?;
        ensure!(
            status == CommitStatus::Accepted,
            "build result rejected: {status:?}"
        );
        tx.commit().await?;
        Ok(lease.job)
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn sealed_files(&self, job: JobAttempt) -> Result<PathBuf> {
        Ok(self
            .root()
            .join(RepoLayout::job_files(job.id, job.attempt)?.as_str()))
    }

    pub(crate) async fn import(&self, store: &Repostore, job: JobAttempt) -> Result<()> {
        let shutdown = CancellationToken::new();
        let observe = async {
            let result = time::timeout(DEADLINE, self.wait_for_import(job)).await;
            shutdown.cancel();
            result.context("waiting for repository import")?
        };
        let ((), state) = time::timeout(DEADLINE * 2, async {
            tokio::join!(store.run(&shutdown), observe)
        })
        .await
        .context("drain repository importer")?;
        state
    }

    async fn wait_for_import(&self, job: JobAttempt) -> Result<()> {
        loop {
            let mut conn = self.db.pool().acquire().await?;
            let location = PgBuildJobs
                .locate(&mut conn, job.id)
                .await?
                .context("committed job")?;
            drop(conn);
            ensure!(
                location.job == job,
                "unexpected import attempt: {location:?}"
            );
            match location.state {
                BuildJobState::Done => return Ok(()),
                BuildJobState::Failed | BuildJobState::Cancelled => {
                    bail!("could not import fixture: {location:?}");
                }
                _ => time::sleep(Duration::from_millis(20)).await,
            }
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(value, "{byte:02x}").expect("append to a string");
    }
    value
}
