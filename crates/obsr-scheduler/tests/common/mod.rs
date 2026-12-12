use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, Result};
use futures_util::future::BoxFuture;
use md5::{Digest as _, Md5 as DigestMd5};
use obsr_buildrecipe::{
    prjconf::BuildConfig,
    recipe::{RecipeContext, RecipeInfo},
    spec::{SpecOptions, SpecParser},
};
use obsr_db::{
    build::{
        SchedulerEpoch, Target,
        binaries::{
            BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository,
            FullChange, FullEntry, PgBinaries,
        },
        jobs::{
            BuildJobRepository, BuildJobSelector, JobLease, MatchCursor, PgBuildJobQueue,
            PgBuildJobs,
        },
        meta::{BuildMeta, BuildMetaContents, BuildMetaRepository, PgBuildMeta, meta_md5},
        prpa_state::{PgPrpaState, PrpaStateRepository, PrpaStateUpdate},
        scheduling::{SchedulingTarget, list_scheduling_targets},
        success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository},
    },
    leader::{LeaderElector, Leadership},
    source::revisions::TreeEntry,
    testing::TestDb,
};
use obsr_model::{
    types::{
        Arch, Attempt, BuildOutcome, FileName, JobId, Md5, MultibuildName, PackageName, Producer,
        ProjectName, Prpa, SrcMd5,
    },
    xml::{self, BuildInfo, buildinfo::BuildDependency},
};
use obsr_scheduler::{
    checker::{Checked, Checker},
    solv::{RepositorySolv, SolvProvider},
    sources::{RecipeSource, SourceProvider, Sources},
};
use obsr_solv::{BinaryInfo, Pool};
use obsr_storage_client::{
    CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardId, ShardKind,
    ShardRouter, StorageClient, v1::ExpandResponse,
};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tempfile::TempDir;
use time::OffsetDateTime;
use wiremock::MockServer;

pub(super) const ARCH: &str = "x86_64";
pub(super) const REPO: &str = "standard";
pub(super) const OLD_SOURCE: &str = "11111111111111111111111111111111";
pub(super) const NEW_SOURCE: &str = "22222222222222222222222222222222";
pub(super) const HDR: &str = "0123456789abcdef0123456789abcdef";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    projects: BTreeMap<String, Project>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Project {
    config: Option<String>,
    block: Option<String>,
    rebuild: Option<String>,
    linkedbuild: Option<String>,
    link: Option<String>,
    hostsystem: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    flags: BTreeMap<String, String>,
    #[serde(default)]
    packages: BTreeMap<String, Package>,
    #[serde(default)]
    binaries: BTreeMap<String, Binary>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Package {
    spec: Option<String>,
    files: Option<BTreeMap<String, String>>,
    no_revision: bool,
    unavailable_tree: bool,
    flags: BTreeMap<String, String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Binary {
    source: Option<String>,
    hdrmd5: Option<String>,
    provides: Vec<String>,
    requires: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedTarget {
    state: String,
    details: Option<String>,
    #[serde(default)]
    packages: BTreeMap<String, Status>,
    #[serde(default)]
    jobs: BTreeMap<String, ExpectedJob>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    code: String,
    details: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedJob {
    reason: String,
    #[serde(default)]
    bdeps: BTreeMap<String, Dependency>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dependency {
    package: Option<String>,
    project: Option<String>,
    repository: Option<String>,
    repoarch: Option<String>,
    hdrmd5: Option<String>,
    version: Option<String>,
    release: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
}

impl From<BuildDependency> for Dependency {
    fn from(dep: BuildDependency) -> Self {
        let flags = [
            ("cbinstall", dep.cbinstall),
            ("cbpreinstall", dep.cbpreinstall),
            ("installonly", dep.installonly),
            ("noinstall", dep.noinstall),
            ("notmeta", dep.notmeta),
            ("preinstall", dep.preinstall),
            ("runscripts", dep.runscripts),
            ("sysroot", dep.sysroot),
            ("vminstall", dep.vminstall),
        ]
        .into_iter()
        .filter(|(_, flag)| *flag == Some(true))
        .map(|(name, _)| name.to_owned())
        .collect();
        Self {
            package: dep.package.map(|v| v.to_string()),
            project: dep.project.map(|v| v.to_string()),
            repository: dep.repository.map(|v| v.to_string()),
            repoarch: dep.repoarch.map(|v| v.to_string()),
            hdrmd5: dep.hdrmd5.map(|v| v.to_string()),
            version: dep.version,
            release: dep.release,
            flags,
        }
    }
}

struct SourceFiles {
    manifests: BTreeMap<i64, BTreeMap<String, Vec<TreeEntry>>>,
    blobs: BTreeMap<Md5, Vec<u8>>,
    unavailable_trees: BTreeSet<i64>,
}

impl SourceFiles {
    fn file(&mut self, name: &str, bytes: Vec<u8>) -> Result<TreeEntry> {
        let md5: Md5 = format!(
            "{:032x}",
            u128::from_be_bytes(DigestMd5::digest(&bytes).into())
        )
        .parse()?;
        let entry = TreeEntry::File {
            name: name.parse()?,
            md5: md5.clone(),
            sha256: "0".repeat(64).parse()?,
            size: bytes.len().try_into()?,
        };
        self.blobs.insert(md5, bytes);
        Ok(entry)
    }

    fn insert_tree(&mut self, package: i64, source: &str, tree: Vec<TreeEntry>) {
        self.manifests
            .entry(package)
            .or_default()
            .insert(source.to_owned(), tree);
    }
}

struct FixtureSources {
    files: Arc<RwLock<SourceFiles>>,
    storage: StorageClient,
}

impl SourceProvider for FixtureSources {
    fn tree<'a>(
        &'a self,
        _: &'a PgPool,
        id: i64,
        source: &'a SrcMd5,
    ) -> BoxFuture<'a, Result<Vec<TreeEntry>>> {
        Box::pin(async move {
            let files = self.files.read().expect("source fixture lock");
            if files.unavailable_trees.contains(&id) {
                anyhow::bail!("source tree unavailable");
            }
            // Existing source-change and link fixtures vary the digest without changing the files.
            Ok(files
                .manifests
                .get(&id)
                .and_then(|trees| trees.get(source.as_str()).or_else(|| trees.get(OLD_SOURCE)))
                .cloned()
                .unwrap_or_default())
        })
    }

    fn expand<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        srcmd5: &'a SrcMd5,
    ) -> BoxFuture<'a, Result<ExpandResponse>> {
        self.storage.expand(project, package, srcmd5)
    }

    fn blob<'a>(
        &'a self,
        project: &'a ProjectName,
        package: &'a PackageName,
        md5: &'a Md5,
        filename: &'a FileName,
    ) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            self.files
                .read()
                .expect("source fixture lock")
                .blobs
                .get(md5)
                .cloned()
                .with_context(|| format!("no source blob {project}/{package}/{filename} ({md5})"))
        })
    }
}

struct TestSpecParser;

impl RecipeSource for TestSpecParser {
    fn parse(
        &self,
        config: &BuildConfig,
        input: &[u8],
        context: &RecipeContext<'_>,
    ) -> Result<RecipeInfo> {
        Ok(SpecParser::new(config).parse(input, context, SpecOptions::obs_backend())?)
    }
}

type AfterRead = Box<
    dyn for<'a> FnOnce(&'a mut Transaction<'_, Postgres>, &'a Target) -> BoxFuture<'a, Result<()>>
        + Send
        + Sync,
>;

struct SolvSnapshot {
    generation: u64,
    bytes: Arc<[u8]>,
    after_read: Option<(PgPool, Target, AfterRead)>,
}

#[derive(Clone, Default)]
struct SolvFixtures(Arc<RwLock<BTreeMap<String, SolvSnapshot>>>);

impl SolvFixtures {
    fn store(&self, project: &str, snapshot: SolvSnapshot) {
        self.0
            .write()
            .expect("solv fixture lock")
            .insert(project.to_owned(), snapshot);
    }
}

impl SolvProvider for SolvFixtures {
    fn load<'a>(
        &'a self,
        target: &'a Prpa,
        _repository_id: i64,
    ) -> BoxFuture<'a, Result<RepositorySolv>> {
        Box::pin(async move {
            let (snapshot, after_read) = {
                let mut repos = self.0.write().expect("solv fixture lock");
                let repo = repos
                    .get_mut(target.project().as_str())
                    .with_context(|| format!("no solv fixture for {target}"))?;
                (
                    RepositorySolv {
                        target: target.clone(),
                        generation: repo.generation,
                        bytes: Arc::clone(&repo.bytes),
                    },
                    repo.after_read.take(),
                )
            };
            if let Some((pool, repo, update)) = after_read {
                let mut tx = pool.begin().await?;
                update(&mut tx, &repo).await?;
                let next = read_solv(&mut tx, target.project().as_str(), &repo).await?;
                tx.commit().await?;
                self.store(target.project().as_str(), next);
            }
            Ok(snapshot)
        })
    }
}

struct Catalog(Vec<ShardEndpoint>);

impl ShardCatalog for Catalog {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async { Ok(self.0.clone()) })
    }

    fn placement<'a>(&'a self, _: &'a ProjectName) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async {
            Ok(Some(ProjectPlacement {
                src: self.0[0].id,
                repo: self.0[1].id,
            }))
        })
    }
}

pub(super) struct Fixture {
    pub db: TestDb,
    pub server: MockServer,
    pub checker: Checker,
    pub leader: Leadership,
    pub epoch: SchedulerEpoch,
    pub targets: BTreeMap<i64, SchedulingTarget>,
    pub states: BTreeMap<i64, PrpaStateUpdate>,
    _token: TempDir,
    expected: BTreeMap<String, ExpectedTarget>,
    repo_shard: i64,
    files: Arc<RwLock<SourceFiles>>,
    solv: SolvFixtures,
}

impl Fixture {
    pub async fn start(name: &str) -> Result<Self> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/scenarios")
            .join(name);
        let scenario: Scenario =
            serde_saphyr::from_str(&fs::read_to_string(root.join("scenario.yaml"))?)
                .with_context(|| format!("read scenario {name}"))?;
        let expected = serde_saphyr::from_str(&fs::read_to_string(root.join("expected.yaml"))?)
            .with_context(|| format!("read expectations for {name}"))?;
        Self::start_seeded(Some(&root), scenario, expected).await
    }

    pub async fn start_inline(scenario: &str) -> Result<Self> {
        let scenario = serde_saphyr::from_str(scenario).context("read inline scenario")?;
        Self::start_seeded(None, scenario, BTreeMap::new()).await
    }

    async fn start_seeded(
        root: Option<&Path>,
        scenario: Scenario,
        expected: BTreeMap<String, ExpectedTarget>,
    ) -> Result<Self> {
        let server = MockServer::start().await;
        let token = tempfile::tempdir()?;
        let token_path = token.path().join("token");
        fs::write(&token_path, "scheduler-scenario-token\n")?;
        let db = TestDb::start().await;
        let pool = db.db().pool();
        let arch: Arch = ARCH.parse()?;
        let mut tx = pool.begin().await?;
        let mut endpoints = Vec::new();
        for kind in [ShardKind::Source, ShardKind::Repository] {
            let id = sqlx::query_scalar(
                "INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ($1, 'main', $2, $2) RETURNING id",
            )
            .bind(kind.to_string())
            .bind(server.uri())
            .fetch_one(&mut *tx)
            .await?;
            endpoints.push(ShardEndpoint {
                id: ShardId(id),
                kind,
                name: "main".into(),
                internal_url: server.uri().parse()?,
                external_url: server.uri().parse()?,
            });
        }
        let src_shard = endpoints[0].id.0;
        let repo_shard = endpoints[1].id.0;
        let storage = StorageClient::new(
            ShardRouter::new(Arc::new(Catalog(endpoints))),
            ServiceToken::new(token_path),
        )?;
        let solv = SolvFixtures::default();
        let files = Arc::new(RwLock::new(
            seed(&mut tx, root, &scenario, src_shard, repo_shard, &solv).await?,
        ));
        tx.commit().await?;
        let mut conn = pool.acquire().await?;
        let targets = list_scheduling_targets(&mut conn, &arch)
            .await?
            .into_iter()
            .map(|target| (target.target.repository_id, target))
            .collect();
        drop(conn);
        let leader = LeaderElector::new(db.db())
            .acquire(&SchedulerEpoch::election_name(&arch), "scenario-a")
            .await?
            .context("acquire test scheduler leadership")?;
        let epoch = SchedulerEpoch {
            epoch: leader.epoch(),
            arch,
        };
        let checker = Checker::with_sources(
            pool.clone(),
            storage.clone(),
            Sources::with_providers(
                FixtureSources {
                    files: Arc::clone(&files),
                    storage,
                },
                TestSpecParser,
                solv.clone(),
            ),
        );
        Ok(Self {
            db,
            server,
            checker,
            leader,
            epoch,
            targets,
            states: BTreeMap::new(),
            _token: token,
            expected,
            repo_shard,
            files,
            solv,
        })
    }

    pub fn target(&self, project: &str) -> &SchedulingTarget {
        self.targets
            .values()
            .find(|target| target.project.as_str() == project)
            .unwrap_or_else(|| panic!("no scheduling target for {project}"))
    }

    pub fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    pub async fn check(&mut self, project: &str) -> Result<Checked> {
        let id = self.target(project).target.repository_id;
        let checked = self
            .checker
            .check(&self.epoch, id, &self.targets, &self.states)
            .await
            .with_context(|| format!("check {project}/{REPO}/{ARCH}"))?;
        let mut conn = self.pool().acquire().await?;
        let stored = PgPrpaState
            .load(&mut conn, &self.targets[&id].target)
            .await?
            .with_context(|| format!("no persisted status for {project}"))?;
        assert_eq!(
            stored.content, checked.state,
            "persisted snapshot for {project}"
        );
        self.states.insert(id, stored.content);
        Ok(checked)
    }

    pub async fn assert_expected(&self, project: &str, key: &str) -> Result<()> {
        let expected = &self.expected[key];
        let target = &self.target(project).target;
        let id = target.repository_id;
        let state = &self.states[&id];
        assert_eq!(state.state.as_str(), expected.state, "{project} ({key})");
        assert_eq!(state.details, expected.details, "{project} ({key})");
        assert!(!state.dirty, "{project} ({key}) must be clean after check");
        let actual = state
            .packstatus
            .packages
            .iter()
            .map(|(name, status)| {
                (
                    name.to_string(),
                    Status {
                        code: status.code.as_str().into(),
                        details: status.details.clone(),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            actual, expected.packages,
            "{project} ({key}) package statuses"
        );

        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT package_name, reason, buildinfo
             FROM build_jobs WHERE repository_id = $1 AND arch = $2
               AND state IN ('scheduled', 'dispatched', 'building', 'signing', 'finished')",
        )
        .bind(id)
        .bind(ARCH)
        .fetch_all(self.pool())
        .await?;
        let mut actual = BTreeMap::new();
        for (package, reason, xml) in rows {
            let info: BuildInfo = xml::from_str(&xml)?;
            assert_eq!(
                info.reason.as_deref(),
                Some(reason.as_str()),
                "{project}/{package}"
            );
            let mut bdeps = BTreeMap::new();
            for dep in info.build_dependencies {
                let name = dep.name.clone().context("bdep missing name")?;
                assert!(
                    bdeps.insert(name, dep.into()).is_none(),
                    "duplicate bdep in {project}/{package}"
                );
            }
            assert!(
                actual
                    .insert(package, ExpectedJob { reason, bdeps })
                    .is_none()
            );
        }
        assert_eq!(actual, expected.jobs, "{project} ({key}) recorded jobs");
        Ok(())
    }

    pub async fn claim(&self, project: &str, package: &str) -> Result<JobLease> {
        let id = self.target(project).target.repository_id;
        let queue = PgBuildJobQueue::new(self.db.db());
        let claims = queue
            .claim_matching(
                &BuildJobSelector {
                    arch: self.epoch.arch.clone(),
                    host_arch: self.epoch.arch.clone(),
                    session_id: "scenario-session".into(),
                },
                1,
                Duration::from_secs(60),
                "scenario-worker",
                &mut MatchCursor::default(),
                |candidate| {
                    candidate.repository_id == id && candidate.package_name.as_str() == package
                },
            )
            .await?;
        let lease = claims
            .first()
            .with_context(|| format!("claim {project}/{package}"))?
            .item
            .lease;
        let mut tx = self.pool().begin().await?;
        PgBuildJobs.mark_started(&mut tx, lease).await?;
        tx.commit().await?;
        Ok(lease)
    }

    pub async fn import(&self, lease: JobLease, outcome: BuildOutcome) -> Result<()> {
        let mut tx = self.pool().begin().await?;
        import_job(&mut tx, self.repo_shard, lease, outcome, None).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn change_source(&self, project: &str, package: &str) -> Result<()> {
        self.commit_source(project, package, 2, NEW_SOURCE, None)
            .await
    }

    /// Commit a new package revision with the given complete file tree.
    pub async fn replace_source(
        &self,
        project: &str,
        package: &str,
        revision: i64,
        source: &str,
        files: &[(&str, &str)],
    ) -> Result<()> {
        self.commit_source(project, package, revision, source, Some(files))
            .await
    }

    async fn commit_source(
        &self,
        project: &str,
        package: &str,
        revision: i64,
        source: &str,
        files: Option<&[(&str, &str)]>,
    ) -> Result<()> {
        let mut tx = self.pool().begin().await?;
        let id: i64 =
            sqlx::query_scalar("SELECT id FROM packages WHERE project_id = $1 AND name = $2")
                .bind(self.target(project).project_id)
                .bind(package)
                .fetch_one(&mut *tx)
                .await?;
        insert_revision(&mut tx, id, revision, source).await?;
        if let Some(files) = files {
            let mut sources = self.files.write().expect("source fixture lock");
            let tree = files
                .iter()
                .map(|(name, content)| sources.file(name, content.as_bytes().to_vec()))
                .collect::<Result<_>>()?;
            sources.insert_tree(id, source, tree);
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn events(&self, kind: &str) -> Result<Vec<Value>> {
        Ok(
            sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY id")
                .bind(kind)
                .fetch_all(self.pool())
                .await?,
        )
    }

    pub fn finished_event(&self, project: &str, publication_generation: Option<i64>) -> Value {
        serde_json::json!({
            "project": project,
            "repository": REPO,
            "arch": ARCH,
            "repository_id": self.target(project).target.repository_id,
            "publication_generation": publication_generation,
        })
    }

    pub async fn job_count(&self, project: &str) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM build_jobs WHERE repository_id = $1 AND arch = $2",
        )
        .bind(self.target(project).target.repository_id)
        .bind(ARCH)
        .fetch_one(self.pool())
        .await?)
    }

    /// Commit a one-shot mutation after reading the next solv snapshot.
    fn after_solv_read(&self, project: &str, update: AfterRead) {
        let mut repos = self.solv.0.write().expect("solv fixture lock");
        let pending = &mut repos.get_mut(project).expect("fixture project").after_read;
        assert!(
            pending.is_none(),
            "solv mutation already queued for {project}"
        );
        *pending = Some((
            self.pool().clone(),
            self.target(project).target.clone(),
            update,
        ));
    }

    pub fn race_solv(&self, project: &str) {
        self.after_solv_read(
            project,
            Box::new(|tx, target| {
                Box::pin(async move {
                    let generation = PgBinaries.full_generation(tx, target).await?;
                    PgBinaries
                        .update_full_entries(tx, target, &[], generation)
                        .await?;
                    Ok(())
                })
            }),
        );
    }

    pub fn race_import(&self, project: &str, lease: JobLease, binary: BinaryInfo) {
        let shard = self.repo_shard;
        self.after_solv_read(
            project,
            Box::new(move |tx, _| {
                Box::pin(import_job(
                    tx,
                    shard,
                    lease,
                    BuildOutcome::Succeeded,
                    Some(binary),
                ))
            }),
        );
    }

    pub fn race_replace_solv(&self, project: &str, binary: BinaryInfo) {
        self.after_solv_read(
            project,
            Box::new(move |tx, target| Box::pin(set_binaries(tx, target, [binary]))),
        );
    }

    pub fn race_upload(&self, project: &str, binary: BinaryInfo) {
        self.after_solv_read(
            project,
            Box::new(move |tx, target| {
                Box::pin(async move {
                    let generation = PgBinaries.full_generation(tx, target).await?;
                    let file = binary_file(binary, BinaryOrigin::Upload)?;
                    let (generation, entries) =
                        replace_results(tx, target, &Producer::Volatile, &[file], generation)
                            .await?;
                    let changes: Vec<_> = entries.into_iter().map(FullChange::Select).collect();
                    PgBinaries
                        .update_full_entries(tx, target, &changes, generation)
                        .await?;
                    Ok(())
                })
            }),
        );
    }

    pub async fn update_solv(
        &self,
        project: &str,
        binaries: impl IntoIterator<Item = BinaryInfo>,
    ) -> Result<()> {
        let mut tx = self.pool().begin().await?;
        let target = &self.target(project).target;
        set_binaries(&mut tx, target, binaries).await?;
        let snapshot = read_solv(&mut tx, project, target).await?;
        tx.commit().await?;
        self.solv.store(project, snapshot);
        Ok(())
    }

    pub fn override_solv(&self, project: &str, bytes: Option<&[u8]>) {
        let mut repos = self.solv.0.write().expect("solv fixture lock");
        if let Some(bytes) = bytes {
            repos.get_mut(project).expect("fixture project").bytes = bytes.into();
        } else {
            repos.remove(project);
        }
    }

    pub async fn close(self) {
        let Self { db, leader, .. } = self;
        drop(leader);
        db.close().await;
    }
}

async fn import_job(
    tx: &mut Transaction<'_, Postgres>,
    shard: i64,
    lease: JobLease,
    outcome: BuildOutcome,
    binary: Option<BinaryInfo>,
) -> Result<()> {
    PgBuildJobs.commit_result(tx, lease, &outcome, &[]).await?;
    let mut claims = PgBuildJobs.claim_imports(tx, shard, 1).await?;
    let import = claims.pop().context("claim committed job for import")?;
    assert_eq!(import.job, lease.job, "import the submitted job");
    let srcmd5 = import.verifymd5.unwrap_or(import.srcmd5);
    let job_meta = import.meta.context("scheduled metadata missing")?;
    let job_meta_md5 = import
        .meta_md5
        .context("scheduled metadata checksum missing")?;
    assert_eq!(
        meta_md5(&job_meta),
        job_meta_md5,
        "checksum of scheduled job meta"
    );
    assert_eq!(
        job_meta.lines().next(),
        Some(format!("{srcmd5}  {}", import.package_name).as_str()),
        "source is the first line of scheduled meta"
    );

    // Copy metadata on success and record fake metadata on failure, in the
    // same transaction as the binary index and build.finished outbox event.
    let metadata = if outcome == BuildOutcome::Succeeded {
        BuildMeta {
            srcmd5,
            meta_md5: job_meta_md5,
            is_fake: false,
            contents: BuildMetaContents::Inline(job_meta),
            job_id: import.job.id,
            job_attempt: import.job.attempt,
            consecutive_failures: 0,
        }
    } else {
        let text = format!(
            "{srcmd5}  {}\nfake to detect source changes...  fake\n",
            import.package_name,
        );
        BuildMeta {
            srcmd5,
            meta_md5: meta_md5(&text),
            is_fake: true,
            contents: BuildMetaContents::Inline(text),
            job_id: import.job.id,
            job_attempt: import.job.attempt,
            consecutive_failures: 1,
        }
    };
    PgBuildMeta
        .put(tx, &import.target, &import.package_name, &metadata)
        .await?;
    if outcome == BuildOutcome::Succeeded {
        PgSuccessMeta
            .put(
                tx,
                &import.target,
                &import.package_name,
                &SuccessMeta {
                    srcmd5: metadata.srcmd5,
                    meta_md5: metadata.meta_md5,
                    contents: metadata.contents,
                    job_id: metadata.job_id,
                    job_attempt: metadata.job_attempt,
                },
            )
            .await?;
    }
    if let Some(binary) = binary {
        let target = &import.target;
        let generation = PgBinaries.full_generation(tx, target).await?;
        let file = binary_file(
            binary,
            BinaryOrigin::Job {
                id: import.job.id,
                attempt: import.job.attempt,
            },
        )?;
        let producer = Producer::Package(import.package_name);
        let (generation, entries) =
            replace_results(tx, target, &producer, &[file], generation).await?;
        let changes: Vec<_> = entries.into_iter().map(FullChange::Select).collect();
        PgBinaries
            .update_full_entries(tx, target, &changes, generation)
            .await?;
    }
    PgBuildJobs.mark_imported(tx, import.job).await?;
    Ok(())
}

pub(super) fn binary(name: &str, source: &str, hdrmd5: &str) -> BinaryInfo {
    BinaryInfo {
        name: name.to_owned(),
        arch: ARCH.to_owned(),
        version: "1".into(),
        release: Some("2".into()),
        source: Some(source.to_owned()),
        hdrmd5: Some(hdrmd5.to_owned()),
        provides: vec![name.to_owned()],
        ..BinaryInfo::default()
    }
}

fn binary_file(binary: BinaryInfo, origin: BinaryOrigin) -> Result<BinaryFile> {
    let release = binary.release.context("fixture RPM release")?;
    let filename = format!(
        "{}-{}-{}.{}.rpm",
        binary.name, binary.version, release, binary.arch
    )
    .parse()?;
    Ok(BinaryFile {
        filename,
        kind: BinaryKind::Package(Box::new(BinaryPackage {
            name: binary.name,
            epoch: 0,
            version: binary.version,
            release,
            arch: binary.arch.parse()?,
            hdrmd5: binary
                .hdrmd5
                .context("fixture RPM header checksum")?
                .parse()?,
            deps: BinaryDeps {
                provides: binary.provides,
                requires: binary.requires,
                source: binary.source,
                ..BinaryDeps::default()
            },
        })),
        sha256: "0".repeat(64).parse()?,
        size: 1,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin,
    })
}

async fn replace_results(
    tx: &mut Transaction<'_, Postgres>,
    target: &Target,
    producer: &Producer,
    files: &[BinaryFile],
    generation: i64,
) -> Result<(i64, Vec<FullEntry>)> {
    let generation = PgBinaries
        .replace_package_results(tx, target, producer, files, Some(generation))
        .await?;
    let entries = PgBinaries
        .list_package(tx, target, producer)
        .await?
        .into_iter()
        .map(|row| match row.file.kind {
            BinaryKind::Package(header) => Ok(FullEntry {
                name: format!("{}.rpm", header.name).parse()?,
                binary_id: row.id,
            }),
            BinaryKind::Other => anyhow::bail!("non-RPM result in fixture for {producer}"),
        })
        .collect::<Result<_>>()?;
    Ok((generation, entries))
}

async fn set_binaries(
    tx: &mut Transaction<'_, Postgres>,
    target: &Target,
    binaries: impl IntoIterator<Item = BinaryInfo>,
) -> Result<()> {
    // The schema keeps binary provenance even after a job has been purged.
    let seed_origin = BinaryOrigin::Job {
        id: JobId::new(i64::MAX),
        attempt: Attempt::new(1),
    };
    let mut packages = BTreeMap::<MultibuildName, Vec<BinaryFile>>::new();
    for binary in binaries {
        let producer = binary
            .source
            .as_deref()
            .context("fixture RPM source")?
            .parse()?;
        packages
            .entry(producer)
            .or_default()
            .push(binary_file(binary, seed_origin)?);
    }
    let mut generation = PgBinaries.full_generation(tx, target).await?;
    let mut entries = Vec::new();
    for (producer, files) in packages {
        let producer = Producer::Package(producer);
        let (next, selected) = replace_results(tx, target, &producer, &files, generation).await?;
        generation = next;
        entries.extend(selected);
    }
    PgBinaries
        .set_full_entries(tx, target, &entries, generation)
        .await?;
    Ok(())
}

async fn read_solv(
    conn: &mut PgConnection,
    project: &str,
    target: &Target,
) -> Result<SolvSnapshot> {
    let generation = PgBinaries.full_generation(conn, target).await?.try_into()?;
    let binaries = PgBinaries
        .list_full(conn, target)
        .await?
        .into_iter()
        .map(|entry| {
            let BinaryKind::Package(header) = entry.binary.file.kind else {
                anyhow::bail!("non-RPM :full entry in fixture for {project}");
            };
            Ok(BinaryInfo {
                name: header.name,
                arch: header.arch.to_string(),
                version: header.version,
                release: Some(header.release),
                source: header.deps.source,
                path: Some(entry.name.to_string()),
                id: Some(entry.binary.id.to_string()),
                hdrmd5: Some(header.hdrmd5.to_string()),
                provides: header.deps.provides,
                requires: header.deps.requires,
                ..BinaryInfo::default()
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut pool = Pool::new();
    let repo = pool.repo_from_data(project, &binaries)?;
    Ok(SolvSnapshot {
        generation,
        bytes: pool.solv_bytes(repo)?.into(),
        after_read: None,
    })
}

async fn seed(
    tx: &mut Transaction<'_, Postgres>,
    root: Option<&Path>,
    scenario: &Scenario,
    src_shard: i64,
    repo_shard: i64,
    solv: &SolvFixtures,
) -> Result<SourceFiles> {
    let mut ids: BTreeMap<&str, (i64, i64)> = BTreeMap::new();
    let mut files = SourceFiles {
        manifests: BTreeMap::new(),
        blobs: BTreeMap::new(),
        unavailable_trees: BTreeSet::new(),
    };
    for (project_name, project) in &scenario.projects {
        let id = sqlx::query_scalar(
            "INSERT INTO projects (name, kind, src_shard_id, repo_shard_id)
             VALUES ($1, 'standard', $2, $3) RETURNING id",
        )
        .bind(project_name)
        .bind(src_shard)
        .bind(repo_shard)
        .fetch_one(&mut **tx)
        .await?;
        let repo = sqlx::query_scalar(
            "INSERT INTO repositories (project_id, name, block, rebuild, linkedbuild)
             VALUES ($1, $2, $3, $4, $5) RETURNING id",
        )
        .bind(id)
        .bind(REPO)
        .bind(&project.block)
        .bind(&project.rebuild)
        .bind(&project.linkedbuild)
        .fetch_one(&mut **tx)
        .await?;
        sqlx::query(
            "INSERT INTO repository_architectures (repository_id, arch, position)
             VALUES ($1, $2, 0)",
        )
        .bind(repo)
        .bind(ARCH)
        .execute(&mut **tx)
        .await?;
        if let Some(config) = &project.config {
            sqlx::query(
                "INSERT INTO project_config_revisions (project_id, rev, content, md5, time, user_login)
                 VALUES ($1, 1, $2, md5($2::text), date_trunc('second', now()), 'scenario')",
            )
            .bind(id)
            .bind(config)
            .execute(&mut **tx)
            .await?;
        }
        insert_flags(tx, id, None, &project.flags).await?;
        for (name, package) in &project.packages {
            let package_id = sqlx::query_scalar(
                "INSERT INTO packages (project_id, name) VALUES ($1, $2) RETURNING id",
            )
            .bind(id)
            .bind(name)
            .fetch_one(&mut **tx)
            .await?;
            insert_flags(tx, id, Some(package_id), &package.flags).await?;
            if package.no_revision {
                continue;
            }
            insert_revision(tx, package_id, 1, OLD_SOURCE).await?;
            if package.unavailable_tree {
                files.unavailable_trees.insert(package_id);
            }
            if package
                .files
                .as_ref()
                .is_some_and(|files| files.contains_key("_link"))
            {
                sqlx::query(
                    "INSERT INTO source_tree_entries (package_id, srcmd5, name, md5)
                     VALUES ($1, $2, '/LINK', $2)",
                )
                .bind(package_id)
                .bind(OLD_SOURCE)
                .execute(&mut **tx)
                .await?;
            }
            let mut tree = Vec::new();
            if let Some(root) = root
                && (package.spec.is_some() || package.files.is_none())
            {
                let default = format!("{name}.spec");
                let path = package.spec.as_deref().unwrap_or(&default);
                let bytes = fs::read(root.join("specs").join(path))
                    .with_context(|| format!("read fixture spec {path}"))?;
                tree.push(files.file(&default, bytes)?);
            }
            if let Some(manifest) = &package.files {
                for (name, content) in manifest {
                    tree.push(files.file(name, content.as_bytes().to_vec())?);
                }
            }
            files.insert_tree(package_id, OLD_SOURCE, tree);
        }
        ids.insert(project_name.as_str(), (id, repo));
        let target = Target {
            repository_id: repo,
            arch: ARCH.parse()?,
        };
        if !project.binaries.is_empty() {
            let binaries = project.binaries.iter().map(|(name, data)| {
                let mut binary = binary(
                    name,
                    data.source.as_deref().unwrap_or(name),
                    data.hdrmd5.as_deref().unwrap_or(HDR),
                );
                binary.provides.extend(data.provides.iter().cloned());
                binary.requires.clone_from(&data.requires);
                binary
            });
            set_binaries(tx, &target, binaries).await?;
        }
        solv.store(project_name, read_solv(tx, project_name, &target).await?);
    }
    for (name, project) in &scenario.projects {
        let (id, repo) = ids[name.as_str()];
        if let Some(link) = &project.link {
            sqlx::query(
                "INSERT INTO project_links (project_id, position, linked_project_id, vrevmode)
                 VALUES ($1, 0, $2, 'extend')",
            )
            .bind(id)
            .bind(ids[link.as_str()].0)
            .execute(&mut **tx)
            .await?;
        }
        for (kind, paths) in [
            ("path", project.paths.as_slice()),
            ("hostsystem", project.hostsystem.as_slice()),
        ] {
            for (position, path) in paths.iter().enumerate() {
                sqlx::query(
                    "INSERT INTO repository_paths
                         (repository_id, kind, position, target_repository_id)
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(repo)
                .bind(kind)
                .bind(i32::try_from(position)?)
                .bind(ids[path.as_str()].1)
                .execute(&mut **tx)
                .await?;
            }
        }
    }
    Ok(files)
}

async fn insert_flags(
    tx: &mut Transaction<'_, Postgres>,
    project: i64,
    package: Option<i64>,
    flags: &BTreeMap<String, String>,
) -> Result<()> {
    for (position, (kind, state)) in flags.iter().enumerate() {
        sqlx::query(
            "INSERT INTO flags (project_id, package_id, kind, state, position)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(project)
        .bind(package)
        .bind(kind)
        .bind(state)
        .bind(i32::try_from(position)?)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn insert_revision(
    tx: &mut Transaction<'_, Postgres>,
    package: i64,
    rev: i64,
    source: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO source_trees (package_id, srcmd5) VALUES ($1, $2)")
        .bind(package)
        .bind(source)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO source_revisions (package_id, rev, vrev, srcmd5, version, time, user_login)
         VALUES ($1, $2, $3, $4, '1', date_trunc('second', now()), 'scenario')",
    )
    .bind(package)
    .bind(rev)
    .bind(rev.to_string())
    .bind(source)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
