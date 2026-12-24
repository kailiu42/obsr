use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use obsr_db::build::binaries::{BinaryRepository as _, PgBinaries};
use obsr_db::build::resolve_target;
use obsr_db::build::transfers::PgTransfers;
use obsr_db::pool::Db;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, Project, ProjectMetaSpec, ProjectRepository as _};
use obsr_db::source::revisions::{PgSources, RevisionSelector, SourceRepository as _, TreeEntry};
use obsr_db::storage::{ShardDefault, ShardKind};
use obsr_model::types::{FileName, MultibuildName, PackageName, Producer, Prp, Prpa};
use obsr_repostore::Repostore;
use obsr_source::srcstore;
use obsr_storage_client::server::auth::CallerAuthenticator;
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::{ClientError, ShardEndpoint, StorageClient};
use sqlx::PgTransaction;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::build_fixture::{Build, hex};
use crate::coordinator::Coordinator;
use crate::fixture_server::Server;
use crate::gate::Gate;
use crate::protocol::{ReleaseScenario, ReleaseTarget};
use crate::release_source::{self, RPM};
use crate::signer_fixture::{RunningSigner, SignerFixture};
use crate::storage_fixture::{
    authenticator, bind_shard, open_repo, open_source, peer_storage, serve_http,
};

const SOURCE: &str = "Test:Release:Source";
const TARGETS: [&str; 2] = ["Test:Release:First", "Test:Release:Second"];
const PACKAGE: &str = "package";
const REPO: &str = "standard";
const ARCH: &str = "x86_64";

pub(super) struct Fixture {
    pub(super) gate: Arc<Gate>,
    db: Db,
    storage: StorageClient,
    targets: [Destination; 2],
    package: PackageName,
    producer: MultibuildName,
    source_file: FileName,
    binary_file: FileName,
    repositories: [Server; 3],
    sources: [Server; 3],
    signer: RunningSigner,
    signing: SignerFixture,
    _root: TempDir,
}

struct Destination {
    id: i64,
    prpa: Prpa,
}

struct Host {
    project: Project,
    src: ShardEndpoint,
    src_listener: TcpListener,
    repo: ShardEndpoint,
    repo_listener: TcpListener,
}

struct Services<'a> {
    root: &'a Path,
    db: &'a Db,
    auth: CallerAuthenticator,
    storage: &'a StorageClient,
    signer: &'a SignClient,
}

struct TargetServices {
    destination: Destination,
    scenario: ReleaseTarget,
    source: Server,
    repository: Server,
}

impl Fixture {
    pub(super) async fn start(db: Db, stop: CancellationToken) -> Result<(Self, ReleaseScenario)> {
        let root = tempfile::tempdir()?;
        let token_path = root.path().join("peer.token");
        let mut entropy = [0; 32];
        File::open("/dev/urandom")?.read_exact(&mut entropy)?;
        let token = hex(&entropy);
        let storage = peer_storage(&db, &token_path, &token)?;
        let package: PackageName = PACKAGE.parse()?;
        let producer: MultibuildName = PACKAGE.parse()?;
        let binary_file = RPM.0.parse()?;

        let mut tx = db.pool().begin().await?;
        let origin = Host::assign(&mut tx, SOURCE, "release-origin").await?;
        let first = Host::assign(&mut tx, TARGETS[0], "release-first").await?;
        let second = Host::assign(&mut tx, TARGETS[1], "release-second").await?;
        first.set_repositories(&mut tx, vec![]).await?;
        second.set_repositories(&mut tx, vec![]).await?;
        origin
            .set_repositories(
                &mut tx,
                vec![
                    Prp::new(first.project.name.clone(), REPO.parse()?),
                    Prp::new(second.project.name.clone(), REPO.parse()?),
                ],
            )
            .await?;
        let row = PgPackages
            .create(&mut tx, origin.project.id, &package)
            .await?;
        let target = resolve_target(
            &mut tx,
            &Prpa::new(origin.project.name.clone(), REPO.parse()?, ARCH.parse()?),
        )
        .await?
        .context("release source repository")?;
        let actor = release_source::add_actor(&mut tx).await?;
        tx.commit().await?;

        let signing = SignerFixture::new(&db, root.path()).await?;
        let (signer, _) = signing
            .start("signer", [0x41; 32], ([127, 0, 0, 1], 0).into())
            .await?;
        let services = Services {
            root: root.path(),
            db: &db,
            auth: authenticator(&token)?,
            storage: &storage,
            signer: &signer.client,
        };
        let (source_router, store) = services.open(&origin).await?;
        let build = Build::new(
            &db,
            volume_path(root.path(), &origin.repo),
            target,
            producer.clone(),
            row.id,
        );
        let (_, source_file) = release_source::seed(
            &source_router,
            &store,
            &build,
            &origin.project.name,
            &actor,
            &token,
        )
        .await?;
        let origin_repo_router = services.repo_routes(&origin.repo, &store, None);
        let origin_repo = serve_http(origin.repo_listener, origin_repo_router);
        let origin_source = serve_http(origin.src_listener, source_router);
        let gate = Arc::new(Gate::new(stop));
        let first = services.start_target(first, &signer.admin, &gate).await?;
        let second = services.start_target(second, &signer.admin, &gate).await?;

        let scenario = ReleaseScenario {
            source_project: origin.project.name.to_string(),
            package: package.to_string(),
            source_repository: REPO.into(),
            arch: ARCH.into(),
            actor: actor.to_string(),
            source_shard: origin.src.id.0,
            source_repo_shard: origin.repo.id.0,
            token_path,
            source_file: source_file.name.to_string(),
            source_md5: source_file.md5.to_string(),
            binary_file: RPM.0.into(),
            targets: [first.scenario, second.scenario],
        };
        let fixture = Self {
            gate,
            db,
            storage,
            targets: [first.destination, second.destination],
            package,
            producer,
            source_file: source_file.name,
            binary_file,
            repositories: [first.repository, second.repository, origin_repo],
            sources: [first.source, second.source, origin_source],
            signer,
            signing,
            _root: root,
        };
        Ok((fixture, scenario))
    }

    pub(super) async fn source(&self, target: usize) -> Result<Option<Vec<u8>>> {
        let target = self.targets.get(target).context("unknown release target")?;
        // A service can read prepared blob objects directly by digest. Resolve
        // the committed tree first so an orphaned staged object is not visible.
        let mut tx = self.db.pool().begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await?;
        let Some(package) = PgPackages
            .get_by_name(&mut tx, target.id, &self.package)
            .await?
        else {
            return Ok(None);
        };
        let Some(head) = PgSources
            .get_revision(&mut tx, package.id, RevisionSelector::Latest)
            .await?
        else {
            return Ok(None);
        };
        let entries = PgSources
            .get_tree(&mut tx, package.id, &head.srcmd5)
            .await?
            .context("missing committed release source tree")?;
        tx.commit().await?;
        for entry in entries {
            if let TreeEntry::File { name, md5, .. } = entry
                && self.source_file == name
            {
                let response = self
                    .storage
                    .get_source_blob(target.prpa.project(), &self.package, &md5, &name, None)
                    .await
                    .context("read committed release source")?;
                return Ok(Some(response.bytes().await?.to_vec()));
            }
        }
        Ok(None)
    }

    pub(super) async fn binary(&self, target: usize) -> Result<Option<Vec<u8>>> {
        let target = self.targets.get(target).context("unknown release target")?;
        let error = match self
            .storage
            .get_binary(&target.prpa, &self.producer, &self.binary_file, None)
            .await
        {
            Ok(response) => return Ok(Some(response.bytes().await?.to_vec())),
            Err(error) => error,
        };
        if let ClientError::Http(http) = &error
            && (http.status() == StatusCode::NOT_FOUND
                || (http.status() == StatusCode::SERVICE_UNAVAILABLE
                    && http
                        .body()
                        .is_some_and(|body| body.error == "view_unavailable")))
        {
            // While a prepared view is fenced, repostore can return 503 before
            // looking up the file. Distinguish absence from a committed file
            // that cannot be read; the latter must remain an error.
            let mut conn = self.db.pool().acquire().await?;
            let repository = resolve_target(&mut conn, &target.prpa)
                .await?
                .context("release target repository")?;
            if PgBinaries
                .find_file(
                    &mut conn,
                    &repository,
                    &Producer::Package(self.producer.clone()),
                    &self.binary_file,
                )
                .await?
                .is_none()
            {
                return Ok(None);
            }
        }
        Err(error).context("read release binary")
    }

    pub(super) async fn close(self) -> Result<()> {
        if let Some(lease) = self.gate.unsettled() {
            PgTransfers
                .abort(self.db.pool(), &lease)
                .await
                .context("abort held release attempt")?;
        }
        // The first destination hosts the coordinator; let it finish rejecting
        // the held attempt while its peers are still serving requests.
        for repository in self.repositories {
            repository.stop().await?;
        }
        for source in self.sources {
            source.stop().await?;
        }
        self.signer.stop().await?;
        self.signing.stop().await?;
        self.db.pool().close().await;
        Ok(())
    }
}

impl Host {
    async fn assign(tx: &mut PgTransaction<'_>, project: &str, shard: &str) -> Result<Self> {
        // Project creation fixes both shard assignments using catalog placement.
        let (src_listener, src) =
            bind_shard(tx, ShardKind::Src, shard, ShardDefault::Promote).await?;
        let (repo_listener, repo) =
            bind_shard(tx, ShardKind::Repo, shard, ShardDefault::Promote).await?;
        let project = PgProjects.create(tx, &project.parse()?).await?;
        Ok(Self {
            project,
            src,
            src_listener,
            repo,
            repo_listener,
        })
    }

    async fn set_repositories(
        &self,
        tx: &mut PgTransaction<'_>,
        destinations: Vec<Prp>,
    ) -> Result<()> {
        let repository = REPO.parse()?;
        let release_targets = if destinations.is_empty() {
            BTreeMap::new()
        } else {
            BTreeMap::from([(REPO.parse()?, destinations)])
        };
        PgProjects
            .replace_meta(
                tx,
                self.project.id,
                &ProjectMetaSpec {
                    children: ProjectMetaChildren {
                        repositories: vec![RepositorySpec {
                            name: repository,
                            rebuild: None,
                            block: None,
                            linked_build: None,
                            paths: vec![],
                            architectures: vec![ARCH.parse()?],
                        }],
                        release_targets,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await?;
        Ok(())
    }
}

impl Services<'_> {
    async fn open(&self, host: &Host) -> Result<(Router, Repostore)> {
        let source = open_source(
            &volume_path(self.root, &host.src),
            &host.src,
            self.db,
            self.auth.clone(),
            self.storage.clone(),
        )
        .await?;
        let repo = open_repo(
            &volume_path(self.root, &host.repo),
            &host.repo,
            self.db,
            self.auth.clone(),
            Default::default(),
        )
        .await?;
        Ok((srcstore::router(source), repo))
    }

    fn repo_routes(
        &self,
        shard: &ShardEndpoint,
        store: &Repostore,
        gate: Option<Arc<Gate>>,
    ) -> Router {
        let mut transfers = store.transfer_router(self.storage.clone(), self.signer.clone());
        if let Some(gate) = gate {
            let shard = shard.id;
            transfers =
                transfers.route_layer(middleware::from_fn(move |request: Request, next: Next| {
                    gate.clone().prepare(shard, request, next)
                }));
        }
        let coordinator = Coordinator::new(
            self.db.clone(),
            shard.id,
            self.auth.clone(),
            self.storage.clone(),
        );
        store.router().merge(transfers).merge(coordinator.router())
    }

    async fn start_target(
        &self,
        host: Host,
        admin: &SignClient,
        gate: &Arc<Gate>,
    ) -> Result<TargetServices> {
        let key = admin.create_key(host.project.name.as_str(), None).await?;
        let (source, store) = self.open(&host).await?;
        let repository = self.repo_routes(&host.repo, &store, Some(gate.clone()));
        let scenario = ReleaseTarget {
            project: host.project.name.to_string(),
            repository: REPO.into(),
            source_shard: host.src.id.0,
            repo_shard: host.repo.id.0,
            signing_public_key: key.public_key,
            signing_fingerprint: key.fingerprint,
        };
        let destination = Destination {
            id: host.project.id,
            prpa: Prpa::new(host.project.name, REPO.parse()?, ARCH.parse()?),
        };
        Ok(TargetServices {
            destination,
            scenario,
            source: serve_http(host.src_listener, source),
            repository: serve_http(host.repo_listener, repository),
        })
    }
}

fn volume_path(root: &Path, shard: &ShardEndpoint) -> std::path::PathBuf {
    root.join(format!("{}-{}", shard.kind, shard.name))
}
