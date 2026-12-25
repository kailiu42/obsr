use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::extract::FromRef;
use axum::http::StatusCode;
use obsr_config::components::{LayerLimitsConfig, ScmsyncConfig};
use obsr_config::sections::SourceServicePolicy;
use obsr_db::pool::Db;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, Project, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceRepository, TreeEntry};
use obsr_filestore::Volume;
use obsr_model::types::{FileName, PackageName, ProjectName, SrcMd5};
use obsr_storage_client::StorageClient;
use obsr_storage_client::server::auth::CallerAuthenticator;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::{BlobInfo, ShardDescription, ShardEndpoint, ShardKind};
use sqlx::PgConnection;

use super::expand::EphemeralCache;
use crate::commitinfo::{GatedRecipes, RecipeBackend};

const MAX_CACHED_TREES: usize = 64;
const MAX_CACHED_TREE_ENTRIES: usize = 256;
// The model allows variable-length file names independently of the volume layout.
const MAX_CACHED_TREE_NAME_BYTES: usize = 32 * 1024;

/// A registered endpoint cannot be served by a source shard router.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidSourceShard {
    /// The endpoint describes a repository rather than a source shard.
    #[error("expected a source shard endpoint")]
    WrongKind,
    /// The external URL's path is not a literal absolute HTTP routing prefix.
    #[error("invalid external source shard path")]
    ExternalPath,
}

/// State shared between the service and worker routes on one source shard.
#[derive(Clone)]
pub struct SrcstoreState(
    Arc<Inner>,
    Arc<dyn RecipeBackend>,
    Arc<SourceServicePolicy>,
    Option<StorageClient>,
    LayerLimitsConfig,
    ScmsyncConfig,
);

struct Inner {
    volume: Volume,
    shard: ShardDescription,
    external_prefix: String,
    db: Db,
    auth: CallerAuthenticator,
    trees: Mutex<TreeCache>,
    layer_manifests: Mutex<super::layers::ManifestCache>,
    ephemeral_expansions: EphemeralCache,
}

impl std::fmt::Debug for SrcstoreState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrcstoreState")
            .field("shard", &self.0.shard)
            .finish_non_exhaustive()
    }
}

impl SrcstoreState {
    /// Serves files from `volume` for the registered source endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error for a repository endpoint or an invalid external routing prefix.
    pub fn new(
        volume: Volume,
        endpoint: &ShardEndpoint,
        db: Db,
        auth: CallerAuthenticator,
    ) -> Result<Self, InvalidSourceShard> {
        if endpoint.kind != ShardKind::Source {
            return Err(InvalidSourceShard::WrongKind);
        }
        let path = endpoint.external_url.path();
        if !path.starts_with('/') || path.contains(['{', '}']) {
            return Err(InvalidSourceShard::ExternalPath);
        }
        Ok(Self(
            Arc::new(Inner {
                volume,
                shard: ShardDescription {
                    kind: ShardKind::Source,
                    id: endpoint.id,
                    name: endpoint.name.clone(),
                },
                external_prefix: path.strip_suffix('/').unwrap_or(path).to_owned(),
                db,
                auth,
                trees: Mutex::default(),
                layer_manifests: Mutex::default(),
                ephemeral_expansions: EphemeralCache::default(),
            }),
            Arc::new(GatedRecipes),
            Arc::default(),
            None,
            LayerLimitsConfig::default(),
            ScmsyncConfig::default(),
        ))
    }

    /// Applies this installation's program, egress and resource policy.
    #[must_use]
    pub fn with_service_policy(mut self, policy: SourceServicePolicy) -> Self {
        self.2 = Arc::new(policy);
        self
    }

    pub(super) fn policy(&self) -> &SourceServicePolicy {
        &self.2
    }

    /// Uses the installation's storage service identity for reads and writes on other shards.
    #[must_use]
    pub fn with_peer_storage(mut self, peer_storage: StorageClient) -> Self {
        self.3 = Some(peer_storage);
        self
    }

    pub(super) fn peer_storage(&self) -> Option<&StorageClient> {
        self.3.as_ref()
    }

    /// Applies the shard's limits to Layer snapshot uploads.
    #[must_use]
    pub fn with_layer_limits(mut self, limits: LayerLimitsConfig) -> Self {
        self.4 = limits;
        self
    }

    pub(super) fn layer_limits(&self) -> LayerLimitsConfig {
        self.4
    }

    /// Applies the shard's limits to ordinary project SCM synchronization.
    #[must_use]
    pub fn with_scmsync_limits(mut self, limits: ScmsyncConfig) -> Self {
        self.5 = limits;
        self
    }

    pub(super) fn scmsync_limits(&self) -> ScmsyncConfig {
        self.5
    }

    pub(super) fn layer_manifests(&self) -> &Mutex<super::layers::ManifestCache> {
        &self.0.layer_manifests
    }

    pub(super) fn ephemeral_expansions(&self) -> &EphemeralCache {
        &self.0.ephemeral_expansions
    }

    /// Removes unreferenced Layer objects older than the configured grace period.
    ///
    /// # Errors
    /// Returns an error if references cannot be determined, a manifest is
    /// missing or corrupt, or the filesystem sweep fails.
    pub async fn sweep_layers(
        &self,
        grace: std::time::Duration,
        now: std::time::SystemTime,
    ) -> Result<obsr_filestore::SweepStats, ApiError> {
        super::layers::sweep(self, grace, now).await
    }

    /// Removes abandoned service uploads, retaining live attempts across restarts.
    ///
    /// # Errors
    /// Returns an error when the volume or lease registry is unavailable.
    pub async fn recover_service_staging(&self) -> Result<(), ApiError> {
        super::services::recover_staging(self).await
    }

    /// Uses the real spec parser independently of its production rollout gate.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_ungated_spec_recipes(mut self) -> Self {
        self.1 = Arc::new(crate::commitinfo::UngatedSpec);
        self
    }

    pub(crate) fn recipes(&self) -> &Arc<dyn RecipeBackend> {
        &self.1
    }

    pub(crate) fn volume(&self) -> &Volume {
        &self.0.volume
    }

    pub(super) fn db(&self) -> &Db {
        &self.0.db
    }

    pub(super) fn shard(&self) -> &ShardDescription {
        &self.0.shard
    }

    pub(super) fn external_prefix(&self) -> &str {
        &self.0.external_prefix
    }

    pub(super) async fn check_project(&self, name: &ProjectName) -> Result<(), ApiError> {
        let mut conn = self.0.db.pool().acquire().await.map_err(database_error)?;
        self.owned_project(&mut conn, name).await?;
        Ok(())
    }

    pub(super) async fn owned_project(
        &self,
        conn: &mut PgConnection,
        name: &ProjectName,
    ) -> Result<Project, ApiError> {
        let project = PgProjects
            .get_by_name(conn, name)
            .await
            .map_err(database_error)?;
        self.require_owner(project)
    }

    async fn live_package_id(
        &self,
        conn: &mut PgConnection,
        project: &ProjectName,
        package: &PackageName,
    ) -> Result<i64, ApiError> {
        let project = self.owned_project(conn, project).await?;
        PgPackages
            .get_by_name(conn, project.id, package)
            .await
            .map_err(database_error)?
            .map(|package| package.id)
            .ok_or_else(|| not_found("package_not_found", "source package not found"))
    }

    /// Reads the live package's tree in bytewise file-name order, without consulting the cache.
    pub(super) async fn live_tree(
        &self,
        project: &ProjectName,
        package: &PackageName,
        srcmd5: &SrcMd5,
    ) -> Result<Vec<TreeEntry>, ApiError> {
        let mut conn = self.0.db.pool().acquire().await.map_err(database_error)?;
        let package_id = self.live_package_id(&mut conn, project, package).await?;
        read_tree(&mut conn, package_id, srcmd5).await
    }

    pub(super) async fn worker_blob(
        &self,
        project: &ProjectName,
        package: &PackageName,
        srcmd5: SrcMd5,
        name: &FileName,
    ) -> Result<BlobInfo, ApiError> {
        let mut conn = self.0.db.pool().acquire().await.map_err(database_error)?;
        let package_id = self.live_package_id(&mut conn, project, package).await?;
        // Resolve the live package first: reusing a deleted name does not reuse its tree cache.
        if let Some(found) = self
            .0
            .trees
            .lock()
            .expect("source tree cache poisoned")
            .find(package_id, &srcmd5, name)
        {
            return found.ok_or_else(file_not_found);
        }
        let entries = read_tree(&mut conn, package_id, &srcmd5).await?;
        drop(conn);
        let blob = find_blob(&entries, name);
        if entries.len() <= MAX_CACHED_TREE_ENTRIES
            && entries
                .iter()
                .map(|entry| entry.name().len())
                .sum::<usize>()
                <= MAX_CACHED_TREE_NAME_BYTES
        {
            self.0
                .trees
                .lock()
                .expect("source tree cache poisoned")
                .insert(package_id, srcmd5, entries);
        }
        blob.ok_or_else(file_not_found)
    }

    pub(super) fn require_owner(&self, project: Option<Project>) -> Result<Project, ApiError> {
        let project =
            project.ok_or_else(|| not_found("project_not_found", "source project not found"))?;
        if project.src_shard_id != self.0.shard.id.0 {
            return Err(ApiError::new(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected",
                "project belongs to a different source shard",
            ));
        }
        Ok(project)
    }
}

async fn read_tree(
    conn: &mut PgConnection,
    package_id: i64,
    srcmd5: &SrcMd5,
) -> Result<Vec<TreeEntry>, ApiError> {
    PgSources
        .get_tree(conn, package_id, srcmd5)
        .await
        .map_err(database_error)?
        .ok_or_else(|| not_found("tree_not_found", "source tree not found"))
}

impl FromRef<SrcstoreState> for CallerAuthenticator {
    fn from_ref(state: &SrcstoreState) -> Self {
        state.0.auth.clone()
    }
}

#[derive(Default)]
struct TreeCache(VecDeque<CachedTree>);

struct CachedTree {
    package_id: i64,
    srcmd5: SrcMd5,
    entries: Vec<TreeEntry>,
}

impl TreeCache {
    fn index(&self, package_id: i64, srcmd5: &SrcMd5) -> Option<usize> {
        self.0
            .iter()
            .position(|tree| tree.package_id == package_id && &tree.srcmd5 == srcmd5)
    }

    // Outer absence is a cache miss; inner absence means the tree has no such file.
    fn find(
        &mut self,
        package_id: i64,
        srcmd5: &SrcMd5,
        name: &FileName,
    ) -> Option<Option<BlobInfo>> {
        let index = self.index(package_id, srcmd5)?;
        let tree = self.0.remove(index)?;
        let found = find_blob(&tree.entries, name);
        self.0.push_back(tree);
        Some(found)
    }

    fn insert(&mut self, package_id: i64, srcmd5: SrcMd5, entries: Vec<TreeEntry>) {
        if self.index(package_id, &srcmd5).is_some() {
            return;
        }
        if self.0.len() == MAX_CACHED_TREES {
            self.0.pop_front();
        }
        self.0.push_back(CachedTree {
            package_id,
            srcmd5,
            entries,
        });
    }
}

fn find_blob(entries: &[TreeEntry], filename: &FileName) -> Option<BlobInfo> {
    let index = entries
        .binary_search_by(|entry| entry.name().cmp(filename.as_str()))
        .ok()?;
    match &entries[index] {
        TreeEntry::File {
            md5, sha256, size, ..
        } => Some(BlobInfo {
            md5: md5.clone(),
            sha256: sha256.clone(),
            size: *size,
        }),
        _ => None,
    }
}

pub(super) fn database_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "failed to read persisted source state");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "database_error",
        "source metadata unavailable",
    )
}

pub(super) fn not_found(code: &'static str, message: &'static str) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, code, message)
}

fn file_not_found() -> ApiError {
    not_found("file_not_found", "file not found in source tree")
}
