//! PostgreSQL-backed shard registration and project placement reads.

use obsr_db::pool::Db;
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::storage::{
    PgStorageShards, ShardKind as PgShardKind, StorageShard, StorageShardRepository,
};
use obsr_model::types::ProjectName;
use obsr_storage_client::{
    CatalogError, CatalogFuture, ProjectPlacement, ShardCatalog, ShardEndpoint, ShardId, ShardKind,
};

/// Implements storage-client discovery using the existing PostgreSQL repositories.
#[derive(Debug, Clone)]
pub struct PgShardCatalog {
    db: Db,
}

impl PgShardCatalog {
    /// Uses the given pool for shard discovery and live project placement.
    #[must_use]
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

impl ShardCatalog for PgShardCatalog {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async {
            let mut conn = self.db.pool().acquire().await.map_err(CatalogError::new)?;
            PgStorageShards
                .list(&mut conn)
                .await
                .map_err(CatalogError::new)?
                .into_iter()
                .map(endpoint)
                .collect()
        })
    }

    fn placement<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async move {
            let mut conn = self.db.pool().acquire().await.map_err(CatalogError::new)?;
            Ok(PgProjects
                .get_by_name(&mut conn, project)
                .await
                .map_err(CatalogError::new)?
                .map(|project| ProjectPlacement {
                    src: ShardId(project.src_shard_id),
                    repo: ShardId(project.repo_shard_id),
                }))
        })
    }
}

fn endpoint(row: StorageShard) -> Result<ShardEndpoint, CatalogError> {
    Ok(ShardEndpoint {
        kind: match row.kind {
            PgShardKind::Src => ShardKind::Source,
            PgShardKind::Repo => ShardKind::Repository,
        },
        id: ShardId(row.id),
        name: row.name,
        internal_url: row.internal_url.parse().map_err(CatalogError::new)?,
        external_url: row.external_url.parse().map_err(CatalogError::new)?,
    })
}
