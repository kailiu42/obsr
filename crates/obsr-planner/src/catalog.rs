//! Bind the generic storage router to persisted source placement.

use obsr_db::{
    pool::Db,
    source::projects::{PgProjects, ProjectRepository},
    storage::{PgStorageShards, ShardKind as DbKind, StorageShardRepository},
};
use obsr_model::types::ProjectName;
use obsr_storage_client::{
    CatalogError, CatalogFuture, ProjectPlacement, ShardCatalog, ShardEndpoint, ShardId, ShardKind,
};

pub(crate) struct SourceCatalog(pub Db);

impl ShardCatalog for SourceCatalog {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async {
            let mut conn = self.0.pool().acquire().await.map_err(CatalogError::new)?;
            PgStorageShards
                .list(&mut conn)
                .await
                .map_err(CatalogError::new)?
                .into_iter()
                .filter(|row| row.kind == DbKind::Src)
                .map(|row| {
                    Ok(ShardEndpoint {
                        kind: ShardKind::Source,
                        id: ShardId(row.id),
                        name: row.name,
                        internal_url: row.internal_url.parse().map_err(CatalogError::new)?,
                        external_url: row.external_url.parse().map_err(CatalogError::new)?,
                    })
                })
                .collect()
        })
    }

    fn placement<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async move {
            let mut conn = self.0.pool().acquire().await.map_err(CatalogError::new)?;
            Ok(PgProjects
                .get_by_name(&mut conn, project)
                .await
                .map_err(CatalogError::new)?
                .map(|row| ProjectPlacement {
                    src: ShardId(row.src_shard_id),
                    repo: ShardId(row.repo_shard_id),
                }))
        })
    }
}
