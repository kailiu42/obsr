//! Ordered manual release destinations backed by repository identities.

use std::collections::BTreeMap;

use obsr_model::types::{Prp, RepoName};
use sqlx::{PgConnection, PgTransaction};

use super::meta::MetaError;
use crate::error::constraint;

/// A manual release destination, pinned to a specific repository incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualReleaseTarget {
    /// The destination repository's database identity.
    pub repository_id: i64,
    /// The destination's project and repository names.
    pub target: Prp,
}

/// PostgreSQL reads of manual release configuration.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgReleaseTargets;

impl PgReleaseTargets {
    /// Lists a live source repository's destinations in declaration order.
    ///
    /// A missing or archived source has no active configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for an unavailable destination, an invalid stored name,
    /// or a database failure. An archived destination fails the whole read so
    /// callers cannot mistake a partial list for the requested release.
    pub async fn list(
        &self,
        conn: &mut PgConnection,
        repository_id: i64,
    ) -> Result<Vec<ManualReleaseTarget>, MetaError> {
        sqlx::query!(
            r#"SELECT target.id AS repository_id, project.name AS project, target.name AS repository,
                      (project.deleted_at IS NULL) AS "live!"
               FROM repository_release_targets edge
               JOIN repositories source ON source.id = edge.repository_id
               JOIN projects owner ON owner.id = source.project_id
               JOIN repositories target ON target.id = edge.target_repository_id
               JOIN projects project ON project.id = target.project_id
               WHERE edge.repository_id = $1 AND owner.deleted_at IS NULL
               ORDER BY edge.position"#,
            repository_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|row| {
            let repository = RepoName::try_from(row.repository)?;
            if !row.live {
                return Err(MetaError::UnknownRepository(repository));
            }
            Ok(ManualReleaseTarget {
                repository_id: row.repository_id,
                target: Prp::new(row.project.try_into()?, repository),
            })
        })
        .collect()
    }
}

pub(super) async fn load_project(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<BTreeMap<RepoName, Vec<Prp>>, MetaError> {
    let rows = sqlx::query!(
        "SELECT source.name AS source, project.name AS project, target.name AS repository
         FROM repository_release_targets edge
         JOIN repositories source ON source.id = edge.repository_id
         JOIN repositories target ON target.id = edge.target_repository_id
         JOIN projects project ON project.id = target.project_id
         WHERE source.project_id = $1
         ORDER BY source.id, edge.position",
        project_id,
    )
    .fetch_all(conn)
    .await?;
    let mut targets: BTreeMap<RepoName, Vec<Prp>> = BTreeMap::new();
    for row in rows {
        targets
            .entry(row.source.try_into()?)
            .or_default()
            .push(Prp::new(
                row.project.try_into()?,
                row.repository.try_into()?,
            ));
    }
    Ok(targets)
}

pub(super) async fn delete_outgoing(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
) -> Result<(), MetaError> {
    sqlx::query!(
        "DELETE FROM repository_release_targets edge USING repositories repo
         WHERE edge.repository_id = repo.id AND repo.project_id = $1",
        project_id,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn insert(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    position: i32,
    target_id: i64,
    target: &Prp,
) -> Result<(), MetaError> {
    sqlx::query!(
        "INSERT INTO repository_release_targets (repository_id, position, target_repository_id)
         VALUES ($1, $2, $3)",
        repository_id,
        position,
        target_id,
    )
    .execute(&mut **tx)
    .await
    .map_err(|error| match constraint(&error) {
        Some("repository_release_targets_target_fk") => {
            MetaError::UnknownRepository(target.repository().clone())
        }
        Some("repository_release_targets_target_key") => MetaError::DuplicateReleaseTarget,
        _ => error.into(),
    })?;
    Ok(())
}
