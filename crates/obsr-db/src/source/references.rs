//! Reverse references for source deletion. Check, detach and archive in the same
//! READ COMMITTED transaction. Target locks prevent new references. Lock all
//! candidate owners (including archived rows) in project then package ID order
//! before reading live references in fresh snapshots after any restore commits.
//! Concurrent deletes of mutually dependent objects can deadlock (SQLSTATE 40P01);
//! callers may retry the whole transaction.

use obsr_model::types::{NameError, PackageName, ProjectName, RepoName};
use sqlx::PgTransaction;

use super::meta::RepositoryPathKind;
use super::packages::PackageError;
use super::projects::{PgProjects, ProjectError, ProjectRepository};
use crate::advisory;

/// A live package using `target` as its development package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevelReferrer {
    /// Referring project.
    pub project: ProjectName,
    /// Referring package.
    pub package: PackageName,
    /// Development package within the deletion target.
    pub target: PackageName,
}

/// A live repository using a repository in the deletion target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathReferrer {
    /// Referring project.
    pub project: ProjectName,
    /// Referring repository.
    pub repository: RepoName,
    /// Dependency search path or host system.
    pub kind: RepositoryPathKind,
    /// Referenced repository within the deletion target.
    pub target: RepoName,
}

/// Potential blockers for project deletion, in diagnostic order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectReferrers {
    /// External references ordered by target package ID, then referring package ID.
    pub devel_packages: Vec<DevelReferrer>,
    /// Includes internal paths, ordered by target and referring repository IDs,
    /// then paths before host systems, in declaration order.
    pub repository_paths: Vec<PathReferrer>,
}

/// Live package whose metadata changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRef {
    /// Owning project.
    pub project: ProjectName,
    /// Package name.
    pub package: PackageName,
}

/// Changes for which the caller should record metadata revisions and events.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DetachedReferrers {
    /// Changed live projects, unique and sorted by name.
    pub projects: Vec<ProjectName>,
    /// Live packages whose development reference was cleared, in ID order.
    pub packages: Vec<PackageRef>,
    /// Emit a creation event for the new `deleted` project.
    pub created_placeholder: bool,
}

pub(crate) async fn read_committed(tx: &mut PgTransaction<'_>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar!(
        r#"SELECT current_setting('transaction_isolation') = 'read committed' AS "ok!""#
    )
    .fetch_one(&mut **tx)
    .await
}

async fn lock_project(tx: &mut PgTransaction<'_>, id: i64) -> Result<(), ProjectError> {
    if !read_committed(tx).await? {
        return Err(ProjectError::RequiresReadCommitted);
    }
    lock_project_target(tx, id).await?;
    // The target project lock also blocks restoration of its own packages.
    sqlx::query!(
        "SELECT FROM projects WHERE id <> $1 AND id IN (
             SELECT r.project_id FROM repositories t
             JOIN repository_paths p ON p.target_repository_id = t.id
             JOIN repositories r ON r.id = p.repository_id WHERE t.project_id = $1
             UNION ALL SELECT project_id FROM project_links WHERE linked_project_id = $1
             UNION ALL SELECT id FROM projects WHERE devel_project_id = $1
             UNION ALL SELECT p.project_id FROM packages t
             JOIN packages p ON p.devel_package_id = t.id WHERE t.project_id = $1
         ) ORDER BY id FOR NO KEY UPDATE",
        id
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "SELECT FROM packages t JOIN packages p ON p.devel_package_id = t.id
         WHERE t.project_id = $1 AND p.project_id <> $1
         ORDER BY p.id FOR NO KEY UPDATE OF p",
        id
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn lock_project_target(
    tx: &mut PgTransaction<'_>,
    id: i64,
) -> Result<(), ProjectError> {
    sqlx::query_scalar!(
        "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        id
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ProjectError::NotFound)?;
    Ok(())
}

async fn lock_package(tx: &mut PgTransaction<'_>, id: i64) -> Result<(), PackageError> {
    if !read_committed(tx).await? {
        return Err(PackageError::RequiresReadCommitted);
    }
    lock_package_target(tx, id).await?;
    lock_devel_referrers(tx, &[id]).await?;
    Ok(())
}

/// Locks candidate owners after their development targets have been locked FOR UPDATE.
pub(crate) async fn lock_devel_referrers(
    tx: &mut PgTransaction<'_>,
    targets: &[i64],
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "SELECT FROM projects WHERE id IN (
             SELECT project_id FROM packages
             WHERE devel_package_id = ANY($1) AND id <> devel_package_id
         ) ORDER BY id FOR SHARE",
        targets
    )
    .execute(&mut **tx)
    .await?;
    // A single-package restore also takes a shared parent lock.
    sqlx::query!(
        "SELECT FROM packages WHERE devel_package_id = ANY($1) AND id <> devel_package_id
         ORDER BY id FOR NO KEY UPDATE",
        targets
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn lock_package_target(
    tx: &mut PgTransaction<'_>,
    id: i64,
) -> Result<(), PackageError> {
    super::packages::lock_parent(tx, id).await?;
    sqlx::query_scalar!(
        "SELECT id FROM packages WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        id
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(PackageError::NotFound)?;
    Ok(())
}

struct DevelRow {
    project: String,
    package: String,
    target: String,
}

impl TryFrom<DevelRow> for DevelReferrer {
    type Error = NameError;

    fn try_from(row: DevelRow) -> Result<Self, NameError> {
        Ok(Self {
            project: row.project.try_into()?,
            package: row.package.try_into()?,
            target: row.target.try_into()?,
        })
    }
}

pub(super) async fn devel_referrers(
    tx: &mut PgTransaction<'_>,
    id: i64,
) -> Result<Vec<DevelReferrer>, PackageError> {
    lock_package(tx, id).await?;
    let rows = sqlx::query_as!(
        DevelRow,
        "SELECT j.name AS project, p.name AS package, t.name AS target
         FROM packages t JOIN packages p ON p.devel_package_id = t.id
         JOIN projects j ON j.id = p.project_id
         WHERE t.id = $1 AND p.id <> t.id AND p.deleted_at IS NULL AND j.deleted_at IS NULL
         ORDER BY p.id",
        id
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(DevelReferrer::try_from)
        .collect::<Result<_, _>>()?)
}

pub(super) async fn deletion_referrers(
    tx: &mut PgTransaction<'_>,
    id: i64,
) -> Result<ProjectReferrers, ProjectError> {
    lock_project(tx, id).await?;
    let devel_packages = sqlx::query_as!(
        DevelRow,
        "SELECT j.name AS project, p.name AS package, t.name AS target
         FROM packages t JOIN packages p ON p.devel_package_id = t.id
         JOIN projects j ON j.id = p.project_id
         WHERE t.project_id = $1 AND j.id <> $1 AND t.deleted_at IS NULL
           AND p.deleted_at IS NULL AND j.deleted_at IS NULL
         ORDER BY t.id, p.id",
        id
    )
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(DevelReferrer::try_from)
    .collect::<Result<_, _>>()?;
    let repository_paths = sqlx::query!(
        "SELECT j.name AS project, r.name AS repository, p.kind, t.name AS target
         FROM repositories t JOIN repository_paths p ON p.target_repository_id = t.id
         JOIN repositories r ON r.id = p.repository_id
         JOIN projects j ON j.id = r.project_id
         WHERE t.project_id = $1 AND j.deleted_at IS NULL
         ORDER BY t.id, r.id, p.kind DESC, p.position",
        id
    )
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|row| {
        Ok(PathReferrer {
            project: row.project.try_into()?,
            repository: row.repository.try_into()?,
            kind: RepositoryPathKind::from_wire(row.kind)?,
            target: row.target.try_into()?,
        })
    })
    .collect::<Result<_, ProjectError>>()?;
    Ok(ProjectReferrers {
        devel_packages,
        repository_paths,
    })
}

pub(super) async fn detach_devel_referrers(
    tx: &mut PgTransaction<'_>,
    id: i64,
) -> Result<Vec<PackageRef>, PackageError> {
    lock_package(tx, id).await?;
    Ok(package_refs(clear_devel_referrers(tx, &[id]).await?)?)
}

/// Clears references from locked owners, returning only live owners in package ID order.
pub(crate) async fn clear_devel_referrers(
    tx: &mut PgTransaction<'_>,
    targets: &[i64],
) -> Result<Vec<PackageRow>, sqlx::Error> {
    sqlx::query_as!(
        PackageRow,
        r#"WITH changed AS (
             UPDATE packages SET devel_package_id = NULL, updated_at = now()
             WHERE devel_package_id = ANY($1) AND id <> devel_package_id
             RETURNING id, project_id, name, deleted_at
           ) SELECT j.name AS project, p.name AS "package!" FROM changed p
             JOIN projects j ON j.id = p.project_id
             WHERE p.deleted_at IS NULL AND j.deleted_at IS NULL ORDER BY p.id"#,
        targets
    )
    .fetch_all(&mut **tx)
    .await
}

pub(crate) struct PackageRow {
    project: String,
    package: String,
}

pub(crate) fn package_refs(rows: Vec<PackageRow>) -> Result<Vec<PackageRef>, NameError> {
    rows.into_iter()
        .map(|row| {
            Ok(PackageRef {
                project: row.project.try_into()?,
                package: row.package.try_into()?,
            })
        })
        .collect()
}

pub(super) async fn detach_referrers(
    projects: &PgProjects,
    tx: &mut PgTransaction<'_>,
    id: i64,
) -> Result<DetachedReferrers, ProjectError> {
    lock_project(tx, id).await?;
    let mut result = DetachedReferrers::default();
    detach_paths(projects, tx, id, &mut result).await?;
    let names = sqlx::query_scalar!(
        r#"WITH unlinked AS (
             DELETE FROM project_links WHERE linked_project_id = $1 AND project_id <> $1
             RETURNING project_id
           ), cleared AS (
             UPDATE projects SET devel_project_id = NULL, updated_at = now()
             WHERE devel_project_id = $1 AND id <> $1 RETURNING id
           ) SELECT name AS "name!" FROM projects WHERE deleted_at IS NULL
             AND id IN (SELECT project_id FROM unlinked UNION ALL SELECT id FROM cleared)"#,
        id
    )
    .fetch_all(&mut **tx)
    .await?;
    for name in names {
        result.projects.push(name.try_into()?);
    }
    result
        .projects
        .sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
    result.projects.dedup();
    let rows = sqlx::query_as!(
        PackageRow,
        r#"WITH changed AS (
             UPDATE packages p SET devel_package_id = NULL, updated_at = now()
             FROM packages t WHERE p.devel_package_id = t.id AND t.project_id = $1
               AND p.project_id <> $1 RETURNING p.id, p.project_id, p.name, p.deleted_at
           ) SELECT j.name AS project, p.name AS "package!" FROM changed p
             JOIN projects j ON j.id = p.project_id
             WHERE p.deleted_at IS NULL AND j.deleted_at IS NULL ORDER BY p.id"#,
        id
    )
    .fetch_all(&mut **tx)
    .await?;
    result.packages = package_refs(rows)?;
    Ok(result)
}

async fn detach_paths(
    projects: &PgProjects,
    tx: &mut PgTransaction<'_>,
    id: i64,
    result: &mut DetachedReferrers,
) -> Result<(), ProjectError> {
    let owners = sqlx::query!(
        "SELECT j.name, j.deleted_at FROM projects j WHERE j.id <> $1 AND j.id IN (
             SELECT r.project_id FROM repositories t
             JOIN repository_paths p ON p.target_repository_id = t.id
             JOIN repositories r ON r.id = p.repository_id
             JOIN projects target ON target.id = t.project_id
             WHERE t.project_id = $1 AND (target.name, t.name) <> ('deleted', 'deleted')
         )",
        id
    )
    .fetch_all(&mut **tx)
    .await?;
    if owners.is_empty() {
        return Ok(());
    }
    let placeholder = placeholder_repository(projects, tx, result).await?;
    // Deleting the placeholder itself leaves existing deleted/deleted paths intact.
    // Rank across both kinds: an existing placeholder always wins.
    sqlx::query!(
        "MERGE INTO repository_paths p USING (
             SELECT x.repository_id, x.kind, x.position,
                    row_number() OVER (PARTITION BY x.repository_id ORDER BY x.kind DESC, x.position) = 1
                    AND NOT EXISTS (SELECT FROM repository_paths old
                                    WHERE old.repository_id = x.repository_id AND old.target_repository_id = $2) AS redirect
             FROM repository_paths x JOIN repositories t ON t.id = x.target_repository_id
             JOIN repositories r ON r.id = x.repository_id
             WHERE t.project_id = $1 AND r.project_id <> $1 AND t.id <> $2
         ) c ON (p.repository_id, p.kind, p.position) = (c.repository_id, c.kind, c.position)
         WHEN MATCHED AND c.redirect THEN UPDATE SET target_repository_id = $2
         WHEN MATCHED THEN DELETE", id, placeholder
    ).execute(&mut **tx).await?;
    for owner in owners {
        if owner.deleted_at.is_none() {
            result.projects.push(owner.name.try_into()?);
        }
    }
    Ok(())
}

async fn placeholder_repository(
    projects: &PgProjects,
    tx: &mut PgTransaction<'_>,
    result: &mut DetachedReferrers,
) -> Result<i64, ProjectError> {
    advisory::xact_lock(tx, "source-placeholder", "deleted").await?;
    let existing = sqlx::query_scalar!(
        "SELECT id FROM projects WHERE name = 'deleted' AND deleted_at IS NULL FOR NO KEY UPDATE"
    )
    .fetch_optional(&mut **tx)
    .await?;
    let project = if let Some(id) = existing {
        id
    } else {
        let name = ProjectName::try_from("deleted")?;
        let project = projects.create(tx, &name).await?;
        sqlx::query!("UPDATE projects SET title = 'Place holder for a deleted project instance' WHERE id = $1", project.id)
            .execute(&mut **tx).await?;
        result.created_placeholder = true;
        project.id
    };
    if let Some(repo) = sqlx::query_scalar!(
        "SELECT id FROM repositories WHERE project_id = $1 AND name = 'deleted'",
        project
    )
    .fetch_optional(&mut **tx)
    .await?
    {
        return Ok(repo);
    }
    if existing.is_some() {
        result.projects.push(ProjectName::try_from("deleted")?);
    }
    Ok(sqlx::query_scalar!(
        "INSERT INTO repositories (project_id, name) VALUES ($1, 'deleted') RETURNING id",
        project
    )
    .fetch_one(&mut **tx)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::{DevelReferrer, DevelRow};

    #[test]
    fn invalid_stored_names_cannot_enter_deletion_diagnostics() {
        for (project, package, target) in [
            ("", "consumer", "base"),
            ("Project", "a/b", "base"),
            ("Project", "consumer", ""),
        ] {
            let row = DevelRow {
                project: project.into(),
                package: package.into(),
                target: target.into(),
            };
            assert!(DevelReferrer::try_from(row).is_err());
        }
    }
}
