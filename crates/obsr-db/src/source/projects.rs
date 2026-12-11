//! Project identity, fixed shard placement, metadata, and soft deletion.

use std::future::Future;

use obsr_model::types::{Login, NameError, ProjectKind, ProjectName};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::Visibility;
use super::meta::{self, MetaError, ProjectMetaChildren};
use crate::error::constraint;
use crate::storage::{ShardError, resolve_project_shards};

/// A project record. IDs distinguish different incarnations of a reused name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// Stable row identity.
    pub id: i64,
    /// Case-sensitive project name.
    pub name: ProjectName,
    /// Source storage selected at creation.
    pub src_shard_id: i64,
    /// Repository storage selected at creation.
    pub repo_shard_id: i64,
    /// Deletion time, if this incarnation is archived.
    pub deleted_at: Option<OffsetDateTime>,
}

/// Authorization context for listing live projects.
///
/// The caller's authorization layer must select the viewer and reject suspended
/// users first. Staff and moderators are represented as ordinary users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectViewer {
    /// A viewer without an authenticated identity.
    Anonymous,
    /// An authenticated viewer without global administrator privileges.
    User {
        /// The authenticated user's database ID.
        user_id: i64,
    },
    /// A viewer authorized as a global administrator by the caller.
    Admin,
}

struct ProjectRow {
    id: i64,
    name: String,
    src_shard_id: i64,
    repo_shard_id: i64,
    deleted_at: Option<OffsetDateTime>,
}

impl TryFrom<ProjectRow> for Project {
    type Error = NameError;

    fn try_from(row: ProjectRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            name: row.name.try_into()?,
            src_shard_id: row.src_shard_id,
            repo_shard_id: row.repo_shard_id,
            deleted_at: row.deleted_at,
        })
    }
}

/// The fields stored on the project row itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectFields {
    /// Maintenance classification.
    pub kind: ProjectKind,
    /// Display title.
    pub title: String,
    /// Display description.
    pub description: String,
    /// Optional project homepage.
    pub url: Option<String>,
    /// Name of the development project.
    pub devel_project: Option<ProjectName>,
}

impl Default for ProjectFields {
    fn default() -> Self {
        Self {
            kind: ProjectKind::Standard,
            title: String::new(),
            description: String::new(),
            url: None,
            devel_project: None,
        }
    }
}

/// Controls which revision components are inherited through a project link.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LinkRevisionMode {
    /// Apply normal OBS behavior.
    #[default]
    Standard,
    /// Remove inherited revision extensions.
    Unextend,
    /// Extend the inherited revision.
    Extend,
}

impl LinkRevisionMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Unextend => "unextend",
            Self::Extend => "extend",
        }
    }
}

/// A link to a project by its live name at write time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectLinkSpec {
    /// The target project.
    pub project: ProjectName,
    /// Inherited revision behavior.
    pub vrevmode: LinkRevisionMode,
}

/// Replaceable project metadata; link order is significant.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProjectMetaSpec {
    /// Fields on the project row.
    pub fields: ProjectFields,
    /// Links, in declaration order.
    pub links: Vec<ProjectLinkSpec>,
    /// Repositories, flags, and local role assignments.
    pub children: ProjectMetaChildren,
}

/// Errors from project storage.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectError {
    /// A live project already uses the name.
    #[error("project name already exists")]
    ProjectExists,
    /// The requested live or deleted record was not found.
    #[error("project not found")]
    NotFound,
    /// The referenced project does not exist.
    #[error("unknown project {0}")]
    UnknownProject(ProjectName),
    /// A link to the same project occurs more than once.
    #[error("duplicate project link")]
    DuplicateLink,
    /// A name or shard update was rejected.
    #[error("project name and shards are immutable")]
    Immutable,
    /// A project was assigned a shard of the wrong kind.
    #[error("project shard does not match its storage kind")]
    ShardKindMismatch,
    /// A row contained a value violating the domain contract.
    #[error("invalid stored project metadata")]
    InvalidMetadata,
    /// A row contained an invalid name.
    #[error(transparent)]
    Name(#[from] NameError),
    /// Shard selection failed.
    #[error(transparent)]
    Shard(#[from] ShardError),
    /// Replacing or reading the normalized metadata failed.
    #[error(transparent)]
    Meta(#[from] MetaError),
    /// Other database errors.
    #[error(transparent)]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for ProjectError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("projects_live_name_key") => Self::ProjectExists,
            Some("project_links_target_key") => Self::DuplicateLink,
            Some("projects_immutable") => Self::Immutable,
            Some("projects_src_shard_fk" | "projects_repo_shard_fk") => Self::ShardKindMismatch,
            _ => Self::Database(error),
        }
    }
}

/// Builds the home project name without looking up or creating a project.
///
/// # Errors
///
/// Returns a name error if this login cannot form a valid project name.
pub fn home_project_name(login: &Login) -> Result<ProjectName, NameError> {
    format!("home:{login}").try_into()
}

/// Project storage in a caller-owned transaction.
///
/// Roll back the transaction if a write fails. Use a repeatable-read transaction
/// when metadata loaded in multiple statements must reflect a single snapshot.
pub trait ProjectRepository: Sync {
    /// Creates a live project and fixes both shard assignments.
    fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        name: &ProjectName,
    ) -> impl Future<Output = Result<Project, ProjectError>> + Send;

    /// Looks up the current live incarnation by name.
    fn get_by_name(
        &self,
        conn: &mut PgConnection,
        name: &ProjectName,
    ) -> impl Future<Output = Result<Option<Project>, ProjectError>> + Send;

    /// Lists projects in bytewise name order, breaking ties by ID.
    fn list(
        &self,
        conn: &mut PgConnection,
        visibility: Visibility,
    ) -> impl Future<Output = Result<Vec<Project>, ProjectError>> + Send;

    /// Lists live projects visible to the viewer in bytewise name and ID order.
    ///
    /// Any project-level `access` disable hides the project, even if scoped to
    /// a repository or architecture. Admins and holders of any role on that
    /// project (directly or through a group) can see it. Neither package scope
    /// nor parent projects affect visibility.
    ///
    /// This follows upstream OBS `RelationshipsFinder#disabled_projects_query`
    /// and `Relationship.forbidden_project_ids`, except that a hidden project
    /// with no role assignments remains hidden from non-admins.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or a stored row is invalid.
    fn list_visible(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
    ) -> impl Future<Output = Result<Vec<Project>, ProjectError>> + Send;

    /// Locks a live project for changes until the caller ends the transaction.
    fn lock(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<Project, ProjectError>> + Send;

    /// Replaces project metadata atomically with the caller's transaction.
    ///
    /// When updating `_meta`, also append its XML snapshot with
    /// [`super::meta_revisions::MetaRevisionRepository::commit`] in the same transaction.
    fn replace_meta(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        spec: &ProjectMetaSpec,
    ) -> impl Future<Output = Result<(), ProjectError>> + Send;

    /// Loads metadata for a live project.
    fn load_meta(
        &self,
        conn: &mut PgConnection,
        id: i64,
    ) -> impl Future<Output = Result<ProjectMetaSpec, ProjectError>> + Send;

    /// Archives a project and its currently live packages, preserving history.
    fn soft_delete(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<(), ProjectError>> + Send;

    /// Restores a project and just the packages archived by its deletion.
    fn undelete(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<(), ProjectError>> + Send;
}

/// Stateless PostgreSQL project repository.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgProjects;

impl ProjectRepository for PgProjects {
    async fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        name: &ProjectName,
    ) -> Result<Project, ProjectError> {
        let (src_shard_id, repo_shard_id) = resolve_project_shards(tx, name).await?;
        let id = sqlx::query_scalar!(
            "INSERT INTO projects (name, src_shard_id, repo_shard_id)
             VALUES ($1, $2, $3) RETURNING id",
            name.as_str(),
            src_shard_id,
            repo_shard_id,
        )
        .fetch_one(&mut **tx)
        .await?;
        Ok(Project {
            id,
            name: name.clone(),
            src_shard_id,
            repo_shard_id,
            deleted_at: None,
        })
    }

    async fn get_by_name(
        &self,
        conn: &mut PgConnection,
        name: &ProjectName,
    ) -> Result<Option<Project>, ProjectError> {
        sqlx::query_as!(
            ProjectRow,
            "SELECT id, name, src_shard_id, repo_shard_id, deleted_at
             FROM projects WHERE name = $1 AND deleted_at IS NULL",
            name.as_str(),
        )
        .fetch_optional(conn)
        .await?
        .map(Project::try_from)
        .transpose()
        .map_err(ProjectError::from)
    }

    async fn list(
        &self,
        conn: &mut PgConnection,
        visibility: Visibility,
    ) -> Result<Vec<Project>, ProjectError> {
        sqlx::query_as!(
            ProjectRow,
            "SELECT id, name, src_shard_id, repo_shard_id, deleted_at FROM projects
             WHERE $1 OR deleted_at IS NULL ORDER BY name, id",
            visibility == Visibility::IncludeDeleted,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|row| Ok(row.try_into()?))
        .collect()
    }

    async fn list_visible(
        &self,
        conn: &mut PgConnection,
        viewer: ProjectViewer,
    ) -> Result<Vec<Project>, ProjectError> {
        let user_id = match viewer {
            ProjectViewer::Anonymous => None,
            ProjectViewer::User { user_id } => Some(user_id),
            ProjectViewer::Admin => return self.list(conn, Visibility::Live).await,
        };

        sqlx::query_as!(
            ProjectRow,
            "SELECT p.id, p.name, p.src_shard_id, p.repo_shard_id, p.deleted_at
             FROM projects p
             WHERE p.deleted_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM flags f
                   WHERE f.project_id = p.id AND f.package_id IS NULL
                     AND f.kind = 'access' AND f.state = 'disable'
                     AND NOT EXISTS (
                         SELECT 1 FROM role_assignments ra
                         WHERE ra.project_id = f.project_id AND ra.package_id IS NULL
                           AND (ra.user_id = $1 OR ra.group_id IN (
                               SELECT gm.group_id FROM group_members gm WHERE gm.user_id = $1
                           ))
                     )
               )
             ORDER BY p.name, p.id",
            user_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|row| Ok(row.try_into()?))
        .collect()
    }

    async fn lock(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<Project, ProjectError> {
        Ok(sqlx::query_as!(
            ProjectRow,
            "SELECT id, name, src_shard_id, repo_shard_id, deleted_at
             FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
            id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ProjectError::NotFound)?
        .try_into()?)
    }

    async fn replace_meta(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        spec: &ProjectMetaSpec,
    ) -> Result<(), ProjectError> {
        self.lock(tx, id).await?;
        let devel_id = match &spec.fields.devel_project {
            Some(name) => Some(live_project_id(tx, name).await?),
            None => None,
        };
        let mut links = Vec::with_capacity(spec.links.len());
        for (position, link) in spec.links.iter().enumerate() {
            let position = i32::try_from(position).map_err(|_| ProjectError::InvalidMetadata)?;
            let target_id = live_project_id(tx, &link.project).await?;
            links.push((position, target_id, link.vrevmode.as_str()));
        }
        meta::replace_project_children(tx, id, &spec.children).await?;
        sqlx::query!("DELETE FROM project_links WHERE project_id = $1", id)
            .execute(&mut **tx)
            .await?;
        for (position, target_id, vrevmode) in links {
            sqlx::query!(
                "INSERT INTO project_links (project_id, position, linked_project_id, vrevmode)
                 VALUES ($1, $2, $3, $4)",
                id,
                position,
                target_id,
                vrevmode,
            )
            .execute(&mut **tx)
            .await?;
        }
        let fields = &spec.fields;
        sqlx::query!(
            "UPDATE projects SET kind = $2, title = $3, description = $4, url = $5,
                                 devel_project_id = $6, updated_at = now() WHERE id = $1",
            id,
            fields.kind.as_str(),
            fields.title,
            fields.description,
            fields.url.as_deref(),
            devel_id,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn load_meta(
        &self,
        conn: &mut PgConnection,
        id: i64,
    ) -> Result<ProjectMetaSpec, ProjectError> {
        let row = sqlx::query!(
            r#"SELECT p.kind, p.title, p.description, p.url, d.name AS "devel_project?"
               FROM projects p LEFT JOIN projects d ON p.devel_project_id = d.id
               WHERE p.id = $1 AND p.deleted_at IS NULL"#,
            id,
        )
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(ProjectError::NotFound)?;
        let fields = ProjectFields {
            kind: match row.kind.as_str() {
                "standard" => ProjectKind::Standard,
                "maintenance" => ProjectKind::Maintenance,
                "maintenance_incident" => ProjectKind::MaintenanceIncident,
                "maintenance_release" => ProjectKind::MaintenanceRelease,
                _ => return Err(ProjectError::InvalidMetadata),
            },
            title: row.title,
            description: row.description,
            url: row.url,
            devel_project: row.devel_project.map(ProjectName::try_from).transpose()?,
        };
        let links = sqlx::query!(
            "SELECT p.name, l.vrevmode FROM project_links l
             JOIN projects p ON p.id = l.linked_project_id
             WHERE l.project_id = $1 ORDER BY l.position",
            id,
        )
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|row| {
            Ok(ProjectLinkSpec {
                project: row.name.try_into()?,
                vrevmode: match row.vrevmode.as_str() {
                    "standard" => LinkRevisionMode::Standard,
                    "unextend" => LinkRevisionMode::Unextend,
                    "extend" => LinkRevisionMode::Extend,
                    _ => return Err(ProjectError::InvalidMetadata),
                },
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
        let children = meta::load_project_children(conn, id).await?;
        Ok(ProjectMetaSpec {
            fields,
            links,
            children,
        })
    }

    async fn soft_delete(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<(), ProjectError> {
        self.lock(tx, id).await?;
        sqlx::query!(
            "UPDATE projects SET deleted_at = now(), updated_at = now() WHERE id = $1",
            id
        )
        .execute(&mut **tx)
        .await?;
        sqlx::query!(
            "UPDATE packages SET deleted_at = now(), updated_at = now(), deleted_with_project = true
             WHERE project_id = $1 AND deleted_at IS NULL",
            id,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn undelete(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<(), ProjectError> {
        let deleted_at = sqlx::query_scalar!(
            r#"SELECT deleted_at AS "deleted_at!" FROM projects
               WHERE id = $1 AND deleted_at IS NOT NULL FOR NO KEY UPDATE"#,
            id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ProjectError::NotFound)?;
        sqlx::query!(
            "UPDATE projects SET deleted_at = NULL, updated_at = now() WHERE id = $1",
            id
        )
        .execute(&mut **tx)
        .await?;
        sqlx::query!(
            "UPDATE packages SET deleted_at = NULL, updated_at = now(), deleted_with_project = false
             WHERE project_id = $1 AND deleted_at = $2 AND deleted_with_project",
            id,
            deleted_at,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

async fn live_project_id(conn: &mut PgConnection, name: &ProjectName) -> Result<i64, ProjectError> {
    sqlx::query_scalar!(
        "SELECT id FROM projects WHERE name = $1 AND deleted_at IS NULL",
        name.as_str()
    )
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| ProjectError::UnknownProject(name.clone()))
}
