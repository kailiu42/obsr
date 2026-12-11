//! Versioned project configuration text, including deletion revisions.

use std::future::Future;
use std::num::TryFromIntError;

use obsr_model::types::{Login, Md5, NameError, Rev};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use crate::error::constraint;

/// Text and audit metadata for a project configuration commit.
#[derive(Debug, Clone, Copy)]
pub struct NewProjectConfig<'a> {
    /// Configuration text; empty text records a deletion.
    pub content: &'a str,
    /// Committer's login; it need not identify a local user.
    pub user_login: &'a Login,
    /// Commit message.
    pub comment: Option<&'a str>,
    /// Request whose acceptance caused the commit.
    pub request_id: Option<u64>,
}

/// One revision in a project's configuration history.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProjectConfigRevision {
    /// Project that owns the configuration.
    pub project_id: i64,
    /// Revision number within the project.
    pub rev: Rev,
    /// Configuration text; empty text represents a deletion.
    pub content: String,
    /// MD5 digest of the configuration text.
    pub md5: Md5,
    /// Database transaction time at whole-second precision.
    pub time: OffsetDateTime,
    /// Committer's login as recorded in history.
    pub user_login: Login,
    /// Commit message.
    pub comment: Option<String>,
    /// Request whose acceptance caused the commit.
    pub request_id: Option<u64>,
}

/// Error writing or reading project configuration history.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectConfigError {
    /// The project does not exist or has been deleted.
    #[error("live project not found")]
    NotFound,
    /// The revision number already exists in this project.
    #[error("project configuration revision already exists")]
    RevisionConflict,
    /// The project already has the highest representable revision number.
    #[error("project configuration revision numbers exhausted")]
    RevisionExhausted,
    /// A revision or request identifier cannot be represented.
    #[error("project configuration number out of range")]
    NumberOutOfRange(#[from] TryFromIntError),
    /// A stored string is not a valid model value.
    #[error("invalid stored project configuration value")]
    InvalidStoredValue(#[from] NameError),
    /// A PostgreSQL operation failed.
    #[error(transparent)]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for ProjectConfigError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("project_config_revisions_pk") => Self::RevisionConflict,
            Some("project_config_revisions_project_fk") => Self::NotFound,
            _ => Self::Database(error),
        }
    }
}

/// Persists project configuration revisions in the caller's transaction.
pub trait ProjectConfigRepository: Send + Sync {
    /// Locks a live project and appends its next configuration revision.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-live project, exhausted revision numbers,
    /// an out-of-range request identifier, or a PostgreSQL failure.
    fn commit(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        config: NewProjectConfig<'_>,
    ) -> impl Future<Output = Result<ProjectConfigRevision, ProjectConfigError>> + Send;

    /// Reads the requested revision or, with no revision specified, the latest.
    ///
    /// A deletion remains visible as an empty-text revision. Deleted projects
    /// have no visible configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the revision number, stored data, or query is invalid.
    fn get(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        rev: Option<Rev>,
    ) -> impl Future<Output = Result<Option<ProjectConfigRevision>, ProjectConfigError>> + Send;

    /// Reads a live project's configuration history in ascending revision order.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or stored values are invalid.
    fn history(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
    ) -> impl Future<Output = Result<Vec<ProjectConfigRevision>, ProjectConfigError>> + Send;
}

/// Stateless PostgreSQL project configuration repository.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgProjectConfigs;

impl ProjectConfigRepository for PgProjectConfigs {
    async fn commit(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        config: NewProjectConfig<'_>,
    ) -> Result<ProjectConfigRevision, ProjectConfigError> {
        sqlx::query_scalar!(
            "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
            project_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ProjectConfigError::NotFound)?;

        let head = sqlx::query_scalar!(
            "SELECT rev FROM project_config_revisions WHERE project_id = $1 ORDER BY rev DESC LIMIT 1",
            project_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or(0);
        let rev = head
            .checked_add(1)
            .ok_or(ProjectConfigError::RevisionExhausted)?;

        sqlx::query_as!(
            ProjectConfigRow,
            "INSERT INTO project_config_revisions
                 (project_id, rev, content, md5, user_login, comment, requestid)
             VALUES ($1, $2, $3::text, md5($3::text), $4, $5, $6)
             RETURNING project_id, rev, content, md5, time, user_login, comment, requestid",
            project_id,
            rev,
            config.content,
            config.user_login.as_str(),
            config.comment,
            config.request_id.map(i64::try_from).transpose()?,
        )
        .fetch_one(&mut **tx)
        .await?
        .try_into()
    }

    async fn get(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        rev: Option<Rev>,
    ) -> Result<Option<ProjectConfigRevision>, ProjectConfigError> {
        sqlx::query_as!(
            ProjectConfigRow,
            "SELECT c.project_id, c.rev, c.content, c.md5, c.time, c.user_login, c.comment, c.requestid
             FROM project_config_revisions c
             JOIN projects p ON p.id = c.project_id AND p.deleted_at IS NULL
             WHERE c.project_id = $1 AND ($2::bigint IS NULL OR c.rev = $2)
             ORDER BY c.rev DESC LIMIT 1",
            project_id,
            rev.map(|rev| i64::try_from(rev.get())).transpose()?,
        )
        .fetch_optional(conn)
        .await?
        .map(ProjectConfigRevision::try_from)
        .transpose()
    }

    async fn history(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
    ) -> Result<Vec<ProjectConfigRevision>, ProjectConfigError> {
        sqlx::query_as!(
            ProjectConfigRow,
            "SELECT c.project_id, c.rev, c.content, c.md5, c.time, c.user_login, c.comment, c.requestid
             FROM project_config_revisions c
             JOIN projects p ON p.id = c.project_id AND p.deleted_at IS NULL
             WHERE c.project_id = $1 ORDER BY c.rev",
            project_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(ProjectConfigRevision::try_from)
        .collect()
    }
}

struct ProjectConfigRow {
    project_id: i64,
    rev: i64,
    content: String,
    md5: String,
    time: OffsetDateTime,
    user_login: String,
    comment: Option<String>,
    requestid: Option<i64>,
}

impl TryFrom<ProjectConfigRow> for ProjectConfigRevision {
    type Error = ProjectConfigError;

    fn try_from(row: ProjectConfigRow) -> Result<Self, Self::Error> {
        Ok(Self {
            project_id: row.project_id,
            rev: Rev::new(u64::try_from(row.rev)?),
            content: row.content,
            md5: Md5::try_from(row.md5)?,
            time: row.time,
            user_login: Login::try_from(row.user_login)?,
            comment: row.comment,
            request_id: row.requestid.map(u64::try_from).transpose()?,
        })
    }
}
