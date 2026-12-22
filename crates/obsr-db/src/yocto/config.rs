//! Versioned composition configuration and its transactional change events.

use obsr_model::events::{EventPayload, YoctoConfigChangedV1};
use obsr_model::types::{Login, Sha256};
use obsr_model::yocto::{YoctoConfig, YoctoConfigError as ParseError, YoctoRole};
use sqlx::{Acquire, PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::projects::{self, YoctoProjectError};
use crate::events::{self, NewEvent};

/// Composition YAML and audit metadata for a configuration revision.
#[derive(Debug, Clone, Copy)]
pub struct NewYoctoConfig<'a> {
    /// Original YAML text. It is validated but not reserialized.
    pub content: &'a str,
    /// Login of the author.
    pub user_login: &'a Login,
    /// Optional commit message.
    pub comment: Option<&'a str>,
}

/// One immutable configuration revision of a composition project.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoctoConfigRevision {
    /// OBS project ID.
    pub project_id: i64,
    /// Revision number within the project, starting at one.
    pub rev: i64,
    /// Original validated YAML text.
    pub content: String,
    /// SHA-256 of the original UTF-8 text.
    pub sha256: Sha256,
    /// Database transaction time at whole-second precision.
    pub time: OffsetDateTime,
    /// Login recorded for the revision.
    pub user_login: Login,
    /// Commit message, if supplied.
    pub comment: Option<String>,
}

/// Failure to append or read configuration history.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The project does not have the composition role.
    #[error("Yocto configuration requires a composition project")]
    InvalidRole,
    /// The composition YAML is invalid.
    #[error(transparent)]
    InvalidConfig(#[from] ParseError),
    /// The project cannot allocate another revision number.
    #[error("Yocto configuration revision numbers exhausted")]
    RevisionExhausted,
    /// Stored data failed validation or event metadata is invalid.
    #[error("invalid stored Yocto configuration value")]
    InvalidStoredValue,
    /// The parent project could not be locked or read.
    #[error(transparent)]
    Project(#[from] YoctoProjectError),
    /// The event payload could not be encoded.
    #[error(transparent)]
    Event(#[from] serde_json::Error),
    /// A PostgreSQL operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(sqlx::FromRow)]
struct ConfigRow {
    project_id: i64,
    rev: i64,
    content: String,
    sha256: String,
    time: OffsetDateTime,
    user_login: String,
    comment: Option<String>,
}

impl TryFrom<ConfigRow> for YoctoConfigRevision {
    type Error = ConfigError;

    fn try_from(row: ConfigRow) -> Result<Self, Self::Error> {
        Ok(Self {
            project_id: row.project_id,
            rev: row.rev,
            content: row.content,
            sha256: row
                .sha256
                .try_into()
                .map_err(|_| ConfigError::InvalidStoredValue)?,
            time: row.time,
            user_login: row
                .user_login
                .try_into()
                .map_err(|_| ConfigError::InvalidStoredValue)?,
            comment: row.comment,
        })
    }
}

/// Validates the YAML and appends a composition revision and its outbox event.
///
/// Writers serialize on the project lock. Failures roll back to a savepoint,
/// leaving the enclosing transaction usable.
///
/// # Errors
///
/// Requires READ COMMITTED and a live project with the composition role.
/// Rejects invalid composition YAML and exhausted revision numbers.
pub async fn commit(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    config: NewYoctoConfig<'_>,
) -> Result<YoctoConfigRevision, ConfigError> {
    YoctoConfig::parse(config.content)?;
    projects::require_read_committed(tx).await?;
    let mut savepoint = tx.begin().await?;
    match commit_locked(&mut savepoint, project_id, config).await {
        Ok(revision) => {
            savepoint.commit().await?;
            Ok(revision)
        }
        Err(error) => {
            savepoint.rollback().await?;
            Err(error)
        }
    }
}

async fn commit_locked(
    conn: &mut PgConnection,
    project_id: i64,
    config: NewYoctoConfig<'_>,
) -> Result<YoctoConfigRevision, ConfigError> {
    let project_name = projects::lock_live(conn, project_id).await?;
    if !projects::by_project(conn, project_id)
        .await?
        .is_some_and(|project| project.role == YoctoRole::Composition)
    {
        return Err(ConfigError::InvalidRole);
    }

    let latest: Option<i64> = sqlx::query_scalar(
        "SELECT rev FROM yocto_config_revisions WHERE project_id = $1 ORDER BY rev DESC LIMIT 1",
    )
    .bind(project_id)
    .fetch_optional(&mut *conn)
    .await?;
    let rev = latest
        .unwrap_or_default()
        .checked_add(1)
        .ok_or(ConfigError::RevisionExhausted)?;
    let revision = sqlx::query_as::<_, ConfigRow>(
        "INSERT INTO yocto_config_revisions (project_id, rev, content, sha256, user_login, comment)
         VALUES ($1, $2, $3, encode(sha256(convert_to($3, 'UTF8')), 'hex'), $4, $5)
         RETURNING *",
    )
    .bind(project_id)
    .bind(rev)
    .bind(config.content)
    .bind(config.user_login.as_str())
    .bind(config.comment)
    .fetch_one(&mut *conn)
    .await?
    .try_into()?;
    let payload = serde_json::to_value(YoctoConfigChangedV1::new(project_name, rev))?;
    events::append(
        conn,
        &NewEvent {
            kind: YoctoConfigChangedV1::TYPE,
            version: i16::try_from(YoctoConfigChangedV1::VERSION)
                .map_err(|_| ConfigError::InvalidStoredValue)?,
            payload: &payload,
        },
    )
    .await?;
    Ok(revision)
}

/// Reads a live composition revision, or the latest if no revision is given.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn get(
    conn: &mut PgConnection,
    project_id: i64,
    rev: Option<i64>,
) -> Result<Option<YoctoConfigRevision>, ConfigError> {
    sqlx::query_as::<_, ConfigRow>(
        "SELECT r.* FROM yocto_config_revisions r
         JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
         WHERE r.project_id = $1 AND ($2::bigint IS NULL OR r.rev = $2)
         ORDER BY r.rev DESC LIMIT 1",
    )
    .bind(project_id)
    .bind(rev)
    .fetch_optional(conn)
    .await?
    .map(YoctoConfigRevision::try_from)
    .transpose()
}

/// Reads a live composition's configuration revisions in ascending order.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn history(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<Vec<YoctoConfigRevision>, ConfigError> {
    sqlx::query_as::<_, ConfigRow>(
        "SELECT r.* FROM yocto_config_revisions r
         JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
         WHERE r.project_id = $1 ORDER BY r.rev",
    )
    .bind(project_id)
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(YoctoConfigRevision::try_from)
    .collect()
}
