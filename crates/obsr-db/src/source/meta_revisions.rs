//! Shared `_meta` and `_attribute` history for each project or package.
//!
//! Callers render the XML and update normalized metadata in the same transaction
//! as the snapshot. Stored bytes are never re-rendered. Callers authorize access
//! to the owner before listing or reading historical metadata.

use std::future::Future;
use std::num::TryFromIntError;

use obsr_model::types::{Login, Md5, NameError, Rev, SrcMd5};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::Visibility;
use super::revisions::RevisionSelector;
use crate::error::constraint;

/// The database identity whose history is being read or appended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetaOwner {
    /// Independent project history (upstream `_project.mrev`).
    Project(i64),
    /// Independent package history (upstream package `.mrev`).
    Package(i64),
}

impl MetaOwner {
    fn ids(self) -> (Option<i64>, Option<i64>) {
        match self {
            Self::Project(id) => (Some(id), None),
            Self::Package(id) => (None, Some(id)),
        }
    }
}

/// File names supported in metadata trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MetaFileName {
    /// The owner's `_meta` XML document.
    Meta,
    /// All explicit attributes, including binaries for a package.
    Attribute,
}

impl MetaFileName {
    /// Returns the OBS name of the metadata file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Meta => "_meta",
            Self::Attribute => "_attribute",
        }
    }
}

/// Rendered XML and audit metadata for a metadata commit.
#[derive(Debug, Clone, Copy)]
pub struct NewMetaRevision<'a> {
    /// Exact `_meta` XML bytes to store.
    pub meta: &'a [u8],
    /// Committer's login; it need not identify a local user.
    pub user_login: &'a Login,
    /// Commit message.
    pub comment: Option<&'a str>,
    /// Request whose acceptance caused the commit.
    pub request_id: Option<u64>,
}

/// One revision in an owner's metadata history.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MetaRevision {
    /// Database identity.
    pub id: i64,
    /// Project that owns the revision or contains its package.
    pub project_id: i64,
    /// Package that owns the revision, absent for project metadata.
    pub package_id: Option<i64>,
    /// Revision number within this owner's metadata history.
    pub rev: Rev,
    /// MD5 of the OBS file manifest, not of the XML itself.
    pub srcmd5: SrcMd5,
    /// Database transaction time at whole-second precision.
    pub time: OffsetDateTime,
    /// Committer's login as stored in history.
    pub user_login: Login,
    /// Commit message.
    pub comment: Option<String>,
    /// Request whose acceptance caused the commit.
    pub request_id: Option<u64>,
}

/// A metadata directory entry, without its payload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MetaFileInfo {
    /// Name within the tree.
    pub name: MetaFileName,
    /// MD5 of the stored bytes.
    pub md5: Md5,
    /// Size in bytes.
    pub size: u64,
    /// Whole-second timestamp retained on reuse of the same file digest.
    pub mtime: OffsetDateTime,
}

/// A metadata file with its exact stored contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MetaFile {
    /// Directory entry for this file.
    pub info: MetaFileInfo,
    /// Original XML bytes.
    pub content: Vec<u8>,
}

/// A revision and its directory listing in bytewise file name order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MetaTree {
    /// Selected metadata revision.
    pub revision: MetaRevision,
    /// Directory entries, without loading file contents.
    pub files: Vec<MetaFileInfo>,
}

/// Error persisting or retrieving metadata revisions.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MetaRevisionError {
    /// The owner does not exist, or it or its project has been deleted.
    #[error("live metadata owner not found")]
    NotFound,
    /// The revision number is already in use within this owner.
    #[error("metadata revision already exists")]
    RevisionConflict,
    /// This owner already has the highest representable revision number.
    #[error("metadata revision numbers exhausted")]
    RevisionExhausted,
    /// A number could not be represented.
    #[error("metadata number out of range")]
    NumberOutOfRange(#[from] TryFromIntError),
    /// A stored string is not a valid model value.
    #[error("invalid stored metadata value")]
    InvalidStoredValue(#[from] NameError),
    /// A stored tree contains an unknown file name.
    #[error("unknown stored metadata file {0:?}")]
    UnknownMetaFile(String),
    /// A PostgreSQL operation failed.
    #[error(transparent)]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for MetaRevisionError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("meta_revisions_project_rev_key" | "meta_revisions_package_rev_key") => {
                Self::RevisionConflict
            }
            _ => Self::Database(error),
        }
    }
}

/// Stores metadata history independently of source and project configuration revisions.
pub trait MetaRevisionRepository: Send + Sync {
    /// Locks the live owner and appends a revision even when the XML is unchanged.
    ///
    /// When creating an owner, create its row first. Update its normalized metadata
    /// and append the rendered XML in the same caller-owned transaction. Neither
    /// write commits the transaction.
    ///
    /// # Errors
    ///
    /// Rejects a non-live owner, exhausted or conflicting revision number, an
    /// out-of-range request ID, or a database failure.
    fn commit(
        &self,
        tx: &mut PgTransaction<'_>,
        owner: MetaOwner,
        new: NewMetaRevision<'_>,
    ) -> impl Future<Output = Result<MetaTree, MetaRevisionError>> + Send;

    /// Lists the selected tree for a live owner, without loading the XML.
    ///
    /// No matching revision returns `None`; a digest selects its newest use within
    /// this owner's metadata history.
    ///
    /// # Errors
    ///
    /// Returns an error if the selector is out of range or the read fails.
    fn get_tree(
        &self,
        conn: &mut PgConnection,
        owner: MetaOwner,
        selector: RevisionSelector<'_>,
    ) -> impl Future<Output = Result<Option<MetaTree>, MetaRevisionError>> + Send;

    /// Reads the original bytes of a file in the selected tree for a live owner.
    ///
    /// # Errors
    ///
    /// Returns an error if the selector is out of range or the read fails.
    fn read_file(
        &self,
        conn: &mut PgConnection,
        owner: MetaOwner,
        selector: RevisionSelector<'_>,
        name: MetaFileName,
    ) -> impl Future<Output = Result<Option<MetaFile>, MetaRevisionError>> + Send;

    /// Lists revisions of a live owner in ascending order, without file contents.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or stored values are invalid.
    fn history(
        &self,
        conn: &mut PgConnection,
        owner: MetaOwner,
    ) -> impl Future<Output = Result<Vec<MetaRevision>, MetaRevisionError>> + Send;
}

/// Stateless PostgreSQL metadata revision repository.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgMetaRevisions;

impl PgMetaRevisions {
    /// `project_id` must come from `lock_owner` in the same transaction.
    pub(super) async fn replace_locked_file(
        &self,
        tx: &mut PgTransaction<'_>,
        owner: MetaOwner,
        project_id: i64,
        file: MetaFileName,
        new: NewMetaRevision<'_>,
    ) -> Result<MetaTree, MetaRevisionError> {
        let requestid = new.request_id.map(i64::try_from).transpose()?;
        let (project_owner, package_id) = owner.ids();
        // Read a fresh snapshot after acquiring the lock, including if it waited
        // for a concurrent writer to commit.
        let head = sqlx::query!(
            "SELECT id AS \"id!\", rev AS \"rev!\" FROM (
                 SELECT id, rev FROM meta_revisions
                 WHERE project_id = $1 AND package_id IS NULL
                 UNION ALL
                 SELECT id, rev FROM meta_revisions WHERE package_id = $2
             ) AS revisions ORDER BY rev DESC LIMIT 1",
            project_owner,
            package_id,
        )
        .fetch_optional(&mut **tx)
        .await?;
        let head_id = head.as_ref().map(|row| row.id);
        let rev = head
            .map_or(0, |row| row.rev)
            .checked_add(1)
            .ok_or(MetaRevisionError::RevisionExhausted)?;
        let name = file.as_str();
        let digest = sqlx::query!(
            "WITH replacement AS (SELECT md5($1::bytea) AS md5, $2::text COLLATE \"C\" AS name),
                  manifest AS (
                      SELECT md5, name FROM replacement
                      UNION ALL
                      SELECT md5, name FROM meta_revision_files
                      WHERE meta_revision_id = $3 AND name <> $2
                  )
             SELECT replacement.md5 AS \"md5!\",
                    (SELECT md5(string_agg(md5 || '  ' || name || E'\\n', '' ORDER BY name))
                     FROM manifest) AS \"srcmd5!\"
             FROM replacement",
            new.meta,
            name,
            head_id,
        )
        .fetch_one(&mut **tx)
        .await?;

        let revision: MetaRevision = sqlx::query_as!(
            RevisionRow,
            "INSERT INTO meta_revisions (project_id, package_id, rev, srcmd5, user_login, comment, requestid)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING id, project_id, package_id, rev, srcmd5, time, user_login, comment, requestid",
            project_id,
            package_id,
            rev,
            digest.srcmd5,
            new.user_login.as_str(),
            new.comment,
            requestid,
        )
        .fetch_one(&mut **tx)
        .await?
        .try_into()?;

        let files = sqlx::query_as!(
            FileInfoRow,
            "WITH previous_revisions AS (
                 SELECT id FROM meta_revisions WHERE project_id = $6 AND package_id IS NULL
                 UNION ALL
                 SELECT id FROM meta_revisions WHERE package_id = $7
             ), written AS (
                 INSERT INTO meta_revision_files (meta_revision_id, name, content, mtime)
                 SELECT $1::bigint, $2::text, $3::bytea, COALESCE((
                     SELECT min(f.mtime) FROM previous_revisions r
                     JOIN meta_revision_files f ON f.meta_revision_id = r.id
                     WHERE f.name = $2 AND f.md5 = $4
                 ), $5::timestamptz)
                 UNION ALL
                 SELECT $1, name, content, mtime FROM meta_revision_files
                 WHERE meta_revision_id = $8 AND name <> $2
                 RETURNING name, md5, size, mtime
             )
             SELECT name AS \"name!\", md5 AS \"md5!\", size AS \"size!\", mtime AS \"mtime!\"
             FROM written ORDER BY name",
            revision.id,
            name,
            new.meta,
            digest.md5,
            revision.time,
            project_owner,
            package_id,
            head_id,
        )
        .fetch_all(&mut **tx)
        .await?;
        Ok(MetaTree {
            revision,
            files: files
                .into_iter()
                .map(MetaFileInfo::try_from)
                .collect::<Result<_, _>>()?,
        })
    }
}

impl MetaRevisionRepository for PgMetaRevisions {
    async fn commit(
        &self,
        tx: &mut PgTransaction<'_>,
        owner: MetaOwner,
        new: NewMetaRevision<'_>,
    ) -> Result<MetaTree, MetaRevisionError> {
        let project_id = lock_owner(tx, owner, Visibility::Live).await?;
        self.replace_locked_file(tx, owner, project_id, MetaFileName::Meta, new)
            .await
    }

    async fn get_tree(
        &self,
        conn: &mut PgConnection,
        owner: MetaOwner,
        selector: RevisionSelector<'_>,
    ) -> Result<Option<MetaTree>, MetaRevisionError> {
        let Some(row) = select_revision(conn, owner, selector).await? else {
            return Ok(None);
        };
        let revision = MetaRevision::try_from(row)?;
        // Both the selected revision and its files are immutable. Follow its ID
        // rather than reselecting latest in a second snapshot.
        let files = sqlx::query_as!(
            FileInfoRow,
            "SELECT name, md5, size, mtime FROM meta_revision_files
             WHERE meta_revision_id = $1 ORDER BY name",
            revision.id,
        )
        .fetch_all(conn)
        .await?;
        Ok(Some(MetaTree {
            revision,
            files: files
                .into_iter()
                .map(MetaFileInfo::try_from)
                .collect::<Result<_, _>>()?,
        }))
    }

    async fn read_file(
        &self,
        conn: &mut PgConnection,
        owner: MetaOwner,
        selector: RevisionSelector<'_>,
        name: MetaFileName,
    ) -> Result<Option<MetaFile>, MetaRevisionError> {
        let Some(row) = select_revision(conn, owner, selector).await? else {
            return Ok(None);
        };
        let file = sqlx::query!(
            "SELECT content, md5, size, mtime FROM meta_revision_files
             WHERE meta_revision_id = $1 AND name = $2",
            row.id,
            name.as_str(),
        )
        .fetch_optional(conn)
        .await?;
        file.map(|row| {
            Ok(MetaFile {
                info: MetaFileInfo {
                    name,
                    md5: Md5::try_from(row.md5)?,
                    size: u64::try_from(row.size)?,
                    mtime: row.mtime,
                },
                content: row.content,
            })
        })
        .transpose()
    }

    async fn history(
        &self,
        conn: &mut PgConnection,
        owner: MetaOwner,
    ) -> Result<Vec<MetaRevision>, MetaRevisionError> {
        let (project_id, package_id) = owner.ids();
        sqlx::query_as!(
            RevisionRow,
            "SELECT id AS \"id!\", project_id AS \"project_id!\", package_id, rev AS \"rev!\",
                    srcmd5 AS \"srcmd5!\", time AS \"time!\", user_login AS \"user_login!\", comment, requestid
             FROM (
                 SELECT r.* FROM meta_revisions r
                 JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
                 WHERE r.project_id = $1 AND r.package_id IS NULL
                 UNION ALL
                 SELECT r.* FROM meta_revisions r
                 JOIN packages k ON k.id = r.package_id AND k.deleted_at IS NULL
                 JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
                 WHERE r.package_id = $2
             ) AS revisions ORDER BY rev",
            project_id,
            package_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(MetaRevision::try_from)
        .collect()
    }
}

pub(super) async fn lock_owner(
    tx: &mut PgTransaction<'_>,
    owner: MetaOwner,
    visibility: Visibility,
) -> Result<i64, MetaRevisionError> {
    let include_deleted = visibility == Visibility::IncludeDeleted;
    match owner {
        MetaOwner::Project(id) => {
            sqlx::query_scalar!(
                "SELECT id FROM projects WHERE id = $1 AND ($2 OR deleted_at IS NULL) FOR NO KEY UPDATE",
                id,
                include_deleted,
            )
            .fetch_optional(&mut **tx)
            .await?
        }
        MetaOwner::Package(id) => {
            // Use the same lock order and modes as normalized metadata and source
            // writes: lock the parent against deletion or restore before the child.
            sqlx::query_scalar!(
                "WITH parent AS MATERIALIZED (
                     SELECT p.id FROM projects p JOIN packages k ON k.project_id = p.id
                     WHERE k.id = $1 AND ($2 OR p.deleted_at IS NULL) FOR SHARE OF p
                 )
                 SELECT k.project_id FROM parent p JOIN packages k ON k.project_id = p.id
                 WHERE k.id = $1 AND ($2 OR k.deleted_at IS NULL) FOR NO KEY UPDATE OF k",
                id,
                include_deleted,
            )
            .fetch_optional(&mut **tx)
            .await?
        }
    }
    .ok_or(MetaRevisionError::NotFound)
}

async fn select_revision(
    conn: &mut PgConnection,
    owner: MetaOwner,
    selector: RevisionSelector<'_>,
) -> Result<Option<RevisionRow>, MetaRevisionError> {
    let (project_id, package_id) = owner.ids();
    let (rev, srcmd5) = match selector {
        RevisionSelector::Latest => (None, None),
        RevisionSelector::Number(rev) => (Some(i64::try_from(rev.get())?), None),
        RevisionSelector::SrcMd5(md5) => (None, Some(md5.as_str())),
    };
    Ok(sqlx::query_as!(
        RevisionRow,
        "SELECT id AS \"id!\", project_id AS \"project_id!\", package_id, rev AS \"rev!\",
                srcmd5 AS \"srcmd5!\", time AS \"time!\", user_login AS \"user_login!\", comment, requestid
         FROM (
             SELECT r.* FROM meta_revisions r
             JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
             WHERE r.project_id = $1 AND r.package_id IS NULL
             UNION ALL
             SELECT r.* FROM meta_revisions r
             JOIN packages k ON k.id = r.package_id AND k.deleted_at IS NULL
             JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
             WHERE r.package_id = $2
         ) AS revisions
         WHERE ($3::bigint IS NULL OR rev = $3) AND ($4::text IS NULL OR srcmd5 = $4)
         ORDER BY rev DESC LIMIT 1",
        project_id,
        package_id,
        rev,
        srcmd5,
    )
    .fetch_optional(conn)
    .await?)
}

struct RevisionRow {
    id: i64,
    project_id: i64,
    package_id: Option<i64>,
    rev: i64,
    srcmd5: String,
    time: OffsetDateTime,
    user_login: String,
    comment: Option<String>,
    requestid: Option<i64>,
}

impl TryFrom<RevisionRow> for MetaRevision {
    type Error = MetaRevisionError;

    fn try_from(row: RevisionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            project_id: row.project_id,
            package_id: row.package_id,
            rev: Rev::new(u64::try_from(row.rev)?),
            srcmd5: SrcMd5::try_from(row.srcmd5)?,
            time: row.time,
            user_login: Login::try_from(row.user_login)?,
            comment: row.comment,
            request_id: row.requestid.map(u64::try_from).transpose()?,
        })
    }
}

struct FileInfoRow {
    name: String,
    md5: String,
    size: i64,
    mtime: OffsetDateTime,
}

impl TryFrom<FileInfoRow> for MetaFileInfo {
    type Error = MetaRevisionError;

    fn try_from(row: FileInfoRow) -> Result<Self, Self::Error> {
        let name = match row.name.as_str() {
            "_meta" => MetaFileName::Meta,
            "_attribute" => MetaFileName::Attribute,
            _ => return Err(MetaRevisionError::UnknownMetaFile(row.name)),
        };
        Ok(Self {
            name,
            md5: Md5::try_from(row.md5)?,
            size: u64::try_from(row.size)?,
            mtime: row.mtime,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_stored_file_names() {
        let error = MetaFileInfo::try_from(FileInfoRow {
            name: "_unknown".into(),
            md5: "d41d8cd98f00b204e9800998ecf8427e".into(),
            size: 0,
            mtime: OffsetDateTime::UNIX_EPOCH,
        })
        .expect_err("an unsupported name must not be reported as _meta");
        assert!(matches!(error, MetaRevisionError::UnknownMetaFile(name) if name == "_unknown"));
    }
}
