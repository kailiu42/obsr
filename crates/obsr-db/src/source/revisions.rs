//! Per-package source trees, upload pointers, and revision history.

use std::future::Future;
use std::num::TryFromIntError;

use obsr_model::types::{FileName, Login, Md5, NameError, Rev, Sha256, SrcMd5, VRev};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use crate::error::constraint;

/// A non-file record in an OBS source tree manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PseudoEntry {
    /// `/LINK`, the tree linked into this tree.
    Link,
    /// `/LOCAL`, the unexpanded link tree's `lsrcmd5` in an expanded tree.
    Local,
    /// `/SERVICE`, the service-run marker.
    Service,
    /// `/LSERVICE`, the source tree used as input to service expansion.
    LService,
    /// `/LXSERVICE`, the linked service expansion.
    LxService,
}

impl PseudoEntry {
    /// Returns the exact manifest spelling, including the leading slash.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Link => "/LINK",
            Self::Local => "/LOCAL",
            Self::Service => "/SERVICE",
            Self::LService => "/LSERVICE",
            Self::LxService => "/LXSERVICE",
        }
    }
}

/// A file or pseudo-entry in a source tree.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TreeEntry {
    /// A real file with content tracked in the package's blob registry.
    File {
        /// Name as written in the OBS source manifest.
        name: FileName,
        /// OBS file digest.
        md5: Md5,
        /// Digest used to detect collisions within the package.
        sha256: Sha256,
        /// File length in bytes.
        size: u64,
    },
    /// A manifest record with a checksum but no file content.
    Pseudo {
        /// Reserved slash-prefixed manifest name.
        kind: PseudoEntry,
        /// Checksum conveyed by the record.
        md5: Md5,
    },
}

impl TreeEntry {
    /// Returns the exact name used to order and render this manifest entry.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::File { name, .. } => name.as_str(),
            Self::Pseudo { kind, .. } => kind.as_str(),
        }
    }
}

/// Revision selector for a package's persisted history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RevisionSelector<'a> {
    /// The highest revision number.
    #[default]
    Latest,
    /// A specific revision number.
    Number(Rev),
    /// The most recent revision that uses the given tree.
    SrcMd5(&'a SrcMd5),
}

/// Commit fields supplied by the source service, which computes the tree digest and vrev.
#[derive(Debug, Clone, Copy)]
pub struct NewRevision<'a> {
    /// Revision number to insert, normally one more than the locked head.
    pub rev: Rev,
    /// Per-version check-in identifier.
    pub vrev: Option<&'a VRev>,
    /// Tree already registered for this package.
    pub srcmd5: &'a SrcMd5,
    /// Source package version, if known.
    pub version: Option<&'a str>,
    /// Committer's login; it need not identify a local user.
    pub user_login: &'a Login,
    /// Commit message.
    pub comment: Option<&'a str>,
    /// Request whose acceptance caused the commit.
    pub request_id: Option<u64>,
}

/// A stored source revision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceRevision {
    /// Database identity.
    pub id: i64,
    /// Package that owns the revision.
    pub package_id: i64,
    /// Revision number within the package.
    pub rev: Rev,
    /// Per-version check-in identifier.
    pub vrev: Option<VRev>,
    /// Unexpanded tree checksum.
    pub srcmd5: SrcMd5,
    /// Source package version, if recorded.
    pub version: Option<String>,
    /// Database transaction time at whole-second precision.
    pub time: OffsetDateTime,
    /// Committer's login as recorded in history.
    pub user_login: Login,
    /// Commit message.
    pub comment: Option<String>,
    /// Request whose acceptance caused the commit.
    pub request_id: Option<u64>,
}

/// Error storing or retrieving package source state.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SourceError {
    /// The package or its project does not exist or has been deleted.
    #[error("live package not found")]
    NotFound,
    /// A revision or upload refers to an unregistered tree.
    #[error("source tree not found in this package")]
    TreeNotFound,
    /// An existing tree identity was submitted with different entries.
    #[error("source tree checksum is already registered with different entries")]
    TreeMismatch,
    /// A manifest contains more than one entry with the same name.
    #[error("duplicate source tree entry name")]
    DuplicateEntry,
    /// A package already uses the MD5 for different file content.
    #[error("source blob md5 collision")]
    Md5Collision,
    /// Matching blob digests were submitted with inconsistent lengths.
    #[error("inconsistent source blob size")]
    BlobSizeMismatch,
    /// The revision number is already in use within this package.
    #[error("source revision already exists")]
    RevisionConflict,
    /// The package's current head is not the revision expected by the caller.
    #[error("expected source revision {expected}, found {actual}")]
    StaleRevision {
        /// Head the caller expected.
        expected: Rev,
        /// Actual head, or zero for a package with no committed revisions.
        actual: Rev,
    },
    /// Zero can describe an empty history but cannot be stored as a revision.
    #[error("source revision number must be positive")]
    InvalidRevision,
    /// A revision, file size, or request identifier cannot be represented.
    #[error("source number out of range")]
    NumberOutOfRange(#[from] TryFromIntError),
    /// A stored string is not a valid model value.
    #[error("invalid stored source value")]
    InvalidStoredValue(#[from] NameError),
    /// A stored tree contains an unknown pseudo-entry.
    #[error("unknown stored pseudo-entry {0:?}")]
    UnknownPseudoEntry(String),
    /// A PostgreSQL operation failed.
    #[error(transparent)]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for SourceError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("source_revisions_package_rev_key") => Self::RevisionConflict,
            Some("source_revisions_rev_ck") => Self::InvalidRevision,
            Some("source_revisions_tree_fk" | "source_uploads_tree_fk") => Self::TreeNotFound,
            Some("source_blobs_pk") => Self::Md5Collision,
            Some("source_tree_entries_pk") => Self::DuplicateEntry,
            _ => Self::Database(error),
        }
    }
}

/// Stores and queries source state without opening or committing transactions.
pub trait SourceRepository: Send + Sync {
    /// Registers a tree and its file blobs, accepting an identical tree in any input order.
    ///
    /// # Errors
    ///
    /// Rejects a non-live package, a reused checksum with different entries, duplicate
    /// names, contradictory blob metadata, or a database failure.
    fn put_tree(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
        srcmd5: &SrcMd5,
        entries: &[TreeEntry],
    ) -> impl Future<Output = Result<(), SourceError>> + Send;

    /// Returns a live package's tree in bytewise name order; an empty tree is still present.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or stored values are invalid.
    fn get_tree(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
        srcmd5: &SrcMd5,
    ) -> impl Future<Output = Result<Option<Vec<TreeEntry>>, SourceError>> + Send;

    /// Locks a live package for commit and reads its head after taking the lock.
    ///
    /// Take this lock before reading the head or computing the next revision or vrev.
    /// The lock stays held until the caller finishes the transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the package is not live or PostgreSQL cannot lock or query it.
    fn lock_for_commit(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
    ) -> impl Future<Output = Result<Option<SourceRevision>, SourceError>> + Send;

    /// Returns the latest live-package revision for an exact source version.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or stored values are invalid.
    fn last_revision_with_version(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
        version: &str,
    ) -> impl Future<Output = Result<Option<SourceRevision>, SourceError>> + Send;

    /// Inserts a revision and clears the upload pointer in the caller's transaction.
    ///
    /// An `expected_rev` of zero requires no prior commits. `None` allows any head.
    /// Call [`Self::lock_for_commit`] first if deriving the new revision number from the
    /// current head.
    ///
    /// # Errors
    ///
    /// Rejects a non-live package, stale head, duplicate or invalid revision, or unknown
    /// tree. Also returns PostgreSQL failures.
    fn insert_revision(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
        revision: NewRevision<'_>,
        expected_rev: Option<Rev>,
    ) -> impl Future<Output = Result<SourceRevision, SourceError>> + Send;

    /// Reads the selected revision of a live package.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or the selector or stored values are invalid.
    fn get_revision(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
        selector: RevisionSelector<'_>,
    ) -> impl Future<Output = Result<Option<SourceRevision>, SourceError>> + Send;

    /// Reads a live package's history in ascending revision order.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or stored values are invalid.
    fn history(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
    ) -> impl Future<Output = Result<Vec<SourceRevision>, SourceError>> + Send;

    /// Points the package's staged upload at one of its registered trees.
    ///
    /// # Errors
    ///
    /// Returns an error if the package is not live, the tree is unknown, or the write fails.
    fn set_upload(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
        srcmd5: &SrcMd5,
    ) -> impl Future<Output = Result<(), SourceError>> + Send;

    /// Returns the staged upload tree of a live package, if one exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or the stored checksum is invalid.
    fn get_upload(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
    ) -> impl Future<Output = Result<Option<SrcMd5>, SourceError>> + Send;

    /// Clears a live package's staged upload without changing its committed history.
    ///
    /// # Errors
    ///
    /// Returns an error if the package is not live or the write fails.
    fn clear_upload(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
    ) -> impl Future<Output = Result<(), SourceError>> + Send;
}

/// Stateless PostgreSQL source repository.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgSources;

impl SourceRepository for PgSources {
    async fn put_tree(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
        srcmd5: &SrcMd5,
        entries: &[TreeEntry],
    ) -> Result<(), SourceError> {
        lock_live_package(tx, package_id).await?;
        let mut ordered: Vec<_> = entries.iter().collect();
        ordered.sort_unstable_by_key(|&entry| entry.name());
        if ordered
            .windows(2)
            .any(|pair| pair[0].name() == pair[1].name())
        {
            return Err(SourceError::DuplicateEntry);
        }

        let existing = self.get_tree(tx, package_id, srcmd5).await?;
        if existing
            .as_ref()
            .is_some_and(|stored| stored.iter().eq(ordered.iter().copied()))
        {
            return Ok(());
        }

        let mut names = Vec::with_capacity(ordered.len());
        let mut md5s = Vec::with_capacity(ordered.len());
        let mut sha256s = Vec::with_capacity(ordered.len());
        let mut sizes = Vec::with_capacity(ordered.len());
        for entry in ordered {
            names.push(entry.name());
            let (md5, sha256, size) = match entry {
                TreeEntry::File {
                    md5, sha256, size, ..
                } => (md5, Some(sha256.as_str()), Some(i64::try_from(*size)?)),
                TreeEntry::Pseudo { md5, .. } => (md5, None, None),
            };
            md5s.push(md5.as_str());
            sha256s.push(sha256);
            sizes.push(size);
        }

        // Check before writing even on a tree-ID conflict: a blob collision often
        // produces the same srcmd5 because the manifest only contains file MD5s.
        if let Some(collision) = sqlx::query_scalar!(
            r#"WITH incoming AS (
                   SELECT md5, sha256, size FROM unnest($2::text[], $3::text[], $4::bigint[])
                        AS files(md5, sha256, size)
                   WHERE sha256 IS NOT NULL
               ), variants AS (
                   SELECT count(DISTINCT sha256) > 1 AS collision,
                          count(DISTINCT size) > 1 AS size_mismatch
                   FROM (
                       SELECT md5, sha256, size FROM incoming
                       UNION ALL
                       SELECT b.md5, b.sha256, b.size FROM source_blobs b
                       WHERE b.package_id = $1 AND b.md5 IN (SELECT md5 FROM incoming)
                   ) candidates
                   GROUP BY md5
               )
               SELECT collision AS "collision!" FROM variants
               WHERE collision OR size_mismatch ORDER BY collision DESC LIMIT 1"#,
            package_id,
            &md5s as _,
            &sha256s as _,
            &sizes as _,
        )
        .fetch_optional(&mut **tx)
        .await?
        {
            return Err(if collision {
                SourceError::Md5Collision
            } else {
                SourceError::BlobSizeMismatch
            });
        }
        if existing.is_some() {
            return Err(SourceError::TreeMismatch);
        }

        sqlx::query!(
            "WITH incoming AS (
                 SELECT * FROM unnest($3::text[], $4::text[], $5::text[], $6::bigint[])
                      AS entries(name, md5, sha256, size)
             ), tree AS (
                 INSERT INTO source_trees (package_id, srcmd5) VALUES ($1, $2)
                 RETURNING package_id, srcmd5
             ), blobs AS (
                 INSERT INTO source_blobs (package_id, md5, sha256, size)
                 SELECT DISTINCT $1, md5, sha256, size FROM incoming WHERE sha256 IS NOT NULL
                 ON CONFLICT ON CONSTRAINT source_blobs_pk DO NOTHING
             )
             INSERT INTO source_tree_entries (package_id, srcmd5, name, md5, sha256, size)
             SELECT tree.package_id, tree.srcmd5, name, md5, sha256, size FROM tree CROSS JOIN incoming",
            package_id,
            srcmd5.as_str(),
            &names as _,
            &md5s as _,
            &sha256s as _,
            &sizes as _,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn get_tree(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
        srcmd5: &SrcMd5,
    ) -> Result<Option<Vec<TreeEntry>>, SourceError> {
        let rows = sqlx::query!(
            r#"SELECT e.name AS "name?", e.md5 AS "md5?", e.sha256, e.size
               FROM source_trees t
               JOIN packages k ON k.id = t.package_id AND k.deleted_at IS NULL
               JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
               LEFT JOIN source_tree_entries e USING (package_id, srcmd5)
               WHERE t.package_id = $1 AND t.srcmd5 = $2
               ORDER BY e.name"#,
            package_id,
            srcmd5.as_str(),
        )
        .fetch_all(conn)
        .await?;

        if rows.is_empty() {
            return Ok(None);
        }
        rows.into_iter()
            .filter_map(|row| Some(decode_entry(row.name?, row.md5?, row.sha256, row.size)))
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    async fn lock_for_commit(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
    ) -> Result<Option<SourceRevision>, SourceError> {
        lock_live_package(tx, package_id).await?;
        // A separate statement takes its snapshot after a competing writer releases the lock.
        self.get_revision(tx, package_id, RevisionSelector::Latest)
            .await
    }

    async fn last_revision_with_version(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
        version: &str,
    ) -> Result<Option<SourceRevision>, SourceError> {
        sqlx::query_as!(
            RevisionRow,
            "SELECT r.id, r.package_id, r.rev, r.vrev, r.srcmd5, r.version, r.time,
                    r.user_login, r.comment, r.requestid
             FROM source_revisions r
             JOIN packages k ON k.id = r.package_id AND k.deleted_at IS NULL
             JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
             WHERE r.package_id = $1 AND r.version = $2
             ORDER BY r.rev DESC LIMIT 1",
            package_id,
            version,
        )
        .fetch_optional(conn)
        .await?
        .map(SourceRevision::try_from)
        .transpose()
    }

    async fn insert_revision(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
        revision: NewRevision<'_>,
        expected_rev: Option<Rev>,
    ) -> Result<SourceRevision, SourceError> {
        lock_live_package(tx, package_id).await?;
        if let Some(expected) = expected_rev {
            let expected_number = i64::try_from(expected.get())?;
            let actual = sqlx::query_scalar!(
                "SELECT rev FROM source_revisions WHERE package_id = $1 ORDER BY rev DESC LIMIT 1",
                package_id,
            )
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or(0);
            if actual != expected_number {
                return Err(SourceError::StaleRevision {
                    expected,
                    actual: Rev::new(u64::try_from(actual)?),
                });
            }
        }

        let row = sqlx::query_as!(
            RevisionRow,
            "INSERT INTO source_revisions
                 (package_id, rev, vrev, srcmd5, version, user_login, comment, requestid)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING id, package_id, rev, vrev, srcmd5, version, time, user_login, comment, requestid",
            package_id,
            i64::try_from(revision.rev.get())?,
            revision.vrev.map(VRev::as_str),
            revision.srcmd5.as_str(),
            revision.version,
            revision.user_login.as_str(),
            revision.comment,
            revision.request_id.map(i64::try_from).transpose()?,
        )
        .fetch_one(&mut **tx)
        .await?;
        delete_upload(tx, package_id).await?;
        row.try_into()
    }

    async fn get_revision(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
        selector: RevisionSelector<'_>,
    ) -> Result<Option<SourceRevision>, SourceError> {
        let (number, checksum) = match selector {
            RevisionSelector::Latest => (None, None),
            RevisionSelector::Number(rev) => (Some(i64::try_from(rev.get())?), None),
            RevisionSelector::SrcMd5(srcmd5) => (None, Some(srcmd5.as_str())),
        };

        sqlx::query_as!(
            RevisionRow,
            "SELECT r.id, r.package_id, r.rev, r.vrev, r.srcmd5, r.version, r.time,
                    r.user_login, r.comment, r.requestid
             FROM source_revisions r
             JOIN packages k ON k.id = r.package_id AND k.deleted_at IS NULL
             JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
             WHERE r.package_id = $1 AND ($2::bigint IS NULL OR r.rev = $2)
               AND ($3::text IS NULL OR r.srcmd5 = $3)
             ORDER BY r.rev DESC LIMIT 1",
            package_id,
            number,
            checksum,
        )
        .fetch_optional(conn)
        .await?
        .map(SourceRevision::try_from)
        .transpose()
    }

    async fn history(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
    ) -> Result<Vec<SourceRevision>, SourceError> {
        sqlx::query_as!(
            RevisionRow,
            "SELECT r.id, r.package_id, r.rev, r.vrev, r.srcmd5, r.version, r.time,
                    r.user_login, r.comment, r.requestid
             FROM source_revisions r
             JOIN packages k ON k.id = r.package_id AND k.deleted_at IS NULL
             JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
             WHERE r.package_id = $1 ORDER BY r.rev",
            package_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(SourceRevision::try_from)
        .collect()
    }

    async fn set_upload(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
        srcmd5: &SrcMd5,
    ) -> Result<(), SourceError> {
        lock_live_package(tx, package_id).await?;
        sqlx::query!(
            "INSERT INTO source_uploads (package_id, srcmd5) VALUES ($1, $2)
             ON CONFLICT (package_id) DO UPDATE SET srcmd5 = EXCLUDED.srcmd5",
            package_id,
            srcmd5.as_str(),
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn get_upload(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
    ) -> Result<Option<SrcMd5>, SourceError> {
        let srcmd5 = sqlx::query_scalar!(
            "SELECT u.srcmd5 FROM source_uploads u
             JOIN packages k ON k.id = u.package_id AND k.deleted_at IS NULL
             JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
             WHERE u.package_id = $1",
            package_id,
        )
        .fetch_optional(conn)
        .await?;
        Ok(srcmd5.map(SrcMd5::try_from).transpose()?)
    }

    async fn clear_upload(
        &self,
        tx: &mut PgTransaction<'_>,
        package_id: i64,
    ) -> Result<(), SourceError> {
        lock_live_package(tx, package_id).await?;
        delete_upload(tx, package_id).await
    }
}

async fn lock_live_package(tx: &mut PgTransaction<'_>, package_id: i64) -> Result<(), SourceError> {
    // Lock parent before child; a key-share lock would not prevent a soft delete.
    sqlx::query_scalar!(
        "WITH live_project AS MATERIALIZED (
             SELECT p.id FROM projects p JOIN packages k ON k.project_id = p.id
             WHERE k.id = $1 AND p.deleted_at IS NULL FOR SHARE OF p
         )
         SELECT k.id FROM live_project p JOIN packages k ON k.project_id = p.id
         WHERE k.id = $1 AND k.deleted_at IS NULL FOR NO KEY UPDATE OF k",
        package_id,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SourceError::NotFound)?;
    Ok(())
}

async fn delete_upload(tx: &mut PgTransaction<'_>, package_id: i64) -> Result<(), SourceError> {
    sqlx::query!(
        "DELETE FROM source_uploads WHERE package_id = $1",
        package_id
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn decode_entry(
    name: String,
    md5: String,
    sha256: Option<String>,
    size: Option<i64>,
) -> Result<TreeEntry, SourceError> {
    let md5 = Md5::try_from(md5)?;
    if let (Some(sha256), Some(size)) = (sha256, size) {
        return Ok(TreeEntry::File {
            name: FileName::try_from(name)?,
            md5,
            sha256: Sha256::try_from(sha256)?,
            size: u64::try_from(size)?,
        });
    }

    let kind = match name.as_str() {
        "/LINK" => PseudoEntry::Link,
        "/LOCAL" => PseudoEntry::Local,
        "/SERVICE" => PseudoEntry::Service,
        "/LSERVICE" => PseudoEntry::LService,
        "/LXSERVICE" => PseudoEntry::LxService,
        _ => return Err(SourceError::UnknownPseudoEntry(name)),
    };
    Ok(TreeEntry::Pseudo { kind, md5 })
}

struct RevisionRow {
    id: i64,
    package_id: i64,
    rev: i64,
    vrev: Option<String>,
    srcmd5: String,
    version: Option<String>,
    time: OffsetDateTime,
    user_login: String,
    comment: Option<String>,
    requestid: Option<i64>,
}

impl TryFrom<RevisionRow> for SourceRevision {
    type Error = SourceError;

    fn try_from(row: RevisionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            package_id: row.package_id,
            rev: Rev::new(u64::try_from(row.rev)?),
            vrev: row.vrev.map(VRev::from),
            srcmd5: SrcMd5::try_from(row.srcmd5)?,
            version: row.version,
            time: row.time,
            user_login: Login::try_from(row.user_login)?,
            comment: row.comment,
            request_id: row.requestid.map(u64::try_from).transpose()?,
        })
    }
}
