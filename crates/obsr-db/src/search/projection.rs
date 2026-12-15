//! Records complete, versioned search facts without advancing their authoritative pointers.

use serde::Serialize;
use sqlx::PgTransaction;
use sqlx::types::Json;

/// Identity of the source revision from which facts were extracted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceVersion {
    /// Stable ID of the package owning the revision.
    pub package_id: i64,
    /// Stable ID of the source revision, not its per-package revision number.
    pub revision_id: i64,
}

/// A tracker-scoped source issue reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceIssue<'a> {
    /// Issue tracker name.
    pub tracker: &'a str,
    /// Issue name within the tracker.
    pub name: &'a str,
}

/// A named channel declared by the source revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceChannel<'a> {
    /// Channel name.
    pub name: &'a str,
}

/// A binary reference declared by a channel in the same source revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceChannelBinary<'a> {
    /// Name of its channel in this batch.
    pub channel_name: &'a str,
    /// Binary name.
    pub name: &'a str,
    /// Architecture restriction, if any.
    pub arch: Option<&'a str>,
    /// Stable ID of the referenced package, if specified.
    pub destination_package_id: Option<i64>,
    /// Stable ID of the referenced repository, if specified.
    pub destination_repository_id: Option<i64>,
}

/// The complete set of source facts at a single revision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceFacts<'a> {
    /// Issue references, deduplicated by tracker and name.
    pub issues: &'a [SourceIssue<'a>],
    /// Channels, deduplicated by name.
    pub channels: &'a [SourceChannel<'a>],
    /// Binary references to channels present in this batch.
    pub channel_binaries: &'a [SourceChannelBinary<'a>],
}

/// The immutable snapshot identity and publication generation observed by the producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedVersion<'a> {
    /// Stable ID of the publishing repository.
    pub repository_id: i64,
    /// CAS generation of the publication row, not an architecture input generation.
    pub generation: i64,
    /// Immutable snapshot directory name.
    pub snapshot: &'a str,
}

/// One installable binary and its producer identity in a sealed snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PublishedBinary<'a> {
    /// Architecture as recorded by published metadata.
    pub arch: &'a str,
    /// Published artifact path relative to the snapshot.
    pub filename: &'a str,
    /// Package name from the binary metadata.
    pub name: &'a str,
    /// Version without release.
    pub version: &'a str,
    /// Version and release as exposed by binary search.
    pub versrel: &'a str,
    /// Producer-supplied version key whose bytewise ordering follows version precedence.
    #[serde(skip)]
    pub version_sort_key: &'a [u8],
    /// Stable ID of the source package that produced this artifact.
    pub package_id: i64,
    /// Stable ID of the advertised base/path repository, if distinct path metadata exists.
    pub path_repository_id: Option<i64>,
}

/// One repository-info or pattern record in a sealed snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PublishedMetadata<'a> {
    /// Architecture restriction, if any.
    pub arch: Option<&'a str>,
    /// Published metadata file path relative to the snapshot.
    pub filename: &'a str,
    /// Record name within the metadata file.
    pub name: &'a str,
    /// Stable ID of the advertised base/path repository, when supplied by this record.
    pub path_repository_id: Option<i64>,
}

/// Searchable facts extracted from a sealed publication, not from mutable build results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum PublishedEntry<'a> {
    /// An installable binary artifact.
    Binary(PublishedBinary<'a>),
    /// A named repository-info record.
    Repoinfo(PublishedMetadata<'a>),
    /// A named repository pattern.
    Pattern(PublishedMetadata<'a>),
}

/// Outcome of recording a complete set of facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionWrite {
    /// Facts and their completeness marker were written to the caller's transaction.
    Recorded,
    /// The immutable version already has a complete batch and was not overwritten.
    AlreadyComplete,
}

/// Failure to record or validate projection facts.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectionError {
    /// The authoritative revision or publication generation/pointer no longer matches.
    #[error("search projection version is stale")]
    Stale,
    /// A publication cannot be switched before its complete projection has been staged.
    #[error("search projection for the publication snapshot is incomplete")]
    Incomplete,
    /// PostgreSQL rejected a fact or could not run the operation.
    #[error("search projection database operation failed")]
    Database(#[from] sqlx::Error),
}

/// Writes complete projections in the caller's transaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgSearchProjection;

impl PgSearchProjection {
    /// Records an immutable source batch if its revision is still the live package HEAD.
    ///
    /// Call after inserting the revision in a source commit or with the version captured
    /// before reading source data during backfill. A complete empty batch is valid.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError::Stale`] for a missing, deleted, or different HEAD,
    /// or a database error if PostgreSQL rejects the batch.
    pub async fn record_source(
        &self,
        tx: &mut PgTransaction<'_>,
        version: SourceVersion,
        facts: SourceFacts<'_>,
    ) -> Result<ProjectionWrite, ProjectionError> {
        // Match the source commit lock order. Read HEAD in the next statement so a
        // READ COMMITTED writer that waited for a commit reads its new revision.
        let live = sqlx::query_scalar!(
            "WITH live_project AS MATERIALIZED (
                 SELECT p.id FROM projects p JOIN packages k ON k.project_id = p.id
                 WHERE k.id = $1 AND p.deleted_at IS NULL FOR SHARE OF p
             )
             SELECT k.id FROM live_project p JOIN packages k ON k.project_id = p.id
             WHERE k.id = $1 AND k.deleted_at IS NULL FOR NO KEY UPDATE OF k",
            version.package_id,
        )
        .fetch_optional(&mut **tx)
        .await?;
        if live.is_none() {
            return Err(ProjectionError::Stale);
        }
        let head = sqlx::query_scalar!(
            "SELECT id FROM source_revisions WHERE package_id = $1 ORDER BY rev DESC LIMIT 1",
            version.package_id,
        )
        .fetch_optional(&mut **tx)
        .await?;
        if head != Some(version.revision_id) {
            return Err(ProjectionError::Stale);
        }
        let inserted = sqlx::query_scalar!(
            r#"WITH batch AS (
                   INSERT INTO source_search_batches (package_id, revision_id)
                   VALUES ($1, $2) ON CONFLICT DO NOTHING
                   RETURNING package_id, revision_id
               ), issues AS (
                   INSERT INTO source_search_issues (package_id, revision_id, tracker, name)
                   SELECT b.package_id, b.revision_id, e.tracker, e.name
                   FROM batch b CROSS JOIN jsonb_to_recordset($3::jsonb) AS e(tracker text, name text)
               ), channels AS (
                   INSERT INTO source_search_channels (package_id, revision_id, name)
                   SELECT b.package_id, b.revision_id, e.name
                   FROM batch b CROSS JOIN jsonb_to_recordset($4::jsonb) AS e(name text)
               ), binaries AS (
                   INSERT INTO source_search_channel_binaries (
                       package_id, revision_id, channel_name, name, arch,
                       destination_package_id, destination_repository_id
                   )
                   SELECT b.package_id, b.revision_id, e.channel_name, e.name, e.arch,
                          e.destination_package_id, e.destination_repository_id
                   FROM batch b CROSS JOIN jsonb_to_recordset($5::jsonb) AS e(
                       channel_name text, name text, arch text,
                       destination_package_id bigint, destination_repository_id bigint
                   )
               )
               SELECT EXISTS (SELECT 1 FROM batch) AS "inserted!""#,
            version.package_id,
            version.revision_id,
            Json(facts.issues) as _,
            Json(facts.channels) as _,
            Json(facts.channel_binaries) as _,
        )
        .fetch_one(&mut **tx)
        .await?;
        Ok(write_outcome(inserted))
    }

    /// Stages the complete facts for a prepared snapshot without making it visible.
    ///
    /// Snapshot names identify immutable content and must not be reused for different
    /// content. To make the snapshot visible, call [`Self::require_published_complete`]
    /// and the publisher's existing switch CAS in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError::Stale`] if the publishing operation was superseded
    /// or the snapshot is already current, or a database error for an invalid batch.
    pub async fn stage_published(
        &self,
        tx: &mut PgTransaction<'_>,
        version: PublishedVersion<'_>,
        entries: &[PublishedEntry<'_>],
    ) -> Result<ProjectionWrite, ProjectionError> {
        lock_publication(tx, version, PublicationTarget::Prepared).await?;
        record_published(tx, version, entries).await
    }

    /// Requires a complete staged batch before the caller switches the served snapshot.
    ///
    /// Must be called in the same transaction as the existing publication switch CAS.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError::Incomplete`] for a missing batch,
    /// [`ProjectionError::Stale`] for an outdated publishing operation, or a database error.
    pub async fn require_published_complete(
        &self,
        tx: &mut PgTransaction<'_>,
        version: PublishedVersion<'_>,
    ) -> Result<(), ProjectionError> {
        lock_publication(tx, version, PublicationTarget::Prepared).await?;
        let complete = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM published_search_batches WHERE repository_id = $1 AND snapshot = $2
               ) AS "complete!""#,
            version.repository_id,
            version.snapshot,
        )
        .fetch_one(&mut **tx)
        .await?;
        if !complete {
            return Err(ProjectionError::Incomplete);
        }
        Ok(())
    }

    /// Records facts for a previously served snapshot only if it is still current.
    ///
    /// Both pointer and CAS generation must match the capture made before extracting facts.
    /// The publication state is deliberately not checked: failed or ongoing publication
    /// can leave the previous snapshot in service.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError::Stale`] if the publication changed, or a database
    /// error if the batch is invalid or cannot be written.
    pub async fn backfill_published(
        &self,
        tx: &mut PgTransaction<'_>,
        version: PublishedVersion<'_>,
        entries: &[PublishedEntry<'_>],
    ) -> Result<ProjectionWrite, ProjectionError> {
        lock_publication(tx, version, PublicationTarget::Served).await?;
        record_published(tx, version, entries).await
    }
}

#[derive(Clone, Copy)]
enum PublicationTarget {
    Prepared,
    Served,
}

async fn lock_publication(
    tx: &mut PgTransaction<'_>,
    version: PublishedVersion<'_>,
    target: PublicationTarget,
) -> Result<(), ProjectionError> {
    // Repository deletion and the switch CAS lock the repository before its publication row.
    sqlx::query_scalar!(
        "WITH repository AS MATERIALIZED (
             SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE
         )
         SELECT p.repository_id FROM repository r JOIN published_repos p ON p.repository_id = r.id
         WHERE p.generation = $2 AND
             CASE WHEN $4::boolean THEN p.current_snapshot = $3
                  ELSE p.state = 'publishing' AND p.current_snapshot IS DISTINCT FROM $3
             END
         FOR NO KEY UPDATE OF p",
        version.repository_id,
        version.generation,
        version.snapshot,
        matches!(target, PublicationTarget::Served),
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ProjectionError::Stale)?;
    Ok(())
}

async fn record_published(
    tx: &mut PgTransaction<'_>,
    version: PublishedVersion<'_>,
    entries: &[PublishedEntry<'_>],
) -> Result<ProjectionWrite, ProjectionError> {
    // Keep binary sort keys in BYTEA, rather than expanding them into JSON numbers or hex.
    let keys: Vec<_> = entries
        .iter()
        .map(|entry| match entry {
            PublishedEntry::Binary(binary) => Some(binary.version_sort_key),
            _ => None,
        })
        .collect();
    let inserted = sqlx::query_scalar!(
        r#"WITH batch AS (
               INSERT INTO published_search_batches (repository_id, snapshot)
               VALUES ($1, $2) ON CONFLICT DO NOTHING
               RETURNING repository_id, snapshot
           ), entries AS (
               INSERT INTO published_search_entries (
                   repository_id, snapshot, kind, arch, filename, name, version, versrel,
                   package_id, path_repository_id, version_sort_key
               )
               SELECT b.repository_id, b.snapshot, e.kind, e.arch, e.filename, e.name,
                      e.version, e.versrel, e.package_id, e.path_repository_id, e.version_sort_key
               FROM batch b CROSS JOIN ROWS FROM (
                   jsonb_to_recordset($3::jsonb) AS (
                       kind text, arch text, filename text, name text, version text, versrel text,
                       package_id bigint, path_repository_id bigint
                   ),
                   unnest($4::bytea[])
               ) AS e(
                   kind, arch, filename, name, version, versrel,
                   package_id, path_repository_id, version_sort_key
               )
           )
           SELECT EXISTS (SELECT 1 FROM batch) AS "inserted!""#,
        version.repository_id,
        version.snapshot,
        Json(entries) as _,
        &keys as _,
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(write_outcome(inserted))
}

fn write_outcome(inserted: bool) -> ProjectionWrite {
    if inserted {
        ProjectionWrite::Recorded
    } else {
        ProjectionWrite::AlreadyComplete
    }
}
