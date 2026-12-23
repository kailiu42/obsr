//! Immutable layer and BitBake snapshots and the live package projection.

use futures_util::TryStreamExt as _;
use obsr_model::events::{EventPayload, LayerSyncedV1};
use obsr_model::scm::CommitSha;
use obsr_model::types::{PackageName, Sha256};
use obsr_model::yocto::{LayerPath, YoctoPackageKind, YoctoRole};
use sqlx::{Acquire, PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::projects::{self, YoctoProjectError};
use crate::events::{self, NewEvent};
use crate::source::projects::PageLimit;
use crate::source::references::{self, PackageRef};
use crate::source::scm::queue::{self, ScmClaim, ScmError};

/// One recipe or append recorded by a layer scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerEntry {
    /// Path relative to the layer root.
    pub path: LayerPath,
    /// OBS package name derived from this recipe or append.
    pub package_name: PackageName,
    /// Whether the entry is a recipe or an append.
    pub kind: YoctoPackageKind,
    /// Version from the source name, including an append pattern if present.
    pub version: Option<String>,
}

/// Immutable scan result accepted from the worker holding an SCM claim.
#[derive(Debug, Clone, Copy)]
pub struct NewLayerSnapshot<'a> {
    /// Resolved Git commit.
    pub commit_sha: &'a CommitSha,
    /// SHA-256 of the scan manifest.
    pub manifest_sha256: &'a Sha256,
    /// Git commit timestamp, if supplied.
    pub commit_time: Option<OffsetDateTime>,
    /// Git commit author, if supplied.
    pub commit_author: Option<&'a str>,
    /// Git commit subject, if supplied.
    pub commit_subject: Option<&'a str>,
    /// Complete manifest, not just differences from the current scan.
    pub entries: &'a [LayerEntry],
}

/// Immutable metadata for a stored scan.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LayerSnapshot {
    /// Stable snapshot identity used by downstream pins.
    pub id: i64,
    /// Layer or BitBake project that owns the snapshot.
    pub project_id: i64,
    /// Resolved Git commit.
    pub commit_sha: CommitSha,
    /// Subdirectory from the claimed SCM URL, or the repository root.
    pub subdir: Option<LayerPath>,
    /// SHA-256 of the scan manifest.
    pub manifest_sha256: Sha256,
    /// Git commit timestamp, if supplied.
    pub commit_time: Option<OffsetDateTime>,
    /// Git commit author, if supplied.
    pub commit_author: Option<String>,
    /// Git commit subject, if supplied.
    pub commit_subject: Option<String>,
    /// Time this immutable scan was first stored.
    pub created_at: OffsetDateTime,
}

/// A page of immutable snapshots, newest identity first.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LayerSnapshotPage {
    /// Snapshots belonging to the requested live project.
    pub items: Vec<LayerSnapshot>,
    /// Last returned snapshot ID if an older snapshot exists.
    pub next_before: Option<i64>,
}

/// Outcome of committing a scan and updating the live projection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LayerCommit {
    /// Snapshot made current, possibly reused from history.
    pub snapshot: LayerSnapshot,
    /// Live packages absent from the scan but retained because they are locked.
    pub kept_locked: Vec<PackageName>,
    /// Live packages whose development references were cleared, in package ID order.
    /// The caller must record their metadata history and `source.changed` events
    /// in the same transaction.
    pub detached_referrers: Vec<PackageRef>,
}

/// Failure to commit or read a Yocto source snapshot.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LayerError {
    /// The project is locked against source changes.
    #[error("Yocto project is locked")]
    ProjectLocked,
    /// The project does not have a layer or BitBake role.
    #[error("source snapshots require a layer or BitBake project")]
    InvalidRole,
    /// The claim is for a package or contains unsupported layer options.
    #[error("Yocto source snapshots require a project-level layer-compatible SCM URL")]
    InvalidSource,
    /// The requested commit is fixed by the claim and cannot be changed.
    #[error("snapshot commit differs from the commit fixed by the SCM URL")]
    FixedCommitMismatch,
    /// The manifest has an invalid or repeated entry, or a BitBake scan has entries.
    #[error("invalid Yocto layer manifest")]
    InvalidManifest,
    /// An existing snapshot of the same commit and subdir has different data.
    #[error("immutable Yocto snapshot conflicts with the scan manifest")]
    SnapshotConflict,
    /// Stored data failed validation or event metadata is invalid.
    #[error("invalid stored Yocto snapshot value")]
    InvalidStoredValue,
    /// The parent project could not be locked or read.
    #[error(transparent)]
    Project(#[from] YoctoProjectError),
    /// The SCM claim was rejected or could not be finished.
    #[error(transparent)]
    Scm(#[from] ScmError),
    /// The event payload could not be encoded.
    #[error(transparent)]
    Event(#[from] serde_json::Error),
    /// A PostgreSQL operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(sqlx::FromRow)]
struct SnapshotRow {
    id: i64,
    project_id: i64,
    commit_sha: String,
    subdir: String,
    manifest_sha256: String,
    commit_time: Option<OffsetDateTime>,
    commit_author: Option<String>,
    commit_subject: Option<String>,
    created_at: OffsetDateTime,
}

impl TryFrom<SnapshotRow> for LayerSnapshot {
    type Error = LayerError;

    fn try_from(row: SnapshotRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            project_id: row.project_id,
            commit_sha: row
                .commit_sha
                .parse()
                .map_err(|_| LayerError::InvalidStoredValue)?,
            subdir: if row.subdir.is_empty() {
                None
            } else {
                Some(
                    row.subdir
                        .parse()
                        .map_err(|_| LayerError::InvalidStoredValue)?,
                )
            },
            manifest_sha256: row
                .manifest_sha256
                .try_into()
                .map_err(|_| LayerError::InvalidStoredValue)?,
            commit_time: row.commit_time,
            commit_author: row.commit_author,
            commit_subject: row.commit_subject,
            created_at: row.created_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct EntryRow {
    path: String,
    package_name: String,
    kind: String,
    version: Option<String>,
}

impl TryFrom<EntryRow> for LayerEntry {
    type Error = LayerError;

    fn try_from(row: EntryRow) -> Result<Self, Self::Error> {
        Ok(Self {
            path: row
                .path
                .parse()
                .map_err(|_| LayerError::InvalidStoredValue)?,
            package_name: row
                .package_name
                .try_into()
                .map_err(|_| LayerError::InvalidStoredValue)?,
            kind: row
                .kind
                .parse()
                .map_err(|_| LayerError::InvalidStoredValue)?,
            version: row.version,
        })
    }
}

struct Manifest<'a> {
    paths: Vec<&'a str>,
    packages: Vec<&'a str>,
    kinds: Vec<&'static str>,
    versions: Vec<Option<&'a str>>,
}

impl<'a> Manifest<'a> {
    fn new(entries: &'a [LayerEntry]) -> Result<Self, LayerError> {
        // Sorting borrowed entries also lets us reject duplicate paths before
        // either inserting or comparing with an existing manifest.
        let mut ordered: Vec<_> = entries.iter().collect();
        ordered.sort_unstable_by_key(|entry| entry.path.as_str());
        let len = ordered.len();
        let mut manifest = Self {
            paths: Vec::with_capacity(len),
            packages: Vec::with_capacity(len),
            kinds: Vec::with_capacity(len),
            versions: Vec::with_capacity(len),
        };
        for entry in ordered {
            let path = entry.path.as_str();
            let name = entry.package_name.as_str();
            let version = entry.version.as_deref();
            if manifest.paths.last() == Some(&path)
                || name == "_project"
                || !matches!(
                    entry.kind,
                    YoctoPackageKind::Recipe | YoctoPackageKind::Append
                )
                || version.is_some_and(|v| v.is_empty() || v.contains('\0'))
            {
                return Err(LayerError::InvalidManifest);
            }
            manifest.paths.push(path);
            manifest.packages.push(name);
            manifest.kinds.push(entry.kind.as_str());
            manifest.versions.push(version);
        }
        Ok(manifest)
    }
}

/// Commits the claimed scan, updates packages and the snapshot pointer, emits
/// a `layer.synced` event, and finishes the SCM claim in the caller's transaction.
///
/// The claim controls subdir and URL options; callers cannot supply a different
/// snapshot subdir. Failed attempts roll back to a savepoint.
///
/// # Errors
///
/// Requires READ COMMITTED and a current project-level SCM claim. Rejects
/// locked projects, invalid manifests, and conflicts with immutable history.
/// On deadlock (SQLSTATE `40P01`), retry the entire caller transaction.
pub async fn commit(
    tx: &mut PgTransaction<'_>,
    claim: &ScmClaim,
    scan: NewLayerSnapshot<'_>,
) -> Result<LayerCommit, LayerError> {
    if claim.item.package_id.is_some() {
        return Err(LayerError::InvalidSource);
    }
    let url = claim
        .item
        .url
        .for_layer()
        .map_err(|_| LayerError::InvalidSource)?;
    if url
        .git_ref()
        .and_then(|git_ref| git_ref.as_str().parse::<CommitSha>().ok())
        .is_some_and(|fixed| &fixed != scan.commit_sha)
    {
        return Err(LayerError::FixedCommitMismatch);
    }
    projects::require_read_committed(tx).await?;
    let manifest = Manifest::new(scan.entries)?;
    let mut savepoint = tx.begin().await?;
    match commit_locked(&mut savepoint, claim, scan, url.subdir(), &manifest).await {
        Ok(result) => {
            savepoint.commit().await?;
            Ok(result)
        }
        Err(error) => {
            savepoint.rollback().await?;
            Err(error)
        }
    }
}

async fn commit_locked(
    tx: &mut PgTransaction<'_>,
    claim: &ScmClaim,
    scan: NewLayerSnapshot<'_>,
    subdir: Option<&LayerPath>,
    manifest: &Manifest<'_>,
) -> Result<LayerCommit, LayerError> {
    let project_id = claim.item.project_id;
    let project_name = projects::lock_live(tx, project_id).await?;
    let project = projects::by_project(tx, project_id)
        .await?
        .ok_or(LayerError::InvalidRole)?;
    match project.role {
        YoctoRole::Layer => {}
        YoctoRole::Bitbake if scan.entries.is_empty() => {}
        YoctoRole::Bitbake => return Err(LayerError::InvalidManifest),
        YoctoRole::Composition => return Err(LayerError::InvalidRole),
    }
    let locked: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM flags
             WHERE project_id = $1 AND package_id IS NULL AND kind = 'lock' AND state = 'enable'
         )",
    )
    .bind(project_id)
    .fetch_one(&mut **tx)
    .await?;
    if locked {
        return Err(LayerError::ProjectLocked);
    }
    // The project lock excludes package creation; lock existing package rows
    // before the source row, as other source writes do. Read flags afterwards.
    sqlx::query(
        "SELECT count(*) FROM (
             SELECT id FROM packages WHERE project_id = $1 AND deleted_at IS NULL
             ORDER BY id FOR NO KEY UPDATE
         ) locked",
    )
    .bind(project_id)
    .execute(&mut **tx)
    .await?;

    let (archive, locked_names): (Vec<i64>, Vec<String>) = sqlx::query_as(
        "WITH absent AS (
             SELECT p.id, p.name, EXISTS (
                 SELECT 1 FROM flags f WHERE f.package_id = p.id
                   AND f.project_id = p.project_id AND kind = 'lock' AND state = 'enable'
             ) AS locked
             FROM packages p WHERE p.project_id = $1 AND p.deleted_at IS NULL
               AND NOT EXISTS (
                   SELECT FROM unnest($2::text[]) AS desired(name)
                   WHERE desired.name COLLATE \"C\" = p.name
               )
         )
         SELECT COALESCE(array_agg(id) FILTER (WHERE NOT locked), '{}'),
                COALESCE(array_agg(name ORDER BY name) FILTER (WHERE locked), '{}')
         FROM absent",
    )
    .bind(project_id)
    .bind(manifest.packages.as_slice())
    .fetch_one(&mut **tx)
    .await?;
    let kept_locked = locked_names
        .into_iter()
        .map(|name| name.try_into().map_err(|_| LayerError::InvalidStoredValue))
        .collect::<Result<_, _>>()?;
    if !archive.is_empty() {
        // Block new development references before taking a fresh look at owners.
        sqlx::query("SELECT FROM packages WHERE id = ANY($1) ORDER BY id FOR UPDATE")
            .bind(&archive)
            .execute(&mut **tx)
            .await?;
        references::lock_devel_referrers(tx, &archive).await?;
    }
    queue::lock_claim(tx, claim).await?;

    let snapshot = store_snapshot(tx, project_id, scan, subdir, manifest).await?;
    project_packages(tx, project_id, &manifest.packages, &archive).await?;
    let detached_referrers = if archive.is_empty() {
        Vec::new()
    } else {
        // Archive first so owners archived in this scan are not reported as live.
        references::package_refs(references::clear_devel_referrers(tx, &archive).await?)
            .map_err(|_| LayerError::InvalidStoredValue)?
    };
    sqlx::query("UPDATE yocto_projects SET current_snapshot_id = $2 WHERE project_id = $1")
        .bind(project_id)
        .bind(snapshot.id)
        .execute(&mut **tx)
        .await?;

    let payload = serde_json::to_value(LayerSyncedV1::new(
        project_name,
        scan.commit_sha.clone(),
        snapshot.id,
    ))?;
    events::append(
        tx,
        &NewEvent {
            kind: LayerSyncedV1::TYPE,
            version: i16::try_from(LayerSyncedV1::VERSION)
                .map_err(|_| LayerError::InvalidStoredValue)?,
            payload: &payload,
        },
    )
    .await?;
    queue::finish(tx, claim, scan.commit_sha).await?;
    Ok(LayerCommit {
        snapshot,
        kept_locked,
        detached_referrers,
    })
}

async fn store_snapshot(
    conn: &mut PgConnection,
    project_id: i64,
    scan: NewLayerSnapshot<'_>,
    subdir: Option<&LayerPath>,
    manifest: &Manifest<'_>,
) -> Result<LayerSnapshot, LayerError> {
    if let Some(existing) = by_commit(conn, project_id, scan.commit_sha, subdir).await? {
        if &existing.manifest_sha256 != scan.manifest_sha256 {
            return Err(LayerError::SnapshotConflict);
        }
        let matches: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (
                 SELECT 1 FROM unnest($2::text[], $3::text[], $4::text[], $5::text[])
                     AS requested(path, package_name, kind, version)
                 FULL JOIN (SELECT path, package_name, kind, version
                     FROM yocto_layer_entries WHERE snapshot_id = $1) stored USING (path)
                 WHERE ROW(requested.path, requested.package_name, requested.kind, requested.version)
                     IS DISTINCT FROM ROW(stored.path, stored.package_name, stored.kind, stored.version)
             )",
        )
        .bind(existing.id)
        .bind(&manifest.paths)
        .bind(&manifest.packages)
        .bind(&manifest.kinds)
        .bind(&manifest.versions)
        .fetch_one(conn)
        .await?;
        return if matches {
            Ok(existing)
        } else {
            Err(LayerError::SnapshotConflict)
        };
    }

    let snapshot: LayerSnapshot = sqlx::query_as::<_, SnapshotRow>(
        "INSERT INTO yocto_layer_snapshots (
             project_id, commit_sha, subdir, manifest_sha256, commit_time, commit_author, commit_subject
         ) VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING *",
    )
    .bind(project_id)
    .bind(scan.commit_sha.as_str())
    .bind(subdir.map_or("", LayerPath::as_str))
    .bind(scan.manifest_sha256.as_str())
    .bind(scan.commit_time)
    .bind(scan.commit_author)
    .bind(scan.commit_subject)
    .fetch_one(&mut *conn)
    .await?
    .try_into()?;

    if !manifest.paths.is_empty() {
        sqlx::query(
            "INSERT INTO yocto_layer_entries (snapshot_id, path, package_name, kind, version)
             SELECT $1, path, package_name, kind, version
             FROM unnest($2::text[], $3::text[], $4::text[], $5::text[])
                  AS entry(path, package_name, kind, version)",
        )
        .bind(snapshot.id)
        .bind(&manifest.paths)
        .bind(&manifest.packages)
        .bind(&manifest.kinds)
        .bind(&manifest.versions)
        .execute(conn)
        .await?;
    }
    Ok(snapshot)
}

async fn project_packages(
    conn: &mut PgConnection,
    project_id: i64,
    packages: &[&str],
    archive: &[i64],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH desired AS (
             SELECT DISTINCT name COLLATE \"C\" AS name FROM unnest($2::text[]) AS names(name)
         )
         INSERT INTO packages (project_id, name)
         SELECT $1, desired.name FROM desired WHERE NOT EXISTS (
             SELECT 1 FROM packages p
             WHERE p.project_id = $1 AND p.name = desired.name AND p.deleted_at IS NULL
         )",
    )
    .bind(project_id)
    .bind(packages)
    .execute(&mut *conn)
    .await?;
    if !archive.is_empty() {
        sqlx::query(
            "UPDATE packages SET deleted_at = now(), updated_at = now() WHERE id = ANY($1)",
        )
        .bind(archive)
        .execute(conn)
        .await?;
    }
    Ok(())
}

/// Reads the current snapshot of a live layer or BitBake project.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn current(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<Option<LayerSnapshot>, LayerError> {
    sqlx::query_as::<_, SnapshotRow>(
        "SELECT s.* FROM yocto_layer_snapshots s
         JOIN yocto_projects y ON (y.project_id, y.current_snapshot_id) = (s.project_id, s.id)
         JOIN projects p ON p.id = y.project_id AND p.deleted_at IS NULL
         WHERE y.project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(conn)
    .await?
    .map(LayerSnapshot::try_from)
    .transpose()
}

/// Reads a snapshot by ID only if it belongs to the specified live project.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn by_id(
    conn: &mut PgConnection,
    project_id: i64,
    snapshot_id: i64,
) -> Result<Option<LayerSnapshot>, LayerError> {
    sqlx::query_as::<_, SnapshotRow>(
        "SELECT s.* FROM yocto_layer_snapshots s
         JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
         WHERE s.project_id = $1 AND s.id = $2",
    )
    .bind(project_id)
    .bind(snapshot_id)
    .fetch_optional(conn)
    .await?
    .map(LayerSnapshot::try_from)
    .transpose()
}

/// Resolves a commit pin in the subdir of the project's configured source.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn by_commit(
    conn: &mut PgConnection,
    project_id: i64,
    commit_sha: &CommitSha,
    subdir: Option<&LayerPath>,
) -> Result<Option<LayerSnapshot>, LayerError> {
    sqlx::query_as::<_, SnapshotRow>(
        "SELECT s.* FROM yocto_layer_snapshots s
         JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
         WHERE s.project_id = $1 AND s.commit_sha = $2 AND s.subdir = $3",
    )
    .bind(project_id)
    .bind(commit_sha.as_str())
    .bind(subdir.map_or("", LayerPath::as_str))
    .fetch_optional(conn)
    .await?
    .map(LayerSnapshot::try_from)
    .transpose()
}

/// Lists a live project's snapshots in descending ID order, exclusively below `before` if set.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn snapshot_page(
    conn: &mut PgConnection,
    project_id: i64,
    before: Option<i64>,
    limit: PageLimit,
) -> Result<LayerSnapshotPage, LayerError> {
    let limit = limit.get();
    let mut rows = sqlx::query_as::<_, SnapshotRow>(
        "SELECT s.* FROM yocto_layer_snapshots s
         JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
         WHERE s.project_id = $1 AND ($2::bigint IS NULL OR s.id < $2)
         ORDER BY s.id DESC LIMIT $3",
    )
    .bind(project_id)
    .bind(before)
    .bind(i64::from(limit) + 1)
    .fetch_all(conn)
    .await?;

    let has_more = rows.len() > usize::from(limit);
    rows.truncate(usize::from(limit));
    let next_before = if has_more {
        rows.last().map(|row| row.id)
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(LayerSnapshot::try_from)
        .collect::<Result<_, _>>()?;
    Ok(LayerSnapshotPage { items, next_before })
}

/// Lists distinct manifest digests, sorted by digest, for all snapshots on a source shard.
///
/// Includes historical snapshots and snapshots of archived projects. Callers
/// must pass the registered ID of the local source shard.
///
/// # Errors
///
/// Returns an error on database failure or any invalid stored digest. Callers
/// must abort garbage collection on error.
pub async fn referenced_manifests(
    conn: &mut PgConnection,
    src_shard_id: i64,
) -> Result<Vec<Sha256>, LayerError> {
    let mut rows = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT s.manifest_sha256 FROM yocto_layer_snapshots s
         JOIN projects p ON p.id = s.project_id
         WHERE p.src_shard_id = $1 ORDER BY s.manifest_sha256",
    )
    .bind(src_shard_id)
    .fetch(conn);
    let mut digests = Vec::new();
    while let Some(digest) = rows.try_next().await? {
        digests.push(
            digest
                .try_into()
                .map_err(|_| LayerError::InvalidStoredValue)?,
        );
    }
    Ok(digests)
}

/// Reads entries of a live project's snapshot in path order.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn entries(
    conn: &mut PgConnection,
    project_id: i64,
    snapshot_id: i64,
) -> Result<Vec<LayerEntry>, LayerError> {
    sqlx::query_as::<_, EntryRow>(
        "SELECT e.path, e.package_name, e.kind, e.version FROM yocto_layer_entries e
         JOIN yocto_layer_snapshots s ON s.id = e.snapshot_id
         JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
         WHERE s.project_id = $1 AND e.snapshot_id = $2 ORDER BY e.path",
    )
    .bind(project_id)
    .bind(snapshot_id)
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(LayerEntry::try_from)
    .collect()
}

/// Reads every recipe and append of a package in a live project's snapshot in path order.
///
/// # Errors
///
/// Returns an error on database failure or invalid stored data.
pub async fn entries_for_package(
    conn: &mut PgConnection,
    project_id: i64,
    snapshot_id: i64,
    package_name: &PackageName,
) -> Result<Vec<LayerEntry>, LayerError> {
    sqlx::query_as::<_, EntryRow>(
        "SELECT e.path, e.package_name, e.kind, e.version FROM yocto_layer_entries e
         JOIN yocto_layer_snapshots s ON s.id = e.snapshot_id
         JOIN projects p ON p.id = s.project_id AND p.deleted_at IS NULL
         WHERE s.project_id = $1 AND e.snapshot_id = $2 AND e.package_name = $3
         ORDER BY e.path",
    )
    .bind(project_id)
    .bind(snapshot_id)
    .bind(package_name.as_str())
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(LayerEntry::try_from)
    .collect()
}
