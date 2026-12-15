//! Operator preflight and resumable discovery of missing search projections.

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use crate::pool::Db;
use crate::wakeup::{self, Topic};

/// The queue and task kind consumed by search projection workers.
pub const QUEUE: &str = "search.backfill.v1";

/// The largest number of IDs scanned before committing a checkpoint.
pub const MAX_BATCH_SIZE: u32 = 1000;

/// The supported payload for a task on [`QUEUE`].
///
/// Workers must verify this version when writing a projection. Successful
/// enqueue (or claim) does not make the projection complete.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BackfillRequest {
    /// Read facts at a specific source revision from the source volume.
    Source {
        /// Stable package ID.
        package_id: i64,
        /// Stable revision ID, not the package's local `rev` number.
        revision_id: i64,
    },
    /// Read facts from a specific publication on the repository volume.
    Published {
        /// Stable repository ID.
        repository_id: i64,
        /// Publication generation at discovery.
        generation: i64,
        /// Snapshot served at discovery.
        snapshot: String,
    },
}

/// Outcomes observed during a complete discovery sweep.
///
/// Counts record progress across pages, not a single snapshot or search readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// Current versions without a completion marker when scanned.
    pub pending: i64,
    /// Current versions with a completion marker, including empty projections.
    pub completed: i64,
    /// New tasks committed during this sweep, included in `pending`.
    pub enqueued: i64,
    /// Active tasks whose version was no longer current when scanned.
    pub stale: i64,
}

/// Why a discovery batch could not be committed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BackfillError {
    /// The requested batch size exceeds the short-transaction limit or is zero.
    #[error("batch size must be between 1 and {MAX_BATCH_SIZE}")]
    InvalidBatchSize,
    /// PostgreSQL could not scan, queue, or checkpoint the batch.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(Clone, Copy, Default, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
enum Phase {
    #[default]
    Source,
    Published,
    Stale,
}

impl Phase {
    fn next(self) -> Option<Self> {
        match self {
            Self::Source => Some(Self::Published),
            Self::Published => Some(Self::Stale),
            Self::Stale => None,
        }
    }
}

#[derive(Default)]
struct Cursor {
    phase: Phase,
    after_id: i64,
    ceiling_id: Option<i64>,
    pending: i64,
    completed: i64,
    enqueued: i64,
    stale: i64,
}

struct TargetPage {
    last_id: Option<i64>,
    pending: i64,
    completed: i64,
    enqueued: i64,
}

struct TaskPage {
    last_id: Option<i64>,
    stale: i64,
}

/// Commits one bounded page of discovery, resuming the database checkpoint.
///
/// Returns a report when the sweep finishes and resets its checkpoint. At the
/// start of each phase (source revisions, publications, and active tasks),
/// the cursor takes an upper ID bound so a sweep can finish while producers
/// are active. A sweep does not capture changes behind the cursor; start
/// another sweep to discover them. A rolled-back batch leaves both work and
/// checkpoint unchanged. A terminal task without a completion marker is
/// eligible for a fresh task on the next sweep.
///
/// # Errors
///
/// Returns an error for an invalid batch size or if the database operation fails.
pub async fn scan_batch(db: &Db, batch_size: u32) -> Result<Option<Report>, BackfillError> {
    if !(1..=MAX_BATCH_SIZE).contains(&batch_size) {
        return Err(BackfillError::InvalidBatchSize);
    }
    let mut tx = db.pool().begin().await?;
    // The row serializes admin producers, including across the queue's
    // pending-to-running transition. Workers never take this lock.
    let mut cursor = sqlx::query_as!(
        Cursor,
        r#"SELECT phase AS "phase: Phase", after_id, ceiling_id, pending, completed, enqueued, stale
           FROM search_backfill_cursor WHERE singleton FOR UPDATE"#
    )
    .fetch_one(&mut *tx)
    .await?;
    let ceiling = match cursor.ceiling_id {
        Some(ceiling) => ceiling,
        None => match cursor.phase {
            Phase::Source => {
                sqlx::query_scalar!("SELECT max(id) FROM packages")
                    .fetch_one(&mut *tx)
                    .await?
            }
            Phase::Published => {
                sqlx::query_scalar!("SELECT max(repository_id) FROM published_repos")
                    .fetch_one(&mut *tx)
                    .await?
            }
            Phase::Stale => {
                sqlx::query_scalar!(
                    "SELECT max(id) FROM tasks
                 WHERE queue = 'search.backfill.v1' AND state IN ('pending', 'running')"
                )
                .fetch_one(&mut *tx)
                .await?
            }
        }
        .unwrap_or_default(),
    };
    let limit = i64::from(batch_size);
    let last_id = match cursor.phase {
        phase @ (Phase::Source | Phase::Published) => {
            let page = scan_targets(
                &mut tx,
                matches!(phase, Phase::Published),
                cursor.after_id,
                ceiling,
                limit,
            )
            .await?;
            if page.enqueued > 0 {
                wakeup::notify(&mut tx, Topic::Tasks, QUEUE).await?;
            }
            cursor.completed += page.completed;
            cursor.pending += page.pending;
            cursor.enqueued += page.enqueued;
            page.last_id
        }
        Phase::Stale => {
            let page = scan_tasks(&mut tx, cursor.after_id, ceiling, limit).await?;
            cursor.stale += page.stale;
            page.last_id
        }
    };

    let mut report = None;
    if let Some(id) = last_id.filter(|id| *id < ceiling) {
        cursor.after_id = id;
        cursor.ceiling_id = Some(ceiling);
    } else if let Some(phase) = cursor.phase.next() {
        cursor.phase = phase;
        cursor.after_id = 0;
        cursor.ceiling_id = None;
    } else {
        report = Some(Report {
            completed: cursor.completed,
            pending: cursor.pending,
            enqueued: cursor.enqueued,
            stale: cursor.stale,
        });
        cursor = Cursor::default();
    }
    sqlx::query!(
        "UPDATE search_backfill_cursor
         SET phase = $1, after_id = $2, ceiling_id = $3,
             pending = $4, completed = $5, enqueued = $6, stale = $7
         WHERE singleton",
        cursor.phase as _,
        cursor.after_id,
        cursor.ceiling_id,
        cursor.pending,
        cursor.completed,
        cursor.enqueued,
        cursor.stale,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(report)
}

async fn scan_targets(
    tx: &mut PgConnection,
    published: bool,
    after_id: i64,
    ceiling: i64,
    limit: i64,
) -> Result<TargetPage, sqlx::Error> {
    // Limit the ID range before touching projections or inspecting task state.
    // The key includes the full requested version, not just the object ID.
    sqlx::query_as!(
        TargetPage,
        r#"
        WITH package_page AS (
            SELECT id, project_id, deleted_at FROM packages
            WHERE NOT $1::boolean AND id > $2 AND id <= $3 ORDER BY id LIMIT $4
        ), publication_page AS (
            SELECT repository_id, generation, current_snapshot FROM published_repos
            WHERE $1 AND repository_id > $2 AND repository_id <= $3
            ORDER BY repository_id LIMIT $4
        ), targets AS MATERIALIZED (
            SELECT k.id, head.id AS version, NULL::text AS snapshot,
                   b.revision_id IS NOT NULL AS complete
            FROM package_page k JOIN projects p ON p.id = k.project_id
            LEFT JOIN LATERAL (
                SELECT id FROM source_revisions
                WHERE package_id = k.id AND k.deleted_at IS NULL AND p.deleted_at IS NULL
                ORDER BY rev DESC LIMIT 1
            ) head ON true
            LEFT JOIN source_search_batches b ON b.package_id = k.id AND b.revision_id = head.id
            UNION ALL
            SELECT pr.repository_id,
                   CASE WHEN pr.current_snapshot IS NOT NULL AND p.deleted_at IS NULL
                        THEN pr.generation END,
                   pr.current_snapshot, b.snapshot IS NOT NULL
            FROM publication_page pr JOIN repositories r ON r.id = pr.repository_id
            JOIN projects p ON p.id = r.project_id
            LEFT JOIN published_search_batches b ON b.repository_id = pr.repository_id
                                                AND b.snapshot = pr.current_snapshot
        ), missing AS (
            SELECT id, version, snapshot, CASE WHEN snapshot IS NULL
                   THEN 'source:' || id || ':' || version
                   ELSE 'published:' || id || ':' || version || ':' || snapshot END AS key
            FROM targets WHERE version IS NOT NULL AND NOT complete
        ), unqueued AS MATERIALIZED (
            SELECT m.* FROM missing m WHERE NOT EXISTS (
                SELECT FROM tasks t WHERE t.queue = 'search.backfill.v1'
                AND t.state IN ('pending', 'running') AND t.unique_key = m.key
            )
        ), queued AS (
            SELECT q.inserted FROM unqueued m
            CROSS JOIN LATERAL obsr_task_enqueue(
                'search.backfill.v1', 'search.backfill.v1',
                CASE WHEN m.snapshot IS NULL
                     THEN jsonb_build_object('kind', 'source', 'package_id', m.id,
                                             'revision_id', m.version)
                     ELSE jsonb_build_object('kind', 'published', 'repository_id', m.id,
                                             'generation', m.version, 'snapshot', m.snapshot) END,
                0::smallint, NULL, 10, m.key
            ) q
        )
        SELECT max(id) AS last_id,
               count(*) FILTER (WHERE version IS NOT NULL AND NOT complete) AS "pending!",
               count(*) FILTER (WHERE version IS NOT NULL AND complete) AS "completed!",
               (SELECT count(*) FROM queued WHERE inserted) AS "enqueued!"
        FROM targets
        "#,
        published,
        after_id,
        ceiling,
        limit,
    )
    .fetch_one(tx)
    .await
}

async fn scan_tasks(
    tx: &mut PgConnection,
    after_id: i64,
    ceiling: i64,
    limit: i64,
) -> Result<TaskPage, sqlx::Error> {
    sqlx::query_as!(
        TaskPage,
        r#"
        WITH task_page AS MATERIALIZED (
            SELECT id, payload FROM tasks
            WHERE queue = 'search.backfill.v1' AND state IN ('pending', 'running')
              AND id > $1 AND id <= $2
            ORDER BY id LIMIT $3
        )
        SELECT max(t.id) AS last_id,
               count(*) FILTER (WHERE NOT CASE t.payload->>'kind'
                   WHEN 'source' THEN EXISTS (
                       SELECT FROM packages k JOIN projects p ON p.id = k.project_id
                       WHERE k.id = (t.payload->>'package_id')::bigint
                         AND k.deleted_at IS NULL AND p.deleted_at IS NULL
                         AND (SELECT id FROM source_revisions WHERE package_id = k.id
                              ORDER BY rev DESC LIMIT 1) = (t.payload->>'revision_id')::bigint
                   )
                   WHEN 'published' THEN EXISTS (
                       SELECT FROM published_repos pr JOIN repositories r ON r.id = pr.repository_id
                       JOIN projects p ON p.id = r.project_id
                       WHERE pr.repository_id = (t.payload->>'repository_id')::bigint
                         AND pr.generation = (t.payload->>'generation')::bigint
                         AND pr.current_snapshot = t.payload->>'snapshot' AND p.deleted_at IS NULL
                   )
                   ELSE false
               END) AS "stale!"
        FROM task_page t
        "#,
        after_id,
        ceiling,
        limit,
    )
    .fetch_one(tx)
    .await
}

/// What the operator role can see or install for `pg_trgm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrigramStatus {
    /// PostgreSQL has the extension files for the default version.
    pub available: bool,
    /// An installed copy exists in this database.
    pub installed: bool,
    /// The current role has the privileges to install the default version.
    pub install_allowed: bool,
    /// The installed extension's GIN operator class is visible to the session.
    pub gin_visible: bool,
}

/// Readiness of a required search index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexState {
    /// Not installed; expected before the corresponding migration.
    Missing,
    /// Ready for use by queries and writes.
    Valid,
    /// Present but not ready, for example after an interrupted build.
    Invalid,
}

/// A required index and its catalog state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IndexStatus {
    /// Table that should own the index.
    pub table: String,
    /// Index name in the table's schema.
    pub name: String,
    /// State according to the PostgreSQL catalogs.
    pub state: IndexState,
}

/// Snapshot of the catalog checks for a search upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Preflight {
    /// `pg_trgm` availability, installation, and operator-class visibility.
    pub trigram: TrigramStatus,
    /// Required search indexes, including those built online.
    pub indexes: Vec<IndexStatus>,
}

/// Inspects an unmigrated or migrated database without changing it.
///
/// Use the same PostgreSQL role and search path as the migration command.
///
/// # Errors
///
/// Returns the database error if the read-only catalog check fails.
pub async fn preflight(db: &Db) -> Result<Preflight, sqlx::Error> {
    let mut tx = db.pool().begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let trigram = sqlx::query_as!(
        TrigramStatus,
        r#"
        WITH available AS (
            SELECT v.superuser, v.trusted, v.schema
            FROM pg_catalog.pg_available_extensions e
            JOIN pg_catalog.pg_available_extension_versions v
                ON v.name = e.name AND v.version = e.default_version
            WHERE e.name = 'pg_trgm'
        )
        SELECT EXISTS (SELECT FROM available) AS "available!",
               EXISTS (SELECT FROM pg_catalog.pg_extension WHERE extname = 'pg_trgm')
                   AS "installed!",
               EXISTS (
                   SELECT FROM available a
                   JOIN pg_catalog.pg_namespace n ON n.nspname = coalesce(a.schema, current_schema())
                   JOIN pg_catalog.pg_roles r ON r.rolname = current_user
                   WHERE (NOT a.superuser OR a.trusted OR r.rolsuper)
                     AND has_database_privilege(current_database(), 'CREATE')
                     AND has_schema_privilege(n.oid, 'CREATE')
               ) AS "install_allowed!",
               EXISTS (
                   SELECT FROM pg_catalog.pg_extension e
                   JOIN pg_catalog.pg_depend d ON d.refclassid = 'pg_catalog.pg_extension'::regclass
                       AND d.refobjid = e.oid AND d.classid = 'pg_catalog.pg_opclass'::regclass
                       AND d.deptype = 'e'
                   JOIN pg_catalog.pg_opclass o ON o.oid = d.objid AND o.opcname = 'gin_trgm_ops'
                   JOIN pg_catalog.pg_am am ON am.oid = o.opcmethod AND am.amname = 'gin'
                   WHERE e.extname = 'pg_trgm' AND pg_opclass_is_visible(o.oid)
               ) AS "gin_visible!"
        "#
    )
    .fetch_one(&mut *tx)
    .await?;
    let indexes = sqlx::query!(
        r#"
        WITH expected(table_name, index_name) AS (
            VALUES ('packages', 'packages_live_name_key'),
                   ('packages', 'packages_live_search_name_idx'),
                   ('packages', 'packages_search_fts_idx'),
                   ('packages', 'packages_search_name_trgm_idx'),
                   ('packages', 'packages_search_title_trgm_idx'),
                   ('packages', 'packages_search_description_trgm_idx'),
                   ('projects', 'projects_live_name_key'),
                   ('projects', 'projects_search_fts_idx'),
                   ('projects', 'projects_search_name_trgm_idx'),
                   ('projects', 'projects_search_title_trgm_idx'),
                   ('projects', 'projects_search_description_trgm_idx'),
                   ('published_search_entries', 'published_search_binary_file_key'),
                   ('published_search_entries', 'published_search_entries_lookup'),
                   ('published_search_entries', 'published_search_entries_package'),
                   ('role_assignments', 'role_assignments_search_package_idx'),
                   ('source_search_channel_binaries', 'source_search_channel_binaries_lookup'),
                   ('source_search_channels', 'source_search_channels_lookup'),
                   ('source_search_issues', 'source_search_issues_lookup'),
                   ('tasks', 'tasks_search_backfill_active_idx'),
                   ('tasks', 'tasks_search_backfill_id_idx')
        )
        SELECT e.table_name AS "table!", e.index_name AS "name!",
               i.indisvalid AND i.indisready AND i.indislive AS "valid?"
        FROM expected e
        LEFT JOIN pg_catalog.pg_class t ON t.oid = to_regclass(e.table_name)
        LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = t.relnamespace
                                       AND c.relname = e.index_name
        LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid AND i.indrelid = t.oid
        ORDER BY e.table_name, e.index_name
        "#
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|row| IndexStatus {
        table: row.table,
        name: row.name,
        state: match row.valid {
            None => IndexState::Missing,
            Some(true) => IndexState::Valid,
            Some(false) => IndexState::Invalid,
        },
    })
    .collect();
    tx.commit().await?;
    Ok(Preflight { trigram, indexes })
}
