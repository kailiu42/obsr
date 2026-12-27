use futures_util::{StreamExt as _, TryStreamExt as _};
use obsr_model::{
    scm::CommitSha,
    types::{Arch, MultibuildName, PackageName, ProjectName, RepoName},
};
use sqlx::{PgConnection, Row, postgres::PgRow};

use super::{ViewError, check_limit, decode_json, decode_optional_json, decode_text};
use crate::build::prpa_state::PackageStatus;

/// Exclusive key in repository ID, architecture, and unit order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerCursor {
    /// Durable composition repository ID.
    pub repository_id: i64,
    /// Architecture of the last candidate.
    pub arch: Arch,
    /// Unit name of the last candidate.
    pub unit: MultibuildName,
}

/// How a package entry from the layer participates in a planned unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumerMatch {
    /// The selected recipe.
    Recipe,
    /// An applied append at its zero-based position in the unit's full append list.
    Append { position: u32 },
}

/// A current planned unit that uses the queried layer package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerConsumer {
    /// ID of the consuming composition, for authorization.
    pub project_id: i64,
    /// Current name of the consuming composition.
    pub project: ProjectName,
    /// Durable composition repository ID.
    pub repository_id: i64,
    /// Current repository name.
    pub repository: RepoName,
    /// Architecture of the consuming target.
    pub arch: Arch,
    /// Current successful plan containing the unit.
    pub plan_id: i64,
    /// Request generation of that plan.
    pub generation: i64,
    /// Unit name in the plan.
    pub unit: MultibuildName,
    /// Original BitBake recipe name (`PN`).
    pub pn: String,
    /// Frozen snapshot of the queried layer used by the plan.
    pub snapshot_id: i64,
    /// Git commit of that snapshot.
    pub commit: CommitSha,
    /// The recipe match, if any, followed by matching appends in application order.
    pub matches: Vec<ConsumerMatch>,
    /// Recorded package status, only when the scheduler checkpoint names this plan.
    pub status: Option<PackageStatus>,
}

impl LayerConsumer {
    /// Advances the raw scan past this row.
    #[must_use]
    pub fn cursor(&self) -> ConsumerCursor {
        ConsumerCursor {
            repository_id: self.repository_id,
            arch: self.arch.clone(),
            unit: self.unit.clone(),
        }
    }
}

fn read_consumer(row: &PgRow) -> Result<LayerConsumer, ViewError> {
    // A null position denotes the selected recipe; all others are append offsets.
    let positions: Vec<Option<u32>> = decode_json(row, "positions")?;
    Ok(LayerConsumer {
        project_id: row.try_get("project_id")?,
        project: decode_text(row.try_get("project")?)?,
        repository_id: row.try_get("repository_id")?,
        repository: decode_text(row.try_get("repository")?)?,
        arch: decode_text(row.try_get("arch")?)?,
        plan_id: row.try_get("plan_id")?,
        generation: row.try_get("generation")?,
        unit: decode_text(row.try_get("unit")?)?,
        pn: row.try_get("pn")?,
        snapshot_id: row.try_get("snapshot_id")?,
        commit: decode_text(row.try_get("commit_sha")?)?,
        matches: positions
            .into_iter()
            .map(|position| match position {
                None => ConsumerMatch::Recipe,
                Some(position) => ConsumerMatch::Append { position },
            })
            .collect(),
        status: decode_optional_json(row, "status")?,
    })
}

/// Pages current successful composition plans that use the layer package,
/// including from the bundled oe-core snapshot. Matching uses frozen snapshots
/// and exact recipe and append paths, not the current layer package projection.
///
/// Use a caller-owned read-only repeatable-read transaction across pages.
/// This scan does not enforce visibility: callers must authorize the source
/// and each consumer before publishing or counting any results.
///
/// # Errors
///
/// Returns an error if `limit` is outside `1..=MAX_PAGE`, the database query
/// fails, or a returned value is invalid.
pub async fn layer_consumers(
    conn: &mut PgConnection,
    layer_project_id: i64,
    package: &PackageName,
    after: Option<&ConsumerCursor>,
    limit: u32,
) -> Result<Vec<LayerConsumer>, ViewError> {
    let limit = check_limit(limit)?;
    sqlx::query(include_str!("layer_consumers.sql"))
        .bind(layer_project_id)
        .bind(package.as_str())
        .bind(after.map(|cursor| cursor.repository_id))
        .bind(after.map(|cursor| cursor.arch.as_str()))
        .bind(after.map(|cursor| cursor.unit.as_str()))
        .bind(limit)
        .fetch(conn)
        .map(|row| read_consumer(&row?))
        .try_collect()
        .await
}
