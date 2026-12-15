//! Resolved aggregate inputs and reverse dependencies for scheduler wakeups.

use futures_util::TryStreamExt as _;
use obsr_model::types::MultibuildName;
use serde::Serialize;
use sqlx::types::Json;
use sqlx::{PgConnection, PgTransaction};

use super::{BuildError, SchedulerEpoch, Target};
use crate::source::references::read_committed;

/// Selects the source build containers of a resolved aggregate entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregateSelector {
    /// All packages and flavors in the source repository and architecture.
    Repository,
    /// One exact build container; an unflavored name selects only the empty flavor.
    Package(MultibuildName),
}

/// Per-input artifact selection and signing options.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AggregateOptions {
    /// Exclude source artifacts.
    pub no_sources: bool,
    /// Exclude update information.
    pub no_updateinfo: bool,
    /// Explicit re-signing preference, if present; target policy still applies.
    pub resign: Option<bool>,
}

/// One ordered, resolved edge from an aggregate target to its upstream inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateInput {
    /// Mapped input repository and architecture.
    pub source: Target,
    /// Package or repository selection within the mapped source.
    pub selector: AggregateSelector,
    /// Ordered binary selectors; an empty list imposes no binary-name restriction.
    pub binaries: Vec<String>,
    /// Artifact selection and signing options.
    pub options: AggregateOptions,
}

/// A live aggregate target whose current HEAD depends on a source container.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AggregateDependent {
    /// Source revision of the aggregate package.
    pub revision_id: i64,
    /// Stable ID of the aggregate package.
    pub package_id: i64,
    /// Repository and architecture that need rechecking.
    pub target: Target,
}

/// PostgreSQL projection of aggregate input edges.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgAggregateInputs;

impl PgAggregateInputs {
    /// Replaces one revision and target's inputs in declaration order; an empty slice clears them.
    ///
    /// The transaction must use `READ COMMITTED` so the HEAD check sees commits
    /// made before the package lock was acquired.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for any other isolation level,
    /// [`BuildError::Fenced`] for an outdated or different-architecture epoch,
    /// [`BuildError::Conflict`] if the target revision is not live HEAD on the
    /// given target or a source repository no longer exists, and a database
    /// error if the write fails.
    pub async fn replace(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        revision_id: i64,
        target: &Target,
        inputs: &[AggregateInput],
    ) -> Result<(), BuildError> {
        if !read_committed(tx).await? {
            return Err(BuildError::InvalidInput);
        }
        epoch.fence_arch(tx, &target.arch).await?;
        // Match source writers' project-then-package lock order to serialize with
        // _meta changes, source commits, and soft deletes.
        let package_id = sqlx::query_scalar!(
            "WITH live_project AS MATERIALIZED (
                 SELECT p.id FROM source_revisions r
                 JOIN packages k ON k.id = r.package_id
                 JOIN projects p ON p.id = k.project_id
                 WHERE r.id = $1 AND p.deleted_at IS NULL FOR SHARE OF p
             )
             SELECT k.id FROM live_project p
             JOIN packages k ON k.project_id = p.id
             JOIN source_revisions r ON r.package_id = k.id
             WHERE r.id = $1 AND k.deleted_at IS NULL FOR NO KEY UPDATE OF k",
            revision_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(BuildError::Conflict)?;

        // Take a fresh snapshot after the package lock: a source writer we had
        // to wait for may have committed a newer HEAD.
        let is_current = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT FROM packages k
                   JOIN repositories repo ON repo.project_id = k.project_id
                   JOIN repository_architectures ra ON ra.repository_id = repo.id
                   WHERE k.id = $1 AND repo.id = $2 AND ra.arch = $3
                     AND (SELECT head.id FROM source_revisions head
                          WHERE head.package_id = k.id ORDER BY head.rev DESC LIMIT 1) = $4
               ) AS "is_current!""#,
            package_id,
            target.repository_id,
            target.arch.as_str(),
            revision_id,
        )
        .fetch_one(&mut **tx)
        .await?;
        if !is_current {
            return Err(BuildError::Conflict);
        }

        if !inputs.is_empty() {
            // Lock incoming repository references before editing the edge rows,
            // so cascading repository deletion cannot invert the lock order.
            let mut ids: Vec<_> = inputs
                .iter()
                .map(|input| input.source.repository_id)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            let locked = sqlx::query_scalar!(
                "SELECT id FROM repositories WHERE id = ANY($1) ORDER BY id FOR KEY SHARE",
                &ids,
            )
            .fetch_all(&mut **tx)
            .await?;
            if locked.len() != ids.len() {
                return Err(BuildError::Conflict);
            }
        }

        sqlx::query!(
            "DELETE FROM aggregate_inputs WHERE revision_id = $1 AND repository_id = $2 AND arch = $3",
            revision_id,
            target.repository_id,
            target.arch.as_str(),
        )
        .execute(&mut **tx)
        .await?;
        if !inputs.is_empty() {
            let rows: Vec<_> = inputs.iter().map(InputRow::from).collect();
            sqlx::query!(
                "INSERT INTO aggregate_inputs
                     (revision_id, repository_id, arch, position, source_repository_id,
                      source_arch, source_package, binaries, no_sources, no_updateinfo, resign)
                 SELECT $1, $2, $3, ordinal - 1, source_repository_id, source_arch,
                        source_package, binaries, no_sources, no_updateinfo, resign
                 FROM ROWS FROM (
                     jsonb_to_recordset($4::jsonb) AS
                     (source_repository_id bigint, source_arch text, source_package text,
                      binaries text[], no_sources boolean, no_updateinfo boolean, resign boolean)
                 ) WITH ORDINALITY AS entries(
                     source_repository_id, source_arch, source_package, binaries,
                     no_sources, no_updateinfo, resign, ordinal
                 )",
                revision_id,
                target.repository_id,
                target.arch.as_str(),
                Json(&rows) as _,
            )
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }

    /// Reads one recorded group in declaration order, including historical revisions.
    ///
    /// # Errors
    ///
    /// Returns a database or name validation error if a row cannot be read or decoded.
    pub async fn list(
        &self,
        conn: &mut PgConnection,
        revision_id: i64,
        target: &Target,
    ) -> Result<Vec<AggregateInput>, BuildError> {
        let mut rows = sqlx::query!(
            "SELECT source_repository_id, source_arch, source_package,
                    binaries, no_sources, no_updateinfo, resign
             FROM aggregate_inputs
             WHERE revision_id = $1 AND repository_id = $2 AND arch = $3
             ORDER BY position",
            revision_id,
            target.repository_id,
            target.arch.as_str(),
        )
        .fetch(conn);
        let mut inputs = Vec::new();
        while let Some(row) = rows.try_next().await? {
            inputs.push(AggregateInput {
                source: Target {
                    repository_id: row.source_repository_id,
                    arch: row.source_arch.try_into()?,
                },
                selector: match row.source_package {
                    Some(package) => AggregateSelector::Package(package.try_into()?),
                    None => AggregateSelector::Repository,
                },
                binaries: row.binaries,
                options: AggregateOptions {
                    no_sources: row.no_sources,
                    no_updateinfo: row.no_updateinfo,
                    resign: row.resign,
                },
            });
        }
        Ok(inputs)
    }

    /// Finds distinct live HEAD targets matching the exact container or a whole-repository input.
    ///
    /// Binary selectors do not narrow wakeups: this lookup reports changes to a
    /// source container, not to particular files.
    ///
    /// # Errors
    ///
    /// Returns a database or name validation error if a row cannot be read or decoded.
    pub async fn dependents(
        &self,
        conn: &mut PgConnection,
        source: &Target,
        package: &MultibuildName,
    ) -> Result<Vec<AggregateDependent>, BuildError> {
        let mut rows = sqlx::query!(
            "SELECT DISTINCT a.revision_id, k.id AS package_id, a.repository_id, a.arch
             FROM aggregate_inputs a
             JOIN repositories src ON src.id = a.source_repository_id
             JOIN projects sp ON sp.id = src.project_id AND sp.deleted_at IS NULL
             JOIN repository_architectures sa ON sa.repository_id = src.id AND sa.arch = a.source_arch
             JOIN source_revisions r ON r.id = a.revision_id
             JOIN packages k ON k.id = r.package_id AND k.deleted_at IS NULL
             JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
             JOIN repositories repo ON repo.id = a.repository_id AND repo.project_id = p.id
             JOIN repository_architectures ra ON ra.repository_id = repo.id AND ra.arch = a.arch
             WHERE a.source_repository_id = $1 AND a.source_arch = $2
               AND (a.source_package = $3 OR a.source_package IS NULL)
               AND r.rev = (SELECT head.rev FROM source_revisions head
                            WHERE head.package_id = k.id ORDER BY head.rev DESC LIMIT 1)
             ORDER BY a.repository_id, a.arch, k.id, a.revision_id",
            source.repository_id,
            source.arch.as_str(),
            package.as_str(),
        )
        .fetch(conn);
        let mut dependents = Vec::new();
        while let Some(row) = rows.try_next().await? {
            dependents.push(AggregateDependent {
                revision_id: row.revision_id,
                package_id: row.package_id,
                target: Target {
                    repository_id: row.repository_id,
                    arch: row.arch.try_into()?,
                },
            });
        }
        Ok(dependents)
    }
}

#[derive(Serialize)]
struct InputRow<'input> {
    source_repository_id: i64,
    source_arch: &'input str,
    source_package: Option<&'input str>,
    binaries: &'input [String],
    no_sources: bool,
    no_updateinfo: bool,
    resign: Option<bool>,
}

impl<'input> From<&'input AggregateInput> for InputRow<'input> {
    fn from(input: &'input AggregateInput) -> Self {
        Self {
            source_repository_id: input.source.repository_id,
            source_arch: input.source.arch.as_str(),
            source_package: match &input.selector {
                AggregateSelector::Repository => None,
                AggregateSelector::Package(package) => Some(package.as_str()),
            },
            binaries: &input.binaries,
            no_sources: input.options.no_sources,
            no_updateinfo: input.options.no_updateinfo,
            resign: input.options.resign,
        }
    }
}
