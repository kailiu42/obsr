//! Explicit check overrides owned by a Yocto composition, not by its layers.

use std::collections::{BTreeMap, HashSet};

use futures_util::TryStreamExt as _;
use obsr_model::types::{Arch, FlagKind, FlagState, NameError, PackageName, RepoName};
use sqlx::{Acquire as _, PgTransaction};

use super::projects::{self, YoctoProjectError};
use crate::error::constraint;
use crate::pool;
use crate::source::meta::{FlagSpec, MetaError, decode_flag};

/// Check rules from one database snapshot.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CheckRules {
    /// Composition project rules, in declaration order.
    pub project: Vec<FlagSpec>,
    /// Explicit rules for requested, currently uniquely mapped logical mothers.
    pub packages: BTreeMap<PackageName, Vec<FlagSpec>>,
    /// Stored rules whose logical mother no longer maps uniquely in the composition.
    pub unmatched: BTreeMap<PackageName, Vec<FlagSpec>>,
}

/// Failure to read or replace composition check rules.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckRulesError {
    /// The project does not exist, is deleted, or is not a composition.
    #[error("live Yocto composition not found")]
    NotComposition,
    /// The replacement declared a flag other than check.
    #[error("Yocto package overrides accept only check flags")]
    InvalidKind,
    /// A new override needs a unique logical mother in the current composition plans.
    #[error("package {0} does not uniquely map to a recipe in the current composition plans")]
    UnmatchedPackage(PackageName),
    /// A stored logical mother is not a valid package name.
    #[error("invalid stored Yocto logical package name: {0}")]
    InvalidPackageName(#[from] NameError),
    /// The existing Yocto write isolation requirement was not met.
    #[error(transparent)]
    Project(#[from] YoctoProjectError),
    /// A flag scope or stored value is invalid.
    #[error(transparent)]
    Metadata(#[from] MetaError),
    /// PostgreSQL could not read or update check rules.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Reads project and requested logical package rules in one statement using the
/// caller's transaction. Unmatched rules for requested names are reported separately.
///
/// # Errors
///
/// Rejects missing, deleted and non-composition projects, and invalid stored values.
pub async fn snapshot(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    packages: &[PackageName],
) -> Result<CheckRules, CheckRulesError> {
    read_snapshot(tx, project_id, packages, false).await
}

/// Like [`snapshot`], also lists unmatched rules for unrequested names.
///
/// # Errors
///
/// Rejects missing, deleted and non-composition projects, and invalid stored values.
pub async fn snapshot_with_unmatched(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    packages: &[PackageName],
) -> Result<CheckRules, CheckRulesError> {
    read_snapshot(tx, project_id, packages, true).await
}

async fn read_snapshot(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    packages: &[PackageName],
    include_all_unmatched: bool,
) -> Result<CheckRules, CheckRulesError> {
    let names: Vec<_> = packages.iter().map(PackageName::as_str).collect();
    let mut rows = sqlx::query_file!(
        "src/yocto/check_rules/snapshot.sql",
        project_id,
        &names as _,
        include_all_unmatched,
    )
    .fetch(&mut **tx);
    let mut rules = None;
    while let Some(row) = rows.try_next().await? {
        let rules = rules.get_or_insert_with(CheckRules::default);
        if let (Some(kind), Some(state)) = (row.kind, row.state) {
            let flag = decode_flag(kind, state, row.repository, row.arch)?;
            match row.package_name {
                None => rules.project.push(flag),
                Some(name) => {
                    let packages = if row.matched {
                        &mut rules.packages
                    } else {
                        &mut rules.unmatched
                    };
                    packages.entry(name.try_into()?).or_default().push(flag);
                }
            }
        }
    }
    rules.ok_or(CheckRulesError::NotComposition)
}

/// The stored rules of one logical mother, read after taking the composition lock.
pub struct LockedPackage<'a, 'tx> {
    tx: &'a mut PgTransaction<'tx>,
    project_id: i64,
    package: &'a PackageName,
    rules: Vec<FlagSpec>,
}

/// Takes the composition project's write lock and then reads the mother's complete
/// explicit rule list for strong comparison, even if it is empty or unmatched.
///
/// The lock is held until the caller's transaction ends.
///
/// # Errors
///
/// Requires READ COMMITTED and a live Yocto composition.
pub async fn lock_package<'a, 'tx>(
    tx: &'a mut PgTransaction<'tx>,
    project_id: i64,
    package: &'a PackageName,
) -> Result<LockedPackage<'a, 'tx>, CheckRulesError> {
    projects::require_read_committed(tx).await?;
    sqlx::query_scalar!(
        "SELECT p.id FROM projects p
         JOIN yocto_projects y ON y.project_id = p.id
         WHERE p.id = $1 AND p.deleted_at IS NULL AND y.role = 'composition'
         FOR NO KEY UPDATE OF p",
        project_id,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(CheckRulesError::NotComposition)?;

    let mut rules = Vec::new();
    {
        let mut rows = sqlx::query!(
            "SELECT state, repository, arch FROM yocto_package_check_rules
         WHERE project_id = $1 AND package_name = $2
         ORDER BY position, repository NULLS FIRST, arch NULLS FIRST",
            project_id,
            package.as_str(),
        )
        .fetch(&mut **tx);
        while let Some(row) = rows.try_next().await? {
            rules.push(decode_flag(
                FlagKind::Check.as_str().to_owned(),
                row.state,
                row.repository,
                row.arch,
            )?);
        }
    }
    Ok(LockedPackage {
        tx,
        project_id,
        package,
        rules,
    })
}

impl LockedPackage<'_, '_> {
    /// All explicit rules, in declaration order, including unmatched rules.
    #[must_use]
    pub fn rules(&self) -> &[FlagSpec] {
        &self.rules
    }

    /// Replaces all explicit rules for this mother. Omitted rules are deleted.
    ///
    /// An explicit rule unchanged at the same scope may be retained even when its
    /// mother or repository is now unmatched. Clearing the list restores inheritance.
    ///
    /// # Errors
    ///
    /// Rejects new rules for an unmatched mother, invalid scopes and duplicate rules.
    /// A failed replacement rolls back without invalidating the caller's transaction.
    pub async fn replace(self, flags: &[FlagSpec]) -> Result<(), CheckRulesError> {
        if self.rules == flags {
            return Ok(());
        }
        if flags.iter().any(|flag| flag.kind != FlagKind::Check) {
            return Err(CheckRulesError::InvalidKind);
        }
        let mut savepoint = self.tx.begin().await?;
        let result = replace_locked(
            &mut savepoint,
            self.project_id,
            self.package,
            &self.rules,
            flags,
        )
        .await;
        pool::finish(savepoint, result).await
    }
}

async fn replace_locked(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package: &PackageName,
    previous: &[FlagSpec],
    flags: &[FlagSpec],
) -> Result<(), CheckRulesError> {
    fn value(flag: &FlagSpec) -> (Option<&RepoName>, Option<&Arch>, FlagState) {
        (flag.repository.as_ref(), flag.arch.as_ref(), flag.state)
    }
    let previous: HashSet<_> = previous.iter().map(value).collect();
    if flags.iter().any(|flag| !previous.contains(&value(flag))) {
        // The planner encodes the mother before the first colon. Flavors
        // count once per origin; distinct recipe origins are ambiguous.
        let matched = sqlx::query_scalar!(
            r#"SELECT count(DISTINCT (unit.layer, unit.recipe_path)) = 1 AS "matched!"
               FROM repositories repo
               JOIN yocto_targets target ON target.repository_id = repo.id
               JOIN yocto_plan_units unit ON unit.plan_id = target.current_plan_id
               WHERE repo.project_id = $1 AND split_part(unit.unit, ':', 1) = $2"#,
            project_id,
            package.as_str(),
        )
        .fetch_one(&mut **tx)
        .await?;
        if !matched {
            return Err(CheckRulesError::UnmatchedPackage(package.clone()));
        }
    }
    sqlx::query!(
        "DELETE FROM yocto_package_check_rules WHERE project_id = $1 AND package_name = $2",
        project_id,
        package.as_str(),
    )
    .execute(&mut **tx)
    .await?;
    for (position, flag) in flags.iter().enumerate() {
        insert_flag(
            tx,
            project_id,
            package,
            i32::try_from(position).map_err(MetaError::from)?,
            flag,
            previous.contains(&value(flag)),
        )
        .await?;
    }
    Ok(())
}

async fn insert_flag(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package: &PackageName,
    position: i32,
    flag: &FlagSpec,
    retained: bool,
) -> Result<(), CheckRulesError> {
    let inserted = sqlx::query!(
        "INSERT INTO yocto_package_check_rules (project_id, package_name, state, repository, arch, position)
         SELECT $1, $2, $3, $4, $5, $6
         WHERE $7 OR $4::text IS NULL OR EXISTS (
             SELECT 1 FROM repositories WHERE project_id = $1 AND name = $4
         )",
        project_id,
        package.as_str(),
        flag.state.as_str(),
        flag.repository.as_ref().map(RepoName::as_str),
        flag.arch.as_ref().map(Arch::as_str),
        position,
        retained,
    )
    .execute(&mut **tx)
    .await
    .map_err(|error| match (constraint(&error), &flag.arch) {
        (Some("yocto_package_check_rules_scope_key"), _) => MetaError::DuplicateFlag,
        (Some("yocto_package_check_rules_arch_fk"), Some(arch)) => {
            MetaError::UnknownArch(arch.clone())
        }
        _ => error.into(),
    })?;
    if inserted.rows_affected() == 0
        && let Some(repository) = &flag.repository
    {
        return Err(MetaError::UnknownRepository(repository.clone()).into());
    }
    Ok(())
}
