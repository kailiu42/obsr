//! Incremental `:full` catalog and its replayable on-volume view.

mod flags;
mod select;
mod solv;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use obsr_db::build::binaries::{BinaryFile, BinaryRepository, FullChange, FullEntry, PgBinaries};
use obsr_db::build::{Target, describe_target};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_filestore::{ObjectReader, VolumePath};
use obsr_model::types::{FileName, MultibuildName, Producer, ProjectKind};
use obsr_solv::PackageOrder;
use sqlx::PgTransaction;

use crate::RepostoreState;
use select::Candidate;

/// Previously committed generation and exactly the selections changed by this import.
pub(crate) struct Delta {
    before: i64,
    after: i64,
    removed: Vec<FileName>,
    selected: Vec<Selection>,
}

struct Selection {
    name: FileName,
    producer: Producer,
    filename: FileName,
    size: u64,
}

/// `None` wipes an existing result; `Some` imports a result even if it has no binaries.
type Replacement<'a> = (&'a MultibuildName, Option<&'a [BinaryFile]>);

/// Reconcile all affected names once, after replacing every producer in the batch.
///
/// Call under the target lock. A catalog generation conflict must roll back the caller's
/// transaction before retrying.
pub(crate) async fn replace_many(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    replacements: &[Replacement<'_>],
) -> Result<Option<Delta>> {
    let before = PgBinaries.full_generation(tx, target).await?;
    let mut names = BTreeSet::new();
    let mut changes = Vec::new();
    for &(package, replacement) in replacements {
        let producer = Producer::from(package.clone());
        let old = PgBinaries.list_package(tx, target, &producer).await?;
        if old.is_empty() && replacement.is_none() {
            continue;
        }
        let files = replacement.unwrap_or_default();
        changes.push((producer, files));
        for file in old.iter().map(|row| &row.file).chain(files) {
            if let Some((header, _)) = Candidate::header(file) {
                names.insert(header.name.clone());
            }
        }
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let affected: Vec<_> = names.iter().map(String::as_str).collect();
    let mut affected_paths = Vec::with_capacity(affected.len() * select::SUFFIXES.len());
    for name in &affected {
        for suffix in select::SUFFIXES {
            affected_paths.push(select::full_name(name, suffix)?);
        }
    }
    let previous = PgBinaries.resolve_full(tx, target, &affected_paths).await?;

    let mut replaced = before;
    for (producer, files) in changes {
        replaced = PgBinaries
            .replace_package_results(tx, target, &producer, files, Some(replaced))
            .await?;
    }
    let rows = PgBinaries.list_by_names(tx, target, &affected).await?;
    let mut candidates = Vec::new();
    for row in &rows {
        // OBSR-123: Uploaded binaries need their own :full selection rules.
        let Some(package) = row.package.as_package() else {
            bail!("cannot select :full candidate {} from _volatile", row.id);
        };
        if let Some(candidate) = Candidate::new(&row.file, package, row.id) {
            candidates.push(candidate);
        }
    }
    let mut order = PackageOrder::Standard;
    if !candidates.is_empty() {
        let info = describe_target(tx, target)
            .await?
            .context("build target disappeared during import")?;
        let project = PgProjects.load_meta(tx, info.project_id).await?;
        if project.fields.kind == ProjectKind::MaintenanceRelease {
            order = PackageOrder::MaintenanceRelease;
        }
        let enabled =
            flags::enabled_producers(tx, &info, &project.children.flags, &candidates).await?;
        candidates.retain(|candidate| enabled.contains(flags::base_package(candidate.producer)));
    }
    let winners = select::select(order, candidates)?;

    let mut previous: BTreeMap<_, _> = previous
        .into_iter()
        .map(|row| (row.name, row.binary.id))
        .collect();
    let mut changes = Vec::new();
    let mut selected = Vec::new();
    for winner in winners.into_values() {
        let name = select::full_name(&winner.header.name, winner.suffix)?;
        // Do not commit a selection that cannot be materialized as a volume entry.
        name.as_str().parse::<VolumePath>()?;
        if previous.remove(&name) != Some(winner.id) {
            changes.push(FullChange::Select(FullEntry {
                name: name.clone(),
                binary_id: winner.id,
            }));
            selected.push(Selection {
                name,
                producer: Producer::from(winner.producer.clone()),
                filename: winner.file.filename.clone(),
                size: winner.file.size,
            });
        }
    }
    let removed: Vec<_> = previous.into_keys().collect();
    changes.extend(removed.iter().cloned().map(FullChange::Remove));
    let after = PgBinaries
        .update_full_entries(tx, target, &changes, replaced)
        .await?;
    Ok(Some(Delta {
        before,
        after,
        removed,
        selected,
    }))
}

/// Publishes the catalog delta after the caller commits PostgreSQL and installs the package view.
///
/// The caller must hold the view write lock through publication.
pub(crate) async fn apply(state: &RepostoreState, target: &Target, delta: Delta) -> Result<u64> {
    solv::materialize(state, target, Some(delta)).await
}

/// Repairs or creates `:full` and its cache for the current catalog generation.
///
/// The caller must hold the view write lock and finish any pending package-view replay first.
pub(crate) async fn ensure(state: &RepostoreState, target: &Target) -> Result<u64> {
    solv::materialize(state, target, None).await
}

/// Opens the solv cache only if it matches the committed catalog generation.
///
/// The caller must hold the view lock and rule out pending package-view replay.
pub(crate) async fn current(
    state: &RepostoreState,
    target: &Target,
) -> Result<Option<(u64, ObjectReader)>> {
    solv::current(state, target).await
}
