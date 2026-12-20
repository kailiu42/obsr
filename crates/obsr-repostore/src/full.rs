//! Incremental `:full` catalog and its replayable on-volume view.

mod flags;
mod select;
mod solv;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result, ensure};
use obsr_db::build::binaries::{BinaryFile, BinaryRepository, FullChange, FullEntry, PgBinaries};
use obsr_db::build::transfers::{Selection as TransferSelection, TransferError};
use obsr_db::build::{Target, describe_target};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_filestore::{ObjectReader, VolumePath};
use obsr_model::types::{FileName, Producer, ProjectKind};
use obsr_solv::PackageOrder;
use sqlx::PgTransaction;

use crate::RepostoreState;
use crate::headers::SUFFIXES;
pub(crate) use flags::base_package;
use select::{Candidate, SelectionKind};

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
type Replacement<'a> = (&'a Producer, Option<&'a [BinaryFile]>);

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
    for &(producer, replacement) in replacements {
        let old = PgBinaries.list_package(tx, target, producer).await?;
        if old.is_empty() && replacement.is_none() {
            continue;
        }
        let files = replacement.unwrap_or_default();
        changes.push((producer, files));
        add_names(&mut names, old.iter().map(|row| &row.file).chain(files));
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let affected: Vec<_> = names.iter().map(String::as_str).collect();
    let previous = PgBinaries
        .resolve_full(tx, target, &affected_paths(&affected)?)
        .await?;

    let mut replaced = before;
    for (producer, files) in changes {
        replaced = PgBinaries
            .replace_package_results(tx, target, producer, files, Some(replaced))
            .await?;
    }
    let rows = PgBinaries.list_by_names(tx, target, &affected).await?;
    let candidates: Vec<_> = rows
        .iter()
        .filter_map(|row| Candidate::new(&row.file, &row.package, row.id))
        .collect();
    let winners = choose(tx, target, candidates, &BTreeSet::new()).await?;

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
                producer: winner.producer.clone(),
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

/// Calculates transfer receipts against a single pinned generation, without touching live rows.
pub(crate) async fn transfer_selections(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    generation: i64,
    replacements: &[(Producer, Vec<BinaryFile>)],
    new_packages: &BTreeSet<&str>,
) -> Result<Vec<Vec<TransferSelection>>> {
    ensure!(
        PgBinaries.full_generation(tx, target).await? == generation,
        TransferError::Conflict
    );
    let replaced: HashMap<_, _> = replacements
        .iter()
        .enumerate()
        .map(|(position, (producer, _))| (producer.as_str(), position))
        .collect();
    let mut names = BTreeSet::new();
    for (producer, files) in replacements {
        let old = PgBinaries.list_package(tx, target, producer).await?;
        add_names(&mut names, old.iter().map(|row| &row.file).chain(files));
    }
    let mut changes = vec![Vec::new(); replacements.len()];
    if names.is_empty() {
        return Ok(changes);
    }
    let affected: Vec<_> = names.iter().map(String::as_str).collect();
    let mut previous: BTreeMap<_, _> = PgBinaries
        .resolve_full(tx, target, &affected_paths(&affected)?)
        .await?
        .into_iter()
        .map(|row| (row.name, row.binary.id))
        .collect();
    let rows = PgBinaries.list_by_names(tx, target, &affected).await?;
    let mut candidates: Vec<_> = rows
        .iter()
        .filter(|row| !replaced.contains_key(row.package.as_str()))
        .filter_map(|row| Candidate::new(&row.file, &row.package, row.id))
        .collect();
    candidates.extend(replacements.iter().flat_map(|(producer, files)| {
        // Staged files do not have a destination binary ID yet.
        files
            .iter()
            .filter_map(|file| Candidate::new(file, producer, 0))
    }));
    for winner in choose(tx, target, candidates, new_packages)
        .await?
        .into_values()
    {
        let name = select::full_name(&winner.header.name, winner.suffix)?;
        name.as_str().parse::<VolumePath>()?;
        let old = previous.remove(&name);
        if let Some(&position) = replaced.get(winner.producer.as_str()) {
            changes[position].push(TransferSelection::Output {
                name,
                filename: winner.file.filename.clone(),
            });
        } else if old != Some(winner.id) {
            changes[0].push(TransferSelection::Existing {
                name,
                binary_id: winner.id,
            });
        }
    }
    changes[0].extend(
        previous
            .into_keys()
            .map(|name| TransferSelection::Remove { name }),
    );
    Ok(changes)
}

fn add_names<'a>(names: &mut BTreeSet<String>, files: impl Iterator<Item = &'a BinaryFile>) {
    for file in files {
        if let Some((header, _)) = Candidate::header(file) {
            names.insert(header.name.clone());
        }
    }
}

fn affected_paths(affected: &[&str]) -> Result<Vec<FileName>> {
    let mut paths = Vec::with_capacity(affected.len() * SUFFIXES.len());
    for name in affected {
        for suffix in SUFFIXES {
            paths.push(select::full_name(name, suffix)?);
        }
    }
    Ok(paths)
}

async fn choose<'a>(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    mut candidates: Vec<Candidate<'a>>,
    new_packages: &BTreeSet<&str>,
) -> Result<BTreeMap<(&'a str, SelectionKind), Candidate<'a>>> {
    let mut order = PackageOrder::Standard;
    if candidates
        .iter()
        .any(|candidate| candidate.producer.as_package().is_some())
    {
        let info = describe_target(tx, target)
            .await?
            .context("build target disappeared during import")?;
        let project = PgProjects.load_meta(tx, info.project_id).await?;
        if project.fields.kind == ProjectKind::MaintenanceRelease {
            order = PackageOrder::MaintenanceRelease;
        }
        let enabled = flags::enabled_producers(
            tx,
            &info,
            &project.children.flags,
            &candidates,
            new_packages,
        )
        .await?;
        candidates.retain(|candidate| flags::use_for_build(candidate.producer, &enabled));
    }
    Ok(select::select(order, candidates))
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
