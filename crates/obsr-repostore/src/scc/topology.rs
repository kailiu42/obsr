//! Repartition private SCC results without publishing them or changing generations.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, ensure};
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
};
use obsr_db::build::{
    SchedulerEpoch, Target,
    scc::{SccError, ledger, lock_targets, views},
};
use obsr_model::{
    scc::{RunState, ViewRevision},
    types::MultibuildName,
};
use obsr_storage_client::{
    scc::{Component, ReconcileRequest, RunVersion},
    server::{auth::ServiceCaller, response::ApiError},
};

use super::{
    prepare,
    scheduler::{epoch, invalid_json, operation_error, target_for, version, wire_version},
};
use crate::{
    RepostoreHandle, RepostoreState,
    importer::candidate::{Manifest, load_view, store_view},
};

pub(super) async fn reconcile(
    _caller: ServiceCaller,
    State(state): State<RepostoreHandle>,
    request: Result<Json<ReconcileRequest>, JsonRejection>,
) -> Result<Json<Vec<RunVersion>>, ApiError> {
    let Json(request) = request.map_err(invalid_json)?;
    let target = target_for(&state, &request.prpa, &request.epoch).await?;
    let predecessors: Vec<_> = request.predecessors.into_iter().map(version).collect();
    let runs = reconcile_target(
        &state,
        &epoch(request.epoch),
        &target,
        request.stable,
        &predecessors,
        request.successors,
    )
    .await
    .map_err(operation_error)?;
    Ok(Json(runs.into_iter().map(wire_version).collect()))
}

struct Successor {
    key: String,
    graph_hash: String,
    members: Vec<MultibuildName>,
}

impl TryFrom<Component> for Successor {
    type Error = SccError;

    fn try_from(component: Component) -> Result<Self, SccError> {
        if component.key.is_empty()
            || component.graph_hash.is_empty()
            || component.members.is_empty()
        {
            return Err(SccError::InvalidInput);
        }
        let members = component
            .members
            .into_iter()
            .map(|name| name.try_into().map_err(|_| SccError::InvalidInput))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            key: component.key,
            graph_hash: component.graph_hash,
            members,
        })
    }
}

struct Overlay {
    revision: ViewRevision,
    // The only members this predecessor may contribute, paired with their destination.
    members: Vec<(String, usize)>,
}

async fn reconcile_target(
    state: &RepostoreState,
    epoch: &SchedulerEpoch,
    target: &Target,
    stable: Option<ViewRevision>,
    predecessors: &[ledger::RunVersion],
    successors: Vec<Component>,
) -> Result<Vec<ledger::RunVersion>> {
    let generation = predecessors
        .first()
        .ok_or(SccError::InvalidInput)?
        .generation;
    let mut seen = HashSet::with_capacity(predecessors.len());
    ensure!(
        predecessors
            .iter()
            .all(|run| run.generation == generation && seen.insert(run.id)),
        SccError::InvalidInput
    );
    ensure!(!successors.is_empty(), SccError::InvalidInput);
    let successors = successors
        .into_iter()
        .map(Successor::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    let mut successor_for = HashMap::with_capacity(
        successors
            .iter()
            .map(|successor| successor.members.len())
            .sum(),
    );
    for (index, successor) in successors.iter().enumerate() {
        for member in &successor.members {
            ensure!(
                successor_for.insert(member.as_str(), index).is_none(),
                SccError::InvalidInput
            );
        }
    }

    let mut tx = state.db.pool().begin().await?;
    lock_targets(&mut tx, epoch, std::slice::from_ref(target)).await?;
    // The writer lock keeps this pointer stable through installation. Read its
    // revision without loading any public files or registering a reader root.
    let current = views::pin_stable(&mut tx, target, views::PinKind::Rollback).await?;
    ensure!(
        current.map(|view| view.revision) == stable,
        SccError::Conflict
    );
    if let Some(view) = current {
        views::release_pin(&mut tx, view.id).await?;
    }

    let mut overlays = Vec::new();
    for &expected in predecessors {
        let run = ledger::read_run(&mut tx, target, expected.id)
            .await?
            .filter(|run| run.state == RunState::Running)
            .ok_or(SccError::Stale)?;
        ensure!(run.version == expected, SccError::Conflict);
        let members = ledger::run_members(&mut tx, target, expected.id).await?;
        let mut assigned = run.candidate_view.map(|revision| Overlay {
            revision,
            members: Vec::with_capacity(members.len()),
        });
        for member in members {
            let successor = successor_for
                .remove(member.as_str())
                .ok_or(SccError::InvalidInput)?;
            if let Some(overlay) = &mut assigned {
                overlay.members.push((member, successor));
            }
        }
        overlays.extend(assigned);
    }
    // New members receive no old artifacts. The ledger rejects overlaps and
    // freezes and installs them at the inherited wave, never at wave one.

    let mut candidates = vec![None; successors.len()];
    let pin = if overlays.is_empty() {
        None
    } else {
        let pin = prepare(state).await?;
        let mut manifests: Vec<_> = (0..successors.len()).map(|_| Manifest::default()).collect();
        for overlay in overlays {
            let reference = views::read_view(&mut tx, target, overlay.revision)
                .await?
                .ok_or(SccError::Stale)?;
            let mut manifest = load_view(&state.volume, &reference).await?;
            for (member, successor) in overlay.members {
                let destination = &mut manifests[successor];
                if let Some((name, package)) = manifest.packages.remove_entry(member.as_str()) {
                    destination.packages.insert(name, package);
                }
                if let Some((name, attempt)) = manifest.unchanged.remove_entry(member.as_str()) {
                    destination.unchanged.insert(name, attempt);
                }
            }
            // A predecessor may never hand work for somebody else's member to a successor.
            ensure!(
                manifest.packages.is_empty() && manifest.unchanged.is_empty(),
                SccError::InvalidInput
            );
        }
        for (candidate, manifest) in candidates.iter_mut().zip(manifests) {
            if manifest.packages.is_empty() && manifest.unchanged.is_empty() {
                continue;
            }
            let reference = store_view(&state.volume, &manifest).await?;
            *candidate = Some(
                views::create_view(
                    &mut tx,
                    target,
                    views::ViewKind::Candidate,
                    stable,
                    &reference,
                )
                .await?,
            );
        }
        Some(pin)
    };

    let components: Vec<_> = successors
        .iter()
        .zip(candidates)
        .map(|(successor, candidate)| ledger::Component {
            key: &successor.key,
            graph_hash: &successor.graph_hash,
            members: &successor.members,
            candidate,
        })
        .collect();
    let versions =
        ledger::reconcile(&mut tx, epoch, target, stable, predecessors, &components).await?;
    if let Some(pin) = &pin {
        pin.release_in(&mut tx).await?;
    }
    tx.commit().await?;
    Ok(versions)
}
