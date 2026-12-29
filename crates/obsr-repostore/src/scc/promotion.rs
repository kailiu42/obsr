//! Replays the legacy projection of a committed SCC promotion.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use obsr_db::{
    build::{
        SchedulerEpoch, Target,
        binaries::{BinaryRepository as _, PgBinaries},
        jobs::JobAttempt,
        meta::{BuildMeta, BuildMetaRepository as _, PgBuildMeta},
        prpa_state::{PgPrpaState, PrpaStateRepository as _},
        scc::{SccError, ledger, promotion::PromotionInstall, views},
        success_meta::{PgSuccessMeta, SuccessMetaRepository as _},
    },
    events::{self, NewEvent},
    source::{
        prjconf::{PgProjectConfigs, ProjectConfigRepository as _},
        projects::{PgProjects, ProjectRepository as _},
        revisions::{PgSources, SourceRepository as _},
    },
};
use obsr_filestore::{StoreError, Volume, VolumePath, layout::RepoLayout};
use obsr_model::{
    events::{EventPayload, RepoScanV1},
    scc::{ArtifactRef, RunState, ViewRevision},
    types::{MultibuildName, Producer, Prpa},
};
use obsr_storage_client::scc::Promotion;
use serde::{Deserialize, Serialize};
use sqlx::PgTransaction;

use crate::{
    Repostore, RepostoreHandle, RepostoreState, full,
    importer::{
        candidate::{self, Manifest},
        journal, recovery,
    },
};

pub(crate) use obsr_filestore::layout::SCC_PROMOTION_DIRECTORY as DIRECTORY;
const INTENT: &str = "intent.json";

enum PromotionNotice<'a> {
    None,
    Finished(NewEvent<'a>),
    Rescan(&'a Prpa, &'a Promotion),
}

#[derive(Deserialize, Serialize)]
struct Intent {
    view: ViewRevision,
    pin: i64,
    packages: Vec<MultibuildName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unchanged: Vec<MultibuildName>,
    complete: bool,
}

async fn load(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    target: &Target,
    revision: ViewRevision,
) -> Result<Manifest> {
    let reference = views::read_view(tx, target, revision)
        .await?
        .context("SCC view no longer available")?;
    candidate::load_view(&state.volume, &reference).await
}

/// A repository snapshot resolved against a single stable and, optionally, private view.
pub struct Snapshot {
    /// Stable revision on which the solve is based.
    pub stable: Option<ViewRevision>,
    /// Candidate revision for this component, if it has new results.
    pub candidate: Option<ViewRevision>,
    /// Changed producers, their immutable artifacts, and their success metadata.
    pub packages: std::collections::BTreeMap<MultibuildName, SnapshotPackage>,
}

/// Package data for the scheduler to merge into its normal solver input.
pub struct SnapshotPackage {
    /// Indexed files with the immutable bytes that back their entries.
    pub files: Vec<(
        obsr_db::build::binaries::BinaryFile,
        obsr_model::scc::ArtifactRef,
    )>,
    /// Success metadata from the same version; a transfer need not have one.
    pub success: Option<obsr_db::build::success_meta::SuccessMeta>,
}

pub(super) struct SnapshotViews {
    pub(super) stable: Option<ViewRevision>,
    pub(super) candidate: Option<ViewRevision>,
    pub(super) packages: BTreeMap<MultibuildName, candidate::Package>,
    pub(super) changed: BTreeSet<MultibuildName>,
    pub(super) last: BTreeMap<MultibuildName, candidate::Unchanged>,
}

pub(super) async fn snapshot_views(
    state: &RepostoreState,
    scheduler: &SchedulerEpoch,
    target: &Target,
    run: Option<ledger::RunVersion>,
) -> Result<SnapshotViews> {
    let _import = state.import_lock(target).lock_owned().await;
    recovery::repair_target(state, target).await?;
    let mut tx = state.db.pool().begin().await?;
    obsr_db::build::scc::lock_targets(&mut tx, scheduler, std::slice::from_ref(target)).await?;
    let (stable, mut manifest) = match stable(state, &mut tx, target).await? {
        Some((revision, manifest)) => (Some(revision), manifest),
        None => (None, Manifest::default()),
    };
    let candidate = if let Some(version) = run {
        let run = ledger::read_run(&mut tx, target, version.id)
            .await?
            .ok_or(SccError::Stale)?;
        ensure!(
            run.version == version && run.state == RunState::Running,
            SccError::Stale
        );
        run.candidate_view
    } else {
        None
    };
    let mut changed = BTreeSet::new();
    let mut last = BTreeMap::new();
    if let Some(revision) = candidate {
        let overlay = load(state, &mut tx, target, revision).await?;
        // The solve must see current stable siblings even when its candidate
        // was built from a previous base. Rebase independently checks that
        // the current stable pointer still matches what that solve saw.
        changed.extend(overlay.packages.keys().cloned());
        manifest.packages.extend(overlay.packages);
        last = overlay.unchanged;
    }
    tx.commit().await?;
    Ok(SnapshotViews {
        stable,
        candidate,
        packages: manifest.packages,
        changed,
        last,
    })
}

pub(crate) async fn stable(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    target: &Target,
) -> Result<Option<(ViewRevision, Manifest)>> {
    let Some(pin) = views::pin_stable(tx, target, views::PinKind::Reader).await? else {
        return Ok(None);
    };
    let manifest = load(state, tx, target, pin.revision).await?;
    views::release_pin(tx, pin.id).await?;
    Ok(Some((pin.revision, manifest)))
}

pub(crate) async fn wipe(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    target: &Target,
    packages: &[MultibuildName],
) -> Result<()> {
    let Some((revision, mut manifest)) = stable(state, tx, target).await? else {
        return Ok(());
    };
    let pin = super::prepare(state).await?;
    for package in packages {
        manifest.packages.remove(package);
        manifest.unchanged.remove(package);
    }
    let reference = candidate::store_view(&state.volume, &manifest).await?;
    let new = views::create_view(
        tx,
        target,
        views::ViewKind::Ordinary,
        Some(revision),
        &reference,
    )
    .await?;
    views::publish_ordinary_with_writer(tx, target, Some(revision), new).await?;
    pin.release_in(tx).await?;
    Ok(())
}

pub(crate) async fn advance_volatile(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    target: &Target,
) -> Result<()> {
    let Some(view) = views::pin_stable(tx, target, views::PinKind::Reader).await? else {
        return Ok(());
    };
    let reference = views::read_view(tx, target, view.revision)
        .await?
        .context("stable SCC view has no manifest")?;
    // Volatile files remain in the ordinary catalog, but changing them
    // invalidates a component's merge base just like a package update.
    let pin = super::prepare(state).await?;
    let base = Some(view.revision);
    let revision =
        views::create_view(tx, target, views::ViewKind::Ordinary, base, &reference).await?;
    views::publish_ordinary_with_writer(tx, target, base, revision).await?;
    views::release_pin(tx, view.id).await?;
    pin.release_in(tx).await?;
    Ok(())
}

impl RepostoreHandle {
    /// Reattaches a component's private overlay after the scheduler revalidates
    /// its exact inputs against a newly published stable revision.
    ///
    /// Only the private overlay is reused; this never changes the stable
    /// pointer. The scheduler must rerun solving before calling.
    ///
    /// # Errors
    ///
    /// Returns an error if the scheduler's run or stable revision changed.
    pub(super) async fn rebase_scc_candidate(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
        run: ledger::RunVersion,
        expected: Option<ViewRevision>,
    ) -> Result<ledger::RunVersion> {
        let state = self;
        let mut tx = state.db.pool().begin().await?;
        obsr_db::build::scc::lock_targets(&mut tx, scheduler, std::slice::from_ref(target)).await?;
        let record = ledger::read_run(&mut tx, target, run.id)
            .await?
            .ok_or(SccError::Stale)?;
        ensure!(
            record.version == run && record.state == RunState::Running,
            SccError::Stale
        );
        let pin = super::prepare(state).await?;
        let candidate = if let Some(revision) = record.candidate_view {
            let reference = views::read_view(&mut tx, target, revision)
                .await?
                .ok_or(SccError::Stale)?;
            Some(
                views::create_view(
                    &mut tx,
                    target,
                    views::ViewKind::Candidate,
                    expected,
                    &reference,
                )
                .await?,
            )
        } else {
            None
        };
        let members = ledger::run_members(&mut tx, target, run.id)
            .await?
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<MultibuildName>, _>>()?;
        let [successor]: [ledger::RunVersion; 1] = ledger::reconcile(
            &mut tx,
            scheduler,
            target,
            expected,
            &[run],
            &[ledger::Component {
                key: &record.component,
                graph_hash: &record.graph_hash,
                members: &members,
                candidate,
            }],
        )
        .await?
        .try_into()
        .map_err(|_| SccError::Conflict)?;
        pin.release_in(&mut tx).await?;
        tx.commit().await?;
        Ok(successor)
    }

    pub(super) async fn rollback_scc_policy(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
    ) -> Result<u64> {
        let _import = self.import_lock(target).lock_owned().await;
        let mut tx = self.db.pool().begin().await?;
        let retired = ledger::invalidate_policy(&mut tx, scheduler, target).await?;
        tx.commit().await?;
        recovery::repair_target(self, target).await?;
        Ok(retired)
    }

    pub(super) async fn promote_scc_for_scheduler(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
        guard: ledger::Guard,
        prpa: &Prpa,
        promotion: &Promotion,
    ) -> Result<ViewRevision> {
        self.promote_and_project(
            scheduler,
            target,
            guard,
            PromotionNotice::Rescan(prpa, promotion),
            replay,
        )
        .await
    }
}

impl Repostore {
    /// Reattaches the exact run after solving against `expected`.
    ///
    /// # Errors
    ///
    /// Returns an error if the scheduler is fenced or the run or stable revision changed.
    pub async fn rebase_scc_candidate(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
        run: ledger::RunVersion,
        expected: Option<ViewRevision>,
    ) -> Result<ledger::RunVersion> {
        self.state
            .rebase_scc_candidate(scheduler, target, run, expected)
            .await
    }

    /// Freezes a component without changing its stable publication.
    ///
    /// The persisted policy selects whether a wave-limit stop retains or discards
    /// the candidate. Diagnostic state is retained in either case.
    ///
    /// # Errors
    ///
    /// Returns an error for stale state, premature exhaustion, or failed persistence.
    pub async fn stop_scc(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
        guard: ledger::Guard,
        stop: ledger::Stop,
        diagnostic: &serde_json::Value,
    ) -> Result<RunState> {
        let mut tx = self.state.db.pool().begin().await?;
        let result = ledger::stop(&mut tx, scheduler, target, guard, stop, diagnostic).await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Fences runs from the previous policy and repairs the last stable projection.
    ///
    /// Switch the project policy before calling. This operation does not restore
    /// old artifacts or change the stable revision.
    ///
    /// # Errors
    ///
    /// Returns an error if the scheduler is fenced or the projection cannot be repaired.
    pub async fn rollback_scc_policy(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
    ) -> Result<u64> {
        self.state.rollback_scc_policy(scheduler, target).await
    }

    /// Captures the exact overlay for a scheduler-authorized component solve.
    ///
    /// Producers not in the overlay come from the ordinary catalog, with the
    /// usual solver generation check. Passing no run never exposes candidates.
    ///
    /// # Errors
    ///
    /// Returns an error on a fenced scheduler, stale run, or unreadable reference.
    pub async fn scc_snapshot(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
        run: Option<ledger::RunVersion>,
    ) -> Result<Snapshot> {
        let snapshot = snapshot_views(&self.state, scheduler, target, run).await?;
        Ok(Snapshot {
            stable: snapshot.stable,
            candidate: snapshot.candidate,
            packages: snapshot
                .packages
                .into_iter()
                .map(|(name, package)| {
                    (
                        name,
                        SnapshotPackage {
                            files: package
                                .files
                                .into_iter()
                                .map(candidate::File::into_parts)
                                .collect(),
                            success: package.metadata.map(|meta| meta.into_parts().0),
                        },
                    )
                })
                .collect(),
        })
    }

    /// Installs a solver-confirmed SCC fixed point without replacing other components.
    ///
    /// The caller must have revalidated the component's inputs against `guard.stable`.
    /// Supply a repository-finished event only when the ordinary finish gate also holds.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixed point has changed, the scheduler was fenced,
    /// or durable repository publication fails.
    pub async fn promote_scc(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
        guard: ledger::Guard,
        repository_finished: Option<NewEvent<'_>>,
    ) -> Result<ViewRevision> {
        self.state
            .promote_and_project(
                scheduler,
                target,
                guard,
                repository_finished.map_or(PromotionNotice::None, PromotionNotice::Finished),
                replay,
            )
            .await
    }

    #[cfg(test)]
    pub(crate) async fn interrupt_scc_projection(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
        guard: ledger::Guard,
    ) -> Result<ViewRevision> {
        self.state
            .promote_and_project(
                scheduler,
                target,
                guard,
                PromotionNotice::None,
                async |_, _, _| anyhow::bail!("interrupted after committing SCC promotion"),
            )
            .await
    }
}

impl RepostoreHandle {
    async fn promote_and_project(
        &self,
        scheduler: &SchedulerEpoch,
        target: &Target,
        guard: ledger::Guard,
        notice: PromotionNotice<'_>,
        project: impl AsyncFnOnce(&RepostoreState, &Target, &VolumePath) -> Result<()>,
    ) -> Result<ViewRevision> {
        let state = self;
        let _import = state.import_lock(target).lock_owned().await;
        recovery::repair_target(state, target).await?;
        let _view = state.view_lock(target).write_owned().await;
        let mut tx = state.db.pool().begin().await?;
        if let PromotionNotice::Rescan(_, basis) = &notice {
            validate_basis(&mut tx, scheduler, target, basis).await?;
        } else {
            obsr_db::build::scc::lock_targets(&mut tx, scheduler, std::slice::from_ref(target))
                .await?;
        }
        let run = ledger::read_run(&mut tx, target, guard.run.id)
            .await?
            .ok_or(SccError::Stale)?;
        ensure!(
            run.version == guard.run && run.base_view == guard.stable,
            SccError::Conflict
        );
        let (expected, mut merged) = match stable(state, &mut tx, target).await? {
            Some((revision, manifest)) => (Some(revision), manifest),
            None => (None, Manifest::default()),
        };
        ensure!(expected == guard.stable, SccError::Conflict);
        let mut candidate = match run.candidate_view {
            Some(revision) => load(state, &mut tx, target, revision).await?,
            None => Manifest::default(),
        };
        let members: Vec<MultibuildName> = ledger::run_members(&mut tx, target, run.version.id)
            .await?
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_, _>>()?;
        let mut packages = Vec::new();
        let mut unchanged = Vec::new();
        for name in &members {
            let package = candidate.packages.remove(name);
            if let Some(attempt) = candidate.unchanged.remove(name) {
                merged.unchanged.insert(name.clone(), attempt);
                if package.is_none() {
                    unchanged.push(name.clone());
                }
            } else if package.is_some() {
                merged.unchanged.remove(name);
            }
            if let Some(package) = package {
                merged.packages.insert(name.clone(), package);
                packages.push(name.clone());
            }
        }
        let pin = super::prepare(state).await?;
        let reference = candidate::store_view(&state.volume, &merged).await?;
        let view = views::create_view(
            &mut tx,
            target,
            views::ViewKind::Candidate,
            expected,
            &reference,
        )
        .await?;
        let components = [ledger::Component {
            key: &run.component,
            graph_hash: &run.graph_hash,
            members: &members,
            candidate: Some(view),
        }];
        let [run]: [ledger::RunVersion; 1] = ledger::reconcile(
            &mut tx,
            scheduler,
            target,
            expected,
            &[run.version],
            &components,
        )
        .await?
        .try_into()
        .map_err(|_| SccError::Conflict)?;

        let journal_pin = views::pin_view(&mut tx, target, view, views::PinKind::Rollback)
            .await?
            .context("new SCC promotion view unavailable")?;
        let intent = Intent {
            view,
            pin: journal_pin.0,
            packages,
            unchanged,
            complete: false,
        };
        let path = RepoLayout::tmp(target.repository_id, &target.arch)?.join(DIRECTORY)?;
        write_intent(state, &path, &intent).await?;
        state.mark_unsettled(target);
        update_catalog(&mut tx, target, &merged, &intent).await?;
        let installs = intent
            .packages
            .iter()
            .map(|member| {
                let meta = merged
                    .packages
                    .get(member)
                    .and_then(|package| package.metadata.as_ref())
                    .context("SCC promotion is missing a successful attempt")?
                    .success_meta();
                Ok(PromotionInstall {
                    member,
                    job: JobAttempt {
                        id: meta.job_id,
                        attempt: meta.job_attempt,
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let repository_finished = if let PromotionNotice::Finished(event) = notice {
            Some(event)
        } else {
            PgPrpaState
                .mark_dirty(&mut tx, scheduler, std::slice::from_ref(target))
                .await?;
            None
        };
        ledger::promote(
            &mut tx,
            scheduler,
            target,
            ledger::Guard {
                run,
                stable: expected,
            },
            view,
            &installs,
            repository_finished,
        )
        .await?;
        if let PromotionNotice::Rescan(prpa, _) = notice {
            let payload = serde_json::to_value(RepoScanV1::new(prpa.clone()))?;
            events::append(
                &mut tx,
                &NewEvent {
                    kind: RepoScanV1::TYPE,
                    version: RepoScanV1::VERSION.try_into()?,
                    payload: &payload,
                },
            )
            .await?;
        }
        pin.release_in(&mut tx).await?;
        tx.commit().await?;
        project(state, target, &path).await?;
        state.mark_settled(target);
        Ok(view)
    }
}

async fn validate_basis(
    tx: &mut PgTransaction<'_>,
    scheduler: &SchedulerEpoch,
    target: &Target,
    basis: &Promotion,
) -> Result<()> {
    ensure!(
        basis.repositories.contains_key(&target.repository_id),
        SccError::InvalidInput
    );
    scheduler.fence(tx).await?;
    for (&project, config) in &basis.configs {
        PgProjects.lock(tx, project).await?;
        let live = PgProjectConfigs.get(tx, project, None).await?;
        ensure!(
            live.as_ref()
                .map(|revision| revision.content.as_str())
                .filter(|text| !text.is_empty())
                == config.as_deref(),
            SccError::Conflict
        );
    }
    for (&id, (rev, content)) in &basis.source_heads {
        let actual = PgSources.lock_for_commit(tx, id).await?;
        ensure!(
            actual
                .as_ref()
                .is_some_and(|head| head.rev == *rev && &head.srcmd5 == content),
            SccError::Conflict
        );
    }
    let targets: Vec<_> = basis
        .repositories
        .keys()
        .map(|&repository_id| Target {
            repository_id,
            arch: target.arch.clone(),
        })
        .collect();
    obsr_db::build::scc::lock_targets(tx, scheduler, &targets).await?;
    for repo in targets {
        let generation = PgBinaries.full_generation(tx, &repo).await?;
        ensure!(
            u64::try_from(generation)? == basis.repositories[&repo.repository_id],
            SccError::Conflict
        );
    }
    Ok(())
}

async fn update_catalog(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    manifest: &Manifest,
    intent: &Intent,
) -> Result<()> {
    let mut files = Vec::with_capacity(intent.packages.len());
    for name in &intent.packages {
        let package = manifest
            .packages
            .get(name)
            .context("missing merged SCC package")?;
        let meta = package
            .metadata
            .as_ref()
            .context("SCC candidate missing success metadata")?
            .success_meta();
        if let Some(attempt) = manifest.unchanged.get(name) {
            PgBuildMeta.put(tx, target, name, &attempt.metadata).await?;
        } else {
            PgBuildMeta
                .put(
                    tx,
                    target,
                    name,
                    &BuildMeta {
                        srcmd5: meta.srcmd5.clone(),
                        meta_md5: meta.meta_md5.clone(),
                        is_fake: false,
                        contents: meta.contents.clone(),
                        job_id: meta.job_id,
                        job_attempt: meta.job_attempt,
                        consecutive_failures: 0,
                    },
                )
                .await?;
        }
        PgSuccessMeta.put(tx, target, name, meta).await?;
        files.push((
            Producer::from(name.clone()),
            package
                .files
                .iter()
                .map(|file| file.binary().clone())
                .collect::<Vec<_>>(),
        ));
    }
    for name in &intent.unchanged {
        let attempt = manifest
            .unchanged
            .get(name)
            .context("missing merged unchanged attempt")?;
        PgBuildMeta.put(tx, target, name, &attempt.metadata).await?;
    }
    if !files.is_empty() {
        let replacements: Vec<_> = files
            .iter()
            .map(|(producer, files)| (producer, Some(files.as_slice())))
            .collect();
        full::replace_many(tx, target, &replacements).await?;
    }
    Ok(())
}

pub(crate) async fn replay(
    state: &RepostoreState,
    target: &Target,
    path: &VolumePath,
) -> Result<()> {
    let reader = match state.volume.open_object(&path.join(INTENT)?).await {
        Ok(reader) => reader,
        Err(obsr_filestore::StoreError::NotFound) => {
            state.volume.remove_tree(path).await?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let size = reader.len();
    ensure!(
        size <= obsr_storage_client::scc::MAX_VIEW_MANIFEST_BYTES as u64,
        "SCC promotion intent exceeds its storage limit"
    );
    let bytes = journal::read_prefix(reader, size).await?;
    let mut intent: Intent = serde_json::from_slice(&bytes)?;
    if intent.complete {
        let mut conn = state.db.pool().acquire().await?;
        views::release_pin(&mut conn, views::ViewPinId(intent.pin)).await?;
        state.volume.remove_tree(path).await?;
        return Ok(());
    }
    let reference = {
        let mut conn = state.db.pool().acquire().await?;
        let Some(reference) = views::read_view(&mut conn, target, intent.view).await? else {
            state.volume.remove_tree(path).await?;
            return Ok(());
        };
        reference
    };
    let view = candidate::load_view(&state.volume, &reference).await?;
    let volume = &state.volume;
    let id = target.repository_id;
    let arch = &target.arch;
    let dir = path.join("package")?;
    for name in &intent.packages {
        let package = view
            .packages
            .get(name)
            .context("committed SCC package unavailable")?;
        let metadata = package
            .metadata
            .as_ref()
            .context("committed SCC metadata unavailable")?;
        let meta = metadata.success_meta();
        volume.remove_tree(&dir).await?;
        volume.ensure_tree(&dir).await?;
        for file in &package.files {
            volume
                .link_replace(
                    &candidate::object_path(&file.artifact)?,
                    &dir.join(file.binary().filename.as_str())?,
                )
                .await?;
        }
        let marker = format!("{}/{}", meta.job_id, meta.job_attempt);
        journal::write(volume, &dir.join(".success-job")?, marker.as_bytes()).await?;
        let external = if let Some(attempt) = view.unchanged.get(name) {
            attempt.project_attempt(volume, &dir).await?;
            attempt.external.as_ref()
        } else {
            journal::write(volume, &dir.join(".job")?, marker.as_bytes()).await?;
            project_object(volume, package.log.as_ref(), &dir.join("logfile")?).await?;
            metadata.external.as_ref()
        };
        volume
            .replace_tree(&dir, &RepoLayout::package(id, arch, name)?)
            .await?;
        project_object(volume, external, &RepoLayout::meta(id, arch, name)?).await?;
        project_object(
            volume,
            metadata.external.as_ref(),
            &RepoLayout::success_meta(id, arch, name)?,
        )
        .await?;
        project_object(
            volume,
            package.log.as_ref(),
            &RepoLayout::success_log(id, arch, name)?,
        )
        .await?;
        volume
            .remove_file(&RepoLayout::failure_log(id, arch, name)?)
            .await?;
    }
    for name in &intent.unchanged {
        let attempt = view
            .unchanged
            .get(name)
            .context("committed unchanged attempt unavailable")?;
        let package = RepoLayout::package(id, arch, name)?;
        volume.remove_tree(&dir).await?;
        match volume.snapshot_tree(&package, &dir).await {
            Ok(()) => {
                let mut conn = state.db.pool().acquire().await?;
                journal::inherit_success_marker(
                    volume,
                    &mut conn,
                    target,
                    name,
                    &dir.join(".success-job")?,
                )
                .await?;
            }
            Err(StoreError::NotFound) => volume.ensure_tree(&dir).await?,
            Err(error) => return Err(error.into()),
        }
        attempt.project_attempt(volume, &dir).await?;
        volume.replace_tree(&dir, &package).await?;
        project_object(
            volume,
            attempt.external.as_ref(),
            &RepoLayout::meta(id, arch, name)?,
        )
        .await?;
        volume
            .remove_file(&RepoLayout::failure_log(id, arch, name)?)
            .await?;
    }
    full::ensure(state, target).await?;
    intent.complete = true;
    write_intent(state, path, &intent).await?;
    let mut conn = state.db.pool().acquire().await?;
    views::release_pin(&mut conn, views::ViewPinId(intent.pin)).await?;
    state.volume.remove_tree(path).await?;
    Ok(())
}

async fn project_object(
    volume: &Volume,
    reference: Option<&ArtifactRef>,
    destination: &VolumePath,
) -> Result<()> {
    if let Some(reference) = reference {
        volume
            .link_replace(&candidate::object_path(reference)?, destination)
            .await?;
    } else {
        volume.remove_file(destination).await?;
    }
    Ok(())
}

async fn write_intent(state: &RepostoreState, path: &VolumePath, intent: &Intent) -> Result<()> {
    let bytes = serde_json::to_vec(intent)?;
    ensure!(
        bytes.len() <= obsr_storage_client::scc::MAX_VIEW_MANIFEST_BYTES,
        "SCC promotion intent exceeds its storage limit"
    );
    journal::write(&state.volume, &path.join(INTENT)?, &bytes).await
}
