use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, ensure};
use obsr_db::build::Target;
use obsr_db::build::jobs::{BuildJobRepository as _, BuildJobState, JobAttempt, PgBuildJobs};
use obsr_db::sign::PgBuildFollowups;
use obsr_db::yocto::results::import_committed;
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::tree::TreeDirectory;
use obsr_filestore::{StoreError, Volume, VolumePath};
use obsr_model::types::{Attempt, JobId, LeaseId};

use crate::{full, state::RepostoreState, transfer, upload, writer};

use super::journal::Journal;
use super::yocto::journal::{DIRECTORY_PREFIX as YOCTO_PREFIX, Journal as YoctoJournal};
use super::yocto::retained;

// WriteIncoming capabilities last at most 24 hours. Leave an extra hour for skew.
const INCOMING_GRACE: Duration = Duration::from_secs(25 * 60 * 60);
const EXPIRED_READ_LIMIT: u32 = 4096;

pub(super) async fn recover(state: &RepostoreState) -> Result<()> {
    let volume = &state.volume;
    let build = "build".parse::<VolumePath>()?;
    for repo in directories(volume, &build).await? {
        let repository_id =
            positive_id(&repo.name).context("invalid repository volume directory")?;
        let repo_path = build.join(&repo.name)?;
        for arch in directories(volume, &repo_path).await? {
            let target = Target {
                repository_id,
                arch: arch.name.try_into()?,
            };
            let lock = state.import_lock(&target);
            let _guard = lock.lock().await;
            if let Err(error) = repair_target(state, &target).await {
                if !error.is::<writer::WriterInFlight>() && !error.is::<transfer::Pending>() {
                    return Err(error);
                }
                tracing::warn!(?target, %error, "deferring repository recovery");
                state.track_retained(&target);
                continue;
            }
            retained::reconcile_logged(state, &target).await;
        }
    }
    sweep_jobs(state).await?;
    let now = SystemTime::now();
    let root = RepoLayout::repository_staging()?;
    for entry in directories(volume, &root).await? {
        if now
            .duration_since(entry.mtime)
            .is_ok_and(|age| age > crate::GC_INTERVAL)
            && let Ok(_guard) = state.staging_lock(entry.name.parse()?).try_lock_owned()
        {
            let path = root.join(&entry.name)?;
            transfer::release_staging_pin(state, &path).await?;
            volume.remove_tree(&path).await?;
        }
    }
    sweep_incoming(state, now).await
}

pub(crate) async fn clear_staging(state: &RepostoreState) -> Result<()> {
    let root = RepoLayout::repository_staging()?;
    for entry in directories(&state.volume, &root).await? {
        transfer::release_staging_pin(state, &root.join(&entry.name)?).await?;
    }
    state.volume.remove_tree(&root).await?;
    Ok(())
}

pub(crate) async fn repair_target(state: &RepostoreState, target: &Target) -> Result<()> {
    if let Some(pending) = pending_repair(state, target).await? {
        repair(state, target, pending).await?;
    }
    Ok(())
}

/// Retries interrupted publication without walking the volume or waiting for active imports.
pub(crate) async fn repair_unsettled(state: &RepostoreState) {
    for target in state.unsettled_targets() {
        if let Ok(_import) = state.import_lock(&target).try_lock_owned()
            && let Err(error) = repair_target(state, &target).await
            && !error.is::<writer::WriterInFlight>()
            && !error.is::<transfer::Pending>()
        {
            tracing::warn!(?target, %error, "repository view remains unsettled");
        }
    }
}

pub(super) struct Pending {
    promotion: Option<VolumePath>,
    imports: Vec<Journal>,
    yocto_imports: Vec<YoctoJournal>,
    transfers: Vec<transfer::Journal>,
    wipe: Option<VolumePath>,
    repository: Option<VolumePath>,
}

impl Pending {
    fn has_journals(&self) -> bool {
        !self.yocto_imports.is_empty() || self.has_ordinary_journals()
    }

    fn has_ordinary_journals(&self) -> bool {
        self.promotion.is_some()
            || !self.imports.is_empty()
            || !self.transfers.is_empty()
            || self.wipe.is_some()
            || self.repository.is_some()
    }
}

/// Checks for repair work under the import lock, without blocking view readers.
pub(super) async fn pending_repair(
    state: &RepostoreState,
    target: &Target,
) -> Result<Option<Pending>> {
    let pending = journals(state, target).await?;
    Ok((pending.has_journals() || state.is_unsettled(target)).then_some(pending))
}

/// Repairs pending journals and clears the marker. The caller holds the import lock.
pub(super) async fn repair(
    state: &RepostoreState,
    target: &Target,
    pending: Pending,
) -> Result<()> {
    let lock = state.view_lock(target);
    let _guard = lock.write().await;
    replay(state, target, pending).await?;
    state.mark_settled(target);
    Ok(())
}

/// Replays journals with both the import lock and view writer held, without clearing the marker.
pub(crate) async fn replay_target(state: &RepostoreState, target: &Target) -> Result<()> {
    replay(state, target, journals(state, target).await?).await
}

async fn journals(state: &RepostoreState, target: &Target) -> Result<Pending> {
    let tmp = RepoLayout::tmp(target.repository_id, &target.arch)?;
    let mut promotion = None;
    let mut imports = Vec::new();
    let mut yocto_imports = Vec::new();
    let mut transfers = Vec::new();
    let mut wipe = None;
    let mut repository = None;
    for entry in directories(&state.volume, &tmp).await? {
        if let Some(identity) = entry.name.strip_prefix(YOCTO_PREFIX) {
            let (job, rest) = identity
                .split_once('.')
                .context("invalid Yocto journal job")?;
            let (attempt, lease) = rest
                .split_once('.')
                .context("invalid Yocto journal attempt")?;
            let lease = positive_id(lease).context("invalid Yocto journal lease")?;
            yocto_imports.push(YoctoJournal::new(
                target,
                job_attempt(job, attempt)?,
                LeaseId::new(lease.cast_unsigned()),
            )?);
            continue;
        }
        let path = tmp.join(&entry.name)?;
        if entry.name == crate::scc::promotion::DIRECTORY {
            promotion = Some(path);
            continue;
        }
        if entry.name == crate::repository::DIRECTORY {
            repository = Some(path);
            continue;
        }
        if entry.name == crate::wipe::DIRECTORY {
            wipe = Some(path);
            continue;
        }
        if let Some(journal) = transfer::Journal::from_directory(&entry.name, &path)? {
            transfers.push(journal);
            continue;
        }
        let (job, attempt) = entry
            .name
            .split_once('.')
            .context("invalid import journal directory")?;
        imports.push(Journal {
            path,
            job: job_attempt(job, attempt)?,
        });
    }
    Ok(Pending {
        promotion,
        imports,
        yocto_imports,
        transfers,
        wipe,
        repository,
    })
}

async fn replay(state: &RepostoreState, target: &Target, pending: Pending) -> Result<()> {
    if pending.has_journals() {
        state.mark_unsettled(target);
    }
    let ordinary = pending.has_ordinary_journals();
    for journal in pending.yocto_imports {
        replay_yocto(state, target, &journal).await?;
    }
    let _fence = if ordinary {
        Some(writer::fence(state, target).await?)
    } else {
        None
    };
    if let Some(path) = pending.promotion {
        crate::scc::promotion::replay(state, target, &path).await?;
    }
    for journal in pending.imports {
        let Some(publish) = journal.read(&state.volume).await? else {
            state.volume.remove_tree(&journal.path).await?;
            continue;
        };
        let location = {
            let mut conn = state.db.pool().acquire().await?;
            PgBuildJobs.locate(&mut conn, journal.job.id).await?
        };
        if let Some(location) = location
            .filter(|location| location.job == journal.job && location.state == BuildJobState::Done)
        {
            ensure!(
                location.target == *target
                    && location.package_name == publish.package
                    && location.repo_shard_id == state.shard.id.0,
                "committed build import does not match its volume journal",
            );
            journal.apply(state, target, &publish).await?;
            if publish.is_success() {
                full::ensure(state, target).await?;
            }
            journal.retire(&state.volume).await?;
            journal.cleanup(state).await?;
        } else {
            // The post-fence snapshot is authoritative. Keep the sealed input
            // because the same attempt may be reclaimed after rollback.
            state.volume.remove_tree(&journal.path).await?;
        }
    }
    if let Some(path) = pending.wipe {
        crate::wipe::replay(state, target, &path).await?;
    }
    if let Some(path) = pending.repository {
        crate::repository::replay(state, target, &path).await?;
    }
    transfer::replay(state, target, pending.transfers).await
}

async fn replay_yocto(
    state: &RepostoreState,
    target: &Target,
    journal: &YoctoJournal,
) -> Result<()> {
    let Some(packages) = journal.read(&state.volume, state.shard.id.0).await? else {
        return journal.discard(&state.volume).await;
    };
    // The typed target lock, not the ordinary repository-writer fence, orders
    // the commit check against any in-flight Yocto import.
    let mut tx = state.db.pool().begin().await?;
    if import_committed(
        &mut tx,
        state.shard.id.0,
        target,
        journal.job,
        journal.lease,
    )
    .await?
    {
        journal.publish(state, target, &packages).await?;
    }
    journal.discard(&state.volume).await?;
    tx.commit().await?;
    Ok(())
}

async fn sweep_jobs(state: &RepostoreState) -> Result<()> {
    let volume = &state.volume;
    let followups = PgBuildFollowups::new(&state.db);
    followups.purge_expired_reads(EXPIRED_READ_LIMIT).await?;
    let jobs = "jobs".parse::<VolumePath>()?;
    for job in directories(volume, &jobs).await? {
        let dir = jobs.join(&job.name)?;
        for attempt in directories(volume, &dir).await? {
            let job_id = &job.name;
            if let Some(attempt) = attempt.name.strip_suffix(".tmp") {
                let job = job_attempt(job_id, attempt)?;
                let lock = state.attempt_lock(job.id, job.attempt);
                let _guard = lock.write().await;
                upload::restore_incomplete_seal(volume, job.id, job.attempt).await?;
                continue;
            }
            let job = job_attempt(job_id, &attempt.name)?;
            let lock = state.attempt_lock(job.id, job.attempt);
            let _guard = lock.write().await;
            let sealed = RepoLayout::job_attempt(job.id, job.attempt)?;
            if !volume.tree_exists(&sealed).await? {
                continue;
            }
            let location = {
                let mut conn = state.db.pool().acquire().await?;
                let location = PgBuildJobs.locate(&mut conn, job.id).await?;
                if location.is_none()
                    && let Some(typed) = PgBuildJobs.yocto_job(&mut conn, job.id).await?
                {
                    drop(conn);
                    if typed.job == job && typed.repo_shard_id == state.shard.id.0 {
                        match typed.state {
                            BuildJobState::Finished if typed.committed_lease_id.is_some() => {
                                continue;
                            }
                            BuildJobState::Dispatched | BuildJobState::Building => {
                                upload::restore_uncommitted_seal(volume, job, &sealed).await?;
                                continue;
                            }
                            _ => {}
                        }
                    }
                    volume.remove_tree(&sealed).await?;
                    continue;
                }
                location
            };
            // Read the follow-up guard after locating the current attempt: a
            // signing transaction can hand off this seal while advancing the job.
            if followups.source_is_referenced(job.id, job.attempt).await? {
                if let Some(winner) = followups.get(job.id).await?
                    && winner.source_attempt == job.attempt
                {
                    sweep_losing_claims(volume, &sealed, winner.source_claim_attempt).await?;
                }
                continue;
            }
            if let Some(location) = location.filter(|location| {
                location.job == job && location.repo_shard_id == state.shard.id.0
            }) {
                match location.state {
                    BuildJobState::Signing | BuildJobState::Finished => continue,
                    BuildJobState::Dispatched | BuildJobState::Building => {
                        // The seal rename was durable but PG had not committed.
                        // Return the upload to the resumable namespace.
                        upload::restore_uncommitted_seal(volume, job, &sealed).await?;
                        continue;
                    }
                    _ => {}
                }
            }
            volume.remove_tree(&sealed).await?;
        }
        volume.remove_empty_tree(&dir).await?;
    }
    Ok(())
}

async fn sweep_losing_claims(volume: &Volume, sealed: &VolumePath, winner: i32) -> Result<()> {
    ensure!(winner > 0, "invalid winning signing claim");
    let signed = sealed.join("signed")?;
    let winner = winner.to_string();
    for entry in directories(volume, &signed).await? {
        // Only numbered claim directories belong to this sweep.
        if entry.name != winner && positive_id(&entry.name).is_some() {
            volume.remove_tree(&signed.join(&entry.name)?).await?;
        }
    }
    Ok(())
}

async fn sweep_incoming(state: &RepostoreState, now: SystemTime) -> Result<()> {
    let volume = &state.volume;
    let incoming = "incoming".parse::<VolumePath>()?;
    for job in directories(volume, &incoming).await? {
        let dir = incoming.join(&job.name)?;
        for entry in directories(volume, &dir).await? {
            let old = |mtime| {
                now.duration_since(mtime)
                    .is_ok_and(|age| age > INCOMING_GRACE)
            };
            if !old(entry.mtime) {
                continue;
            }
            let job = job_attempt(&job.name, &entry.name)?;
            let lock = state.attempt_lock(job.id, job.attempt);
            let _guard = lock.write().await;
            let path = RepoLayout::incoming_attempt(job.id, job.attempt)?;
            if volume.tree_mtime(&path).await?.is_some_and(old) {
                volume.remove_tree(&path).await?;
            }
        }
        volume.remove_empty_tree(&dir).await?;
    }
    Ok(())
}

pub(super) async fn directories(volume: &Volume, dir: &VolumePath) -> Result<Vec<TreeDirectory>> {
    match volume.list_directories(dir).await {
        Ok(entries) => Ok(entries),
        Err(StoreError::NotFound) => Ok(Vec::new()),
        Err(error) => Err(error).with_context(|| format!("listing {dir}")),
    }
}

pub(super) fn job_attempt(job: &str, attempt: &str) -> Result<JobAttempt> {
    let id = positive_id(job).context("invalid job volume directory")?;
    let number: u32 = attempt
        .parse()
        .context("invalid attempt volume directory")?;
    ensure!(
        number > 0 && number.to_string() == attempt,
        "invalid attempt volume directory"
    );
    Ok(JobAttempt {
        id: JobId::new(id),
        attempt: Attempt::new(number),
    })
}

fn positive_id(name: &str) -> Option<i64> {
    name.parse::<i64>()
        .ok()
        .filter(|&id| id > 0 && id.to_string() == name)
}
