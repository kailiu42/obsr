//! Capture Yocto completions and carry only whole, sealed target results.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use obsr_db::build::Target as BuildTarget;
use obsr_db::build::jobs::JobAttempt;
use obsr_db::build::prpa_state::{DecisionGeneration, PgPrpaState, PrpaStateRepository};
use obsr_db::publish::{
    AppliedWithdrawal, PgPublishWithdrawals, PublishInputs, PublishWithdrawalRepository,
    PublishedRepo, Withdrawal,
};
use obsr_db::sign::{PgSigningKeys, SigningKeyRepository};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_db::yocto::{config, planning, plans, projects, results, tasks, views};
use obsr_filestore::{PublishArea, PublishedPath, SealedSnapshot, StagedSnapshot};
use obsr_model::types::{Arch, MultibuildName, ProjectName, RepoStateCode, Sha256};
use obsr_model::yocto::{YoctoConfig, YoctoFeedFormat, YoctoRole};
use serde::Deserialize as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256 as Hasher};
use sqlx::{PgConnection, PgTransaction};
use tokio::task;

use crate::policy::{PolicyKey, RepoFormat};
use crate::round::RoundInvalidated;
use crate::select::{Demand, LinkedSelection, Repository, SelectionFence, applies, live_publish};

use super::feed::{Candidate, CheckpointFeed, Feed};
use super::manifest::{
    ArchManifest, Artifact, Checkpoint, Format, Kind, PublishedTarget, classify, hash_file, sbom,
};
use super::{
    Archive, ArchiveOnDisk, StagedPublication, arch_files, artifact_path, is_feed, policy_digest,
    retained_relative,
};

#[derive(PartialEq, Eq)]
pub(crate) struct Composition {
    project: projects::YoctoProject,
    revision: Option<i64>,
    config: Option<YoctoConfig>,
}

pub(crate) async fn composition(
    conn: &mut PgConnection,
    repo: &Repository,
) -> Result<Option<Composition>> {
    let Some(project) = projects::by_project(conn, repo.project_id)
        .await?
        .filter(|project| project.role == YoctoRole::Composition)
    else {
        return Ok(None);
    };
    let revision = config::get(conn, repo.project_id, None).await?;
    let config = revision
        .as_ref()
        .map(|revision| YoctoConfig::parse(&revision.content))
        .transpose()?;
    Ok(Some(Composition {
        project,
        revision: revision.map(|revision| revision.rev),
        config,
    }))
}

impl Composition {
    fn configured(&self, repo: &Repository) -> Option<&YoctoConfig> {
        self.config
            .as_ref()
            .filter(|config| config.repositories.contains_key(repo.prp.repository()))
    }
}

fn feed_format(config: &YoctoConfig) -> Option<YoctoFeedFormat> {
    config
        .feed
        .filter(|feed| feed.enabled)
        .map(|feed| feed.format)
}

#[derive(PartialEq, Eq)]
struct Stamp {
    decision: DecisionGeneration,
    planning: planning::Version,
    jobs: Vec<results::YoctoStoredUnit>,
}

struct Ready {
    stamp: Stamp,
    checkpoint: Checkpoint,
}

#[derive(Default)]
struct Checkpoints {
    arches: BTreeMap<Arch, Ready>,
    waiting: PublishInputs,
}

impl Checkpoints {
    async fn load(
        conn: &mut PgConnection,
        id: i64,
        repo: &Repository,
        composition: &Composition,
        key: Option<&PolicyKey>,
        verify_results: bool,
    ) -> Result<Self> {
        let mut ready = Self::default();
        let (Some(config), Some(domain), Some(key)) = (
            composition.configured(repo),
            composition.project.domain_id,
            key,
        ) else {
            return Ok(ready);
        };
        let machine = &config.repositories[repo.prp.repository()].machine;
        for arch in &repo.architectures {
            if !live_publish(repo, arch, &[]) {
                continue;
            }
            let target = BuildTarget {
                repository_id: id,
                arch: arch.clone(),
            };
            let Some(state) = PgPrpaState.load(conn, &target).await? else {
                continue;
            };
            let Some(lastcheck) = state.content.lastcheck else {
                continue;
            };
            let Some(raw) = lastcheck.get("publication") else {
                continue;
            };
            if lastcheck.get("yocto_plan_id").is_none() {
                continue;
            }
            let checkpoint = Checkpoint::deserialize(raw)
                .with_context(|| format!("invalid Yocto publication checkpoint for {id}/{arch}"))?;
            if !(state.content.state == RepoStateCode::Finished
                || state.content.state == RepoStateCode::from("unresolvable")
                    && checkpoint.feed.as_ref().is_some_and(|feed| !feed.complete))
                || &checkpoint.key != key
                || checkpoint.context.release != config.release.as_str()
                || checkpoint.context.machine != *machine
                || checkpoint.context.distro != config.distro
                || checkpoint
                    .feed
                    .as_ref()
                    .is_some_and(|feed| Some(feed.format) != feed_format(config))
                || checkpoint.targets.len() != config.targets.len()
                || !config
                    .targets
                    .iter()
                    .all(|target| checkpoint.targets.contains_key(target))
            {
                continue;
            }
            ensure!(
                checkpoint.input_generation > 0
                    && checkpoint.contexts.get(&checkpoint.context.digest)
                        == Some(&checkpoint.context)
                    && checkpoint
                        .contexts
                        .iter()
                        .all(|(digest, context)| *digest == context.digest)
                    && checkpoint.policy_digest == checkpoint_digest(&checkpoint)?,
                "invalid Yocto publication policy for {id}/{arch}"
            );
            let Some(planning) = planning::snapshot(conn, &target).await? else {
                continue;
            };
            let Some(plan) = planning.current_plan.as_ref() else {
                continue;
            };
            if plan.generation != checkpoint.input_generation
                || lastcheck.get("yocto_plan_id").and_then(Value::as_i64) != Some(plan.id)
                || plan.context_digest != checkpoint.context.digest
                || plan.blob_sha256.is_none()
                || plan.settled_at != planning.state.settle_seq
                || planning.state.requested_generation != plan.generation
                || planning.active_resolve.is_some()
                || planning.plan_active
                || planning.resolve_consumable
                || planning.ready_plan.is_some()
                || results::unsettled_job(conn, &target).await?
            {
                continue;
            }
            let mut context_ids = plans::context_ids(conn, &target, &[plan.id]).await?;
            let context_id = context_ids
                .remove(&plan.id)
                .context("missing current Yocto plan context")?;
            let context = tasks::context(conn, context_id)
                .await?
                .context("missing current Yocto context")?;
            ensure!(
                context.target == target && context.digest == checkpoint.context.digest,
                "Yocto publication context disagrees with the installed plan"
            );
            if context.inputs["config_rev"].as_i64() != composition.revision
                || context.inputs["domain_id"].as_i64() != Some(domain)
            {
                continue;
            }
            if state.content.dirty || lastcheck["publication_pending"] == true {
                ready
                    .waiting
                    .insert(arch.clone(), checkpoint.input_generation);
                continue;
            }
            let jobs = if verify_results {
                verify_jobs(conn, &target, plan.id, domain, &checkpoint).await?
            } else {
                Vec::new()
            };
            ready.arches.insert(
                arch.clone(),
                Ready {
                    stamp: Stamp {
                        decision: state.generation,
                        planning: planning.version,
                        jobs,
                    },
                    checkpoint,
                },
            );
        }
        Ok(ready)
    }
}

fn checkpoint_digest(checkpoint: &Checkpoint) -> Result<Sha256> {
    let mapping: BTreeMap<_, _> = checkpoint
        .targets
        .iter()
        .map(|(name, target)| (name, &target.unit))
        .collect();
    let mut policy = json!({
        "key": checkpoint.key,
        "release": checkpoint.context.release,
        "targets": mapping,
    });
    if let Some(feed) = &checkpoint.feed {
        policy["feed"] = json!(feed.format);
    }
    policy.sort_all_objects();
    Ok(hex::encode(Hasher::digest(serde_json::to_vec(&policy)?)).parse()?)
}

async fn verify_jobs(
    conn: &mut PgConnection,
    target: &BuildTarget,
    plan_id: i64,
    domain: i64,
    checkpoint: &Checkpoint,
) -> Result<Vec<results::YoctoStoredUnit>> {
    if let Some(feed) = &checkpoint.feed {
        ensure!(
            feed.units
                .iter()
                .all(|(unit, result)| result.unit.as_ref() == Some(unit))
                && (!feed.complete
                    || !feed.units.is_empty()
                        && feed.units.values().all(|unit| unit.origin.is_some())
                        && checkpoint.targets.values().all(|target| {
                            target.unit.as_ref().is_some_and(|unit| {
                                feed.units.get(unit).is_some_and(|result| {
                                    result.origin == target.origin && result.origin.is_some()
                                })
                            })
                        })),
            "invalid Yocto feed closure checkpoint"
        );
    }
    let recorded = || {
        checkpoint
            .targets
            .values()
            .chain(checkpoint.feed.iter().flat_map(|feed| feed.units.values()))
    };
    let units: BTreeSet<_> = recorded()
        .filter_map(|target| target.unit.as_ref())
        .collect();
    let jobs: Vec<_> = results::unit_results(conn, target)
        .await?
        .into_iter()
        .filter(|job| units.contains(&job.result.unit))
        .collect();
    let by_unit: BTreeMap<_, _> = jobs.iter().map(|job| (&job.result.unit, job)).collect();
    let origin_plans: BTreeSet<_> = recorded()
        .filter_map(|target| target.origin.as_ref().map(|origin| origin.plan_id))
        .collect();
    let ids =
        plans::context_ids(conn, target, &origin_plans.into_iter().collect::<Vec<_>>()).await?;
    let mut digests = BTreeMap::new();
    for (id, context_id) in ids {
        let context = tasks::context(conn, context_id)
            .await?
            .context("missing Yocto result context")?;
        ensure!(
            context.target == *target && context.inputs["domain_id"].as_i64() == Some(domain),
            RoundInvalidated("Yocto result belongs to another target or domain")
        );
        digests.insert(id, context.digest);
    }
    let mut checked = BTreeSet::new();
    for result in recorded() {
        let Some(origin) = &result.origin else {
            ensure!(
                result.state != "succeeded",
                "successful Yocto checkpoint has no origin"
            );
            continue;
        };
        let unit = result.unit.as_ref().context("missing Yocto result unit")?;
        let job = by_unit
            .get(unit)
            .ok_or(RoundInvalidated("Yocto target result disappeared"))?;
        ensure!(
            result.state == "succeeded"
                && job.result.state == results::YoctoResultState::Succeeded
                && job.plan_id == origin.plan_id
                && job.job.id == origin.job
                && job.job.attempt == origin.attempt
                && job.result.actual_signature.as_ref() == Some(&origin.signature)
                && digests.get(&origin.plan_id) == Some(&origin.context_digest)
                && checkpoint.contexts.contains_key(&origin.context_digest),
            RoundInvalidated("Yocto target result changed")
        );
        if checked.insert(unit) {
            let current = views::unit(conn, plan_id, unit)
                .await?
                .ok_or(RoundInvalidated(
                    "Yocto target is no longer in the installed plan",
                ))?;
            ensure!(
                current.signature == origin.signature,
                RoundInvalidated("Yocto target signature changed")
            );
        }
    }
    Ok(jobs)
}

async fn key(conn: &mut PgConnection, repo: &Repository) -> Result<Option<PolicyKey>> {
    PgSigningKeys
        .resolve(conn, repo.prp.project())
        .await?
        .filter(|key| {
            key.expires_at
                .is_none_or(|expiry| expiry > time::OffsetDateTime::now_utc())
        })
        .map(|key| {
            Ok(PolicyKey {
                id: key.id,
                fingerprint: key.fingerprint,
                created_at_us: (key.created_at.unix_timestamp_nanos() / 1000).try_into()?,
                expires_at_us: key
                    .expires_at
                    .map(|date| (date.unix_timestamp_nanos() / 1000).try_into())
                    .transpose()?,
                valid: true,
            })
        })
        .transpose()
}

pub(crate) async fn needed(
    conn: &mut PgConnection,
    area: &PublishArea,
    id: i64,
    repo: &Repository,
    composition: &Composition,
    row: Option<&PublishedRepo>,
    serving: Option<&PublishedRepo>,
) -> Result<Demand> {
    if serving.is_some() && PgPublishWithdrawals.has_pending(conn, id).await? {
        return Ok(Demand::Publish);
    }
    let empty = PublishInputs::new();
    let inputs = row.map_or(&empty, |row| &row.inputs);
    let digest = row.and_then(|row| row.policy_digest.as_ref());
    let key = key(conn, repo).await?;
    let checkpoints = Checkpoints::load(conn, id, repo, composition, key.as_ref(), false).await?;
    let participating = |arch: &Arch| {
        repo.architectures.contains(arch)
            && composition.configured(repo).is_some()
            && composition.project.domain_id.is_some()
            && live_publish(repo, arch, &[])
    };
    if serving.is_some() && inputs.keys().any(|arch| !participating(arch))
        || checkpoints.arches.iter().any(|(arch, ready)| {
            inputs
                .get(arch)
                .is_none_or(|&generation| generation < ready.checkpoint.input_generation)
        })
        || !checkpoints.arches.is_empty()
            && inputs
                .keys()
                .all(|arch| checkpoints.arches.contains_key(arch))
            && digest
                != Some(&policy_digest(
                    checkpoints
                        .arches
                        .iter()
                        .map(|(arch, ready)| (arch, &ready.checkpoint.policy_digest)),
                )?)
    {
        return Ok(Demand::Publish);
    }
    // A grant or feed configuration can change without a new plan or any
    // withdrawal row. Check the feed actually being served, not the latest
    // plan: an incomplete round may be carrying an older feed and its grants.
    if let Some(row) = serving
        && let (_, Some(archive)) = previous_snapshot(area, id, row).await?
    {
        let mut grants = FeedGrants::default();
        let format = composition.configured(repo).and_then(feed_format);
        for feed in archive
            .arches
            .values()
            .filter_map(|arch| arch.feed.as_ref())
        {
            if archive.domain_id != composition.project.domain_id
                || Some(feed.format) != format
                || !grants
                    .allows(conn, repo.project_id, feed.source_projects()?)
                    .await?
            {
                return Ok(Demand::Publish);
            }
        }
    }
    ensure!(
        checkpoints.waiting.iter().all(|(arch, generation)| {
            inputs
                .get(arch)
                .is_some_and(|published| published > generation)
        }),
        "waiting for Yocto scheduler checkpoint for repository {id}"
    );
    Ok(Demand::Covered)
}

async fn previous_snapshot(
    area: &PublishArea,
    id: i64,
    row: &PublishedRepo,
) -> Result<(Option<SealedSnapshot>, Option<Archive>)> {
    let Some(name) = &row.current_snapshot else {
        return Ok((None, None));
    };
    let area = area.clone();
    let name = name.parse()?;
    let inputs = row.inputs.clone();
    let digest = row.policy_digest.clone();
    task::spawn_blocking(move || {
        let snapshot = area.repository(id)?.snapshot(&name)?;
        match Archive::read(&snapshot, &inputs, digest.as_ref(), false)? {
            ArchiveOnDisk::Yocto(archive) => Ok((Some(snapshot), Some(archive))),
            ArchiveOnDisk::Packages(bytes) => {
                crate::select::manifest::Manifest::read(&bytes, &inputs, digest.as_ref())?;
                Ok((None, None))
            }
        }
    })
    .await?
}

pub(crate) struct Selection {
    archive: Archive,
    sources: BTreeMap<Arch, ArchSources>,
    previous: Option<SealedSnapshot>,
    key: PolicyKey,
    fence: Fence,
}

struct ArchSources {
    fresh: BTreeMap<MultibuildName, JobAttempt>,
    relocated: BTreeSet<String>,
    feed: Option<Candidate>,
}

pub(crate) struct Fence {
    pub(crate) repo: Repository,
    composition: Composition,
    stamps: BTreeMap<Arch, Stamp>,
    source: Option<String>,
    old_inputs: PublishInputs,
    old_digest: Option<Sha256>,
    withdrawals: Vec<Withdrawal>,
    feed_grants: FeedGrants,
    key: PolicyKey,
}

#[derive(Default)]
struct FeedGrants {
    observed: BTreeMap<ProjectName, bool>,
}

impl FeedGrants {
    async fn visible(
        conn: &mut PgConnection,
        composition: i64,
        name: &ProjectName,
    ) -> Result<bool> {
        let Some(project) = PgProjects.get_by_name(conn, name).await? else {
            return Ok(false);
        };
        Ok(projects::can_consume(conn, composition, project.id).await?)
    }

    async fn allows(
        &mut self,
        conn: &mut PgConnection,
        composition: i64,
        sources: BTreeSet<ProjectName>,
    ) -> Result<bool> {
        for name in sources {
            let visible = match self.observed.entry(name) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let visible = Self::visible(conn, composition, entry.key()).await?;
                    *entry.insert(visible)
                }
            };
            if !visible {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn recheck(&self, tx: &mut PgTransaction<'_>, composition: i64) -> Result<()> {
        for (name, &visible) in &self.observed {
            if let Some(project) = PgProjects.get_by_name(tx, name).await? {
                match PgProjects.lock(tx, project.id).await {
                    Ok(_) | Err(ProjectError::NotFound) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            ensure!(
                Self::visible(tx, composition, name).await? == visible,
                RoundInvalidated("Yocto feed source domain grant changed")
            );
        }
        Ok(())
    }
}

pub(crate) async fn capture(
    conn: &mut PgConnection,
    area: &PublishArea,
    id: i64,
    repo: Repository,
    composition: Composition,
    row: PublishedRepo,
) -> Result<Selection> {
    let key = key(conn, &repo)
        .await?
        .ok_or(RoundInvalidated("missing active Yocto signing key"))?;
    let checkpoints = Checkpoints::load(conn, id, &repo, &composition, Some(&key), true).await?;
    let withdrawals = PgPublishWithdrawals.list(conn, id, None).await?;
    let (previous, old) = previous_snapshot(area, id, &row).await?;
    ensure!(
        !checkpoints.arches.is_empty() || old.is_some(),
        "no finished Yocto architecture ready for publication"
    );
    let mut inputs = PublishInputs::new();
    let mut policies = BTreeMap::new();
    let mut arches = BTreeMap::new();
    let mut sources = BTreeMap::new();
    let mut stamps = BTreeMap::new();
    let mut feed_grants = FeedGrants::default();
    let mut ready = checkpoints.arches;
    let domain_id = composition.project.domain_id;
    let mut old = old.filter(|old| old.domain_id == domain_id);
    if let Some(config) = composition.configured(&repo) {
        let format = feed_format(config);
        for arch in &repo.architectures {
            if !live_publish(&repo, arch, &[]) {
                continue;
            }
            let previous_generation = row.inputs.get(arch).copied();
            let mut old_arch = old.as_mut().and_then(|old| old.arches.remove(arch));
            let old_policy = old.as_mut().and_then(|old| old.policies.remove(arch));
            if let Some(manifest) = &mut old_arch {
                manifest.feed = manifest.feed.take().filter(|feed| {
                    Some(feed.format) == format
                        && manifest
                            .key_fingerprint
                            .eq_ignore_ascii_case(&key.fingerprint)
                        && !feed_withdrawn(&withdrawals, arch, feed)
                });
                if let Some(feed) = &manifest.feed
                    && !feed_grants
                        .allows(conn, repo.project_id, feed.source_projects()?)
                        .await?
                {
                    manifest.feed = None;
                }
            }
            if let Some(ready) = ready.remove(arch) {
                let checkpoint = ready.checkpoint;
                stamps.insert(arch.clone(), ready.stamp);
                ensure!(
                    previous_generation.is_none_or(|old| {
                        old <= checkpoint.input_generation || old_arch.is_none()
                    }),
                    RoundInvalidated("Yocto plan generation regressed")
                );
                if old_policy.as_ref() != Some(&checkpoint.policy_digest)
                    || previous_generation != Some(checkpoint.input_generation)
                {
                    let generation = checkpoint.input_generation;
                    let policy = checkpoint.policy_digest.clone();
                    let (manifest, mut arch_sources) = capture_arch(
                        conn,
                        &BuildTarget {
                            repository_id: id,
                            arch: arch.clone(),
                        },
                        checkpoint,
                        old_arch.zip(previous_generation),
                        &withdrawals,
                        &key,
                    )
                    .await?;
                    if let Some(feed) = &arch_sources.feed
                        && !feed_grants
                            .allows(conn, repo.project_id, feed.source_projects()?)
                            .await?
                    {
                        arch_sources.feed = None;
                    }
                    sources.insert(arch.clone(), arch_sources);
                    inputs.insert(arch.clone(), generation);
                    policies.insert(arch.clone(), policy);
                    arches.insert(arch.clone(), manifest);
                    continue;
                }
            }
            if let (Some(mut carried), Some(policy), Some(generation)) =
                (old_arch, old_policy, previous_generation)
            {
                carried.targets.retain(|name, target| {
                    config.targets.contains(name)
                        && !withdrawn(&withdrawals, arch, generation, target.target.unit.as_ref())
                        && !withdrawn(&withdrawals, arch, generation, target.source_unit.as_ref())
                });
                carried.key_fingerprint.clone_from(&key.fingerprint);
                trim_contexts(&mut carried);
                inputs.insert(arch.clone(), generation);
                policies.insert(arch.clone(), policy);
                arches.insert(arch.clone(), carried);
            }
        }
    }
    let archive = Archive {
        version: 1,
        format: Format::Yocto,
        domain_id,
        policy_digest: policy_digest(policies.iter())?,
        inputs,
        policies,
        arches,
    };
    Ok(Selection {
        archive,
        sources,
        previous,
        fence: Fence {
            repo,
            composition,
            stamps,
            source: row.current_snapshot,
            old_inputs: row.inputs,
            old_digest: row.policy_digest,
            withdrawals,
            feed_grants,
            key: key.clone(),
        },
        key,
    })
}

fn withdrawn(
    withdrawals: &[Withdrawal],
    arch: &Arch,
    generation: i64,
    unit: Option<&MultibuildName>,
) -> bool {
    withdrawals.iter().any(|w| {
        &w.arch == arch
            && generation <= w.full_generation
            && (w.package_name.is_none() || w.package_name.as_ref() == unit)
    })
}

fn feed_withdrawn(withdrawals: &[Withdrawal], arch: &Arch, feed: &Feed) -> bool {
    withdrawn(withdrawals, arch, feed.generation, None)
        || feed
            .origins
            .keys()
            .any(|unit| withdrawn(withdrawals, arch, feed.generation, Some(unit)))
}

async fn eligible_feed(
    conn: &mut PgConnection,
    target: &BuildTarget,
    feed: &CheckpointFeed,
    generation: i64,
    withdrawals: &[Withdrawal],
) -> Result<bool> {
    if !feed.complete || withdrawn(withdrawals, &target.arch, generation, None) {
        return Ok(false);
    }
    let mut generations = BTreeMap::new();
    for withdrawal in withdrawals.iter().filter(|w| w.arch == target.arch) {
        let affected = feed.units.iter().filter(|(unit, _)| {
            withdrawal
                .package_name
                .as_ref()
                .is_none_or(|name| name == *unit)
        });
        for (_, unit) in affected {
            let origin = unit
                .origin
                .as_ref()
                .context("missing completed feed origin")?;
            let built = match generations.entry(origin.plan_id) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let plan = views::plan(conn, target, views::PlanRef::Id(origin.plan_id))
                        .await?
                        .context("missing feed origin plan")?;
                    *entry.insert(plan.generation)
                }
            };
            if built <= withdrawal.full_generation {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn trim_contexts(manifest: &mut ArchManifest) {
    let mut used = BTreeSet::from([&manifest.context.digest]);
    used.extend(manifest.targets.values().filter_map(|target| {
        target
            .target
            .origin
            .as_ref()
            .map(|origin| &origin.context_digest)
    }));
    manifest.contexts.retain(|digest, _| used.contains(digest));
}

async fn capture_arch(
    conn: &mut PgConnection,
    build: &BuildTarget,
    checkpoint: Checkpoint,
    previous: Option<(ArchManifest, i64)>,
    withdrawals: &[Withdrawal],
    key: &PolicyKey,
) -> Result<(ArchManifest, ArchSources)> {
    let arch = &build.arch;
    let Checkpoint {
        context,
        mut contexts,
        targets,
        input_generation,
        feed,
        ..
    } = checkpoint;
    let feed = if let Some(feed) = feed
        && eligible_feed(conn, build, &feed, input_generation, withdrawals).await?
    {
        Some(feed.capture(conn, input_generation, &contexts).await?)
    } else {
        None
    };
    let mut out = BTreeMap::<String, PublishedTarget>::new();
    let mut fresh = BTreeMap::<MultibuildName, (String, JobAttempt)>::new();
    for (name, mut target) in targets {
        let unit = target.unit.as_ref();
        if withdrawn(withdrawals, arch, input_generation, unit) {
            continue;
        }
        let mut source_unit = None;
        let (stale, sbom, artifacts) = if unit.is_some_and(PublishedPath::yocto_unit_reserved) {
            target.state = "excluded".to_owned();
            target.details = Some("reserved name".to_owned());
            target.origin = None;
            (false, None, Vec::new())
        } else if let (Some(unit), Some(origin)) = (unit, &target.origin) {
            let artifacts = if let Some((alias, _)) = fresh.get(unit) {
                out[alias].artifacts.clone()
            } else {
                let job = JobAttempt {
                    id: origin.job,
                    attempt: origin.attempt,
                };
                fresh.insert(unit.clone(), (name.clone(), job));
                results::unit_artifacts(conn, job, unit)
                    .await?
                    .into_iter()
                    .filter(|file| !is_feed(&file.path))
                    .map(|file| {
                        PublishedPath::yocto(arch, unit, &file.path)?;
                        Ok(Artifact {
                            path: format!("{unit}/{}", file.path),
                            kind: classify(&file.path),
                            sha256: file.sha256,
                            size: file.size,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?
            };
            let release = &contexts[&origin.context_digest].release;
            let format = artifacts
                .iter()
                .any(|file| file.kind == Kind::Sbom)
                .then(|| sbom(release))
                .flatten();
            (false, format, artifacts)
        } else if let Some((old, generation)) = &previous
            && unit.is_some()
            && let Some(prior) = old.targets.get(&name)
            && let Some(served) = prior.served_unit()
            && !withdrawn(withdrawals, arch, *generation, Some(served))
            && let Some(origin) = &prior.target.origin
        {
            let context = &old.contexts[&origin.context_digest];
            if let Some(existing) = contexts.get(&origin.context_digest) {
                ensure!(
                    existing == context,
                    "conflicting summaries for the same Yocto context"
                );
            } else {
                contexts.insert(origin.context_digest.clone(), context.clone());
            }
            source_unit = (Some(served) != unit).then(|| served.clone());
            target.origin = Some(origin.clone());
            (true, prior.sbom.clone(), prior.artifacts.clone())
        } else {
            (true, None, Vec::new())
        };
        out.insert(
            name,
            PublishedTarget {
                target,
                source_unit,
                stale,
                sbom,
                artifacts,
            },
        );
    }
    let mut relocated = BTreeSet::new();
    for target in out.values_mut().filter(|target| target.stale) {
        let (Some(unit), Some(origin)) = (
            target.source_unit.as_ref().or(target.target.unit.as_ref()),
            target.target.origin.as_ref(),
        ) else {
            continue;
        };
        if !fresh
            .get(unit)
            .is_some_and(|(_, job)| job.id != origin.job || job.attempt != origin.attempt)
        {
            continue;
        }
        // The new result owns the canonical unit directory. Keep all files of
        // the old attempt together in a disjoint namespace under that unit.
        for file in &mut target.artifacts {
            let (_, relative) = file.path.split_once('/').context("missing artifact unit")?;
            if retained_relative(relative).is_none() {
                let destination = PublishedPath::yocto_retained(
                    arch,
                    unit,
                    origin.job,
                    origin.attempt,
                    relative,
                )?;
                let (_, relative) = destination
                    .as_str()
                    .split_once('/')
                    .context("missing architecture")?;
                file.path = relative.to_owned();
                relocated.insert(file.path.clone());
            }
        }
    }
    let (old_feed, feed_watermarks) = previous
        .map(|(old, _)| (old.feed, old.feed_watermarks))
        .unwrap_or_default();
    let mut manifest = ArchManifest {
        context,
        contexts,
        targets: out,
        key_fingerprint: key.fingerprint.clone(),
        feed: old_feed,
        feed_watermarks,
    };
    trim_contexts(&mut manifest);
    Ok((
        manifest,
        ArchSources {
            fresh: fresh
                .into_iter()
                .map(|(unit, (_, job))| (unit, job))
                .collect(),
            relocated,
            feed,
        },
    ))
}

impl Fence {
    pub(crate) async fn recheck(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        inputs: &PublishInputs,
        current: &PublishedRepo,
    ) -> Result<()> {
        ensure!(
            current.current_snapshot == self.source
                && current.inputs == self.old_inputs
                && current.policy_digest == self.old_digest,
            RoundInvalidated("Yocto source snapshot changed")
        );
        match PgProjects.lock(tx, self.repo.project_id).await {
            Ok(_) => {}
            Err(ProjectError::NotFound) => {
                return Err(RoundInvalidated("project was removed").into());
            }
            Err(error) => return Err(error.into()),
        }
        ensure!(
            crate::select::repository(tx, id, inputs).await?.as_ref() == Some(&self.repo)
                && composition(tx, &self.repo).await?.as_ref() == Some(&self.composition),
            RoundInvalidated("Yocto repository configuration changed")
        );
        ensure!(
            key(tx, &self.repo).await?.as_ref() == Some(&self.key),
            RoundInvalidated("Yocto signing key changed")
        );
        let withdrawals = PgPublishWithdrawals.list(tx, id, None).await?;
        ensure!(
            withdrawals == self.withdrawals,
            RoundInvalidated("Yocto withdrawals changed")
        );
        self.feed_grants.recheck(tx, self.repo.project_id).await?;
        let latest =
            Checkpoints::load(tx, id, &self.repo, &self.composition, Some(&self.key), true).await?;
        ensure!(
            latest
                .arches
                .iter()
                .map(|(arch, ready)| (arch, &ready.stamp))
                .eq(self.stamps.iter()),
            RoundInvalidated("Yocto scheduler checkpoints changed")
        );
        Ok(())
    }
}

impl Selection {
    pub(crate) fn link(
        mut self,
        area: &PublishArea,
        id: i64,
        directory: &StagedSnapshot,
    ) -> Result<LinkedSelection> {
        self.archive.validate()?;
        let mut feeds = BTreeMap::new();
        for (arch, manifest) in &mut self.archive.arches {
            let mut readers = BTreeMap::new();
            let sources = self.sources.get(arch);
            for (file, unit, origin) in arch_files(arch, manifest)?.into_values() {
                let path = artifact_path(arch, unit, origin, file)?;
                let retained = file
                    .path
                    .split_once('/')
                    .and_then(|(_, relative)| retained_relative(relative));
                if retained.is_none()
                    && sources
                        .and_then(|sources| sources.fresh.get(unit))
                        .is_some_and(|job| job.id == origin.job && job.attempt == origin.attempt)
                {
                    let reader = match readers.entry(unit) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            let reader = area.build_package(id, arch, unit)?;
                            ensure!(
                                reader.matches_yocto_job(origin.job, origin.attempt)?,
                                "Yocto build view not ready for {id}/{arch}/{unit}"
                            );
                            entry.insert(reader)
                        }
                    };
                    let linked = directory.link_build(reader, &path, file.size)?;
                    ensure!(
                        hash_file(linked)? == file.sha256,
                        "Yocto build view checksum differs for {}",
                        path.as_str()
                    );
                } else {
                    let previous = self
                        .previous
                        .as_ref()
                        .context("missing carried Yocto snapshot")?;
                    if let Some(deploy) = retained
                        && sources.is_some_and(|sources| sources.relocated.contains(&file.path))
                    {
                        let from = PublishedPath::yocto(arch, unit, deploy)?;
                        directory.link_snapshot_at(previous, &from, &path, file.size)?;
                    } else {
                        directory.link_snapshot(previous, &path, file.size)?;
                    }
                }
            }
            if let Some(candidate) = self
                .sources
                .get_mut(arch)
                .and_then(|source| source.feed.take())
            {
                let (feed, prepared) =
                    candidate.stage(area, id, directory, arch, &mut manifest.feed_watermarks)?;
                manifest.feed = Some(feed);
                feeds.insert(arch.clone(), prepared);
            } else if let Some(feed) = &manifest.feed {
                feed.carry(
                    arch,
                    directory,
                    self.previous
                        .as_ref()
                        .context("missing carried Yocto feed snapshot")?,
                )?;
            }
        }
        let served_empty = self.archive.arches.values().all(|arch| {
            arch.targets
                .values()
                .all(|target| target.artifacts.is_empty())
                && arch.feed.as_ref().is_none_or(|feed| feed.files.is_empty())
        });
        let applied = self
            .fence
            .withdrawals
            .iter()
            .filter(|w| !w.applied && applies(w, &self.archive.inputs))
            .map(|w| AppliedWithdrawal {
                arch: w.arch.clone(),
                package_name: w.package_name.clone(),
                seq: w.seq,
            })
            .collect();
        Ok(LinkedSelection {
            inputs: self.archive.inputs.clone(),
            policy_digest: Some(self.archive.policy_digest.clone()),
            format: RepoFormat::Yocto,
            metadata: None,
            yocto: Some(StagedPublication::new(self.archive, feeds)),
            applied,
            served_empty,
            signing_key: Some(self.key),
            fence: SelectionFence::Yocto(Box::new(self.fence)),
        })
    }
}
