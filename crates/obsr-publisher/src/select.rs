//! P3: capture scheduler state, the binary index and access rules in one PG view.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result, bail, ensure};
use obsr_buildrecipe::prjconf::SearchPath;
use obsr_db::build::binaries::{BinaryOrigin, BinaryRepository, PgBinaries};
use obsr_db::build::{Target, TargetInfo, describe_target, resolve_target};
use obsr_db::config::{ConfigurationRepository, PgConfiguration};
use obsr_db::pool::Db;
use obsr_db::publish::{
    AppliedWithdrawal, PgPublishWithdrawals, PgPublishedRepos, PublishInputs, PublishState,
    PublishWithdrawalRepository, PublishedRepo, PublishedRepoRepository, Withdrawal,
};
use obsr_db::search::projection::PgSearchProjection;
use obsr_db::sign::{PgSigningKeys, SigningKeyRepository};
use obsr_db::source::meta::{FlagSpec, RepositoryPathKind};
use obsr_db::source::packages::{PackageError, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_filestore::{
    BuildReader, PublishArea, PublishedFormat, PublishedKind, PublishedPath, SealedSnapshot,
    StagedSnapshot,
};
use obsr_model::types::{
    Arch, Attempt, FileName, FlagKind, FlagState, JobId, MultibuildName, PackageCode, PackageName,
    Producer, ProjectName, Prp, Prpa, Sha256,
};
use obsr_storage_client::sign::apk::ApkPublicKey;
use regex::RegexSet;
use sqlx::{PgConnection, PgTransaction};
use tokio::task;

use crate::metadata::{Metadata, apk};
use crate::policy::{PolicyKey, PublicationPolicy, RepoFormat};
use crate::round::RoundInvalidated;
use crate::yocto;

mod checkpoints;
mod debian;
pub(crate) mod manifest;
#[cfg(test)]
mod tests;
mod transfer;

use checkpoints::{Checkpoints, Ready, ReadyStamp, participates};
use debian::{BuildBinary, BuildCompanion, DebianResults};
use manifest::{
    Artifact, Group, Manifest, MissingFileProvenance, Provenance, debian_source_member,
    destinations, kind, prove_groups, published_format, reusable,
};

#[derive(PartialEq, Eq)]
pub(super) struct Repository {
    pub(super) project_id: i64,
    pub(super) prp: Prp,
    title: String,
    pub(super) architectures: Vec<Arch>,
    flags: Vec<FlagSpec>,
    has_paths: bool,
}

// A queued repository ID outlives edits to the architecture list. Try the
// last snapshot first, then fall back to the complete architecture catalog.
async fn identify(
    conn: &mut PgConnection,
    repository_id: i64,
    inputs: &PublishInputs,
) -> Result<Option<TargetInfo>> {
    for arch in inputs.keys() {
        let target = Target {
            repository_id,
            arch: arch.clone(),
        };
        if let Some(info) = describe_target(conn, &target).await? {
            return Ok(Some(info));
        }
    }
    for entry in PgConfiguration
        .list_architectures(conn)
        .await?
        .into_iter()
        .rev()
    {
        if inputs.contains_key(&entry.name) {
            continue;
        }
        let target = Target {
            repository_id,
            arch: entry.name,
        };
        if let Some(info) = describe_target(conn, &target).await? {
            return Ok(Some(info));
        }
    }
    Ok(None)
}

pub(super) async fn repository(
    conn: &mut PgConnection,
    id: i64,
    inputs: &PublishInputs,
) -> Result<Option<Repository>> {
    let Some(info) = identify(conn, id, inputs).await? else {
        return Ok(None);
    };
    let meta = match PgProjects.load_meta(conn, info.project_id).await {
        Ok(meta) => meta,
        Err(ProjectError::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let (project, name, _) = info.prpa.into_parts();
    let Some(spec) = meta
        .children
        .repositories
        .into_iter()
        .find(|r| r.name == name)
    else {
        return Ok(None);
    };
    Ok(Some(Repository {
        project_id: info.project_id,
        prp: Prp::new(project, name),
        title: meta.fields.title,
        architectures: spec.architectures,
        flags: meta.children.flags,
        has_paths: spec
            .paths
            .iter()
            .any(|path| path.kind == RepositoryPathKind::Path),
    }))
}

async fn path_repository_id(conn: &mut PgConnection, id: i64, arch: &Arch) -> Result<Option<i64>> {
    // Follow only the expanded tail, as in the scheduler. The catalog does
    // not have OBS's expanded-only <base> entry; an unrelated live name
    // must not be substituted for an unresolved dependency.
    let mut path = SearchPath::new(id);
    let mut dependencies = Vec::new();
    while let Some(tail) = path.next_tail() {
        let target = Target {
            repository_id: tail,
            arch: arch.clone(),
        };
        let Some(info) = describe_target(conn, &target).await? else {
            return Err(RoundInvalidated("effective path repository no longer exists").into());
        };
        let project = match PgProjects.load_meta(conn, info.project_id).await {
            Ok(project) => project,
            Err(ProjectError::NotFound) => {
                return Err(RoundInvalidated("effective path project no longer exists").into());
            }
            Err(error) => return Err(error.into()),
        };
        let (_, name, _) = info.prpa.into_parts();
        let Some(repository) = project
            .children
            .repositories
            .into_iter()
            .find(|r| r.name == name)
        else {
            return Err(RoundInvalidated("effective path repository no longer exists").into());
        };
        for edge in repository
            .paths
            .into_iter()
            .filter(|edge| edge.kind == RepositoryPathKind::Path)
        {
            let (project, repository) = edge.target.into_parts();
            let Some(target) =
                resolve_target(conn, &Prpa::new(project, repository, arch.clone())).await?
            else {
                return Err(RoundInvalidated(
                    "effective path repository is not configured for the architecture",
                )
                .into());
            };
            dependencies.push(target.repository_id);
        }
        path.expand(dependencies.drain(..));
    }
    Ok(path.into_path().last().copied().filter(|&base| base != id))
}

#[derive(PartialEq, Eq)]
pub(crate) enum Demand {
    Covered,
    Publish,
}

pub(crate) async fn needed(
    conn: &mut PgConnection,
    area: &PublishArea,
    id: i64,
    shard_id: i64,
    row: Option<&PublishedRepo>,
) -> Result<Demand> {
    let empty = PublishInputs::new();
    let inputs = row.map_or(&empty, |row| &row.inputs);
    let serving =
        row.filter(|row| row.state != PublishState::Unpublished && row.current_snapshot.is_some());
    let Some(repo) = repository(conn, id, inputs).await? else {
        return Ok(Demand::Covered);
    };
    if PgSearchProjection.repo_shard(conn, id).await? != Some(shard_id) {
        return Ok(Demand::Covered);
    }
    if let Some(composition) = yocto::composition(conn, &repo).await? {
        return yocto::needed(conn, area, id, &repo, &composition, row, serving).await;
    }
    let published_policy_digest = row.and_then(|row| row.policy_digest.as_ref());
    let checkpoints =
        Checkpoints::load(conn, id, &repo.architectures, published_policy_digest).await?;
    if serving.is_some() && PgPublishWithdrawals.has_pending(conn, id).await? {
        return Ok(Demand::Publish);
    }
    if !checkpoints.needed(id, &repo.architectures, inputs, published_policy_digest)? {
        return Ok(Demand::Covered);
    }
    checkpoints.policy.context("missing completion policy")?;
    Ok(Demand::Publish)
}

pub(super) struct LinkedSelection {
    pub(super) inputs: PublishInputs,
    pub(super) format: RepoFormat,
    pub(super) policy_digest: Option<Sha256>,
    pub(super) metadata: Option<Metadata>,
    pub(super) yocto: Option<yocto::StagedPublication>,
    pub(super) applied: Vec<AppliedWithdrawal>,
    pub(super) served_empty: bool,
    pub(super) signing_key: Option<PolicyKey>,
    pub(super) fence: SelectionFence,
}

pub(crate) enum Selection {
    Packages(Box<PackageSelection>),
    Yocto(Box<yocto::Selection>),
}

pub(crate) struct PackageSelection {
    manifest: Manifest,
    verification_key: Option<String>,
    previous: Option<SealedSnapshot>,
    debian: DebianResults,
    filters: HashMap<Arch, RegexSet>,
    metadata: Metadata,
    applied: Vec<AppliedWithdrawal>,
    signing_key: Option<PolicyKey>,
    fence: PackageFence,
}

pub(super) enum SelectionFence {
    Packages(Box<PackageFence>),
    Yocto(Box<yocto::Fence>),
}

pub(super) struct PackageFence {
    repo: Repository,
    vote: Option<PublicationPolicy>,
    withdrawal_source: Option<String>,
    published_digest: Option<Sha256>,
    ready: BTreeMap<Arch, ReadyStamp>,
    withdrawals: Vec<Withdrawal>,
    permissions: BTreeMap<PackageName, Option<PackagePermission>>,
    paths: BTreeMap<Arch, Option<i64>>,
}

#[derive(PartialEq, Eq)]
struct PackagePermission {
    id: i64,
    flags: Vec<FlagSpec>,
}

impl SelectionFence {
    pub(super) fn project_id(&self) -> i64 {
        self.repo().project_id
    }

    pub(super) fn project(&self) -> &ProjectName {
        self.repo().prp.project()
    }

    fn repo(&self) -> &Repository {
        match self {
            Self::Packages(fence) => &fence.repo,
            Self::Yocto(fence) => &fence.repo,
        }
    }

    pub(super) async fn recheck(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        inputs: &PublishInputs,
        current: &PublishedRepo,
    ) -> Result<()> {
        match self {
            Self::Packages(fence) => fence.recheck(tx, id, inputs, current).await,
            Self::Yocto(fence) => fence.recheck(tx, id, inputs, current).await,
        }
    }
}

impl PackageFence {
    async fn recheck(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        inputs: &PublishInputs,
        current: &PublishedRepo,
    ) -> Result<()> {
        if let Some(source) = &self.withdrawal_source {
            ensure!(
                current.current_snapshot.as_ref() == Some(source)
                    && &current.inputs == inputs
                    && current.policy_digest == self.published_digest,
                RoundInvalidated("withdrawal snapshot changed")
            );
        }
        match PgProjects.lock(tx, self.repo.project_id).await {
            Ok(_) => {}
            Err(ProjectError::NotFound) => {
                return Err(RoundInvalidated("project was removed").into());
            }
            Err(error) => return Err(error.into()),
        }
        ensure!(
            repository(tx, id, inputs).await?.as_ref() == Some(&self.repo)
                && yocto::composition(tx, &self.repo).await?.is_none(),
            RoundInvalidated("repository configuration changed")
        );
        // Project/package metadata writers use these rows to serialize
        // updates; hold their locks until the pointer and settlements commit.
        for (name, permission) in &self.permissions {
            let Some(pkg) = PgPackages
                .get_by_name(tx, self.repo.project_id, name)
                .await?
            else {
                ensure!(
                    permission.is_none(),
                    RoundInvalidated("source producer was removed")
                );
                continue;
            };
            ensure!(
                permission
                    .as_ref()
                    .is_some_and(|before| before.id == pkg.id),
                RoundInvalidated("source producer identity changed")
            );
            match PgPackages.lock(tx, pkg.id).await {
                Ok(_) => {}
                Err(PackageError::NotFound) => {
                    return Err(RoundInvalidated("source producer was removed").into());
                }
                Err(error) => return Err(error.into()),
            }
            let meta = PgPackages.load_meta(tx, pkg.id).await?;
            ensure!(
                permission.as_ref().map(|before| &before.flags) == Some(&meta.children.flags),
                RoundInvalidated("source permissions changed")
            );
        }
        for (arch, &base) in &self.paths {
            ensure!(
                path_repository_id(tx, id, arch).await? == base,
                RoundInvalidated("effective base repository identity changed")
            );
        }
        let mut withdrawals = PgPublishWithdrawals.list(tx, id, None).await?;
        withdrawals.retain(|w| applies(w, inputs));
        ensure!(
            withdrawals == self.withdrawals,
            RoundInvalidated("applicable withdrawals changed")
        );
        // A scheduler announcing Finished takes publish-request after
        // writing prpa_state; locking that row here would invert that order.
        let latest = Checkpoints::load(
            tx,
            id,
            &self.repo.architectures,
            self.published_digest.as_ref(),
        )
        .await?;
        ensure!(
            latest.policy == self.vote
                && latest
                    .ready
                    .iter()
                    .map(|(arch, ready)| (arch, &ready.stamp))
                    .eq(self.ready.iter()),
            RoundInvalidated("scheduler checkpoints changed")
        );
        Ok(())
    }
}

pub(crate) async fn capture(area: &PublishArea, db: &Db, id: i64) -> Result<Selection> {
    match capture_selection(area, db, id, CaptureMode::Normal).await {
        Err(error) if error.is::<MissingFileProvenance>() || error.is::<ProjectionPending>() => {
            capture_selection(area, db, id, CaptureMode::WithdrawalOnly(error)).await
        }
        result => result,
    }
}

enum CaptureMode {
    Normal,
    WithdrawalOnly(anyhow::Error),
}

#[derive(Debug, thiserror::Error)]
#[error("repository result projection is not ready for {0}/{1}")]
struct ProjectionPending(i64, Arch);

async fn capture_selection(
    area: &PublishArea,
    db: &Db,
    id: i64,
    mode: CaptureMode,
) -> Result<Selection> {
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let row = PgPublishedRepos
        .get(&mut tx, id)
        .await?
        .context("missing publication")?;
    let repo = repository(&mut tx, id, &row.inputs)
        .await?
        .context("repository is no longer configured")?;
    if let Some(composition) = yocto::composition(&mut tx, &repo).await? {
        let selection = yocto::capture(&mut tx, area, id, repo, composition, row).await?;
        tx.commit().await?;
        return Ok(Selection::Yocto(Box::new(selection)));
    }
    let config = PgConfiguration.get(&mut tx).await?;
    let mut withdrawals = PgPublishWithdrawals.list(&mut tx, id, None).await?;
    let force_withdrawal = match mode {
        CaptureMode::Normal => false,
        CaptureMode::WithdrawalOnly(error) => {
            if row.current_snapshot.is_none()
                || !withdrawals
                    .iter()
                    .any(|w| !w.applied && applies(w, &row.inputs))
            {
                return Err(error);
            }
            true
        }
    };
    let Checkpoints {
        policy: vote,
        ready,
        ..
    } = Checkpoints::load(&mut tx, id, &repo.architectures, row.policy_digest.as_ref()).await?;
    // Without a vote there are no scheduler filters to apply. Live access
    // checks still govern every retained group.
    let no_filters = PublicationPolicy::default();
    let voted_policy = vote.as_ref().unwrap_or(&no_filters);
    ensure!(
        voted_policy.title().is_none_or(|title| title == repo.title),
        RoundInvalidated("project title changed since the publication checkpoint")
    );
    // A withdrawal may shrink the sealed tree even while the requested format
    // is unavailable. The new checkpoint fences the round, but cannot supply
    // any files or advance the published generations or policy digest.
    let withdrawal_only = force_withdrawal || vote.is_none();
    // Unavailable newer inputs must not hold an older withdrawal hostage.
    // Keep using live permissions, but don't adopt the new policy's
    // selection rules when the underlying publication is not being advanced.
    let policy = if force_withdrawal {
        &no_filters
    } else {
        voted_policy
    };
    let mut previous = if let Some(name) = row.current_snapshot.as_deref() {
        let area = area.clone();
        let name = name.parse()?;
        let old_digest = row.policy_digest.clone();
        let old_inputs = row.inputs.clone();
        Some(
            task::spawn_blocking(move || -> Result<_> {
                let snapshot = area.repository(id)?.snapshot(&name)?;
                let old =
                    Manifest::read(&snapshot.read_manifest()?, &old_inputs, old_digest.as_ref())?;
                Ok((snapshot, old))
            })
            .await??,
        )
    } else {
        None
    };
    let mut manifest = if withdrawal_only {
        let (_, old) = previous.as_mut().context("missing withdrawal snapshot")?;
        ensure!(
            withdrawals.iter().any(|w| !w.applied),
            "withdrawal requires pending withdrawals"
        );
        let mut manifest = Manifest::new(
            old.format,
            row.policy_digest.clone(),
            repo.prp.repository().clone(),
        );
        manifest.inputs = std::mem::take(&mut old.inputs);
        manifest
    } else {
        Manifest::new(
            policy.format(),
            policy.digest().cloned(),
            repo.prp.repository().clone(),
        )
    };
    let mut carry = PublishInputs::new();
    let mut stamps = BTreeMap::new();
    let mut filters = HashMap::new();
    for arch in &repo.architectures {
        if !participates(policy, arch) {
            continue;
        }
        if let Some(rules) = policy.architecture(arch)
            && !rules.publishfilter.is_empty()
        {
            let patterns = rules
                .publishfilter
                .iter()
                .map(|rule| str::from_utf8(rule))
                .collect::<Result<Vec<_>, _>>()
                .with_context(|| format!("invalid PublishFilter encoding for {id}/{arch}"))?;
            let filter = RegexSet::new(patterns)
                .with_context(|| format!("invalid PublishFilter for {id}/{arch}"))?;
            filters.insert(arch.clone(), filter);
        }
        if let Some(ready) = ready.get(arch) {
            ensure!(
                row.inputs
                    .get(arch)
                    .is_none_or(|&g| g <= ready.stamp.generation),
                "binary generation regressed for {id}/{arch}"
            );
            stamps.insert(arch.clone(), ready.stamp);
            if !withdrawal_only {
                manifest.inputs.insert(arch.clone(), ready.stamp.generation);
                continue;
            }
        }
        if let Some(&generation) = row.inputs.get(arch) {
            carry.insert(arch.clone(), generation);
        }
    }
    // An absent input already excludes the requested results. Allow a round
    // to remove a dropped or disabled architecture or settle a withdrawal even
    // with no fresh input.
    ensure!(
        withdrawal_only
            || !manifest.inputs.is_empty()
            || (row.current_snapshot.is_some()
                && (row
                    .inputs
                    .keys()
                    .any(|arch| !repo.architectures.contains(arch) || !participates(policy, arch))
                    || withdrawals.iter().any(|w| {
                        !w.applied && carry.get(&w.arch).is_none_or(|&g| g <= w.full_generation)
                    }))),
        "no finished architecture ready for publication"
    );

    let withdrawal_source = if withdrawal_only {
        row.current_snapshot.clone()
    } else {
        None
    };
    if !withdrawal_only && !carry.is_empty() {
        let (_, old) = previous
            .as_ref()
            .context("missing snapshot for carried architecture inputs")?;
        ensure!(
            old.format == manifest.format,
            "cannot carry architecture inputs between repository formats"
        );
        ensure!(
            row.policy_digest.as_ref() == policy.digest(),
            "cannot carry architecture inputs under a changed repository policy"
        );
        manifest.inputs.extend(
            carry
                .iter()
                .map(|(arch, &generation)| (arch.clone(), generation)),
        );
    }
    let format = published_format(manifest.format);
    withdrawals.retain(|w| applies(w, &manifest.inputs));
    let excluded = withdrawn_groups(&withdrawals);
    let mut debian = DebianResults::default();
    let mut paths = BTreeMap::new();
    if !withdrawal_only {
        for (arch, ready) in ready {
            if repo.has_paths && manifest.inputs.contains_key(&arch) {
                paths.insert(arch.clone(), path_repository_id(&mut tx, id, &arch).await?);
            }
            if !excluded.contains(&(&arch, None))
                && policy
                    .architecture(&arch)
                    .is_none_or(|rules| rules.access && rules.binarydownload)
            {
                let target = Target {
                    repository_id: id,
                    arch,
                };
                add_results(
                    area,
                    &mut tx,
                    &target,
                    ready,
                    format,
                    &excluded,
                    CaptureResults {
                        groups: &mut manifest.groups,
                        debian: &mut debian,
                    },
                )
                .await?;
            }
        }
    }
    if let Some((_, old)) = &previous {
        manifest.paths.extend(
            old.paths
                .iter()
                .filter(|(arch, _)| carry.contains_key(*arch))
                .map(|(arch, &id)| (arch.clone(), id)),
        );
    }
    manifest.paths.extend(
        paths
            .iter()
            .filter_map(|(arch, &path)| path.map(|id| (arch.clone(), id))),
    );
    debian.binaries.retain(|binary| {
        permitted(
            &binary.arch,
            &binary.package,
            binary.sensitive,
            policy,
            &excluded,
        ) && !filters
            .get(&binary.arch)
            .is_some_and(|filter| filter.is_match(binary.file.filename.as_str()))
    });
    let eligible = |group: &Group| {
        eligible(group, format, policy, &excluded)
            && !filters
                .get(&group.arch)
                .is_some_and(|filter| filtered(group, filter))
    };
    manifest.groups.retain(eligible);
    let carried = |group: &Group| carry.contains_key(&group.arch) && eligible(group);
    let candidates = manifest.groups.iter().chain(
        previous
            .iter()
            .flat_map(|(_, old)| old.groups.iter())
            .filter(|group| carried(group)),
    );
    let producers = candidates
        .map(|group| &group.package)
        .chain(debian.binaries.iter().map(|binary| &binary.package));
    let permissions = package_permissions(&mut tx, &repo, producers).await?;
    let live = |arch: &Arch, package: &MultibuildName, sensitive: bool| {
        permissions
            .get(base_package(package))
            .and_then(Option::as_ref)
            .filter(|permission| {
                live_publish(&repo, arch, &permission.flags)
                    && (!sensitive || (!disabled(&repo.flags) && !disabled(&permission.flags)))
            })
            .map(|permission| permission.id)
    };
    let allowed = |group: &Group| live(&group.arch, &group.package, group.source_sensitive(format));
    manifest.groups.retain(|group| allowed(group).is_some());
    debian
        .binaries
        .retain(|binary| live(&binary.arch, &binary.package, binary.sensitive).is_some());
    prove_groups(&mut tx, id, &mut manifest.groups).await?;

    let previous_groups: HashMap<_, _> = previous
        .iter()
        .flat_map(|(_, old)| &old.groups)
        .map(|group| {
            (
                (&group.arch, &group.package, &group.primary.filename),
                group,
            )
        })
        .collect();
    let fresh_path = |arch: &Arch,
                      package: &MultibuildName,
                      filename: &FileName,
                      binary_id: i64,
                      job: Option<(JobId, Attempt)>,
                      package_id: i64| {
        previous_groups
            .get(&(arch, package, filename))
            .filter(|group| {
                (group.primary.binary_id == binary_id
                    || (group.transfer.is_none() && job.is_some() && job == group.job))
                    && group
                        .provenance
                        .is_none_or(|old| old.package_id == package_id)
            })
            .map_or_else(
                || paths.get(arch).copied().flatten(),
                |group| group.provenance.and_then(|old| old.path_repository_id),
            )
    };
    manifest.groups.retain_mut(|group| {
        let live_package_id = allowed(group);
        let Some(origin) = &mut group.provenance else {
            return true; // The staging gate rejects groups without a proof.
        };
        if live_package_id != Some(origin.package_id) {
            return false;
        }
        origin.path_repository_id = fresh_path(
            &group.arch,
            &group.package,
            &group.primary.filename,
            group.primary.binary_id,
            if group.transfer.is_none() {
                group.job
            } else {
                None
            },
            origin.package_id,
        );
        true
    });
    if format == PublishedFormat::Debian {
        debian.prove(&mut tx, id, &manifest.groups).await?;
        debian.binaries.retain_mut(|binary| {
            let job = if binary.transfer.is_none() {
                binary.job().map(|job| (job.id, job.attempt))
            } else {
                None
            };
            let Some(origin) = &mut binary.provenance else {
                return true;
            };
            if live(&binary.arch, &binary.package, binary.sensitive) != Some(origin.package_id) {
                return false;
            }
            origin.path_repository_id = fresh_path(
                &binary.arch,
                &binary.package,
                &binary.file.filename,
                binary.binary_id,
                job,
                origin.package_id,
            );
            true
        });
    }
    let (previous, previous_tree) = if let Some((snapshot, mut old)) = previous {
        let previous_tree = (manifest.format == RepoFormat::RpmMd
            && old.format == manifest.format
            && reusable(&old.groups, &manifest.groups))
        .then(|| snapshot.tree_path());
        old.groups
            .retain(|group| carried(group) && allowed(group).is_some());
        // A v1 archive can establish its producer without a current build
        // directory, but contains no saved path repository identity.
        prove_groups(&mut tx, id, &mut old.groups).await?;
        manifest
            .groups
            .extend(old.groups.into_iter().filter(|group| {
                group
                    .provenance
                    .is_none_or(|origin| allowed(group) == Some(origin.package_id))
            }));
        (Some(snapshot), previous_tree)
    } else {
        (None, None)
    };
    let versioned = manifest.policy_digest.is_some();
    let signed_transfer = manifest.groups.iter().any(|group| {
        group
            .transfer
            .as_ref()
            .is_some_and(|receipt| receipt.signature.is_some())
    });
    let (signing_key, verification_key) = signing_keys(
        &mut tx,
        &repo,
        format,
        versioned || signed_transfer || format == PublishedFormat::Apk,
        (versioned && !withdrawal_only).then_some(policy),
    )
    .await?;
    let applied = withdrawals
        .iter()
        .filter(|w| !w.applied)
        .map(|w| AppliedWithdrawal {
            arch: w.arch.clone(),
            package_name: w.package_name.clone(),
            seq: w.seq,
        })
        .collect();
    let metadata = Metadata {
        prp: repo.prp.clone(),
        title: repo.title.clone(),
        instance: config.name,
        download_url: config.download_url,
        previous_tree,
        arch_packages: BTreeMap::new(),
        apk: None,
        debian: (format == PublishedFormat::Debian).then(|| crate::debian::Inputs {
            architectures: repo.architectures.clone(),
            groups: Vec::new(),
        }),
    };
    tx.commit().await?;
    Ok(Selection::Packages(Box::new(PackageSelection {
        manifest,
        verification_key,
        previous,
        debian,
        filters,
        applied,
        metadata,
        signing_key,
        fence: PackageFence {
            repo,
            vote,
            withdrawal_source,
            ready: stamps,
            published_digest: row.policy_digest,
            withdrawals,
            permissions,
            paths,
        },
    })))
}

async fn signing_keys(
    conn: &mut PgConnection,
    repo: &Repository,
    format: PublishedFormat,
    requires_key: bool,
    policy: Option<&PublicationPolicy>,
) -> Result<(Option<PolicyKey>, Option<String>)> {
    if !requires_key {
        return Ok((None, None));
    }
    let mut signing_key = policy
        .map(|policy| {
            policy
                .key()
                .context("publication policy has no signing key")
        })
        .transpose()?
        .cloned();
    let requires_verification = match format {
        PublishedFormat::RpmMd
        | PublishedFormat::Arch
        | PublishedFormat::Apk
        | PublishedFormat::Yocto => true,
        PublishedFormat::Debian => policy.is_none(),
    };
    let verification_key = if requires_verification {
        let active = PgSigningKeys
            .resolve(conn, repo.prp.project())
            .await?
            .ok_or(RoundInvalidated("missing active signing key"))?;
        if let Some(expected) = &signing_key {
            ensure!(
                expected.valid
                    && active.id == expected.id
                    && active
                        .fingerprint
                        .eq_ignore_ascii_case(&expected.fingerprint),
                RoundInvalidated("package signing key changed")
            );
        } else {
            // A newer vote cannot authorize a withdrawal from the old format.
            // Verify the retained packages or Release with the pinned live key.
            signing_key = Some(PolicyKey {
                id: active.id,
                fingerprint: active.fingerprint,
                created_at_us: (active.created_at.unix_timestamp_nanos() / 1000).try_into()?,
                expires_at_us: active
                    .expires_at
                    .map(|at| (at.unix_timestamp_nanos() / 1000).try_into())
                    .transpose()?,
                valid: true,
            });
        }
        Some(active.public_key)
    } else {
        None
    };
    Ok((signing_key, verification_key))
}

pub(super) fn applies(withdrawal: &Withdrawal, inputs: &PublishInputs) -> bool {
    inputs
        .get(&withdrawal.arch)
        .is_some_and(|&generation| generation <= withdrawal.full_generation)
}

type WithdrawnGroups<'a> = HashSet<(&'a Arch, Option<&'a MultibuildName>)>;

fn withdrawn_groups(withdrawals: &[Withdrawal]) -> WithdrawnGroups<'_> {
    withdrawals
        .iter()
        .map(|w| (&w.arch, w.package_name.as_ref()))
        .collect()
}

// OBS matches PublishFilter against basenames, and a group is indivisible.
fn filtered(group: &Group, filter: &RegexSet) -> bool {
    group
        .files()
        .any(|file| filter.is_match(file.filename.as_str()))
}

fn eligible(
    group: &Group,
    format: PublishedFormat,
    policy: &PublicationPolicy,
    excluded: &WithdrawnGroups<'_>,
) -> bool {
    permitted(
        &group.arch,
        &group.package,
        group.source_sensitive(format),
        policy,
        excluded,
    )
}

fn permitted(
    arch: &Arch,
    producer: &MultibuildName,
    sensitive: bool,
    policy: &PublicationPolicy,
    excluded: &WithdrawnGroups<'_>,
) -> bool {
    !excluded.contains(&(arch, None))
        && !excluded.contains(&(arch, Some(producer)))
        && policy.architecture(arch).is_none_or(|rules| {
            let package = rules.packages.get(base_package(producer));
            rules.access
                && rules.binarydownload
                && package.map_or(rules.publish, |p| p.publish)
                && (!sensitive || (rules.sourceaccess && package.is_none_or(|p| p.sourceaccess)))
                && !rules.publishflags.iter().any(|flag| {
                    flag.strip_prefix(b"excludepublish:") == Some(producer.as_str().as_bytes())
                })
        })
}

struct CaptureResults<'a> {
    groups: &'a mut Vec<Group>,
    debian: &'a mut DebianResults,
}

async fn add_results(
    area: &PublishArea,
    conn: &mut PgConnection,
    target: &Target,
    ready: Ready,
    format: PublishedFormat,
    excluded: &WithdrawnGroups<'_>,
    results: CaptureResults<'_>,
) -> Result<()> {
    let Ready { stamp, status } = ready;
    ensure!(
        status.format == 1,
        "unknown scheduler package status format"
    );
    let mut candidates: BTreeMap<_, _> = {
        let area = area.clone();
        let repository_id = target.repository_id;
        let arch = target.arch.clone();
        task::spawn_blocking(move || -> Result<_> {
            area.transferred_packages(repository_id, &arch)?
                .ok_or(ProjectionPending(repository_id, arch).into())
        })
        .await??
        .into_iter()
        .map(|(package, marker)| (package, Some(marker)))
        .collect()
    };
    // Released producers can appear in a finished target without a package
    // status entry. Ordinary build results still need the scheduler's entry.
    for (package, status) in status.packages {
        if status.code == PackageCode::Excluded {
            candidates.remove(&package);
        } else {
            candidates.entry(package).or_insert(None);
        }
    }
    let CaptureResults { groups, debian } = results;
    for (package, marker) in candidates {
        if excluded.contains(&(&target.arch, Some(&package))) {
            continue;
        }
        let marker: Option<obsr_storage_client::v1::transfer::TransferView> = marker
            .map(|bytes| {
                serde_json::from_slice(&bytes).context("invalid transfer readiness marker")
            })
            .transpose()?;
        if marker.is_some_and(|marker| marker.generation > stamp.generation) {
            return Err(ProjectionPending(target.repository_id, target.arch.clone()).into());
        }
        let producer = Producer::Package(package.clone());
        // Only package producers can enter selection; standalone administrator
        // uploads remain available to build dependency resolution, not publication.
        let binaries = PgBinaries.list_package(conn, target, &producer).await?;
        if binaries.is_empty() {
            continue;
        }
        let (receipt, provenance, proofs) = if let Some(marker) = marker {
            let (receipt, provenance, proofs) =
                transfer::prove(conn, target, &package, stamp.generation, marker, &binaries)
                    .await?;
            (Some(receipt), Some(provenance), Some(proofs))
        } else {
            (None, None, None)
        };
        let mut proofs = proofs.into_iter().flatten();
        let mut originals = Vec::new();
        let mut signatures = HashMap::new();
        let mut companions = Vec::new();
        let mut job = None;
        for binary in binaries {
            let file_proof = proofs.next();
            let file = binary.file;
            if format == PublishedFormat::Debian && debian_source_member(&file.filename) {
                let origin = file.origin;
                let mut artifact = Artifact::from_result(format, &target.arch, binary.id, file)?;
                artifact.transfer = file_proof;
                companions.push(BuildCompanion {
                    origin,
                    artifact,
                    proof: None,
                });
                continue;
            }
            let Some(kind) = kind(format, &file.filename) else {
                continue;
            };
            let BinaryOrigin::Job { id, attempt } = file.origin else {
                bail!("missing job identity for {}", file.filename);
            };
            if receipt.is_none() {
                ensure!(
                    *job.get_or_insert((id, attempt)) == (id, attempt),
                    "inconsistent job identity for {producer}"
                );
            }
            if format == PublishedFormat::Debian && !file.filename.as_str().ends_with(".dsc") {
                // A result basename is not necessarily a repository filename.
                // Delay destination choice until both permission checks pass.
                let mut binary =
                    BuildBinary::new(target.arch.clone(), package.clone(), binary.id, file, kind);
                binary.provenance = provenance;
                binary.transfer = receipt
                    .as_ref()
                    .zip(file_proof)
                    .map(|(receipt, file)| (receipt.clone(), file));
                debian.binaries.push(binary);
                continue;
            }
            let mut file = Artifact::from_result(format, &target.arch, binary.id, file)?;
            file.transfer = file_proof;
            if kind == PublishedKind::Signature {
                let primary = file
                    .filename
                    .as_str()
                    .strip_suffix(".sig")
                    .context("invalid package signature suffix")?;
                ensure!(
                    signatures.insert(primary.to_owned(), file).is_none(),
                    "duplicate signature in {producer}"
                );
            } else {
                originals.push(file);
            }
        }
        if !companions.is_empty()
            && originals
                .iter()
                .any(|file| file.filename.as_str().ends_with(".dsc"))
        {
            debian
                .sources
                .insert(&target.arch, package.clone(), companions);
        }
        for primary in originals {
            let signature = signatures.remove(primary.filename.as_str());
            groups.push(Group {
                arch: target.arch.clone(),
                package: package.clone(),
                job: primary.transfer.map(|file| file.job).or(job),
                primary,
                signature,
                references: Vec::new(),
                provenance,
                transfer: receipt.clone(),
                from_build: true,
            });
        }
        ensure!(
            signatures.is_empty(),
            "orphan package signature in {package}"
        );
    }
    Ok(())
}

fn disabled(flags: &[FlagSpec]) -> bool {
    flags.iter().any(|flag| {
        matches!(flag.kind, FlagKind::Access | FlagKind::SourceAccess)
            && flag.state == FlagState::Disable
    })
}

fn base_package(package: &MultibuildName) -> &str {
    let name = package.as_str();
    match name.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    }
}

// Match the scheduler's repository > architecture > disable precedence.
pub(super) fn live_publish(repo: &Repository, arch: &Arch, package: &[FlagSpec]) -> bool {
    let enabled = |flags: &[FlagSpec], kind, inherited| {
        flags
            .iter()
            .filter(|flag| {
                flag.kind == kind
                    && flag
                        .repository
                        .as_ref()
                        .is_none_or(|r| r == repo.prp.repository())
                    && flag.arch.as_ref().is_none_or(|a| a == arch)
            })
            .max_by_key(|flag| {
                (
                    flag.repository.is_some(),
                    flag.arch.is_some(),
                    flag.state == FlagState::Disable,
                )
            })
            .map_or(inherited, |flag| flag.state == FlagState::Enable)
    };
    !repo
        .flags
        .iter()
        .chain(package)
        .any(|flag| flag.kind == FlagKind::Access && flag.state == FlagState::Disable)
        && enabled(&repo.flags, FlagKind::BinaryDownload, true)
        && enabled(
            package,
            FlagKind::Publish,
            enabled(&repo.flags, FlagKind::Publish, true),
        )
}

async fn package_permissions<'a>(
    conn: &mut PgConnection,
    repo: &Repository,
    producers: impl Iterator<Item = &'a MultibuildName>,
) -> Result<BTreeMap<PackageName, Option<PackagePermission>>> {
    let mut allowed = BTreeMap::new();
    for producer in producers {
        let base = base_package(producer);
        if allowed.contains_key(base) {
            continue;
        }
        let name = base.parse()?;
        let enabled = match PgPackages.get_by_name(conn, repo.project_id, &name).await? {
            Some(pkg) => Some(PackagePermission {
                id: pkg.id,
                flags: PgPackages.load_meta(conn, pkg.id).await?.children.flags,
            }),
            None => None,
        };
        allowed.insert(name, enabled);
    }
    Ok(allowed)
}

fn build_reader(area: &PublishArea, id: i64, group: &Group) -> Result<BuildReader> {
    result_reader(
        area,
        id,
        &group.arch,
        &group.package,
        group.job,
        group.transfer.as_ref(),
    )
}

fn result_reader(
    area: &PublishArea,
    id: i64,
    arch: &Arch,
    package: &MultibuildName,
    job: Option<(JobId, Attempt)>,
    transfer: Option<&transfer::Receipt>,
) -> Result<BuildReader> {
    let reader = area.build_package(id, arch, package)?;
    let matches = if let Some(transfer) = transfer {
        transfer::check_view(transfer.marker, &reader)?
    } else {
        let (job, attempt) = job.context("missing selected build job")?;
        reader.matches_job(job, attempt)?
    };
    ensure!(matches, "build view not ready for {id}/{arch}/{package}");
    Ok(reader)
}

impl Selection {
    pub(super) fn link(
        self,
        area: &PublishArea,
        id: i64,
        directory: &StagedSnapshot,
    ) -> Result<LinkedSelection> {
        match self {
            Self::Packages(selection) => selection.link(area, id, directory),
            Self::Yocto(selection) => selection.link(area, id, directory),
        }
    }
}

impl PackageSelection {
    pub(super) fn link(
        mut self,
        area: &PublishArea,
        id: i64,
        directory: &StagedSnapshot,
    ) -> Result<LinkedSelection> {
        let format = published_format(self.manifest.format);
        if format == PublishedFormat::Arch {
            for arch in self.manifest.inputs.keys() {
                self.metadata
                    .arch_packages
                    .entry(PublishedPath::pacman_directory(arch)?.to_owned())
                    .or_default();
            }
        }
        let mut buffer = [0; 64 * 1024];
        let fingerprint = self
            .signing_key
            .as_ref()
            .map(|key| key.fingerprint.as_str());
        if format == PublishedFormat::Apk {
            let key = ApkPublicKey::from_armored(
                self.verification_key
                    .as_deref()
                    .context("missing APK public key")?,
                fingerprint.context("missing APK signing key")?,
            )?;
            let mut inputs = apk::Inputs::new();
            for arch in self.manifest.inputs.keys() {
                inputs
                    .entry(PublishedPath::apk_directory(arch)?.to_owned())
                    .or_default();
            }
            self.metadata.apk = Some((inputs, key));
        }
        let previous = || {
            self.previous
                .as_ref()
                .context("missing snapshot for carried artifact")
        };
        if format == PublishedFormat::Debian {
            if let Some(key) = self.verification_key.as_deref() {
                debian::verify_release(
                    previous()?,
                    key,
                    fingerprint.context("missing signing key")?,
                )?;
            }
            for binary in self.debian.binaries {
                self.manifest.groups.push(binary.resolve(area, id)?);
            }
        }
        self.manifest.sort_groups();
        if format == PublishedFormat::Debian {
            self.debian.sources.resolve(
                area,
                id,
                &mut self.manifest.groups,
                &self.filters,
                &mut buffer,
            )?;
        }
        for group in &self.manifest.groups {
            group.validate(format)?;
        }
        let versioned = self.manifest.policy_digest.is_some();
        let signing = |group: &Group| -> Result<Option<(&str, &str)>> {
            let signature = group
                .transfer
                .as_ref()
                .and_then(|receipt| receipt.signature.as_ref());
            if !versioned && signature.is_none() {
                return Ok(None);
            }
            let key = self
                .verification_key
                .as_deref()
                .context("missing package key")?;
            let fingerprint = fingerprint.context("missing signing key")?;
            ensure!(
                signature.is_none_or(|s| s.fingerprint.eq_ignore_ascii_case(fingerprint)),
                "transfer receipt signing key differs from the publication key"
            );
            Ok(Some((key, fingerprint)))
        };
        self.manifest.reconcile_source_rpms(|group| {
            let path = group.primary.path(format, &group.arch)?;
            let file = if group.from_build {
                build_reader(area, id, group)?.open_artifact(&path)?
            } else {
                previous()?.open_artifact(&path)?
            };
            // Check even the groups that will not be linked, including their
            // transfer receipts and the digest of the pinned source bytes.
            group
                .primary
                .verify_source_rpm(file, &mut buffer, signing(group)?)
        })?;
        let mut pending = destinations(&self.manifest.groups)?;
        for groups in self
            .manifest
            .groups
            .chunk_by(|a, b| a.arch == b.arch && a.package == b.package)
        {
            let first = &groups[0];
            let reader = if first.from_build {
                Some(build_reader(area, id, first)?)
            } else {
                None
            };
            for group in groups {
                let link = |file: &Artifact| -> Result<_> {
                    let path = file.path(format, &first.arch)?;
                    Ok(if let Some(reader) = &reader {
                        directory.link_build(reader, &path, file.size)?
                    } else {
                        directory.link_snapshot(previous()?, &path, file.size)?
                    })
                };
                if format == PublishedFormat::Debian {
                    for file in group.files() {
                        let pinned = if pending.remove(file.target.as_str()).is_some() {
                            link(file)?
                        } else {
                            // A shared destination does not prove that the same
                            // bytes exist in this producer's pinned directory.
                            let path = file.path(format, &first.arch)?;
                            match &reader {
                                Some(reader) => reader.open_artifact(&path)?,
                                None => previous()?.open_artifact(&path)?,
                            }
                        };
                        file.verify(pinned, &mut buffer)?;
                    }
                    continue;
                }
                let first_destination = pending.remove(group.primary.target.as_str()).is_some();
                if !first_destination && group.transfer.is_none() {
                    continue;
                }
                let open = |file: &Artifact| {
                    if first_destination {
                        return link(file);
                    }
                    let path = file.path(format, &first.arch)?;
                    Ok(match &reader {
                        Some(reader) => reader.open_artifact(&path)?,
                        None => previous()?.open_artifact(&path)?,
                    })
                };
                let package = open(&group.primary)?;
                let transfer_signature = group
                    .transfer
                    .as_ref()
                    .and_then(|receipt| receipt.signature.as_ref());
                if let Some((inputs, _)) = &mut self.metadata.apk {
                    ensure!(
                        transfer_signature.is_none_or(|s| {
                            fingerprint.is_some_and(|fp| s.fingerprint.eq_ignore_ascii_case(fp))
                        }),
                        "transfer receipt signing key differs from the APK publication key"
                    );
                    if first_destination {
                        let mut sha256 = [0; 32];
                        hex::decode_to_slice(group.primary.sha256.as_str(), &mut sha256)?;
                        inputs
                            .get_mut(PublishedPath::apk_directory(&group.arch)?)
                            .context("APK package outside captured architectures")?
                            .push(apk::Package {
                                path: group.primary.target.as_str().into(),
                                size: group.primary.size,
                                sha256,
                            });
                    } else {
                        group.primary.verify(package, &mut buffer)?;
                    }
                    continue;
                }
                if let Some((key, fingerprint)) = signing(group)? {
                    if let Some(signature) = &group.signature {
                        group.primary.verify_signed(
                            package,
                            signature,
                            open(signature)?,
                            key,
                            fingerprint,
                        )?;
                        if first_destination {
                            self.metadata
                                .arch_packages
                                .get_mut(PublishedPath::pacman_directory(&group.arch)?)
                                .context("signed package outside captured architectures")?
                                .push(group.primary.target.as_str().into());
                        }
                    } else {
                        group
                            .primary
                            .verify_rpm(package, &mut buffer, key, fingerprint)?;
                    }
                } else {
                    ensure!(group.signature.is_none(), "missing package key");
                    group.primary.verify(package, &mut buffer)?;
                }
            }
        }
        drop(pending);
        ensure!(
            self.manifest
                .groups
                .iter()
                .all(|group| group.provenance.is_some()),
            "missing producer identity in staged publication"
        );
        directory.write_manifest(&serde_json::to_vec(&self.manifest)?)?;
        let served_empty = self.manifest.groups.is_empty();
        if let Some(metadata) = &mut self.metadata.debian {
            metadata.groups = self
                .manifest
                .groups
                .into_iter()
                .map(|group| crate::debian::Group {
                    target: group.primary.target,
                    size: group.primary.size,
                    sha256: group.primary.sha256,
                    companions: group
                        .references
                        .into_iter()
                        .map(|file| file.target)
                        .collect(),
                })
                .collect();
        }
        Ok(LinkedSelection {
            inputs: self.manifest.inputs,
            format: self.manifest.format,
            policy_digest: self.manifest.policy_digest,
            metadata: Some(self.metadata),
            yocto: None,
            applied: self.applied,
            served_empty,
            signing_key: self.signing_key,
            fence: SelectionFence::Packages(Box::new(self.fence)),
        })
    }
}
