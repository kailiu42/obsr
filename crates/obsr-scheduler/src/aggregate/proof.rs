use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use obsr_db::{
    build::{
        Target,
        aggregate::AggregateOptions,
        binaries::{Binary, BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, PgBinaries},
        history::{JobHistoryFilter, job_history},
        jobs::{BuildJobRepository, BuildJobState, CancelMode, JobAttempt, PgBuildJobs},
        provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch},
        prpa_state::{PgPrpaState, PrpaStateRepository},
        scheduling::{
            SchedulingTarget, list_scheduling_targets, list_target_jobs, load_project_build_inputs,
        },
        transfers::{
            EvidenceFile, FileEvidence, InputFile, PgTransfers, TargetSelection, Transfer,
            TransferError, TransferInput, TransferPlan, TransferTarget,
        },
    },
    source::{
        meta::FlagSpec,
        projects::{PgProjects, ProjectError, ProjectRepository as _},
    },
};
use obsr_model::types::{
    Arch, BuildOutcome, FlagKind, FlagState, MultibuildName, PackageCode, Producer, ProjectKind,
    RepoName, Rev, SrcMd5, TransferKind, TransferState,
};
use obsr_storage_client::{
    ShardId, StorageClient,
    v1::{LinkHop, transfer::TransferView},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, PgPool, PgTransaction};

use super::{Selection, hash, head, to_prpa};
use crate::{
    core::flags,
    sources::{JobSources, PreparedPackage},
};

pub(super) enum Input {
    Unselected,
    Waiting,
    Selected(TransferInput),
}

pub(super) async fn input(
    pool: &PgPool,
    storage: &StorageClient,
    repo: &SchedulingTarget,
    selection: &Selection,
    producer: &MultibuildName,
    source: &PreparedPackage,
    in_flight: bool,
) -> Result<Input> {
    let target = &repo.target;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let generation = PgBinaries.full_generation(&mut tx, target).await?;
    let files = PgBinaries
        .list_package(&mut tx, target, &Producer::Package(producer.clone()))
        .await?;
    let selected = select(
        &files,
        |binary| &binary.file,
        &selection.edge.binaries,
        &selection.binary_arches,
        selection.edge.options,
    );
    let exact = matches!(
        selection.edge.selector,
        obsr_db::build::aggregate::AggregateSelector::Package(_)
    );
    // Repository selectors scope candidates to matching artifacts. An exact
    // producer may not have built yet even when no artifacts match.
    if selected.is_empty() && !exact {
        return Ok(Input::Unselected);
    }
    if in_flight {
        return Ok(Input::Waiting);
    }
    let is_aggregate = source.is_aggregate();
    let state = if exact || is_aggregate {
        PgPrpaState.load(&mut tx, target).await?
    } else {
        None
    };
    let code = state
        .as_ref()
        .and_then(|state| state.content.packstatus.packages.get(producer))
        .map(|status| &status.code);
    if code == Some(&PackageCode::Blocked) {
        return Ok(Input::Waiting);
    }
    if selected.is_empty() {
        match code {
            Some(
                PackageCode::Excluded
                | PackageCode::Disabled
                | PackageCode::Locked
                | PackageCode::Broken
                | PackageCode::Unresolvable
                | PackageCode::Failed,
            ) => return Ok(Input::Unselected),
            Some(PackageCode::Succeeded) if files.is_empty() => return Ok(Input::Unselected),
            _ if files.is_empty() => return Ok(Input::Waiting),
            _ => {}
        }
    }
    let (Some(srcmd5), Some(revision)) = (&source.srcmd5, &source.revision) else {
        return Ok(Input::Waiting);
    };
    let package_id = source.producer_id()?;
    let revision_id = head(&mut tx, package_id, source).await?;
    // A finished job can leave packstatus Scheduled until the next source
    // check. For a filter miss, prove the producer's installed result rather
    // than trusting either that stale status or binaries from an older revision.
    let first = files.first();
    let evidence: &[&Binary] = if selected.is_empty() {
        first.as_slice()
    } else {
        &selected
    };
    let mut aggregate = None;
    let direct = if is_aggregate {
        let Some(state) = state
            .as_ref()
            .filter(|_| code == Some(&PackageCode::Succeeded))
        else {
            return Ok(Input::Waiting);
        };
        let checkpoint = state.content.lastcheck.as_ref().unwrap_or(&Value::Null);
        if checkpoint["aggregate_sources"][producer.as_str()].as_str() != Some(srcmd5.as_str()) {
            return Ok(Input::Waiting);
        }
        aggregate = checkpoint["aggregate_transfers"][producer.as_str()].as_i64();
        false
    } else {
        directly_built(
            &mut tx,
            repo,
            producer,
            package_id,
            srcmd5,
            revision.rev,
            evidence,
        )
        .await?
    };
    tx.commit().await?;
    if !direct {
        let Some(view) = storage
            .transfer_view(ShardId(repo.repo_shard_id), &to_prpa(repo), producer)
            .await?
        else {
            return Ok(Input::Waiting);
        };
        let mut conn = pool.acquire().await?;
        if (is_aggregate && aggregate != Some(view.transfer_id))
            || !matches_receipt(
                &mut conn,
                target,
                producer,
                view,
                package_id,
                revision_id,
                evidence,
            )
            .await?
        {
            return Ok(Input::Waiting);
        }
    }
    if selected.is_empty() {
        return Ok(Input::Unselected);
    }
    let files = selected
        .into_iter()
        .map(|binary| InputFile {
            binary_id: binary.id,
            filename: binary.file.filename.clone(),
            sha256: binary.file.sha256.clone(),
        })
        .collect();
    Ok(Input::Selected(TransferInput {
        package_id,
        revision_id,
        repository_id: target.repository_id,
        arch: target.arch.clone(),
        producer: producer.clone(),
        generation,
        files,
        // The scheduler binds selector, options and destination incarnation
        // after all ordered inputs have been resolved.
        selection: hash(b"")?,
    }))
}

fn select<'a, T>(
    files: &'a [T],
    file_of: impl Fn(&T) -> &BinaryFile,
    filters: &[String],
    binary_arches: &[Arch],
    options: AggregateOptions,
) -> Vec<&'a T> {
    let mut selected = Vec::new();
    let no_sources = options.no_sources;
    let match_sources = !no_sources && !filters.is_empty();
    let mut source_names = BTreeSet::new();
    for binary in files {
        let file = file_of(binary);
        let filename = file.filename.as_str();
        // Source RPMs are selected from the surviving binary RPMs, not by
        // applying the binary-name or binary-architecture filter to them.
        if rpm_source(file).is_some() || (no_sources && debian_source(filename)) {
            continue;
        }
        let (name, arch) = match &file.kind {
            BinaryKind::Package(package) => (package.name.as_str(), Some(&package.arch)),
            BinaryKind::Other if filename == "updateinfo.xml" => {
                if options.no_updateinfo {
                    continue;
                }
                (filename, None)
            }
            BinaryKind::Other if filename.ends_with(".rpm") || debian_source(filename) => {
                (filename, None)
            }
            BinaryKind::Other => continue,
        };
        if no_sources
            && filters.is_empty()
            && ["-debug", "-debuginfo", "-debugsource"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        {
            continue;
        }
        if (filters.is_empty()
            || filters
                .iter()
                .any(|filter| filter == name || filter == filename))
            && (binary_arches.is_empty() || arch.is_some_and(|arch| binary_arches.contains(arch)))
        {
            if match_sources
                && filename.ends_with(".rpm")
                && let BinaryKind::Package(package) = &file.kind
                && let Some(source) = package.deps.source.as_deref()
            {
                source_names.insert(source);
            }
            selected.push(binary);
        }
    }
    // Keep a detached signature only with its exact selected archive.
    let packages = selected.len();
    for binary in files {
        let file = file_of(binary);
        let filename = file.filename.as_str();
        let source = !no_sources
            && rpm_source(file)
                .is_some_and(|name| filters.is_empty() || source_names.contains(name));
        let companion = detached_signature(filename)
            && filename.strip_suffix(".sig").is_some_and(|archive| {
                selected[..packages]
                    .binary_search_by(|binary| file_of(binary).filename.as_str().cmp(archive))
                    .is_ok()
            });
        if source || companion {
            selected.push(binary);
        }
    }
    if selected.len() != packages {
        selected.sort_unstable_by(|a, b| file_of(a).filename.cmp(&file_of(b).filename));
    }
    selected
}

fn rpm_source(file: &BinaryFile) -> Option<&str> {
    let filename = file.filename.as_str();
    let stem = filename
        .strip_suffix(".src.rpm")
        .or_else(|| filename.strip_suffix(".nosrc.rpm"));
    if let BinaryKind::Package(package) = &file.kind
        && (stem.is_some()
            || (filename.ends_with(".rpm") && matches!(package.arch.as_str(), "src" | "nosrc")))
    {
        return Some(&package.name);
    }
    // Some indexed results predate RPM header extraction. A standard source
    // filename still identifies its name without treating an unknown RPM as one.
    stem.map(|stem| stem.rsplitn(3, '-').last().unwrap_or(stem))
}

#[cfg(test)]
mod selection_tests {
    use super::*;
    use obsr_db::build::binaries::{BinaryDeps, BinaryPackage};

    #[test]
    fn aggregate_selects_source_rpms_from_filtered_binaries_and_respects_nosources() -> Result<()> {
        let rpm = |name: &str, arch: &str, source: Option<&str>| -> Result<BinaryFile> {
            Ok(BinaryFile {
                filename: format!("{name}-1-1.{arch}.rpm").parse()?,
                kind: BinaryKind::Package(Box::new(BinaryPackage {
                    name: name.into(),
                    epoch: 0,
                    version: "1".into(),
                    release: "1".into(),
                    arch: arch.parse()?,
                    hdrmd5: "d41d8cd98f00b204e9800998ecf8427e".parse()?,
                    deps: BinaryDeps {
                        source: source.map(str::to_owned),
                        ..Default::default()
                    },
                })),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .parse()?,
                size: 1,
                mtime: time::OffsetDateTime::UNIX_EPOCH,
                origin: BinaryOrigin::Job {
                    id: obsr_model::types::JobId::new(1),
                    attempt: obsr_model::types::Attempt::new(1),
                },
            })
        };
        let mut files = [
            rpm("foo", "src", None)?,
            rpm("foo-devel", "x86_64", Some("foo"))?,
            rpm("foo-debuginfo", "x86_64", Some("foo"))?,
            rpm("foo-debugsource", "x86_64", Some("foo"))?,
            rpm("bar", "nosrc", None)?,
            rpm("bar-devel", "aarch64", Some("bar"))?,
        ];
        files.sort_unstable_by(|a, b| a.filename.cmp(&b.filename));
        let filenames = |filters: &[String], arches: &[Arch], no_sources| {
            select(
                &files,
                |file| file,
                filters,
                arches,
                AggregateOptions {
                    no_sources,
                    ..Default::default()
                },
            )
            .into_iter()
            .map(|file| file.filename.as_str())
            .collect::<Vec<_>>()
        };
        let both = ["foo-devel".into(), "bar-devel".into()];
        assert_eq!(
            filenames(&both, &[], false),
            [
                "bar-1-1.nosrc.rpm",
                "bar-devel-1-1.aarch64.rpm",
                "foo-1-1.src.rpm",
                "foo-devel-1-1.x86_64.rpm",
            ]
        );
        assert_eq!(
            filenames(&both, &["x86_64".parse()?], false),
            ["foo-1-1.src.rpm", "foo-devel-1-1.x86_64.rpm",]
        );
        assert_eq!(
            filenames(&[], &["x86_64".parse()?], false),
            [
                "bar-1-1.nosrc.rpm",
                "foo-1-1.src.rpm",
                "foo-debuginfo-1-1.x86_64.rpm",
                "foo-debugsource-1-1.x86_64.rpm",
                "foo-devel-1-1.x86_64.rpm",
            ]
        );
        assert_eq!(
            filenames(&[], &[], true),
            ["bar-devel-1-1.aarch64.rpm", "foo-devel-1-1.x86_64.rpm",]
        );
        assert_eq!(
            filenames(&["foo-debuginfo".into()], &[], true),
            ["foo-debuginfo-1-1.x86_64.rpm"]
        );
        Ok(())
    }
}

fn debian_source(filename: &str) -> bool {
    filename.ends_with(".dsc")
        || filename.contains(".orig.tar.")
        || filename.contains(".debian.tar.")
}

pub(super) fn detached_signature(filename: &str) -> bool {
    filename
        .strip_suffix(".sig")
        .is_some_and(|archive| archive.contains(".pkg.tar."))
}

fn job(binary: &Binary) -> Option<JobAttempt> {
    match binary.file.origin {
        BinaryOrigin::Job { id, attempt } => Some(JobAttempt { id, attempt }),
        BinaryOrigin::Upload => None,
    }
}

async fn directly_built(
    conn: &mut PgConnection,
    repo: &SchedulingTarget,
    producer: &MultibuildName,
    package: i64,
    srcmd5: &SrcMd5,
    expected_rev: Rev,
    files: &[&Binary],
) -> Result<bool> {
    let Some(attempt) = files.first().and_then(|file| job(file)) else {
        return Ok(false);
    };
    if files.iter().any(|file| job(file) != Some(attempt)) {
        return Ok(false);
    }
    let evidence: Vec<_> = files
        .iter()
        .map(|binary| BinaryEvidence {
            binary_id: binary.id,
            target: &repo.target,
            producer,
            sha256: &binary.file.sha256,
            size: binary.file.size,
            job: Some(attempt),
        })
        .collect();
    if !PgBinaryProvenance
        .verify(conn, &evidence)
        .await?
        .into_iter()
        .all(|proof| {
            proof
                == ProvenanceMatch::Verified {
                    package_id: package,
                    job: attempt,
                }
        })
    {
        return Ok(false);
    }
    if PgBuildJobs
        .locate(conn, attempt.id)
        .await?
        .is_none_or(|job| {
            job.state != BuildJobState::Done
                || job.job != attempt
                || job.target != repo.target
                || &job.package_name != producer
        })
    {
        return Ok(false);
    }
    let mut history = job_history(
        conn,
        &to_prpa(repo),
        JobHistoryFilter {
            package: Some(producer),
            ..JobHistoryFilter::default()
        },
        1,
    )
    .await?;
    if history
        .first()
        .is_some_and(|row| row.code == BuildOutcome::Unchanged.as_str())
    {
        history = job_history(
            conn,
            &to_prpa(repo),
            JobHistoryFilter {
                package: Some(producer),
                outcome: Some(&BuildOutcome::Succeeded),
                ..JobHistoryFilter::default()
            },
            1,
        )
        .await?;
    }
    let revision = expected_rev.to_string();
    Ok(history.first().is_some_and(|row| {
        row.code == BuildOutcome::Succeeded.as_str()
            && row.job_id == attempt.id.get()
            && u32::try_from(row.attempt) == Ok(attempt.attempt.get())
            && row.srcmd5 == srcmd5.as_str()
            && row.rev.as_deref() == Some(revision.as_str())
    }))
}

pub(super) async fn matches_receipt(
    conn: &mut PgConnection,
    target: &Target,
    producer: &MultibuildName,
    view: TransferView,
    package: i64,
    revision: i64,
    files: &[&Binary],
) -> Result<bool> {
    for batch in files.chunks(1024) {
        let facts: Vec<_> = batch
            .iter()
            .map(|binary| EvidenceFile {
                binary_id: binary.id,
                filename: &binary.file.filename,
                sha256: &binary.file.sha256,
                size: binary.file.size,
                job: job(binary),
            })
            .collect();
        let evidence = PgTransfers
            .target_evidence(conn, target, producer, view.generation, &facts)
            .await?;
        if evidence.files.len() != facts.len()
            || !evidence.files.into_iter().all(|file| {
                matches!(
                    file,
                    FileEvidence::Verified(proof)
                        if proof.package_id == package && proof.revision_id == revision
                            && proof.receipt.transfer_id == view.transfer_id
                            && proof.receipt.attempt == view.attempt
                )
            })
        {
            return Ok(false);
        }
    }
    Ok(!files.is_empty())
}

pub(super) async fn view_is_live(
    pool: &PgPool,
    target: &SchedulingTarget,
    producer: &MultibuildName,
    view: TransferView,
    package: i64,
    revision: i64,
) -> Result<bool> {
    let results = PgTransfers.results(pool, view.transfer_id).await?;
    let Some(receipt) = results.into_iter().find(|result| {
        result.receipt.repository_id == target.target.repository_id
            && result.receipt.arch == target.target.arch
            && &result.receipt.producer == producer
    }) else {
        return Ok(false);
    };
    let mut conn = pool.acquire().await?;
    let files = PgBinaries
        .list_package(
            &mut conn,
            &target.target,
            &Producer::Package(producer.clone()),
        )
        .await?;
    if files.len() != receipt.files.len() {
        return Ok(false);
    }
    let files: Vec<_> = files.iter().collect();
    matches_receipt(
        &mut conn,
        &target.target,
        producer,
        view,
        package,
        revision,
        &files,
    )
    .await
}

pub(super) fn same_inputs(
    inputs: &[TransferInput],
    previous: &[TransferInput],
    signed: bool,
) -> bool {
    let mut previous = previous.iter();
    for new in inputs {
        let mut files = new
            .files
            .iter()
            .filter(|file| !signed || !detached_signature(file.filename.as_str()))
            .peekable();
        if files.peek().is_none() {
            continue;
        }
        let Some(old) = previous.next() else {
            return false;
        };
        if new.package_id != old.package_id
            || new.revision_id != old.revision_id
            || new.repository_id != old.repository_id
            || new.arch != old.arch
            || new.producer != old.producer
            || new.selection != old.selection
            || !files.eq(&old.files)
        {
            return false;
        }
    }
    previous.next().is_none()
}

pub(super) async fn current_policy(
    pool: &PgPool,
    plan: &TransferPlan,
    prior: &TransferTarget,
) -> Result<bool> {
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let target = &plan.targets[0];
    let selection = TargetSelection::Explicit(vec![Target {
        repository_id: target.repository_id,
        arch: target.arch.clone(),
    }]);
    let frozen = match PgTransfers.freeze(&mut tx, plan, selection).await {
        Ok(frozen) => frozen,
        Err(TransferError::Conflict) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    tx.commit().await?;
    Ok(frozen.policy_digest(target) == prior.policy_digest.as_ref())
}

/// The caller locks floating link targets in addition to the transfer's source
/// and destination HEADs. A successful service tree for a pinned mark is immutable.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Conditions {
    version: u8,
    project: i64,
    repository: RepoName,
    config: Option<Rev>,
    source: SrcMd5,
    links: Vec<LinkHop>,
}

impl Conditions {
    pub(super) async fn capture(
        conn: &mut PgConnection,
        target: &SchedulingTarget,
        package: i64,
        source: &SrcMd5,
        mut links: Vec<LinkHop>,
    ) -> Result<Self> {
        let project = load_project_build_inputs(conn, target.project_id)
            .await?
            .context("aggregate project disappeared")?;
        anyhow::ensure!(
            project.packages.iter().any(|p| p.package_id == package),
            "aggregate package disappeared"
        );
        links.retain(|hop| hop.floating || hop.package_id.is_none());
        links.sort_by(|a, b| {
            (&a.project, &a.package, a.package_id, a.rev).cmp(&(
                &b.project,
                &b.package,
                b.package_id,
                b.rev,
            ))
        });
        links.dedup();
        Ok(Self {
            version: 1,
            project: target.project_id,
            repository: target.repository.clone(),
            config: project.prjconf.map(|config| config.rev),
            source: source.clone(),
            links,
        })
    }
}

/// Recheck scheduler-owned aggregate conditions in the checked settlement transaction.
///
/// # Errors
///
/// Rejects an invalid checkpoint, a changed floating source link, or a
/// destination whose build policy changed before settlement.
pub async fn check_aggregate_conditions(
    tx: &mut PgTransaction<'_>,
    transfer: &Transfer,
    facts: &Value,
) -> Result<(), TransferError> {
    let facts = Conditions::deserialize(facts)?;
    let plan = &transfer.plan;
    let [target] = plan.targets.as_slice() else {
        return Err(TransferError::InvalidInput);
    };
    if facts.version != 1 || plan.kind != TransferKind::Aggregate {
        return Err(TransferError::InvalidInput);
    }
    let mut links = JobSources::default();
    for hop in &facts.links {
        links.expect_target(hop).map_err(condition_error)?;
    }
    links.lock(tx).await.map_err(condition_error)?;
    let Some(live) = list_scheduling_targets(tx, &target.arch)
        .await?
        .into_iter()
        .find(|repo| repo.target.repository_id == target.repository_id)
    else {
        return Err(TransferError::Conflict);
    };
    if live.project_id != facts.project || live.repository != facts.repository {
        return Err(TransferError::Conflict);
    }
    let project = load_project_build_inputs(tx, facts.project)
        .await?
        .ok_or(TransferError::Conflict)?;
    let package = project
        .packages
        .iter()
        .find(|package| package.package_id == plan.source_package_id)
        .ok_or(TransferError::Conflict)?;
    if project.prjconf.as_ref().map(|config| config.rev) != facts.config
        || !allowed(&live, &project.flags, &package.flags)
    {
        return Err(TransferError::Conflict);
    }
    let sources: BTreeSet<_> = plan
        .inputs
        .iter()
        .map(|input| (&input.arch, input.repository_id))
        .collect();
    let mut catalogs = BTreeMap::new();
    let mut policy = BTreeMap::new();
    for (arch, id) in sources {
        if !catalogs.contains_key(arch) {
            catalogs.insert(arch, list_scheduling_targets(tx, arch).await?);
        }
        let source = catalogs[arch]
            .iter()
            .find(|repo| repo.target.repository_id == id)
            .ok_or(TransferError::Conflict)?;
        let jobs = list_target_jobs(tx, &source.target).await?;
        if jobs.iter().any(|job| {
            job.cancel_mode != Some(CancelMode::Discard)
                && plan.inputs.iter().any(|input| {
                    input.repository_id == id
                        && &input.arch == arch
                        && input.producer == job.package_name
                })
        }) {
            return Err(TransferError::Conflict);
        }
        if source.project_id != facts.project {
            if let std::collections::btree_map::Entry::Vacant(entry) =
                policy.entry(source.project_id)
            {
                entry.insert(repository_flags(tx, source.project_id).await?);
            }
            if !accessible(source, &policy[&source.project_id]) {
                return Err(TransferError::Conflict);
            }
        }
    }
    Ok(())
}

pub(super) async fn repository_flags(
    conn: &mut PgConnection,
    project: i64,
) -> Result<Vec<FlagSpec>, TransferError> {
    match PgProjects.load_meta(conn, project).await {
        Ok(meta) => Ok(meta.children.flags),
        Err(ProjectError::NotFound) => Err(TransferError::Conflict),
        Err(error) => Err(TransferError::Database(sqlx::Error::Decode(Box::new(
            error,
        )))),
    }
}

pub(super) fn accessible(target: &SchedulingTarget, rules: &[FlagSpec]) -> bool {
    // Aggregate fetches are performed by the storage service, not by a user
    // whose downstream permissions could bypass a restricted source project.
    !rules
        .iter()
        .any(|rule| rule.kind == FlagKind::Access && rule.state == FlagState::Disable)
        && flags::enabled(
            rules,
            FlagKind::BinaryDownload,
            &target.repository,
            &target.target.arch,
            FlagState::Enable,
        )
}

fn condition_error(error: anyhow::Error) -> TransferError {
    if error.is::<crate::conflict::CheckConflict>() {
        TransferError::Conflict
    } else {
        TransferError::Database(sqlx::Error::Decode(error.into()))
    }
}

pub(super) fn allowed(
    target: &SchedulingTarget,
    project: &[FlagSpec],
    package: &[FlagSpec],
) -> bool {
    let build = target.project_kind != ProjectKind::MaintenanceRelease
        || project.iter().any(|rule| rule.kind == FlagKind::Build);
    let enabled = |kind, default| {
        let project = flags::enabled(
            project,
            kind,
            &target.repository,
            &target.target.arch,
            flags::state(default),
        );
        flags::enabled(
            package,
            kind,
            &target.repository,
            &target.target.arch,
            flags::state(project),
        )
    };
    enabled(FlagKind::Build, build) && !enabled(FlagKind::Lock, false)
}

pub(crate) async fn live_release(
    pool: &PgPool,
    storage: &StorageClient,
    repo: &SchedulingTarget,
    producer: &MultibuildName,
    package: &PreparedPackage,
) -> Result<Option<i64>> {
    let mut conn = pool.acquire().await?;
    let files = PgBinaries
        .list_package(
            &mut conn,
            &repo.target,
            &Producer::Package(producer.clone()),
        )
        .await?;
    if files.is_empty() {
        return Ok(None);
    }
    let package_id = package.producer_id()?;
    let revision = head(&mut conn, package_id, package).await?;
    let evidence: Vec<_> = files
        .iter()
        .map(|binary| BinaryEvidence {
            binary_id: binary.id,
            target: &repo.target,
            producer,
            sha256: &binary.file.sha256,
            size: binary.file.size,
            job: job(binary),
        })
        .collect();
    if PgBinaryProvenance
        .verify(&mut conn, &evidence)
        .await?
        .into_iter()
        .all(|value| matches!(value, ProvenanceMatch::Verified { .. }))
    {
        return Ok(None);
    }
    drop(conn);
    let Some(view) = storage
        .transfer_view(ShardId(repo.repo_shard_id), &to_prpa(repo), producer)
        .await?
    else {
        return Ok(None);
    };
    let transfer = PgTransfers.get(pool, view.transfer_id).await?;
    if transfer.state != TransferState::Committed
        || transfer.plan.kind != TransferKind::Release
        || transfer.attempt != view.attempt
    {
        return Ok(None);
    }
    Ok(
        view_is_live(pool, repo, producer, view, package_id, revision)
            .await?
            .then_some(view.transfer_id),
    )
}
