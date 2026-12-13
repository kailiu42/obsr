//! P3: capture scheduler state, the binary index and access rules in one PG view.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail, ensure};
use obsr_db::build::binaries::{BinaryOrigin, BinaryRepository, PgBinaries};
use obsr_db::build::prpa_state::{PackStatusSnapshot, PgPrpaState, PrpaStateRepository};
use obsr_db::build::{Target, TargetInfo, describe_target};
use obsr_db::config::{ConfigurationRepository, PgConfiguration};
use obsr_db::pool::Db;
use obsr_db::publish::{
    AppliedWithdrawal, PgPublishWithdrawals, PgPublishedRepos, PublishInputs,
    PublishWithdrawalRepository, PublishedRepoRepository, Withdrawal,
};
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_filestore::{PublishArea, SealedSnapshot, StagedSnapshot, VolumePath};
use obsr_model::types::{
    Arch, Attempt, FileName, FlagKind, FlagState, JobId, MultibuildName, PackageCode, PackageName,
    Producer, Prp, RepoStateCode, Sha256,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use tokio::task;

use crate::metadata::Metadata;

struct Repository {
    project_id: i64,
    prp: Prp,
    title: String,
    architectures: Vec<Arch>,
    source_disabled: bool,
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

async fn repository(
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
        source_disabled: disabled(&meta.children.flags),
    }))
}

struct Finished {
    generation: i64,
    // The index can advance before the scheduler notices the import. A
    // finished but obsolete checkpoint is still demand, not a safe input.
    ready: Option<PackStatusSnapshot>,
}

async fn finished(conn: &mut PgConnection, target: &Target) -> Result<Option<Finished>> {
    let Some(state) = PgPrpaState.load(conn, target).await? else {
        return Ok(None);
    };
    let state = state.content;
    if state.state != RepoStateCode::Finished {
        return Ok(None);
    }
    let generation = PgBinaries.full_generation(conn, target).await?;
    let current = !state.dirty
        && state.lastcheck.as_ref().is_none_or(|check| {
            check["publication_pending"] != true
                && check
                    .get("published_generation")
                    .is_none_or(|value| value.as_i64() == Some(generation))
        });
    Ok(Some(Finished {
        generation,
        ready: current.then_some(state.packstatus),
    }))
}

pub(crate) async fn needed(
    conn: &mut PgConnection,
    id: i64,
    shard_id: i64,
    inputs: &PublishInputs,
    serving: bool,
) -> Result<bool> {
    let Some(repo) = repository(conn, id, inputs).await? else {
        return Ok(false);
    };
    if PgProjects
        .get_by_name(conn, repo.prp.project())
        .await?
        .is_none_or(|p| p.id != repo.project_id || p.repo_shard_id != shard_id)
    {
        return Ok(false);
    }
    if serving && PgPublishWithdrawals.has_pending(conn, id).await? {
        return Ok(true);
    }
    let mut deferred = false;
    for arch in repo.architectures {
        let target = Target {
            repository_id: id,
            arch,
        };
        if let Some(state) = finished(conn, &target).await?
            && inputs
                .get(&target.arch)
                .is_none_or(|&g| g < state.generation)
        {
            if state.ready.is_some() {
                return Ok(true);
            }
            deferred = true;
        }
    }
    // A dirty notification need not result in another repo.finished event.
    // Keep the outstanding task until we know what the scheduler decided.
    ensure!(
        !deferred,
        "waiting for scheduler checkpoint for repository {id}"
    );
    Ok(false)
}

#[derive(Serialize, Deserialize, Default)]
struct Manifest {
    inputs: PublishInputs,
    files: Vec<Artifact>,
}

#[derive(Serialize, Deserialize)]
struct Artifact {
    arch: Arch,
    package: MultibuildName,
    filename: FileName,
    binary_id: i64,
    sha256: Sha256,
    size: u64,
    // Never reopen build/ for a file read from an immutable manifest.
    #[serde(skip)]
    job: Option<(JobId, Attempt)>,
}

pub(super) struct LinkedSelection {
    pub(super) inputs: PublishInputs,
    pub(super) metadata: Metadata,
    pub(super) applied: Vec<AppliedWithdrawal>,
    pub(super) served_empty: bool,
}

pub(crate) struct Selection {
    manifest: Manifest,
    previous: Option<SealedSnapshot>,
    metadata: Metadata,
    applied: Vec<AppliedWithdrawal>,
}

pub(crate) async fn capture(area: &PublishArea, db: &Db, id: i64) -> Result<Selection> {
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
    let config = PgConfiguration.get(&mut tx).await?;
    let withdrawals = PgPublishWithdrawals.list(&mut tx, id, None).await?;
    let mut manifest = Manifest::default();
    let mut carry = PublishInputs::new();
    for arch in repo.architectures {
        let target = Target {
            repository_id: id,
            arch,
        };
        if let Some(Finished {
            generation,
            ready: Some(status),
        }) = finished(&mut tx, &target).await?
        {
            add_results(&mut tx, &target, status, &mut manifest.files).await?;
            manifest.inputs.insert(target.arch, generation);
        } else if let Some(&generation) = row.inputs.get(&target.arch) {
            carry.insert(target.arch, generation);
        }
    }
    // An absent input already excludes the requested results. Allow a round
    // to settle that pending withdrawal even when all published inputs carry.
    ensure!(
        !manifest.inputs.is_empty()
            || (row.current_snapshot.is_some()
                && withdrawals.iter().any(|w| {
                    !w.applied && carry.get(&w.arch).is_none_or(|&g| g <= w.full_generation)
                })),
        "no finished architecture ready for publication"
    );

    let mut previous = None;
    let mut previous_tree = None;
    if let Some(name) = row.current_snapshot {
        let area = area.clone();
        let (snapshot, old) = task::spawn_blocking(move || -> Result<_> {
            let snapshot = area.repository(id)?.snapshot(&name.parse()?)?;
            let old: Manifest = serde_json::from_slice(&snapshot.read_manifest()?)?;
            Ok((snapshot, old))
        })
        .await??;
        ensure!(
            old.inputs == row.inputs,
            "snapshot manifest disagrees with PostgreSQL"
        );
        if reusable(&old.files, &manifest.files) {
            previous_tree = Some(snapshot.tree_path());
        }
        manifest.files.extend(
            old.files
                .into_iter()
                .filter(|file| carry.contains_key(&file.arch)),
        );
        manifest.inputs.append(&mut carry);
        previous = Some(snapshot);
    }
    let applied = apply_withdrawals(&mut manifest, withdrawals);
    // Apply the *current* rules to carried results too, before resolving conflicts.
    filter_sources(
        &mut tx,
        repo.project_id,
        repo.source_disabled,
        &mut manifest.files,
    )
    .await?;
    tx.commit().await?;
    Ok(Selection {
        manifest,
        previous,
        applied,
        metadata: Metadata {
            prp: repo.prp,
            title: repo.title,
            instance: config.name,
            download_url: config.download_url,
            previous_tree,
        },
    })
}

fn apply_withdrawals(
    manifest: &mut Manifest,
    mut withdrawals: Vec<Withdrawal>,
) -> Vec<AppliedWithdrawal> {
    withdrawals.retain(|w| {
        manifest
            .inputs
            .get(&w.arch)
            .is_some_and(|&g| g <= w.full_generation)
    });
    if withdrawals.is_empty() {
        return Vec::new();
    }

    let excluded: HashSet<_> = withdrawals
        .iter()
        .map(|w| (&w.arch, w.package_name.as_ref()))
        .collect();
    manifest.files.retain(|file| {
        !excluded.contains(&(&file.arch, None))
            && !excluded.contains(&(&file.arch, Some(&file.package)))
    });
    withdrawals
        .into_iter()
        .filter(|w| !w.applied)
        .map(|w| AppliedWithdrawal {
            arch: w.arch,
            package_name: w.package_name,
            seq: w.seq,
        })
        .collect()
}

async fn add_results(
    conn: &mut PgConnection,
    target: &Target,
    status: PackStatusSnapshot,
    files: &mut Vec<Artifact>,
) -> Result<()> {
    for (package, status) in status.packages {
        if status.code == PackageCode::Excluded {
            continue;
        }
        let producer = Producer::Package(package);
        for binary in PgBinaries.list_package(conn, target, &producer).await? {
            let file = binary.file;
            if !file.filename.as_str().ends_with(".rpm") {
                continue;
            }
            let (Producer::Package(package), BinaryOrigin::Job { id, attempt }) =
                (binary.package, file.origin)
            else {
                bail!("missing job identity for {}", file.filename);
            };
            files.push(Artifact {
                arch: target.arch.clone(),
                package,
                filename: file.filename,
                binary_id: binary.id,
                sha256: file.sha256,
                size: file.size,
                job: Some((id, attempt)),
            });
        }
    }
    Ok(())
}

// createrepo_c reuses an old entry on matching path, length and whole-second
// mtime. A replacement RPM can match all three while changing its digest.
fn reusable(old: &[Artifact], new: &[Artifact]) -> bool {
    let previous: HashMap<_, _> = old.iter().map(|file| (&file.filename, file)).collect();
    new.iter().all(|file| {
        previous
            .get(&file.filename)
            .is_none_or(|old| old.size != file.size || old.sha256 == file.sha256)
    })
}

fn disabled(flags: &[FlagSpec]) -> bool {
    flags
        .iter()
        .any(|flag| flag.kind == FlagKind::SourceAccess && flag.state == FlagState::Disable)
}

fn source_or_debug(name: &str) -> bool {
    name.ends_with(".src.rpm")
        || name.ends_with(".nosrc.rpm")
        || name.contains("-debuginfo-")
        || name.contains("-debugsource-")
}

fn base_package(package: &MultibuildName) -> &str {
    let name = package.as_str();
    match name.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    }
}

async fn filter_sources(
    conn: &mut PgConnection,
    project_id: i64,
    project_disabled: bool,
    files: &mut Vec<Artifact>,
) -> Result<()> {
    let mut allowed = HashMap::<PackageName, bool>::new();
    if !project_disabled {
        for file in files
            .iter()
            .filter(|file| source_or_debug(file.filename.as_str()))
        {
            let base = base_package(&file.package);
            if allowed.contains_key(base) {
                continue;
            }
            let name = base.parse()?;
            let enabled = match PgPackages.get_by_name(conn, project_id, &name).await? {
                Some(pkg) => !disabled(&PgPackages.load_meta(conn, pkg.id).await?.children.flags),
                None => false,
            };
            allowed.insert(name, enabled);
        }
    }
    files.retain(|file| {
        !source_or_debug(file.filename.as_str())
            || allowed.get(base_package(&file.package)) == Some(&true)
    });
    Ok(())
}

// The destination directory is a function of the filename alone, so files
// collide exactly when their basenames match. OBS prefers the bytewise
// greatest build arch; package order breaks ties within one architecture.
fn merge(files: &mut Vec<Artifact>) {
    files.sort_unstable_by(|a, b| {
        a.filename
            .cmp(&b.filename)
            .then_with(|| b.arch.cmp(&a.arch))
            .then_with(|| a.package.cmp(&b.package))
    });
    files.dedup_by(|a, b| a.filename == b.filename);
    files.sort_unstable_by(|a, b| {
        b.arch
            .cmp(&a.arch)
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.filename.cmp(&b.filename))
    });
}

fn destination(filename: &FileName) -> Result<VolumePath> {
    let (_, arch) = filename
        .as_str()
        .strip_suffix(".rpm")
        .and_then(|stem| stem.rsplit_once('.'))
        .context("missing RPM architecture")?;
    ensure!(
        arch != "repodata"
            && arch.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "invalid RPM architecture for {filename}"
    );
    Ok(arch.parse::<VolumePath>()?.join(filename.as_str())?)
}

impl Selection {
    pub(super) fn link(
        mut self,
        area: &PublishArea,
        id: i64,
        directory: &StagedSnapshot,
    ) -> Result<LinkedSelection> {
        merge(&mut self.manifest.files);
        for files in self
            .manifest
            .files
            .chunk_by(|a, b| a.arch == b.arch && a.package == b.package)
        {
            let first = &files[0];
            if let Some((job, attempt)) = first.job {
                let reader = area.build_package(id, &first.arch, &first.package)?;
                ensure!(
                    reader.matches_job(job, attempt)?,
                    "build view not ready for {id}/{}/{}",
                    first.arch,
                    first.package
                );
                for file in files {
                    ensure!(file.job == first.job, "inconsistent package job identity");
                    directory.link_build(
                        &reader,
                        file.filename.as_str(),
                        &destination(&file.filename)?,
                        file.size,
                    )?;
                }
            } else {
                let previous = self
                    .previous
                    .as_ref()
                    .context("missing snapshot for carried RPM")?;
                for file in files {
                    let path = destination(&file.filename)?;
                    directory.link_snapshot(previous, &path, &path, file.size)?;
                }
            }
        }
        directory.write_manifest(&serde_json::to_vec(&self.manifest)?)?;
        Ok(LinkedSelection {
            inputs: self.manifest.inputs,
            metadata: self.metadata,
            applied: self.applied,
            served_empty: self.manifest.files.is_empty(),
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn rpm(arch: &str, digest: &str) -> Artifact {
        Artifact {
            arch: arch.parse().expect("valid build architecture"),
            package: "hello".parse().expect("valid package"),
            filename: "hello-1-1.noarch.rpm".parse().expect("valid RPM"),
            binary_id: 1,
            sha256: digest.repeat(64).parse().expect("valid digest"),
            size: 1024,
            job: None,
        }
    }

    proptest! {
        #[test]
        fn noarch_winner_does_not_depend_on_configuration_order(
            arches in prop::collection::vec("[a-z][a-z0-9_]{0,10}", 1..20)
        ) {
            let mut files: Vec<_> = arches.iter().map(|arch| rpm(arch, "a")).collect();
            merge(&mut files);
            prop_assert_eq!(files.len(), 1);
            prop_assert_eq!(Some(files[0].arch.as_str()), arches.iter().map(String::as_str).max());
            let path = destination(&files[0].filename).expect("valid noarch RPM");
            prop_assert_eq!(path.as_str(), "noarch/hello-1-1.noarch.rpm");
        }
    }

    #[test]
    fn same_size_rebuild_with_new_bytes_disables_metadata_reuse() {
        assert!(!reusable(&[rpm("x86_64", "a")], &[rpm("x86_64", "b")]));
    }

    #[test]
    fn reserved_metadata_and_malformed_architectures_are_not_rpm_destinations() -> Result<()> {
        for name in ["foo.repodata.rpm", "foo..rpm", "foo.rpm", "foo.%2e.rpm"] {
            assert!(destination(&name.parse()?).is_err(), "{name}");
        }
        Ok(())
    }

    #[test]
    fn source_rules_follow_the_base_package_but_not_a_generated_sibling() -> Result<()> {
        assert_eq!(base_package(&"lib:python3".parse()?), "lib");
        assert_eq!(base_package(&"_product:foo".parse()?), "_product:foo");
        for suffix in [
            "1.src",
            "1.nosrc",
            "debuginfo-1.x86_64",
            "debugsource-1.x86_64",
        ] {
            assert!(source_or_debug(&format!("lib-{suffix}.rpm")));
        }
        assert!(!source_or_debug("lib-1-1.x86_64.rpm"));
        Ok(())
    }
}
