use std::collections::{BTreeMap, BTreeSet};

use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::build::transfers::{
    FrozenConditions, InputFile, PgTransfers, TargetSelection, TransferPlan, TransferTarget,
};
use obsr_db::build::{Target, resolve_target};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, Project, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::release_targets::PgReleaseTargets;
use obsr_db::source::revisions::{PgSources, RevisionSelector, SourceRepository};
use obsr_model::types::{
    Arch, Login, MultibuildName, PackageName, ProjectKind, Prp, Prpa, Rev, TransferKind,
};
use obsr_source::srcstore::release::ReleaseSourcePreview;
use obsr_storage_client::ShardId;
use obsr_storage_client::v1::ServiceTarget;
use sqlx::{PgConnection, PgTransaction};

use super::{
    ReleaseBuild, ReleaseDestination, ReleaseOptions, ReleasePreview, SourcePackage,
    SourceServiceError, auth_targets, invalid, metadata, no_target, proof, stale, transfer_error,
};

pub(super) struct Draft {
    pub(super) preview: ReleasePreview,
    pub(super) plan: TransferPlan,
    pub(super) database: FrozenConditions,
    pub(super) shard: ShardId,
}

impl Draft {
    pub(super) fn authorization_targets(&self) -> Vec<ServiceTarget> {
        auth_targets(&self.preview.targets)
    }
}

struct Selected {
    project: Project,
    target: Target,
    prpa: Prpa,
    inputs: Vec<usize>,
}

type Coordinate = (i64, Arch, MultibuildName);

pub(super) async fn build(
    tx: &mut PgTransaction<'_>,
    request: &ReleaseOptions,
    actor: &Login,
    source: &ReleaseSourcePreview,
    views: &mut proof::Views,
) -> Result<Draft, SourceServiceError> {
    let project = metadata::project(tx, &request.source.project).await?;
    let base = metadata::package(tx, project.id, &request.source.package).await?;
    if (project.id, base.id) != (source.project_id, source.package_id) {
        return Err(stale());
    }
    let project_meta = PgProjects.load_meta(tx, project.id).await?;
    ordinary(&project_meta)?;
    let package_meta = PgPackages.load_meta(tx, base.id).await?;
    let target_name = match package_meta.fields.releasename {
        Some(name) => PackageName::try_from(name).map_err(|_| {
            invalid(
                "invalid_releasename",
                "release name is not a base package name",
            )
        })?,
        None => base.name,
    };
    if matches!(target_name.as_str(), "_project" | "_pattern") {
        return Err(invalid("invalid_releasename", "release name is reserved"));
    }
    let producers = select_producers(&source.producers, request.flavor.as_deref())?;
    let mut inputs = Vec::new();
    let mut builds = Vec::new();
    let mut destinations = BTreeMap::<Coordinate, Selected>::new();
    for repo in &project_meta.children.repositories {
        if request
            .repository
            .as_ref()
            .is_some_and(|selected| *selected != repo.name)
        {
            continue;
        }
        let Some(configured) = project_meta.children.release_targets.get(&repo.name) else {
            continue;
        };
        if !configured
            .iter()
            .any(|candidate| matches_destination(request, candidate))
        {
            continue;
        }
        let first = repo.architectures.first().ok_or_else(architecture_error)?;
        let source_target = resolve_target(
            tx,
            &Prpa::new(project.name.clone(), repo.name.clone(), first.clone()),
        )
        .await
        .map_err(SourceServiceError::internal)?
        .ok_or_else(stale)?;
        let targets = PgReleaseTargets
            .list(tx, source_target.repository_id)
            .await
            .map_err(|error| match error {
                obsr_db::source::meta::MetaError::UnknownRepository(_) => stale(),
                error => SourceServiceError::internal(error),
            })?;
        let mut input_indices = BTreeMap::<(&Arch, &MultibuildName), usize>::new();
        for target in targets
            .into_iter()
            .filter(|edge| matches_destination(request, &edge.target))
        {
            let prp = target.target;
            let owner = metadata::project(tx, prp.project()).await?;
            let target_meta = PgProjects.load_meta(tx, owner.id).await?;
            ordinary(&target_meta)?;
            let target_repo = target_meta
                .children
                .repositories
                .iter()
                .find(|repo| &repo.name == prp.repository())
                .ok_or_else(stale)?;
            for arch in select_arches(
                &repo.architectures,
                &target_repo.architectures,
                request.arch.as_ref(),
            )? {
                for producer in &producers {
                    let input_index = match input_indices.entry((arch, *producer)) {
                        std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            let from = Target {
                                repository_id: source_target.repository_id,
                                arch: arch.clone(),
                            };
                            let coord =
                                Prpa::new(project.name.clone(), repo.name.clone(), arch.clone());
                            let input = proof::resolve(
                                tx,
                                source,
                                from,
                                proof::ViewKey::new(
                                    project.repo_shard_id,
                                    coord.clone(),
                                    (*producer).clone(),
                                ),
                                views,
                            )
                            .await?;
                            let index = inputs.len();
                            builds.push(ReleaseBuild {
                                target: coord,
                                producer: input.producer.clone(),
                                repository_id: input.repository_id,
                                generation: input.generation,
                            });
                            inputs.push(input);
                            *entry.insert(index)
                        }
                    };
                    let producer = destination_producer(&target_name, producer)?;
                    let selected = destinations
                        .entry((target.repository_id, arch.clone(), producer))
                        .or_insert_with(|| Selected {
                            project: owner.clone(),
                            target: Target {
                                repository_id: target.repository_id,
                                arch: arch.clone(),
                            },
                            prpa: Prpa::new(
                                owner.name.clone(),
                                prp.repository().clone(),
                                arch.clone(),
                            ),
                            inputs: Vec::new(),
                        });
                    selected.inputs.push(input_index);
                }
            }
        }
    }

    let shard = destinations
        .first_key_value()
        .map(|(_, first)| ShardId(first.project.repo_shard_id))
        .ok_or_else(no_target)?;
    let mut targets = Vec::with_capacity(destinations.len());
    let mut preview = Vec::with_capacity(destinations.len());
    let mut expected_heads = BTreeMap::new();
    let mut generations = BTreeMap::new();
    let mut pairs = BTreeSet::new();
    for ((repository_id, arch, producer), destination) in destinations {
        let (package_id, head_id, head) = match expected_heads.entry(destination.project.id) {
            std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                *entry.insert(destination_head(tx, destination.project.id, &target_name).await?)
            }
        };
        let generation = match generations.entry((repository_id, arch.clone())) {
            std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::btree_map::Entry::Vacant(entry) => *entry.insert(
                PgBinaries
                    .full_generation(tx, &destination.target)
                    .await
                    .map_err(SourceServiceError::internal)?,
            ),
        };
        pairs.insert((repository_id, arch.clone()));
        preview.push(ReleaseDestination {
            package: SourcePackage {
                project: destination.project.name,
                package: target_name.clone(),
            },
            project_id: destination.project.id,
            package_id,
            head_id,
            head,
            target: destination.prpa,
            producer: producer.clone(),
            repository_id,
            generation,
            policy_digest: None,
        });
        targets.push(TransferTarget {
            repository_id,
            arch,
            producer,
            package_id,
            head_id,
            generation,
            inputs: destination.inputs,
            policy_digest: None,
        });
    }
    let selection = if request.target_project.is_some() || request.target_repository.is_some() {
        TargetSelection::Explicit(
            pairs
                .into_iter()
                .map(|(repository_id, arch)| Target {
                    repository_id,
                    arch,
                })
                .collect(),
        )
    } else {
        TargetSelection::All
    };
    let mut plan = TransferPlan {
        kind: TransferKind::Release,
        source_package_id: base.id,
        source_revision_id: source.revision_id,
        actor: actor.clone(),
        inputs,
        targets,
    };
    let mut database = PgTransfers
        .freeze(tx, &plan, selection.clone())
        .await
        .map_err(transfer_error)?;
    if select_signing_inputs(&mut plan, &database) {
        database = PgTransfers
            .freeze(tx, &plan, selection)
            .await
            .map_err(transfer_error)?;
    }
    for (target, preview) in plan.targets.iter_mut().zip(&mut preview) {
        let mut names = BTreeSet::new();
        if target
            .inputs
            .iter()
            .flat_map(|&index| &plan.inputs[index].files)
            .any(|file| !names.insert(&file.filename))
        {
            return Err(invalid(
                "ambiguous_release_input",
                "selected release sources supply duplicate filenames",
            ));
        }
        target.policy_digest = database.policy_digest(target).cloned();
        preview.policy_digest.clone_from(&target.policy_digest);
    }
    Ok(Draft {
        plan,
        database,
        shard,
        preview: ReleasePreview {
            source: request.source.clone(),
            source_project_id: source.project_id,
            source_package_id: source.package_id,
            source_revision_id: source.revision_id,
            source_rev: source.rev,
            raw_srcmd5: source.raw_srcmd5.clone(),
            effective_srcmd5: source.effective_srcmd5.clone(),
            read: source.read.clone(),
            source_chain: source.hops.clone(),
            inputs: builds,
            targets: preview,
        },
    })
}

fn select_signing_inputs(plan: &mut TransferPlan, conditions: &FrozenConditions) -> bool {
    let mut usage = vec![0_u8; plan.inputs.len()];
    let sign: Vec<_> = plan
        .targets
        .iter()
        .map(|target| {
            let sign = conditions.policy_digest(target).is_some();
            for &input in &target.inputs {
                usage[input] |= if sign { 2 } else { 1 };
            }
            sign
        })
        .collect();
    let obsolete: Vec<_> = plan
        .inputs
        .iter()
        .zip(&usage)
        .map(|(input, count)| {
            if count & 2 == 0 {
                Vec::new()
            } else {
                obsolete_sidecars(&input.files)
            }
        })
        .collect();
    if obsolete.iter().all(Vec::is_empty) {
        return false;
    }
    let mut indices = Vec::with_capacity(plan.inputs.len());
    let mut inputs = Vec::with_capacity(plan.inputs.len());
    for ((mut input, usage), obsolete) in std::mem::take(&mut plan.inputs)
        .into_iter()
        .zip(usage)
        .zip(obsolete)
    {
        let original = inputs.len();
        if obsolete.is_empty() {
            inputs.push(input);
            indices.push((original, original));
            continue;
        }
        if usage & 1 != 0 {
            inputs.push(input.clone());
        }
        let signed = inputs.len();
        let mut position = 0;
        input.files.retain(|_| {
            let keep = obsolete.binary_search(&position).is_err();
            position += 1;
            keep
        });
        inputs.push(input);
        indices.push((original, signed));
    }
    plan.inputs = inputs;
    for (target, sign) in plan.targets.iter_mut().zip(sign) {
        for index in &mut target.inputs {
            let (original, signed) = indices[*index];
            *index = if sign { signed } else { original };
        }
    }
    true
}

fn obsolete_sidecars(files: &[InputFile]) -> Vec<usize> {
    files
        .iter()
        .enumerate()
        .filter_map(|(position, file)| {
            let name = file.filename.as_str().strip_suffix(".sig")?;
            ([".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"]
                .into_iter()
                .any(|suffix| name.ends_with(suffix))
                && files
                    .binary_search_by(|main| main.filename.as_str().cmp(name))
                    .is_ok())
            .then_some(position)
        })
        .collect()
}

fn ordinary(meta: &ProjectMetaSpec) -> Result<(), SourceServiceError> {
    if meta.fields.kind != ProjectKind::Standard {
        return Err(invalid(
            "invalid_release_project",
            "manual release requires ordinary projects",
        ));
    }
    Ok(())
}

fn matches_destination(request: &ReleaseOptions, candidate: &Prp) -> bool {
    request
        .target_project
        .as_ref()
        .is_none_or(|project| candidate.project() == project)
        && request
            .target_repository
            .as_ref()
            .is_none_or(|repository| candidate.repository() == repository)
}

fn select_arches<'a>(
    source: &'a [Arch],
    target: &[Arch],
    requested: Option<&Arch>,
) -> Result<Vec<&'a Arch>, SourceServiceError> {
    if source.is_empty() || source.first() != target.first() {
        return Err(architecture_error());
    }
    if let Some(requested) = requested {
        return source
            .iter()
            .find(|arch| *arch == requested && target.contains(arch))
            .map(|arch| vec![arch])
            .ok_or_else(architecture_error);
    }
    Ok(source.iter().filter(|arch| target.contains(arch)).collect())
}

fn architecture_error() -> SourceServiceError {
    invalid(
        "release_arch_mismatch",
        "release targets must share the first architecture and support the selected architecture",
    )
}

fn select_producers<'a>(
    producers: &'a [MultibuildName],
    requested: Option<&str>,
) -> Result<Vec<&'a MultibuildName>, SourceServiceError> {
    let producers: Vec<_> = producers
        .iter()
        .filter(|producer| {
            requested.is_none_or(|selected| selected == flavor(producer).unwrap_or_default())
        })
        .collect();
    if producers.is_empty() {
        return Err(invalid(
            "unknown_release_flavor",
            "selected release flavor is not built by this package",
        ));
    }
    Ok(producers)
}

fn flavor(producer: &MultibuildName) -> Option<&str> {
    producer.as_str().split_once(':').map(|(_, flavor)| flavor)
}

fn destination_producer(
    name: &PackageName,
    source: &MultibuildName,
) -> Result<MultibuildName, SourceServiceError> {
    match flavor(source) {
        Some(flavor) => MultibuildName::try_from(format!("{name}:{flavor}")),
        None => MultibuildName::try_from(name.as_str()),
    }
    .map_err(|_| {
        invalid(
            "invalid_releasename",
            "release name cannot be used with the selected flavor",
        )
    })
}

pub(super) async fn destination_head(
    conn: &mut PgConnection,
    project_id: i64,
    name: &PackageName,
) -> Result<(Option<i64>, Option<i64>, Option<Rev>), SourceServiceError> {
    let Some(package) = PgPackages.get_by_name(conn, project_id, name).await? else {
        return Ok((None, None, None));
    };
    if PgSources.get_upload(conn, package.id).await?.is_some() {
        return Err(stale());
    }
    let head = PgSources
        .get_revision(conn, package.id, RevisionSelector::Latest)
        .await?;
    Ok((
        Some(package.id),
        head.as_ref().map(|head| head.id),
        head.map(|head| head.rev),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_uses_config_order_for_the_first_arch_and_never_expands_an_explicit_filter() {
        let x: Arch = "x86_64".parse().unwrap();
        let a = "aarch64".parse().unwrap();
        let s = "s390x".parse().unwrap();
        let source = [x, a];
        let [x, a] = &source;
        assert_eq!(
            select_arches(&source, &[x.clone(), s, a.clone()], None).unwrap(),
            [x, a]
        );
        assert_eq!(select_arches(&source, &source, Some(a)).unwrap(), [a]);
        assert!(select_arches(&source, std::slice::from_ref(x), Some(a)).is_err());
        assert!(select_arches(&source, &[a.clone(), x.clone()], Some(x)).is_err());
    }

    #[test]
    fn release_names_keep_flavors_separate_from_the_destination_base_package() {
        let producers = ["src".parse().unwrap(), "src:debug".parse().unwrap()];
        let selected = select_producers(&producers, Some("debug")).unwrap();
        let target = "dest".parse().unwrap();
        assert_eq!(
            destination_producer(&target, selected[0]).unwrap().as_str(),
            "dest:debug"
        );
        assert_eq!(
            select_producers(&producers, Some("")).unwrap(),
            [&producers[0]]
        );
        assert!(select_producers(&producers, Some("unknown")).is_err());
    }

    #[test]
    fn signing_replaces_only_paired_pacman_sidecars() {
        let files: Vec<_> = [
            "main.pkg.tar.zst",
            "main.pkg.tar.zst.sig",
            "optional.iso.sig",
            "orphan.pkg.tar.xz.sig",
        ]
        .into_iter()
        .enumerate()
        .map(|(index, name)| InputFile {
            binary_id: i64::try_from(index + 1).unwrap(),
            filename: name.parse().unwrap(),
            sha256: "0".repeat(64).parse().unwrap(),
        })
        .collect();
        assert_eq!(obsolete_sidecars(&files), [1]);
    }
}
