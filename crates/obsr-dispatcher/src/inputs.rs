//! Resolves the source tree and exact indexed binaries for a worker attempt.

use std::collections::{BTreeSet, HashMap};

use obsr_db::build::binaries::{Binary, BinaryKind, BinaryRepository, PgBinaries};
use obsr_db::build::resolve_target;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceRepository, TreeEntry};
use obsr_db::storage::{PgStorageShards, ShardKind, StorageShard, StorageShardRepository};
use obsr_model::types::{Arch, FileName, Md5, MultibuildName, PackageName, Prp, Prpa, Sha256};
use obsr_model::xml::{self, BuildInfo, buildinfo::BuildDependency};
use obsr_proto::worker::v1::{BinaryInput, ResolveInputsResponse, SourceInput};
use obsr_storage_client::routes::{worker_binary_url, worker_source_url};
use tonic::Status;
use url::Url;

use crate::capability::{self, Authorized};
use crate::{Gateway, unavailable};

// :full aliases use the header name and the package format's filename suffix.
const FULL_SUFFIXES: [&str; 6] = [
    "rpm",
    "deb",
    "pkg.tar.gz",
    "pkg.tar.xz",
    "pkg.tar.zst",
    "apk",
];

pub(crate) async fn resolve(g: &Gateway, a: &Authorized) -> Result<ResolveInputsResponse, Status> {
    let info: BuildInfo = xml::from_str(&a.inputs.buildinfo).map_err(invalid_buildinfo)?;
    let shards = shards(g).await?;
    let sources = resolve_sources(g, &shards, &info).await?;
    let binaries = resolve_binaries(g, &shards, &info).await?;
    Ok(ResolveInputsResponse { sources, binaries })
}

async fn resolve_sources(
    g: &Gateway,
    shards: &[StorageShard],
    info: &BuildInfo,
) -> Result<Vec<SourceInput>, Status> {
    let (project, package, srcmd5) = capability::source(info)?;
    let package: PackageName = package.try_into().map_err(invalid_buildinfo)?;
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    let missing = || Status::not_found("build source tree is no longer available");
    let source = PgProjects
        .get_by_name(&mut conn, project)
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?;
    let package_id = PgPackages
        .get_by_name(&mut conn, source.id, &package)
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?
        .id;
    let tree = PgSources
        .get_tree(&mut conn, package_id, srcmd5)
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?;
    drop(conn);

    let base = external_url(shards, ShardKind::Src, source.src_shard_id)?;
    tree.into_iter()
        .filter_map(|entry| {
            let TreeEntry::File {
                name,
                md5,
                sha256,
                size,
            } = entry
            else {
                return None;
            };
            let url =
                worker_source_url(&base, project, &package, srcmd5, &name).map_err(unavailable);
            Some(url.map(|url| SourceInput {
                name: name.into(),
                md5: md5.into(),
                sha256: sha256.into(),
                size,
                url: url.into(),
            }))
        })
        .collect()
}

struct Dependency<'info> {
    info: &'info BuildDependency,
    name: &'info str,
    arch: &'info Arch,
    origin: Option<Prp>,
}

impl<'info> Dependency<'info> {
    fn new(info: &'info BuildDependency, build_arch: &'info Arch) -> Result<Self, Status> {
        let name = info
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| Status::internal("build dependency lacks a name"))?;
        let origin = info
            .project
            .as_ref()
            .zip(info.repository.as_ref())
            .map(|(project, repo)| Prp::new(project.clone(), repo.clone()));
        Ok(Self {
            info,
            name,
            arch: info.repoarch.as_ref().unwrap_or(build_arch),
            origin,
        })
    }

    fn repositories<'repo>(&'repo self, path: &'repo [Prp]) -> &'repo [Prp] {
        self.origin.as_ref().map_or(path, std::slice::from_ref)
    }

    fn best<'index>(&self, candidates: &'index [Candidate]) -> Option<&'index Candidate> {
        // `min_by_key` preserves catalog order on ties. A mismatch must
        // report the selected :full entry, not masquerade as the pinned input.
        candidates.iter().min_by_key(|candidate| {
            (
                !self.digest_matches(candidate),
                !candidate.selected,
                self.info
                    .binary
                    .as_ref()
                    .is_some_and(|file| *file != candidate.filename),
                self.info
                    .package
                    .as_ref()
                    .is_some_and(|package| *package != candidate.package),
            )
        })
    }

    fn digest_matches(&self, candidate: &Candidate) -> bool {
        // Without a pin, keep normal repository path precedence.
        self.info
            .hdrmd5
            .as_ref()
            .is_none_or(|digest| *digest == candidate.hdrmd5)
    }
}

struct Candidate {
    package: MultibuildName,
    filename: FileName,
    hdrmd5: Md5,
    sha256: Sha256,
    size: u64,
    selected: bool,
}

impl Candidate {
    fn from_binary(binary: Binary, selected: bool) -> Option<(String, Self)> {
        let BinaryKind::Package(header) = binary.file.kind else {
            return None;
        };
        Some((
            header.name,
            Self {
                package: binary.package,
                filename: binary.file.filename,
                hdrmd5: header.hdrmd5,
                sha256: binary.file.sha256,
                size: binary.file.size,
                selected,
            },
        ))
    }
}

struct Repository<'info> {
    target: Prpa,
    external_url: Url,
    by_name: HashMap<&'info str, Vec<Candidate>>,
}

async fn resolve_binaries(
    g: &Gateway,
    shards: &[StorageShard],
    info: &BuildInfo,
) -> Result<Vec<BinaryInput>, Status> {
    let arch = capability::build_arch(info)?;
    let deps = info
        .build_dependencies
        .iter()
        .filter(|dep| capability::is_binary_dependency(dep))
        .map(|dep| Dependency::new(dep, arch))
        .collect::<Result<Vec<_>, _>>()?;
    let path: Vec<_> = capability::path(info).collect();

    // Query each target once for the names that can actually resolve there.
    let mut by_target = HashMap::<_, BTreeSet<_>>::new();
    for dep in &deps {
        for prp in dep.repositories(&path) {
            by_target
                .entry((prp, dep.arch))
                .or_default()
                .insert(dep.name);
        }
    }
    let mut index = HashMap::with_capacity(by_target.len());
    for ((prp, arch), names) in by_target {
        let target = Prpa::new(
            prp.project().clone(),
            prp.repository().clone(),
            arch.clone(),
        );
        if let Some(repo) = load_repository(g, shards, target, names).await? {
            index.insert((prp, arch), repo);
        }
    }

    deps.iter()
        .map(|dep| {
            let mut fallback = None;
            for prp in dep.repositories(&path) {
                let Some(repo) = index.get(&(prp, dep.arch)) else {
                    continue;
                };
                let Some(candidate) = repo.by_name.get(dep.name).and_then(|items| dep.best(items))
                else {
                    continue;
                };
                if dep.digest_matches(candidate) {
                    return binary_input(dep.name, repo, candidate);
                }
                fallback.get_or_insert((repo, candidate));
            }
            let (repo, candidate) =
                fallback.ok_or_else(|| Status::not_found("build dependency is not indexed"))?;
            binary_input(dep.name, repo, candidate)
        })
        .collect()
}

async fn load_repository<'info>(
    g: &Gateway,
    shards: &[StorageShard],
    target: Prpa,
    names: BTreeSet<&'info str>,
) -> Result<Option<Repository<'info>>, Status> {
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    let Some(build_target) = resolve_target(&mut conn, &target)
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };
    let Some(project) = PgProjects
        .get_by_name(&mut conn, target.project())
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };

    let mut aliases = Vec::with_capacity(names.len() * FULL_SUFFIXES.len());
    for name in &names {
        aliases.extend(
            FULL_SUFFIXES
                .iter()
                .filter_map(|suffix| FileName::try_from(format!("{name}.{suffix}")).ok()),
        );
    }
    let selected = PgBinaries
        .resolve_full(&mut conn, &build_target, &aliases)
        .await
        .map_err(unavailable)?;
    let requested: Vec<_> = names.iter().copied().collect();
    let binaries = PgBinaries
        .list_by_names(&mut conn, &build_target, &requested)
        .await
        .map_err(unavailable)?;
    drop(conn);

    let mut by_name = HashMap::<_, Vec<_>>::with_capacity(names.len());
    for (binary, selected) in selected
        .into_iter()
        .map(|entry| (entry.binary, true))
        .chain(binaries.into_iter().map(|binary| (binary, false)))
    {
        if let Some((header_name, candidate)) = Candidate::from_binary(binary, selected)
            && let Some(&name) = names.get(header_name.as_str())
        {
            by_name.entry(name).or_default().push(candidate);
        }
    }
    if by_name.is_empty() {
        return Ok(None);
    }

    Ok(Some(Repository {
        external_url: external_url(shards, ShardKind::Repo, project.repo_shard_id)?,
        target,
        by_name,
    }))
}

fn binary_input(
    name: &str,
    repo: &Repository<'_>,
    candidate: &Candidate,
) -> Result<BinaryInput, Status> {
    let url = worker_binary_url(
        &repo.external_url,
        &repo.target,
        &candidate.package,
        &candidate.filename,
    )
    .map_err(unavailable)?;
    Ok(BinaryInput {
        project: repo.target.project().as_str().to_owned(),
        repository: repo.target.repository().as_str().to_owned(),
        arch: repo.target.arch().as_str().to_owned(),
        package: candidate.package.as_str().to_owned(),
        name: name.to_owned(),
        filename: candidate.filename.as_str().to_owned(),
        hdrmd5: candidate.hdrmd5.as_str().to_owned(),
        sha256: candidate.sha256.as_str().to_owned(),
        size: candidate.size,
        url: url.into(),
    })
}

pub(crate) async fn shards(g: &Gateway) -> Result<Vec<StorageShard>, Status> {
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    PgStorageShards.list(&mut conn).await.map_err(unavailable)
}

pub(crate) fn external_url(
    shards: &[StorageShard],
    kind: ShardKind,
    id: i64,
) -> Result<Url, Status> {
    shards
        .iter()
        .find(|shard| shard.kind == kind && shard.id == id)
        .ok_or_else(|| Status::unavailable("storage shard is not registered"))?
        .external_url
        .parse()
        .map_err(unavailable)
}

fn invalid_buildinfo<E>(_: E) -> Status {
    Status::internal("invalid job buildinfo")
}
