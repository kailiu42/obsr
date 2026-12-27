//! Yocto snapshot provenance and the publisher's composition-specific selection.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use obsr_db::publish::PublishInputs;
use obsr_filestore::{PublishedPath, SealedSnapshot, StagedSnapshot};
use obsr_model::types::{Arch, MultibuildName, ProjectName, Sha256};
use obsr_storage_client::sign::SignClient;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256 as Hasher};

mod feed;
mod manifest;
mod select;

use crate::{policy::PolicyKey, sign};
use feed::Prepared;
use manifest::{ArchManifest, Artifact, Format, Kind, Origin};
pub(super) use select::{Fence, Selection, capture, composition, needed};

pub(crate) struct Publication {
    arches: BTreeMap<Arch, ArchManifest>,
}

impl Publication {
    pub(crate) fn pins(&self) -> Vec<(Arch, i64)> {
        self.arches
            .iter()
            .flat_map(|(arch, manifest)| {
                manifest
                    .targets
                    .values()
                    .filter_map(|target| target.target.origin.as_ref())
                    .chain(manifest.feed.iter().flat_map(|feed| feed.origins.values()))
                    .map(|origin| (arch.clone(), origin.plan_id))
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

pub(crate) struct StagedPublication {
    archive: Archive,
    fresh: BTreeMap<Arch, Prepared>,
}

impl StagedPublication {
    fn new(archive: Archive, fresh: BTreeMap<Arch, Prepared>) -> Self {
        Self { archive, fresh }
    }

    pub(crate) async fn meta(self, tree: PathBuf) -> Result<Self> {
        tokio::task::spawn_blocking(move || {
            for (arch, feed) in &self.fresh {
                feed.meta(&tree.join(arch.as_str()).join("feed"))?;
            }
            Ok(self)
        })
        .await?
    }

    pub(crate) async fn sign(
        mut self,
        directory: &StagedSnapshot,
        project: &ProjectName,
        key: &PolicyKey,
        signer: &SignClient,
        createrepo: &Path,
    ) -> Result<sign::Identity> {
        let tree = directory.tree_path();
        for (arch, prepared) in self.fresh {
            let manifest = self
                .archive
                .arches
                .get_mut(&arch)
                .context("missing feed architecture")?;
            let feed = manifest.feed.take().context("missing staged feed")?;
            manifest.feed = Some(
                prepared
                    .finish(
                        feed,
                        tree.join(arch.as_str()).join("feed"),
                        project,
                        key,
                        signer,
                        createrepo,
                    )
                    .await?,
            );
        }
        let (tree, archive, paths) = tokio::task::spawn_blocking(move || {
            self.archive.validate()?;
            let paths = manifest::write(&tree, &self.archive.arches)?;
            Ok::<_, anyhow::Error>((tree, serde_json::to_vec(&self.archive)?, paths))
        })
        .await??;
        directory.write_manifest(&archive)?;
        sign::yocto(signer, project, &tree, paths).await
    }
}

pub(crate) enum SnapshotManifest {
    Packages(Vec<u8>),
    Yocto(Publication),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    version: u32,
    format: Format,
    domain_id: Option<i64>,
    inputs: PublishInputs,
    policy_digest: Sha256,
    policies: BTreeMap<Arch, Sha256>,
    arches: BTreeMap<Arch, ArchManifest>,
}

enum ArchiveOnDisk {
    Packages(Vec<u8>),
    Yocto(Archive),
}

impl Archive {
    fn read(
        sealed: &SealedSnapshot,
        inputs: &PublishInputs,
        digest: Option<&Sha256>,
        verify_contents: bool,
    ) -> Result<ArchiveOnDisk> {
        #[derive(Deserialize)]
        struct Header {
            format: Option<crate::policy::RepoFormat>,
        }

        let bytes = sealed.read_manifest()?;
        if serde_json::from_slice::<Header>(&bytes)?.format
            != Some(crate::policy::RepoFormat::Yocto)
        {
            return Ok(ArchiveOnDisk::Packages(bytes));
        }
        let archive: Self = serde_json::from_slice(&bytes)?;
        ensure!(
            archive.version == 1
                && &archive.inputs == inputs
                && Some(&archive.policy_digest) == digest,
            "Yocto snapshot manifest disagrees with PostgreSQL"
        );
        archive.validate()?;
        for (arch, manifest) in &archive.arches {
            let files = arch_files(arch, manifest)?;
            if verify_contents {
                for (file, unit, origin) in files.into_values() {
                    let path = artifact_path(arch, unit, origin, file)?;
                    let stat = sealed.open_artifact(&path)?.metadata()?;
                    ensure!(
                        stat.len() == file.size,
                        "wrong size for sealed {}",
                        path.as_str()
                    );
                }
                if let Some(feed) = &manifest.feed {
                    for file in &feed.files {
                        let path = file.path(arch)?;
                        ensure!(
                            sealed.open_artifact(&path)?.metadata()?.len() == file.size,
                            "wrong size for sealed {}",
                            path.as_str()
                        );
                    }
                }
            }
        }
        Ok(ArchiveOnDisk::Yocto(archive))
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.inputs.keys().eq(self.arches.keys())
                && self.inputs.keys().eq(self.policies.keys())
                && self.inputs.values().all(|&generation| generation > 0)
                && (self.arches.is_empty() || self.domain_id.is_some_and(|id| id > 0))
                && self.policy_digest == policy_digest(self.policies.iter())?,
            "invalid Yocto snapshot architecture inputs"
        );
        let mut fingerprints = self.arches.values().map(|arch| &arch.key_fingerprint);
        if let Some(first) = fingerprints.next() {
            ensure!(
                !first.is_empty() && fingerprints.all(|key| key == first),
                "inconsistent Yocto snapshot key"
            );
        }
        for (arch, generation) in &self.inputs {
            if let Some(feed) = &self.arches[arch].feed {
                feed.validate(arch, *generation)?;
            }
        }
        Ok(())
    }

    fn into_publication(self) -> Publication {
        Publication {
            arches: self.arches,
        }
    }
}

pub(crate) fn read_snapshot(
    sealed: &SealedSnapshot,
    inputs: &PublishInputs,
    digest: Option<&Sha256>,
) -> Result<SnapshotManifest> {
    match Archive::read(sealed, inputs, digest, true)? {
        ArchiveOnDisk::Packages(bytes) => Ok(SnapshotManifest::Packages(bytes)),
        ArchiveOnDisk::Yocto(archive) => Ok(SnapshotManifest::Yocto(archive.into_publication())),
    }
}

fn policy_digest<'a>(
    policies: impl ExactSizeIterator<Item = (&'a Arch, &'a Sha256)>,
) -> Result<Sha256> {
    if policies.len() == 1 {
        return policies
            .map(|(_, digest)| digest.clone())
            .next()
            .context("missing Yocto policy");
    }
    let mut hash = Hasher::new();
    for (arch, digest) in policies {
        hash.update(arch.as_str());
        hash.update(b"\0");
        hash.update(digest.as_str());
    }
    Ok(hex::encode(hash.finalize()).parse()?)
}

fn is_feed(path: &str) -> bool {
    path.split_once('/')
        .is_some_and(|(dir, _)| matches!(dir, "rpm" | "ipk" | "deb"))
}

fn artifact_path(
    arch: &Arch,
    unit: &MultibuildName,
    origin: &Origin,
    file: &Artifact,
) -> Result<PublishedPath> {
    let (prefix, relative) = file.path.split_once('/').context("missing artifact unit")?;
    let (path, deploy) = if let Some(deploy) = retained_relative(relative) {
        (
            PublishedPath::yocto_retained(arch, unit, origin.job, origin.attempt, deploy)?,
            deploy,
        )
    } else {
        (PublishedPath::yocto(arch, unit, relative)?, relative)
    };
    ensure!(
        prefix == unit.as_str()
            && path
                .as_str()
                .split_once('/')
                .is_some_and(|(_, relative)| relative == file.path)
            && !is_feed(deploy)
            && manifest::classify(deploy) == file.kind,
        "invalid Yocto artifact metadata for {}",
        file.path
    );
    Ok(path)
}

fn retained_relative(relative: &str) -> Option<&str> {
    relative
        .strip_prefix("=stale/")?
        .split_once('/')
        .map(|(_, deploy)| deploy)
}

type ArchFiles<'a> = BTreeMap<&'a str, (&'a Artifact, &'a MultibuildName, &'a Origin)>;

fn arch_files<'a>(arch: &Arch, manifest: &'a ArchManifest) -> Result<ArchFiles<'a>> {
    let mut files = BTreeMap::new();
    ensure!(
        manifest.contexts.get(&manifest.context.digest) == Some(&manifest.context),
        "missing current Yocto context"
    );
    let mut contexts = BTreeSet::from([&manifest.context.digest]);
    for target in manifest.targets.values() {
        ensure!(
            target.source_unit.as_ref().is_none_or(|unit| {
                target.stale
                    && target.target.origin.is_some()
                    && target
                        .target
                        .unit
                        .as_ref()
                        .is_some_and(|current| current != unit)
            }),
            "invalid Yocto source unit"
        );
        let Some(origin) = &target.target.origin else {
            ensure!(
                target.artifacts.is_empty() && target.sbom.is_none(),
                "Yocto files without provenance"
            );
            continue;
        };
        ensure!(
            origin.plan_id > 0
                && origin.job.get() > 0
                && origin.attempt.get() > 0
                && (target.stale || target.target.state == "succeeded"),
            "invalid Yocto artifact origin"
        );
        let context = manifest
            .contexts
            .get(&origin.context_digest)
            .filter(|context| context.digest == origin.context_digest)
            .context("missing Yocto artifact context")?;
        contexts.insert(&origin.context_digest);
        let unit = target.served_unit().context("missing artifact unit")?;
        ensure!(
            !PublishedPath::yocto_unit_reserved(unit),
            "reserved Yocto unit"
        );
        let sbom = target
            .artifacts
            .iter()
            .any(|file| file.kind == Kind::Sbom)
            .then(|| manifest::sbom(&context.release))
            .flatten();
        ensure!(target.sbom == sbom, "invalid Yocto SBOM metadata");
        ensure!(
            target
                .artifacts
                .windows(2)
                .all(|pair| pair[0].path < pair[1].path),
            "unsorted or duplicate Yocto artifacts"
        );
        for file in &target.artifacts {
            ensure!(
                target.stale
                    || !file
                        .path
                        .split_once('/')
                        .is_some_and(|(_, relative)| retained_relative(relative).is_some()),
                "fresh Yocto artifact in retained namespace"
            );
            artifact_path(arch, unit, origin, file)?;
            if let Some(previous) = files.insert(file.path.as_str(), (file, unit, origin)) {
                ensure!(
                    previous == (file, unit, origin),
                    "conflicting Yocto artifact origins for {}",
                    file.path
                );
            }
        }
    }
    ensure!(
        contexts.len() == manifest.contexts.len(),
        "unreferenced Yocto snapshot context"
    );
    Ok(files)
}
