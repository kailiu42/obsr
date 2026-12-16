use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read as _, Seek as _};

use anyhow::{Context, Result, ensure};
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryOrigin};
use obsr_db::build::jobs::JobAttempt;
use obsr_db::build::provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch};
use obsr_filestore::{PublishArea, PublishedFormat, PublishedKind, PublishedPath, SealedSnapshot};
use obsr_model::types::{Arch, MultibuildName};
use obsr_storage_client::sign::openpgp::verify_armored_detached;
use regex::RegexSet;
use sqlx::PgConnection;

use crate::debian::sources;

use super::manifest::require_file_provenance;
use super::transfer::{FileReceipt, Receipt};
use super::{Artifact, Group, Provenance, build_reader, result_reader};

pub(super) fn attempt(origin: BinaryOrigin) -> Option<JobAttempt> {
    match origin {
        BinaryOrigin::Job { id, attempt } => Some(JobAttempt { id, attempt }),
        BinaryOrigin::Upload => None,
    }
}

pub(super) struct BuildBinary {
    pub(super) arch: Arch,
    pub(super) package: MultibuildName,
    pub(super) binary_id: i64,
    pub(super) file: BinaryFile,
    pub(super) sensitive: bool,
    pub(super) provenance: Option<Provenance>,
    pub(super) transfer: Option<(Receipt, FileReceipt)>,
}

impl BuildBinary {
    pub(super) fn new(
        arch: Arch,
        package: MultibuildName,
        binary_id: i64,
        mut file: BinaryFile,
        kind: PublishedKind,
    ) -> Self {
        // Retain only naming information across producers, not the dependency graph.
        // Import deliberately discards indexed headers for debug packages.
        let sensitive = match &mut file.kind {
            BinaryKind::Other => true,
            BinaryKind::Package(header) => {
                header.deps = Default::default();
                kind == PublishedKind::SourceOrDebug
                    || PublishedFormat::Debian.is_debug_package(&header.name)
            }
        };
        Self {
            arch,
            package,
            binary_id,
            file,
            sensitive,
            provenance: None,
            transfer: None,
        }
    }

    pub(super) fn job(&self) -> Option<JobAttempt> {
        attempt(self.file.origin)
    }

    pub(super) fn resolve(self, area: &PublishArea, repository: i64) -> Result<Group> {
        let JobAttempt { id, attempt } = self
            .job()
            .with_context(|| format!("missing job identity for {}", self.file.filename))?;
        let original = self.file.filename.as_str();
        let format = PublishedFormat::Debian;
        let path = if !crate::debian::needs_header_name(original) {
            PublishedPath::artifact(format, original, &self.arch)?
        } else {
            let extension = original
                .rsplit_once('.')
                .context("missing Debian suffix")?
                .1;
            let canonical = match &self.file.kind {
                BinaryKind::Package(header) => {
                    let revision = if header.release.is_empty() { "" } else { "-" };
                    format!(
                        "{}_{}{revision}{}_{}.{extension}",
                        header.name, header.version, header.release, header.arch
                    )
                }
                BinaryKind::Other => {
                    let reader = result_reader(
                        area,
                        repository,
                        &self.arch,
                        &self.package,
                        Some((id, attempt)),
                        self.transfer.as_ref().map(|(receipt, _)| receipt),
                    )?;
                    crate::debian::debug_filename(reader.open_debian_binary(original)?, extension)?
                }
            };
            PublishedPath::debian_binary(original, &canonical, &self.arch)?
        };
        let mut primary = Artifact::at_path(self.binary_id, self.file, path);
        let transfer = self.transfer.map(|(receipt, file)| {
            primary.transfer = Some(file);
            receipt
        });
        Ok(Group {
            arch: self.arch,
            package: self.package,
            job: Some((id, attempt)),
            primary,
            signature: None,
            references: Vec::new(),
            provenance: self.provenance,
            transfer,
            from_build: true,
        })
    }
}

pub(super) struct BuildCompanion {
    pub(super) origin: BinaryOrigin,
    pub(super) artifact: Artifact,
    pub(super) proof: Option<ProvenanceMatch>,
}

#[derive(Default)]
pub(super) struct BuildSources {
    by_arch: BTreeMap<Arch, BTreeMap<MultibuildName, Vec<BuildCompanion>>>,
}

impl BuildSources {
    pub(super) fn insert(
        &mut self,
        arch: &Arch,
        package: MultibuildName,
        mut companions: Vec<BuildCompanion>,
    ) {
        companions.sort_unstable_by(|a, b| a.artifact.filename.cmp(&b.artifact.filename));
        self.by_arch
            .entry(arch.clone())
            .or_default()
            .insert(package, companions);
    }
}

#[derive(Default)]
pub(super) struct DebianResults {
    pub(super) sources: BuildSources,
    pub(super) binaries: Vec<BuildBinary>,
}

impl DebianResults {
    pub(super) async fn prove(
        &mut self,
        conn: &mut PgConnection,
        repository_id: i64,
        groups: &[Group],
    ) -> Result<()> {
        let by_arch = &mut self.sources.by_arch;
        if !by_arch.is_empty() {
            let declarations: HashSet<_> = groups
                .iter()
                .filter(|group| group.debian_source(PublishedFormat::Debian))
                .map(|group| (&group.arch, &group.package))
                .collect();
            by_arch.retain(|arch, packages| {
                packages.retain(|package, _| declarations.contains(&(arch, package)));
                !packages.is_empty()
            });
        }
        let proofs = {
            let mut targets = HashMap::new();
            for arch in self
                .binaries
                .iter()
                .map(|binary| &binary.arch)
                .chain(by_arch.keys())
            {
                targets.entry(arch).or_insert_with(|| Target {
                    repository_id,
                    arch: arch.clone(),
                });
            }
            let binary_evidence = self
                .binaries
                .iter()
                .filter(|binary| binary.transfer.is_none())
                .map(|binary| BinaryEvidence {
                    binary_id: binary.binary_id,
                    target: &targets[&binary.arch],
                    producer: &binary.package,
                    sha256: &binary.file.sha256,
                    size: binary.file.size,
                    job: binary.job(),
                });
            let companion_evidence = by_arch.iter().flat_map(|(arch, packages)| {
                let target = &targets[arch];
                packages.iter().flat_map(move |(package, companions)| {
                    companions
                        .iter()
                        .filter(|companion| companion.artifact.transfer.is_none())
                        .map(move |companion| BinaryEvidence {
                            binary_id: companion.artifact.binary_id,
                            target,
                            producer: package,
                            sha256: &companion.artifact.sha256,
                            size: companion.artifact.size,
                            job: attempt(companion.origin),
                        })
                })
            });
            let evidence: Vec<_> = binary_evidence.chain(companion_evidence).collect();
            PgBinaryProvenance.verify(conn, &evidence).await?
        };
        let mut proofs = proofs.into_iter();
        for binary in self
            .binaries
            .iter_mut()
            .filter(|binary| binary.transfer.is_none())
        {
            let proof = proofs.next().expect("one proof per supplied Debian binary");
            let (package_id, _) =
                require_file_provenance(proof, binary.file.filename.as_str(), binary.binary_id)?;
            binary.provenance = Some(Provenance {
                package_id,
                path_repository_id: None,
            });
        }
        // Only members cited by a selected declaration can enter its group.
        // Keep the result per candidate until the pinned declaration is read.
        let companions = by_arch
            .values_mut()
            .flat_map(|packages| packages.values_mut().flatten())
            .filter(|companion| companion.artifact.transfer.is_none());
        for (companion, proof) in companions.zip(proofs) {
            companion.proof = Some(proof);
        }
        Ok(())
    }
}

impl BuildSources {
    pub(super) fn resolve(
        &self,
        area: &PublishArea,
        id: i64,
        groups: &mut Vec<Group>,
        filters: &HashMap<Arch, RegexSet>,
        buffer: &mut [u8],
    ) -> Result<()> {
        let format = PublishedFormat::Debian;
        for groups in groups.chunk_by_mut(|a, b| a.arch == b.arch && a.package == b.package) {
            let mut declarations = groups
                .iter_mut()
                .filter(|group| group.from_build && group.debian_source(format))
                .peekable();
            let Some(first) = declarations.peek() else {
                continue;
            };
            let reader = build_reader(area, id, first)?;
            let filter = filters.get(&first.arch);
            let candidates = self
                .by_arch
                .get(&first.arch)
                .and_then(|packages| packages.get(&first.package))
                .map(Vec::as_slice)
                .unwrap_or_default();
            for group in declarations {
                let path = group.primary.path(format, &group.arch)?;
                ensure!(
                    group.primary.size <= sources::MAX_DSC_BYTES,
                    "Debian declaration {path} exceeds 1 MiB"
                );
                let mut file = reader.open_artifact(&path)?;
                group.primary.verify(&mut file, buffer)?;
                file.rewind()?;
                let source = sources::read(file)
                    .with_context(|| format!("reading Debian declaration {path}"))?;
                if filter.is_some_and(|filter| {
                    source.references.keys().any(|name| filter.is_match(name))
                }) {
                    continue;
                }
                let (id, number) = group.job.context("missing Debian source job")?;
                let expected = JobAttempt {
                    id,
                    attempt: number,
                };
                let package_id = group
                    .provenance
                    .context("missing Debian declaration provenance")?
                    .package_id;
                group.references = source
                    .references
                    .into_iter()
                    .map(|(name, declaration)| {
                        let companion = candidates
                            .binary_search_by(|entry| entry.artifact.filename.as_str().cmp(&name))
                            .ok()
                            .map(|index| &candidates[index])
                            .filter(|entry| {
                                if group.transfer.is_some() {
                                    entry.artifact.transfer.is_some()
                                } else {
                                    attempt(entry.origin) == Some(expected)
                                }
                            })
                            .with_context(|| {
                                format!("{path} references missing build artifact {name}")
                            })?;
                        let artifact = &companion.artifact;
                        if group.transfer.is_none() {
                            let proof = companion
                                .proof
                                .context("missing captured Debian evidence")?;
                            let actual = require_file_provenance(proof, &name, artifact.binary_id)?;
                            ensure!(
                                actual == (package_id, expected),
                                "{path} disagrees with build provenance for {name}"
                            );
                        }
                        ensure!(
                            artifact.size == declaration.size
                                && artifact.sha256.as_str() == declaration.sha256,
                            "{path} disagrees with build metadata for {name}"
                        );
                        Ok(artifact.clone())
                    })
                    .collect::<Result<_>>()?;
            }
        }
        // A validated declaration always has members. Only filtered new
        // declarations passed parsing without a resolved reference set.
        groups.retain(|group| {
            !group.from_build || !group.debian_source(format) || !group.references.is_empty()
        });
        Ok(())
    }
}

pub(super) fn verify_release(
    snapshot: &SealedSnapshot,
    key: &str,
    fingerprint: &str,
) -> Result<()> {
    const MAX_SIGNATURE: u64 = 16 * 1024;
    let mut signature = String::new();
    snapshot
        .open_root_file("Release.gpg")?
        .take(MAX_SIGNATURE + 1)
        .read_to_string(&mut signature)?;
    ensure!(
        signature.len() as u64 <= MAX_SIGNATURE,
        "invalid Release.gpg size"
    );
    verify_armored_detached(
        &mut snapshot.open_root_file("Release")?,
        &signature,
        key,
        fingerprint,
    )
    .context("invalid signature on the served Debian Release")
}
