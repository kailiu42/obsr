use std::collections::{BTreeMap, HashMap, HashSet, hash_map::Entry};
use std::fs::File;
use std::io::{self, Read};

use anyhow::{Context, Result, bail, ensure};
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryFile, BinaryKind};
use obsr_db::build::jobs::JobAttempt;
use obsr_db::build::provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch};
use obsr_db::publish::PublishInputs;
use obsr_filestore::{PublishedFormat, PublishedKind, PublishedPath};
use obsr_model::types::{Arch, Attempt, FileName, JobId, MultibuildName, RepoName, Sha256};
use obsr_storage_client::sign::openpgp::verify_binary_detached;
use obsr_storage_client::sign::rpm::{RpmHeaders, header_signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256 as Hasher};
use sqlx::PgConnection;

use crate::policy::RepoFormat;

use super::base_package;
use super::transfer::{FileReceipt, Receipt};

const VERSION: u32 = 2;

pub(crate) fn published_format(format: RepoFormat) -> PublishedFormat {
    match format {
        RepoFormat::RpmMd => PublishedFormat::RpmMd,
        RepoFormat::Debian => PublishedFormat::Debian,
        RepoFormat::Arch => PublishedFormat::Arch,
        RepoFormat::Apk => PublishedFormat::Apk,
        RepoFormat::Yocto => PublishedFormat::Yocto,
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    version: u32,
    pub(crate) format: RepoFormat,
    pub(super) policy_digest: Option<Sha256>,
    pub(crate) inputs: PublishInputs,
    pub(crate) groups: Vec<Group>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) repository: Option<RepoName>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) paths: BTreeMap<Arch, i64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ManifestOnDisk {
    Grouped(Manifest),
    Legacy(LegacyManifest),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyManifest {
    inputs: PublishInputs,
    files: Vec<LegacyArtifact>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyArtifact {
    arch: Arch,
    package: MultibuildName,
    filename: FileName,
    binary_id: i64,
    sha256: Sha256,
    size: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Group {
    pub(crate) arch: Arch,
    pub(super) package: MultibuildName,
    pub(super) job: Option<(JobId, Attempt)>,
    pub(crate) primary: Artifact,
    pub(super) signature: Option<Artifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) references: Vec<Artifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) provenance: Option<Provenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) transfer: Option<Receipt>,
    // A sealed file must always be carried from the old tree, even if its job
    // still has a current build directory.
    #[serde(skip)]
    pub(super) from_build: bool,
}

/// Producer identities captured alongside a selected artifact, never re-resolved by name.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Provenance {
    pub(crate) package_id: i64,
    pub(crate) path_repository_id: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Artifact {
    pub(super) filename: FileName,
    // Arch debug packages are imported as Other even when renamed. A sealed
    // snapshot predating this field cannot prove that a package was ordinary.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    arch_installable: bool,
    pub(super) binary_id: i64,
    pub(crate) sha256: Sha256,
    pub(crate) size: u64,
    pub(crate) target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) transfer: Option<FileReceipt>,
}

impl Manifest {
    pub(super) fn new(
        format: RepoFormat,
        policy_digest: Option<Sha256>,
        repository: RepoName,
    ) -> Self {
        Self {
            version: VERSION,
            format,
            policy_digest,
            inputs: PublishInputs::new(),
            groups: Vec::new(),
            repository: Some(repository),
            paths: BTreeMap::new(),
        }
    }

    pub(crate) fn read(
        bytes: &[u8],
        inputs: &PublishInputs,
        policy_digest: Option<&Sha256>,
    ) -> Result<Self> {
        let manifest = match serde_json::from_slice(bytes)? {
            ManifestOnDisk::Grouped(manifest) => manifest,
            ManifestOnDisk::Legacy(old) => {
                let mut manifest = Self {
                    version: 1,
                    format: RepoFormat::RpmMd,
                    policy_digest: None,
                    inputs: old.inputs,
                    groups: Vec::with_capacity(old.files.len()),
                    repository: None,
                    paths: BTreeMap::new(),
                };
                for file in old.files {
                    let path = PublishedPath::artifact(
                        PublishedFormat::RpmMd,
                        file.filename.as_str(),
                        &file.arch,
                    )?;
                    manifest.groups.push(Group {
                        arch: file.arch,
                        package: file.package,
                        job: None,
                        primary: Artifact {
                            filename: file.filename,
                            arch_installable: false,
                            binary_id: file.binary_id,
                            sha256: file.sha256,
                            size: file.size,
                            target: path.as_str().to_owned(),
                            transfer: None,
                        },
                        signature: None,
                        references: Vec::new(),
                        provenance: None,
                        transfer: None,
                        from_build: false,
                    });
                }
                manifest
            }
        };
        ensure!(
            matches!(manifest.version, 1 | VERSION),
            "unknown snapshot manifest version"
        );
        ensure!(
            manifest.format != RepoFormat::Yocto,
            "Yocto requires a plan provenance manifest"
        );
        ensure!(
            &manifest.inputs == inputs && manifest.policy_digest.as_ref() == policy_digest,
            "snapshot manifest disagrees with PostgreSQL"
        );
        ensure!(
            if manifest.legacy() {
                manifest.repository.is_none() && manifest.paths.is_empty()
            } else {
                manifest.repository.is_some()
                    && manifest
                        .paths
                        .iter()
                        .all(|(arch, &id)| id > 0 && inputs.contains_key(arch))
            },
            "invalid snapshot repository provenance"
        );
        ensure!(
            manifest.policy_digest.is_some() || manifest.format == RepoFormat::RpmMd,
            "unversioned policy cannot describe a non-RPM snapshot"
        );
        let mut origins = HashSet::with_capacity(manifest.groups.len());
        let format = published_format(manifest.format);
        for group in &manifest.groups {
            ensure!(
                manifest.inputs.contains_key(&group.arch)
                    && origins.insert((&group.arch, &group.package, &group.primary.filename)),
                "invalid snapshot provenance for {}/{}",
                group.arch,
                group.package
            );
            ensure!(
                group
                    .job
                    .map_or(manifest.format == RepoFormat::RpmMd, |(job, attempt)| {
                        job.get() > 0 && attempt.get() > 0
                    }),
                "invalid snapshot job for {}",
                group.primary.filename
            );
            ensure!(
                match (manifest.version, group.provenance) {
                    (VERSION, Some(origin)) => {
                        origin.package_id > 0 && origin.path_repository_id.is_none_or(|id| id > 0)
                    }
                    (1, None) => true,
                    _ => false,
                },
                "invalid stable provenance for {}",
                group.primary.filename
            );
            if let Some(transfer) = &group.transfer {
                ensure!(
                    !manifest.legacy()
                        && transfer.marker.generation <= manifest.inputs[&group.arch],
                    "invalid transfer generation for {}",
                    group.primary.filename
                );
            }
            group.validate(format)?;
        }
        destinations(&manifest.groups)?;
        Ok(manifest)
    }

    pub(crate) fn legacy(&self) -> bool {
        self.version < VERSION
    }

    pub(super) fn sort_groups(&mut self) {
        self.groups.sort_unstable_by(|a, b| {
            b.arch
                .cmp(&a.arch)
                .then_with(|| a.package.cmp(&b.package))
                .then_with(|| a.primary.filename.cmp(&b.primary.filename))
        });
    }

    pub(super) fn reconcile_source_rpms(
        &mut self,
        mut verify: impl FnMut(&Group) -> Result<u32>,
    ) -> Result<()> {
        if self.format != RepoFormat::RpmMd {
            return Ok(());
        }
        let mut candidates: HashMap<_, (_, Vec<_>)> = HashMap::new();
        for (index, group) in self.groups.iter().enumerate() {
            let target = group.primary.target.as_str();
            if target.starts_with("src/") && target.ends_with(".src.rpm") {
                match candidates.entry((&group.arch, target)) {
                    Entry::Vacant(entry) => {
                        entry.insert((index, Vec::new()));
                    }
                    Entry::Occupied(mut entry) => entry.get_mut().1.push(index),
                }
            }
        }

        let mut discard = HashSet::new();
        'destination: for ((_, target), (first_index, rest)) in candidates {
            let first = &self.groups[first_index];
            let same_bytes = |a: &Group, b: &Group| {
                a.primary.size == b.primary.size && a.primary.sha256 == b.primary.sha256
            };
            if rest.iter().all(|&i| same_bytes(first, &self.groups[i])) {
                continue;
            }

            // Only different build units of the same proven source package
            // qualify. Check the whole bucket before dropping any origin.
            let Some(origin) = first.provenance else {
                continue;
            };
            let base = base_package(&first.package);
            let mut packages = HashSet::with_capacity(rest.len() + 1);
            packages.insert(&first.package);
            let mut winner = first;
            for &i in &rest {
                let group = &self.groups[i];
                if group
                    .provenance
                    .is_none_or(|p| p.package_id != origin.package_id)
                    || base_package(&group.package) != base
                    || !packages.insert(&group.package)
                {
                    continue 'destination;
                }
                // The base name sorts before its `:<flavor>` suffixes.
                if group.package.as_str() < winner.package.as_str() {
                    winner = group;
                }
            }
            let epoch = verify(first)?;
            for &i in &rest {
                ensure!(
                    verify(&self.groups[i])? == epoch,
                    "conflicting repository destination {target}: different source RPM epochs"
                );
            }
            // Keep all independent origins of the winning bytes. The sealed
            // tree cannot represent the losing bytes under the same path.
            discard.extend(
                std::iter::once(first_index)
                    .chain(rest)
                    .filter(|&i| !same_bytes(winner, &self.groups[i])),
            );
        }
        if !discard.is_empty() {
            let mut index = 0;
            self.groups.retain(|_| {
                let keep = !discard.contains(&index);
                index += 1;
                keep
            });
        }
        Ok(())
    }
}

impl Group {
    pub(crate) fn files(&self) -> impl Iterator<Item = &Artifact> {
        std::iter::once(&self.primary)
            .chain(self.signature.as_ref())
            .chain(&self.references)
    }

    pub(super) fn debian_source(&self, format: PublishedFormat) -> bool {
        format == PublishedFormat::Debian && self.primary.filename.as_str().ends_with(".dsc")
    }

    pub(crate) fn source_sensitive(&self, format: PublishedFormat) -> bool {
        (format == PublishedFormat::Arch && !self.primary.arch_installable)
            || kind(format, &self.primary.filename) == Some(PublishedKind::SourceOrDebug)
            || (format == PublishedFormat::Debian
                && self
                    .primary
                    .target
                    .split_once('/')
                    .is_some_and(|(_, name)| {
                        PublishedPath::classify(format, name) == Some(PublishedKind::SourceOrDebug)
                    }))
    }

    pub(super) fn validate(&self, format: PublishedFormat) -> Result<()> {
        if let Some(transfer) = &self.transfer {
            let marker = transfer.marker;
            ensure!(
                marker.transfer_id > 0
                    && marker.attempt > 0
                    && marker.generation > 0
                    && transfer.position >= 0
                    && transfer.revision_id > 0
                    && self.provenance.is_some()
                    && self
                        .primary
                        .transfer
                        .is_some_and(|file| Some(file.job) == self.job)
                    && transfer.signature.as_ref().is_none_or(|sig| {
                        sig.sign_attempt > 0 && !sig.fingerprint.trim().is_empty()
                    }),
                "invalid committed transfer for {}",
                self.primary.filename
            );
        }
        ensure!(
            matches!(
                kind(format, &self.primary.filename),
                Some(PublishedKind::Package | PublishedKind::SourceOrDebug)
            ),
            "invalid group primary {}",
            self.primary.filename
        );
        match (format, &self.signature) {
            (PublishedFormat::Arch, Some(sidecar))
                if sidecar.filename.as_str().strip_suffix(".sig")
                    == Some(self.primary.filename.as_str()) => {}
            (PublishedFormat::Arch, _) => {
                anyhow::bail!("missing matching signature for {}", self.primary.filename)
            }
            (_, Some(sidecar)) => anyhow::bail!("unexpected signature {}", sidecar.filename),
            (_, None) => {}
        }
        if self.debian_source(format) {
            ensure!(
                !self.references.is_empty(),
                "missing source references for {}",
                self.primary.filename
            );
            let mut seen = HashSet::with_capacity(self.references.len());
            for reference in &self.references {
                ensure!(
                    debian_source_member(&reference.filename) && seen.insert(&reference.filename),
                    "invalid or duplicate source reference {} for {}",
                    reference.filename,
                    self.primary.filename
                );
            }
        } else {
            ensure!(
                self.references.is_empty(),
                "unexpected source references for {}",
                self.primary.filename
            );
        }
        for file in self.files() {
            ensure!(
                file.binary_id > 0
                    && match (self.transfer.as_ref(), file.transfer) {
                        (Some(_), Some(proof)) => {
                            proof.input_binary_id > 0
                                && proof.job.0.get() > 0
                                && proof.job.1.get() > 0
                        }
                        (None, None) => true,
                        _ => false,
                    },
                "invalid binary identity for {}",
                file.filename
            );
            file.path(format, &self.arch)?;
        }
        Ok(())
    }
}

/// Restores missing source IDs from the exact imported file receipts.
pub(crate) async fn prove_groups(
    conn: &mut PgConnection,
    repository_id: i64,
    groups: &mut [Group],
) -> Result<()> {
    // Group the batched answers by manifest order, preserving each file's identity.
    let mut targets = BTreeMap::new();
    for group in groups.iter().filter(|group| group.provenance.is_none()) {
        targets.entry(&group.arch).or_insert_with(|| Target {
            repository_id,
            arch: group.arch.clone(),
        });
    }
    if targets.is_empty() {
        return Ok(());
    }
    let evidence: Vec<_> = groups
        .iter()
        .filter(|group| group.provenance.is_none())
        .flat_map(|group| {
            let target = &targets[&group.arch];
            group.files().map(move |file| BinaryEvidence {
                binary_id: file.binary_id,
                target,
                producer: &group.package,
                sha256: &file.sha256,
                size: file.size,
                job: group.job.map(|(id, attempt)| JobAttempt { id, attempt }),
            })
        })
        .collect();
    let matches = PgBinaryProvenance.verify(conn, &evidence).await?;
    drop(evidence);
    drop(targets);
    apply_group_provenance(groups, matches)
}

pub(super) fn apply_group_provenance(
    groups: &mut [Group],
    matches: Vec<ProvenanceMatch>,
) -> Result<()> {
    let mut matches = matches.into_iter();
    let mut first_missing = None;
    for group in groups.iter_mut().filter(|group| group.provenance.is_none()) {
        let mut origin = None;
        let mut group_missing = false;
        for file in group.files() {
            let result = matches
                .next()
                .expect("one verification result per supplied file");
            if result == ProvenanceMatch::Missing {
                group_missing = true;
                first_missing.get_or_insert_with(|| MissingFileProvenance {
                    file: file.target.clone(),
                    binary_id: file.binary_id,
                });
                continue;
            }
            let pair = require_file_provenance(result, &file.target, file.binary_id)?;
            ensure!(
                *origin.get_or_insert(pair) == pair,
                "inconsistent build provenance for {} for {}/{}",
                file.target,
                group.arch,
                group.package
            );
        }
        if !group_missing {
            let (package_id, job) = origin.expect("a group always has a primary file");
            group.job = Some((job.id, job.attempt));
            group.provenance = Some(Provenance {
                package_id,
                path_repository_id: None,
            });
        }
    }
    // Only a missing receipt can request a republish. A conflicting receipt
    // anywhere in the same batch must prevent that, regardless of file order.
    match first_missing {
        Some(missing) => Err(missing.into()),
        None => Ok(()),
    }
}

#[derive(Debug, thiserror::Error)]
#[error("missing build provenance for {file} (binary ID {binary_id})")]
pub(crate) struct MissingFileProvenance {
    file: String,
    binary_id: i64,
}

pub(super) fn require_file_provenance(
    result: ProvenanceMatch,
    file: &str,
    binary_id: i64,
) -> Result<(i64, JobAttempt)> {
    match result {
        ProvenanceMatch::Verified { package_id, job } => Ok((package_id, job)),
        ProvenanceMatch::Missing => Err(MissingFileProvenance {
            file: file.to_owned(),
            binary_id,
        }
        .into()),
        ProvenanceMatch::Mismatch => {
            bail!("conflicting build provenance for {file} (binary ID {binary_id})")
        }
    }
}

pub(super) fn kind(format: PublishedFormat, name: &FileName) -> Option<PublishedKind> {
    let kind = PublishedPath::classify(format, name.as_str())?;
    (format != PublishedFormat::Debian || !debian_companion(kind, name.as_str())).then_some(kind)
}

pub(super) fn debian_source_member(name: &FileName) -> bool {
    let name = name.as_str();
    PublishedPath::classify(PublishedFormat::Debian, name)
        .is_some_and(|kind| debian_companion(kind, name))
}

fn debian_companion(kind: PublishedKind, name: &str) -> bool {
    kind == PublishedKind::SourceOrDebug
        && ![".deb", ".ddeb", ".dsc"]
            .iter()
            .any(|ext| name.ends_with(ext))
}

impl Artifact {
    pub(super) fn from_result(
        format: PublishedFormat,
        arch: &Arch,
        binary_id: i64,
        file: BinaryFile,
    ) -> Result<Self> {
        let path = PublishedPath::artifact(format, file.filename.as_str(), arch)?;
        Ok(Self::at_path(binary_id, file, path))
    }

    pub(super) fn at_path(binary_id: i64, file: BinaryFile, path: PublishedPath) -> Self {
        Self {
            arch_installable: path.format() == PublishedFormat::Arch
                && matches!(file.kind, BinaryKind::Package(_)),
            filename: file.filename,
            binary_id,
            sha256: file.sha256,
            size: file.size,
            target: path.as_str().to_owned(),
            transfer: None,
        }
    }

    pub(crate) fn path(&self, format: PublishedFormat, arch: &Arch) -> Result<PublishedPath> {
        let name = self.filename.as_str();
        let path = if format == PublishedFormat::Debian && crate::debian::needs_header_name(name) {
            let (_, canonical) = self
                .target
                .split_once('/')
                .context("invalid Debian destination")?;
            PublishedPath::debian_binary(name, canonical, arch)?
        } else {
            PublishedPath::artifact(format, name, arch)?
        };
        ensure!(
            path.as_str() == self.target,
            "invalid snapshot destination {} for {}",
            self.target,
            self.filename
        );
        Ok(path)
    }

    pub(crate) fn verify(&self, file: impl Read, buffer: &mut [u8]) -> Result<()> {
        self.verify_remaining(
            HashReader::new(file.take(self.size.saturating_add(1))),
            buffer,
        )
    }

    pub(super) fn verify_rpm(
        &self,
        file: File,
        buffer: &mut [u8],
        key: &str,
        fingerprint: &str,
    ) -> Result<()> {
        // A rotation can leave the package digest unchanged. Verify the exact
        // signed header while hashing the same pinned inode through the payload.
        let mut reader = HashReader::new(file);
        {
            let headers = RpmHeaders::read(&mut reader, self.size)
                .with_context(|| format!("invalid RPM headers for {}", self.target))?;
            self.verify_rpm_signature(&headers, key, fingerprint)?;
        }
        self.verify_remaining(reader, buffer)
    }

    pub(super) fn verify_source_rpm(
        &self,
        file: File,
        buffer: &mut [u8],
        signing: Option<(&str, &str)>,
    ) -> Result<u32> {
        let mut reader = HashReader::new(file.take(self.size.saturating_add(1)));
        let epoch = {
            let headers = RpmHeaders::read(&mut reader, self.size)
                .with_context(|| format!("invalid source RPM headers for {}", self.target))?;
            let rpm = &headers.metadata;
            let filename = self.filename.as_str().strip_suffix(".src.rpm");
            let identity = [rpm.get_release()?, rpm.get_version()?, rpm.get_name()?];
            ensure!(
                headers.is_source_package()
                    && filename.is_some_and(|name| name.rsplitn(3, '-').eq(identity)),
                "invalid source RPM identity for {}",
                self.target
            );
            if let Some((key, fingerprint)) = signing {
                self.verify_rpm_signature(&headers, key, fingerprint)?;
            }
            headers
                .epoch()
                .with_context(|| format!("invalid source RPM epoch for {}", self.target))?
        };
        self.verify_remaining(reader, buffer)?;
        Ok(epoch)
    }

    fn verify_rpm_signature(
        &self,
        headers: &RpmHeaders,
        key: &str,
        fingerprint: &str,
    ) -> Result<()> {
        let signature = header_signature(&headers.metadata)
            .with_context(|| format!("missing or ambiguous RPM signature for {}", self.target))?;
        verify_binary_detached(&mut headers.header.as_slice(), &signature, key, fingerprint)
            .with_context(|| format!("invalid RPM signature for {}", self.target))
    }

    fn verify_remaining(&self, mut reader: HashReader<impl Read>, buffer: &mut [u8]) -> Result<()> {
        while reader
            .read(buffer)
            .with_context(|| format!("reading {}", self.target))?
            != 0
        {}
        self.check(reader)
    }

    pub(super) fn verify_signed(
        &self,
        package: File,
        sidecar: &Self,
        signature: File,
        key: &str,
        fingerprint: &str,
    ) -> Result<()> {
        // Verify the actual linked inodes, including carried files. A key
        // rotation can invalidate a pair even when both digests still match.
        ensure!(
            (1..=16 * 1024).contains(&sidecar.size),
            "invalid signature size"
        );
        let mut packet = vec![0; sidecar.size as usize];
        let mut signature = HashReader::new(signature);
        signature.read_exact(&mut packet)?;
        ensure!(
            signature.read(&mut [0])? == 0,
            "signature grew during publication"
        );
        sidecar.check(signature)?;
        let mut package = HashReader::new(package);
        verify_binary_detached(&mut package, &packet, key, fingerprint)
            .with_context(|| format!("invalid package signature for {}", self.target))?;
        self.check(package)
    }

    fn check(&self, reader: HashReader<impl Read>) -> Result<()> {
        let sum = reader.hash.finalize();
        let hex = self.sha256.as_str().as_bytes();
        ensure!(
            reader.size == self.size
                && sum
                    .iter()
                    .zip(hex.as_chunks::<2>().0)
                    .all(|(&byte, &expected)| {
                        let digits = b"0123456789abcdef";
                        expected == [digits[(byte >> 4) as usize], digits[(byte & 15) as usize]]
                    }),
            "content mismatch for {}",
            self.target
        );
        Ok(())
    }
}

struct HashReader<R> {
    file: R,
    hash: Hasher,
    size: u64,
}

impl<R> HashReader<R> {
    fn new(file: R) -> Self {
        Self {
            file,
            hash: Hasher::new(),
            size: 0,
        }
    }
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        self.hash.update(&buf[..n]);
        self.size += n as u64;
        Ok(n)
    }
}

// A target is linked once, but distinct groups remain in the manifest so a
// later withdrawal cannot discard an independently permitted origin.
pub(super) fn destinations(groups: &[Group]) -> Result<HashMap<&str, &Artifact>> {
    let mut files: HashMap<&str, &Artifact> = HashMap::new();
    for file in groups.iter().flat_map(Group::files) {
        let previous = files.entry(&file.target).or_insert(file);
        ensure!(
            (previous.size, &previous.sha256) == (file.size, &file.sha256),
            "conflicting repository destination {}",
            file.target
        );
    }
    Ok(files)
}

// createrepo_c reuses matching paths, lengths and whole-second mtimes. A
// same-size replacement at the same path may differ in its digest.
pub(super) fn reusable(old: &[Group], new: &[Group]) -> bool {
    let old: HashMap<_, _> = old
        .iter()
        .flat_map(Group::files)
        .map(|file| (file.target.as_str(), file))
        .collect();
    new.iter().flat_map(Group::files).all(|file| {
        old.get(file.target.as_str())
            .is_none_or(|old| old.size != file.size || old.sha256 == file.sha256)
    })
}
