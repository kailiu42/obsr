//! Facts from the sealed download tree, independent of mutable build views.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read as _};
use std::path::{Component, Path};

use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use obsr_db::advisory;
use obsr_db::publish::{PgPublishedRepos, PublishedRepoRepository};
use obsr_db::search::projection::{
    PgSearchProjection, ProjectionError, PublishedBinary, PublishedEntry, PublishedMetadata,
    PublishedVersion,
};
use obsr_filestore::{PublishedFormat, PublishedPath, SealedSnapshot, SnapshotName, StoreError};
use obsr_model::types::Arch;
use obsr_storage_client::sign::rpm::RpmHeaders;
use serde::Deserialize;
use sha2::{Digest as _, Sha256 as Hasher};
use sqlx::PgConnection;
use tokio::task;

use crate::metadata::apk;
use crate::select::manifest::{
    Group, Manifest, MissingFileProvenance, Provenance, prove_groups, published_format,
};
use crate::yocto::SnapshotManifest;
use crate::{Publisher, debian, yocto};

const MAX_XML_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DESC_BYTES: u64 = 1024 * 1024;

impl Publisher {
    /// Checks the served snapshots on this volume before enabling search publication.
    ///
    /// This does not rewrite snapshots, publish, or settle withdrawals. Run it
    /// again with old publishers drained before switching to the new publisher.
    ///
    /// # Errors
    ///
    /// Returns an error if a captured snapshot changes during the scan, its
    /// files cannot be verified, or any legacy file lacks matching evidence.
    pub async fn check_search_provenance(&self) -> Result<()> {
        let mut after = 0;
        loop {
            let page = PgPublishedRepos
                .serving_snapshots(&mut *self.db.pool().acquire().await?, after, 128)
                .await?;
            if page.is_empty() {
                return Ok(());
            }
            for row in page {
                after = row.repository_id;
                if row.repo_shard_id != self.shard_id {
                    continue;
                }
                let name: SnapshotName = row.snapshot.parse()?;
                let area = self.area.clone();
                let inputs = row.inputs.clone();
                let digest = row.policy_digest.clone();
                let id = row.repository_id;
                let checked = task::spawn_blocking(move || {
                    let sealed = area.repository(id)?.snapshot(&name)?;
                    let SnapshotManifest::Packages(bytes) =
                        yocto::read_snapshot(&sealed, &inputs, digest.as_ref())?
                    else {
                        return Ok(None);
                    };
                    let manifest = Manifest::read(&bytes, &inputs, digest.as_ref())?;
                    if manifest.legacy() {
                        verify_artifacts(&sealed, &manifest)?;
                    }
                    Ok::<_, anyhow::Error>(Some(manifest))
                })
                .await?;
                let mut conn = self.db.pool().acquire().await?;
                let context = || format!("checking repository {id}, snapshot {}", row.snapshot);
                if let Some(mut manifest) = checked.with_context(context)? {
                    prove_groups(&mut conn, id, &mut manifest.groups)
                        .await
                        .with_context(context)?;
                }
                ensure!(
                    PgSearchProjection
                        .published_target(&mut conn, row.version())
                        .await?
                        .is_some_and(|target| target.repo_shard_id == self.shard_id),
                    "repository {id} changed during provenance preflight; rescan this shard"
                );
            }
        }
    }

    pub(crate) async fn search_pending(
        &self,
        conn: &mut PgConnection,
        version: PublishedVersion<'_>,
    ) -> Result<bool> {
        let Some(target) = PgSearchProjection.published_target(conn, version).await? else {
            return Ok(false);
        };
        if target.complete {
            return Ok(false);
        }
        ensure!(
            target.repo_shard_id == self.shard_id,
            "publication belongs to a different repository shard"
        );
        Ok(true)
    }

    /// Rebuilds search facts from the exact sealed tree still served by PostgreSQL.
    ///
    /// A superseded version or an already complete batch is a successful no-op.
    ///
    /// # Errors
    ///
    /// Returns an error for a wrong shard, unavailable or unverifiable data, or a database error.
    pub async fn backfill_search(
        &self,
        repository_id: i64,
        generation: i64,
        snapshot: &str,
    ) -> Result<()> {
        let version = PublishedVersion {
            repository_id,
            generation,
            snapshot,
        };
        let row = {
            let mut tx = self
                .db
                .pool()
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .await?;
            if !self.search_pending(&mut tx, version).await? {
                tx.commit().await?;
                return Ok(());
            }
            let row = PgPublishedRepos
                .get(&mut tx, repository_id)
                .await?
                .context("publication metadata missing from the captured snapshot")?;
            tx.commit().await?;
            row
        };
        let name: SnapshotName = snapshot.parse()?;
        let area = self.area.clone();
        let facts = async {
            let Some((sealed, mut manifest)) = task::spawn_blocking(move || {
                let sealed = area.repository(repository_id)?.snapshot(&name)?;
                let SnapshotManifest::Packages(bytes) =
                    yocto::read_snapshot(&sealed, &row.inputs, row.policy_digest.as_ref())?
                else {
                    return Ok::<_, anyhow::Error>(None);
                };
                let manifest = Manifest::read(&bytes, &row.inputs, row.policy_digest.as_ref())?;
                verify_artifacts(&sealed, &manifest)?;
                Ok(Some((sealed, manifest)))
            })
            .await??
            else {
                return Ok(Facts::default());
            };
            if manifest.legacy() {
                // Recover the original producer, not the current build index.
                // v1 did not record the effective path, so it stays absent.
                prove_groups(
                    &mut *self.db.pool().acquire().await?,
                    repository_id,
                    &mut manifest.groups,
                )
                .await?;
            }
            task::spawn_blocking(move || Facts::extract(&sealed, manifest)).await?
        }
        .await;
        let facts = match facts {
            Ok(facts) => facts,
            Err(error) => {
                let needs_republish = error.is::<MissingFileProvenance>();
                let pending = if needs_republish {
                    self.request_search_republish(version).await?
                } else {
                    self.search_pending(&mut *self.db.pool().acquire().await?, version)
                        .await?
                };
                return if !pending {
                    Ok(())
                } else if needs_republish {
                    Err(error.context("sealed snapshot lacks original search provenance; normal republish required"))
                } else {
                    Err(error)
                };
            }
        };
        let entries = facts.entries();
        let mut tx = self.db.pool().begin().await?;
        // Serialize completion with the pending check before a legacy republish begins.
        advisory::xact_lock(&mut tx, crate::PUBLISH_REQUEST, &repository_id.to_string()).await?;
        match PgSearchProjection
            .backfill_published(&mut tx, version, &entries)
            .await
        {
            Ok(_) => tx.commit().await?,
            Err(ProjectionError::Stale) => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

fn verify_artifacts(sealed: &SealedSnapshot, manifest: &Manifest) -> Result<()> {
    let format = published_format(manifest.format);
    let mut buffer = [0; 64 * 1024];
    let mut verified = HashSet::new();
    for group in &manifest.groups {
        for file in group.files() {
            if verified.insert(file.target.as_str()) {
                let path = file.path(format, &group.arch)?;
                file.verify(sealed.open_artifact(&path)?, &mut buffer)?;
            }
        }
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Facts {
    binaries: Vec<Binary>,
    metadata: Vec<Metadata>,
}

impl Facts {
    pub(crate) fn extract(sealed: &SealedSnapshot, manifest: Manifest) -> Result<Self> {
        let format = published_format(manifest.format);
        let mut binaries = Vec::new();
        let mut seen = HashSet::new();
        let mut arch_packages = HashMap::new();
        for group in &manifest.groups {
            if group.source_sensitive(format) || !seen.insert(group.primary.target.as_str()) {
                continue;
            }
            let provenance = group
                .provenance
                .context("missing sealed producer identity")?;
            match format {
                PublishedFormat::RpmMd => {
                    if let Some(binary) = rpm(sealed, group, provenance)? {
                        binaries.push(binary);
                    }
                }
                PublishedFormat::Debian => {
                    let path = group.primary.path(format, &group.arch)?;
                    let fields = debian::binary_control(sealed.open_artifact(&path)?)?;
                    let name = debian::field(&fields, "Package")?;
                    if !format.is_debug_package(name) {
                        let arch = debian::field(&fields, "Architecture")?;
                        let versrel = without_epoch(debian::field(&fields, "Version")?);
                        binaries.push(Binary::new(
                            path.as_str(),
                            name,
                            arch,
                            split_release(versrel),
                            versrel,
                            provenance,
                        )?);
                    }
                }
                PublishedFormat::Arch | PublishedFormat::Apk => {
                    arch_packages.insert(group.primary.target.as_str(), (group, provenance));
                }
                PublishedFormat::Yocto => anyhow::bail!("Yocto is not a package snapshot"),
            }
        }
        let metadata = match format {
            PublishedFormat::Arch => arch(sealed, &manifest, arch_packages, &mut binaries)?,
            PublishedFormat::Apk => alpine(sealed, &manifest, arch_packages, &mut binaries)?,
            _ => metadata(sealed, &manifest)?,
        };
        Ok(Self { binaries, metadata })
    }

    pub(crate) fn entries(&self) -> Vec<PublishedEntry<'_>> {
        self.binaries
            .iter()
            .map(|binary| {
                PublishedEntry::Binary(PublishedBinary {
                    arch: &binary.arch,
                    filename: &binary.path,
                    name: &binary.name,
                    version: &binary.version,
                    versrel: &binary.versrel,
                    version_sort_key: &binary.sort_key,
                    package_id: binary.provenance.package_id,
                    path_repository_id: binary.provenance.path_repository_id,
                })
            })
            .chain(self.metadata.iter().map(|metadata| {
                let record = PublishedMetadata {
                    arch: metadata.arch.as_deref(),
                    filename: &metadata.path,
                    name: &metadata.name,
                    path_repository_id: metadata.path_repository_id,
                };
                match metadata.kind {
                    MetadataKind::Repoinfo => PublishedEntry::Repoinfo(record),
                    MetadataKind::Pattern => PublishedEntry::Pattern(record),
                }
            }))
            .collect()
    }
}

struct Binary {
    path: String,
    name: String,
    arch: String,
    version: String,
    versrel: String,
    sort_key: Vec<u8>,
    provenance: Provenance,
}

impl Binary {
    fn new(
        path: &str,
        name: &str,
        arch: &str,
        version: &str,
        versrel: &str,
        provenance: Provenance,
    ) -> Result<Self> {
        ensure!(
            !name.is_empty() && !arch.is_empty() && !version.is_empty(),
            "missing installable package metadata for {path}"
        );
        Ok(Self {
            path: path.to_owned(),
            name: name.to_owned(),
            arch: arch.to_owned(),
            version: version.to_owned(),
            versrel: versrel.to_owned(),
            sort_key: version_key(version),
            provenance,
        })
    }
}

fn rpm(sealed: &SealedSnapshot, group: &Group, origin: Provenance) -> Result<Option<Binary>> {
    let path = group.primary.path(PublishedFormat::RpmMd, &group.arch)?;
    let mut file = sealed.open_artifact(&path)?;
    let rpm = RpmHeaders::read(&mut file, group.primary.size)
        .with_context(|| format!("reading installable RPM {path}"))?
        .metadata;
    let name = rpm.get_name()?;
    let arch = rpm.get_arch()?;
    if rpm.is_source_package()
        || matches!(arch, "src" | "nosrc")
        || PublishedFormat::RpmMd.is_debug_package(name)
    {
        return Ok(None);
    }
    let version = rpm.get_version()?;
    let release = rpm.get_release()?;
    let versrel = format!("{version}-{release}");
    Binary::new(path.as_str(), name, arch, version, &versrel, origin).map(Some)
}

fn arch(
    sealed: &SealedSnapshot,
    manifest: &Manifest,
    mut packages: HashMap<&str, (&Group, Provenance)>,
    binaries: &mut Vec<Binary>,
) -> Result<Vec<Metadata>> {
    let directories: BTreeSet<_> = manifest
        .inputs
        .keys()
        .map(PublishedPath::pacman_directory)
        .collect::<Result<_, _>>()?;
    let repository = manifest.repository.as_ref();
    let mut refs = Vec::with_capacity(directories.len());
    for directory in directories {
        let tree = sealed.tree_path().join(directory);
        let mut index = None;
        for entry in fs::read_dir(tree)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".db.tar.gz"))
            {
                ensure!(index.is_none(), "multiple pacman indexes in {directory}");
                let filename = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("non-UTF-8 pacman index"))?;
                index = Some((filename, regular_file(&entry.path())?));
            }
        }
        let (filename, index) = index.context("missing pacman index")?;
        let mut archive = tar::Archive::new(GzDecoder::new(index));
        let mut desc = String::new();
        for item in archive.entries()? {
            let mut item = item?;
            ensure!(
                item.header().entry_type().is_file()
                    && item.path()?.file_name().is_some_and(|name| name == "desc")
                    && item.size() <= MAX_DESC_BYTES,
                "invalid pacman package descriptor"
            );
            desc.clear();
            item.read_to_string(&mut desc)?;
            let fields: HashMap<_, _> = desc
                .split("\n\n")
                .filter_map(|section| section.split_once('\n'))
                .collect();
            let field = |key| {
                fields
                    .get(key)
                    .copied()
                    .with_context(|| format!("missing {key} in pacman descriptor"))
            };
            let path = format!("{directory}/{}", field("%FILENAME%")?);
            // Some indexes include debug packages even though they are not
            // ordinary installable search results. Do not infer their producer.
            let name = field("%NAME%")?;
            if PublishedFormat::Arch.is_debug_package(name) {
                packages.remove(path.as_str());
                continue;
            }
            let Some((group, origin)) = packages.remove(path.as_str()) else {
                ensure!(
                    manifest.groups.iter().any(|group| {
                        group.primary.target == path
                            && group.source_sensitive(PublishedFormat::Arch)
                    }),
                    "pacman package not in sealed manifest: {path}"
                );
                continue;
            };
            ensure!(
                field("%SHA256SUM%")? == group.primary.sha256.as_str(),
                "pacman index digest mismatch for {path}"
            );
            let versrel = without_epoch(field("%VERSION%")?);
            binaries.push(Binary::new(
                &path,
                name,
                field("%ARCH%")?,
                split_release(versrel),
                versrel,
                origin,
            )?);
        }
        append_metadata(
            &mut refs,
            MetadataKind::Repoinfo,
            &format!("{directory}/{filename}"),
            repository.map_or_else(
                || {
                    filename
                        .strip_suffix(".db.tar.gz")
                        .expect("pacman index suffix checked")
                },
                |repository| repository.as_str(),
            ),
            manifest,
            Some(directory),
        )?;
    }
    ensure!(
        packages.is_empty(),
        "installable package missing from pacman index"
    );
    Ok(refs)
}

fn without_epoch(versrel: &str) -> &str {
    versrel
        .split_once(':')
        .filter(|(epoch, _)| !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()))
        .map_or(versrel, |(_, rest)| rest)
}

fn alpine(
    sealed: &SealedSnapshot,
    manifest: &Manifest,
    mut packages: HashMap<&str, (&Group, Provenance)>,
    binaries: &mut Vec<Binary>,
) -> Result<Vec<Metadata>> {
    let directories: BTreeSet<_> = manifest
        .inputs
        .keys()
        .map(PublishedPath::apk_directory)
        .collect::<Result<_, _>>()?;
    let repository = manifest
        .repository
        .as_ref()
        .context("missing repository name in APK manifest")?;
    let tree = sealed.tree_path();
    let mut refs = Vec::with_capacity(directories.len());
    for directory in directories {
        let index_path = format!("{directory}/{}", apk::INDEX_NAME);
        let input = BufReader::new(regular_file(&tree.join(&index_path))?);
        let index = apk::read_signed_index(input)?;
        for record in index.split("\n\n").filter(|record| !record.is_empty()) {
            let mut name = None;
            let mut version = None;
            let mut arch = None;
            for line in record.lines() {
                let field = if let Some(value) = line.strip_prefix("P:") {
                    Some((&mut name, value))
                } else if let Some(value) = line.strip_prefix("V:") {
                    Some((&mut version, value))
                } else {
                    line.strip_prefix("A:").map(|value| (&mut arch, value))
                };
                if let Some((field, value)) = field {
                    ensure!(field.replace(value).is_none(), "duplicate APK index field");
                }
            }
            let name = name.context("missing APK index package name")?;
            let full_version = version.context("missing APK index version")?;
            ensure!(arch == Some(directory), "unexpected APK index architecture");
            if PublishedFormat::Apk.is_debug_package(name) {
                continue;
            }
            let path = format!("{directory}/{name}-{full_version}.apk");
            let (_, origin) = packages
                .remove(path.as_str())
                .with_context(|| format!("APK index package not in sealed manifest: {path}"))?;
            let versrel = without_epoch(full_version);
            binaries.push(Binary::new(
                &path,
                name,
                directory,
                split_release(versrel),
                versrel,
                origin,
            )?);
        }
        append_metadata(
            &mut refs,
            MetadataKind::Repoinfo,
            &index_path,
            repository.as_str(),
            manifest,
            Some(directory),
        )?;
    }
    ensure!(
        packages.is_empty(),
        "installable package missing from APK index"
    );
    Ok(refs)
}

fn split_release(versrel: &str) -> &str {
    versrel
        .rsplit_once('-')
        .map_or(versrel, |(version, _)| version)
}

// OBS sorts on the version component with RPM comparison, not release or
// epoch. Encode RPM's segment order so independent snapshots compare directly.
fn version_key(version: &str) -> Vec<u8> {
    let mut rest = version.as_bytes();
    let mut key = Vec::with_capacity(rest.len().saturating_add(8));
    while let Some((&head, suffix)) = rest.split_first() {
        match head {
            b'~' => key.push(0),
            b'^' => key.push(2),
            b'0'..=b'9' => {
                let len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
                let (digits, tail) = rest.split_at(len);
                let zeros = digits.iter().take_while(|&&digit| digit == b'0').count();
                let digits = &digits[zeros..];
                key.push(4);
                key.extend_from_slice(&(digits.len() as u64).to_be_bytes());
                key.extend_from_slice(digits);
                rest = tail;
                continue;
            }
            b'a'..=b'z' | b'A'..=b'Z' => {
                let len = rest.iter().take_while(|b| b.is_ascii_alphabetic()).count();
                key.push(3);
                key.extend_from_slice(&rest[..len]);
                key.push(0);
                rest = &rest[len..];
                continue;
            }
            _ => {}
        }
        rest = suffix;
    }
    key.push(1);
    key
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MetadataKind {
    Pattern,
    Repoinfo,
}

struct Metadata {
    kind: MetadataKind,
    path: String,
    name: String,
    arch: Option<String>,
    path_repository_id: Option<i64>,
}

#[derive(Deserialize)]
struct Repomd {
    #[serde(rename = "data", default)]
    data: Vec<RepomdData>,
}

#[derive(Deserialize)]
struct RepomdData {
    #[serde(rename = "@type")]
    kind: String,
    location: Location,
    checksum: Option<Checksum>,
}

#[derive(Deserialize)]
struct Location {
    #[serde(rename = "@href")]
    href: String,
}

#[derive(Deserialize)]
struct Checksum {
    #[serde(rename = "@type")]
    algorithm: String,
    #[serde(rename = "$text")]
    value: String,
}

#[derive(Deserialize)]
struct Patterns {
    #[serde(rename = "pattern", default)]
    entries: Vec<NamedRecord>,
}

#[derive(Deserialize)]
struct NamedRecord {
    name: String,
}

fn metadata(sealed: &SealedSnapshot, manifest: &Manifest) -> Result<Vec<Metadata>> {
    let mut entries = Vec::new();
    let mut repository = manifest
        .repository
        .as_ref()
        .map(|repository| repository.as_str());
    let index_path;
    let release;
    if manifest.format == crate::policy::RepoFormat::RpmMd {
        index_path = "repodata/repomd.xml";
        let tree = sealed.tree_path();
        let repomd = read_xml(regular_file(&tree.join(index_path))?)?;
        let repomd: Repomd = quick_xml::de::from_str(&repomd)?;
        for data in repomd.data {
            if !matches!(data.kind.as_str(), "patterns" | "repoinfo") {
                continue;
            }
            let path = data.location.href;
            let mut components = Path::new(&path).components();
            ensure!(
                components.next() == Some(Component::Normal("repodata".as_ref()))
                    && matches!(components.next(), Some(Component::Normal(_)))
                    && components.next().is_none(),
                "invalid published metadata path {path}"
            );
            let bytes = read_bounded(regular_file(&tree.join(&path))?)?;
            if let Some(checksum) = data.checksum {
                let sum = match checksum.algorithm.as_str() {
                    "sha" | "sha1" => hex::encode(sha1::Sha1::digest(&bytes)),
                    "sha256" => hex::encode(Hasher::digest(&bytes)),
                    "sha512" => hex::encode(sha2::Sha512::digest(&bytes)),
                    algorithm => anyhow::bail!("unsupported metadata checksum {algorithm}"),
                };
                ensure!(
                    sum == checksum.value,
                    "metadata checksum mismatch for {path}"
                );
            }
            let xml = if path.ends_with(".gz") {
                read_xml(GzDecoder::new(bytes.as_slice()))?
            } else {
                String::from_utf8(bytes)?
            };
            if data.kind == "patterns" {
                let patterns: Patterns = quick_xml::de::from_str(&xml)?;
                for name in patterns
                    .entries
                    .into_iter()
                    .map(|record| record.name)
                    .collect::<BTreeSet<_>>()
                {
                    append_metadata(
                        &mut entries,
                        MetadataKind::Pattern,
                        &path,
                        &name,
                        manifest,
                        None,
                    )?;
                }
            } else {
                append_repoinfo(&mut entries, &path, &xml, manifest)?;
            }
        }
    } else {
        index_path = "Release";
        release = debian::parse(&read_bounded(sealed.open_root_file(index_path)?)?)?;
        let codename = debian::field(&release, "Codename")?;
        ensure!(
            repository.is_none_or(|name| name == codename),
            "Debian release disagrees with the sealed repository"
        );
        repository = Some(codename);
    }
    match sealed.open_root_file("repoinfo.xml") {
        Ok(file) => {
            append_repoinfo(&mut entries, "repoinfo.xml", &read_xml(file)?, manifest)?;
        }
        Err(StoreError::NotFound) => {}
        Err(error) => return Err(error.into()),
    }
    // A v1 rpm-md index without a named repoinfo does not prove a label.
    if let Some(repository) = repository
        && !entries
            .iter()
            .any(|entry| entry.kind == MetadataKind::Repoinfo)
    {
        append_metadata(
            &mut entries,
            MetadataKind::Repoinfo,
            index_path,
            repository,
            manifest,
            None,
        )?;
    }
    entries.sort_unstable_by(|a, b| {
        (a.kind, &a.path, &a.name, &a.arch).cmp(&(b.kind, &b.path, &b.name, &b.arch))
    });
    entries.dedup_by(|a, b| {
        (a.kind, &a.path, &a.name, &a.arch) == (b.kind, &b.path, &b.name, &b.arch)
    });
    Ok(entries)
}

fn append_metadata(
    entries: &mut Vec<Metadata>,
    kind: MetadataKind,
    path: &str,
    name: &str,
    manifest: &Manifest,
    index_directory: Option<&str>,
) -> Result<()> {
    ensure!(!name.is_empty(), "empty metadata record name in {path}");
    let mut add = |arch: Option<&str>, path_repository_id| {
        entries.push(Metadata {
            kind,
            path: path.to_owned(),
            name: name.to_owned(),
            arch: arch.map(str::to_owned),
            path_repository_id,
        });
    };
    let path_for = |arch: &Arch| manifest.paths.get(arch).copied();
    if let Some(directory) = index_directory {
        let directory_for = match published_format(manifest.format) {
            PublishedFormat::Apk => PublishedPath::apk_directory,
            _ => PublishedPath::pacman_directory,
        };
        let mut matches = manifest
            .inputs
            .keys()
            .filter(|arch| directory_for(arch).is_ok_and(|name| name == directory));
        let build = matches
            .next()
            .context("index outside manifest architectures")?;
        ensure!(
            matches.all(|arch| path_for(arch) == path_for(build)),
            "index has incompatible architecture path identities"
        );
        add(Some(directory), path_for(build));
    } else {
        let mut ids = manifest.inputs.keys().map(path_for);
        let first = ids.next().flatten();
        if ids.all(|path| path == first) {
            add(None, first);
        } else {
            for arch in manifest.inputs.keys() {
                add(Some(arch.as_str()), path_for(arch));
            }
        }
    }
    Ok(())
}

fn append_repoinfo(
    entries: &mut Vec<Metadata>,
    path: &str,
    xml: &str,
    manifest: &Manifest,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Repoinfo {
        name: String,
        base: Option<serde::de::IgnoredAny>,
    }
    let record: Repoinfo = quick_xml::de::from_str(xml)?;
    // Expanded foreign repositories may advertise a Base distinct from our
    // local configured dependency path. Nothing in a local snapshot proves it.
    ensure!(
        record.base.is_none(),
        "unsupported explicit base in external repoinfo"
    );
    append_metadata(
        entries,
        MetadataKind::Repoinfo,
        path,
        &record.name,
        manifest,
        None,
    )
}

fn regular_file(path: &Path) -> Result<File> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("opening sealed metadata {}", path.display()))?;
    ensure!(metadata.is_file(), "sealed metadata is not a regular file");
    Ok(File::open(path)?)
}

fn read_bounded(file: impl std::io::Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_XML_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_XML_BYTES,
        "oversized published XML"
    );
    Ok(bytes)
}

fn read_xml(file: impl std::io::Read) -> Result<String> {
    Ok(String::from_utf8(read_bounded(file)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_keys_compare_segments_and_prereleases_across_batches() {
        let versions = [
            "1.2~rc2", "1.2~rc10", "1.2", "1.2^git", "1.2.1", "1.10", "2", "10",
        ];
        let keys: Vec<_> = versions.into_iter().map(version_key).collect();
        assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(version_key("1.002"), version_key("1.2"));
    }
}
