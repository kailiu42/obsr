use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail, ensure};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::checksum::lowercase_hex;

const MANIFEST: &str = "build-manifest.json";
const CHECKSUMS: &str = "sha256sums";
const SIGNATURE: &str = "sha256sums.asc";
const LEAF: &str = "obsr-precise-leaf";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Publication {
    key_fingerprint: String,
    pub(super) baseline: Release,
    pub(super) new: Release,
    comparisons: Vec<Comparison>,
    samples: Vec<Sample>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Release {
    pub(super) generation: u64,
    pub(super) composition: String,
    pub(super) repository: String,
    pub(super) arch: String,
    pub(super) release: String,
    pub(super) layer_project: String,
    pub(super) source_commit: String,
    pub(super) image_sha256: String,
    pub(super) sdk_sha256: String,
    pub(super) image_origin: Origin,
    pub(super) sdk_origin: Origin,
    pub(super) packages: Vec<Package>,
    pub(super) indexes: BTreeMap<String, String>,
    pub(super) feed_generation: u64,
    manifest_sha256: String,
    manifest_signature: Signature,
    inventory: BTreeMap<String, File>,
    checksums: BTreeMap<String, String>,
    artifacts: BTreeMap<String, Artifact>,
    feed_files: BTreeMap<String, File>,
    index_signatures: BTreeMap<String, Signature>,
    index_members: BTreeMap<String, File>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Origin {
    pub(super) unit: String,
    pub(super) plan_id: u64,
    pub(super) job: u64,
    pub(super) attempt: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Package {
    pub(super) name: String,
    pub(super) arch: String,
    pub(super) version: String,
    path: String,
    sha256: String,
    size: u64,
    content_sha256: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct File {
    sha256: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    file: File,
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    primary_fingerprint: String,
    signed_sha256: String,
    signature_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    name: String,
    arch: String,
    before: String,
    after: String,
    tool: String,
    ordering: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Sample {
    Stable(Box<StableSample>),
    CrossGeneration {
        phase: Phase,
        pre_manifest_sha256: String,
        post_manifest_sha256: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StableSample {
    phase: Phase,
    pre_manifest_sha256: String,
    post_manifest_sha256: String,
    manifest_signature: Signature,
    checksums: File,
    checksum_entries: BTreeMap<String, String>,
    signature: File,
    feed_generation: u64,
    declared_feed: BTreeMap<String, File>,
    observed_feed: BTreeMap<String, File>,
    declared_artifacts: BTreeMap<String, File>,
    observed_artifacts: BTreeMap<String, File>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Phase {
    BeforeClosure,
    Switching,
    AfterSwitch,
}

impl Publication {
    pub(super) fn verify(&self, format: &str) -> Result<()> {
        ensure!(
            hex(&self.key_fingerprint, &[40, 64]),
            "invalid pinned publication key fingerprint"
        );
        self.baseline
            .verify(format, &self.key_fingerprint)
            .context("baseline release")?;
        self.new
            .verify(format, &self.key_fingerprint)
            .context("new release")?;
        ensure!(
            self.baseline.generation < self.new.generation
                && self.baseline.feed_generation < self.new.feed_generation
                && self.baseline.source_commit != self.new.source_commit
                && self.baseline.image_sha256 != self.new.image_sha256
                && self.baseline.manifest_sha256 != self.new.manifest_sha256
                && self.baseline.feed_files != self.new.feed_files,
            "new release did not replace the baseline"
        );
        ensure!(
            self.baseline.composition == self.new.composition
                && self.baseline.repository == self.new.repository
                && self.baseline.arch == self.new.arch
                && self.baseline.release == self.new.release
                && self.baseline.layer_project == self.new.layer_project,
            "release scope changed between baseline and new"
        );
        self.verify_versions(format)?;
        self.verify_samples()
    }

    fn verify_versions(&self, format: &str) -> Result<()> {
        let before = self.baseline.package_versions()?;
        let after = self.new.package_versions()?;
        let old_leaf = self.baseline.leaf()?;
        let new_leaf = self.new.leaf()?;
        ensure!(
            old_leaf.arch == new_leaf.arch,
            "fixture package architecture changed"
        );
        let tool = match format {
            "rpm" => "rpm.labelCompare",
            "ipk" => "opkg compare-versions",
            _ => bail!("unknown feed format: {format}"),
        };
        let mut comparisons = BTreeMap::new();
        for row in &self.comparisons {
            ensure!(
                row.tool == tool
                    && row.ordering == "greater"
                    && comparisons
                        .insert((row.arch.as_str(), row.name.as_str()), row)
                        .is_none(),
                "invalid or duplicate native version comparison for {}/{}",
                row.arch,
                row.name
            );
        }
        let mut upgraded_leaf = false;
        for (key, old) in &before {
            let Some(new) = after.get(key) else {
                ensure!(
                    old.name != LEAF,
                    "fixture package disappeared from new feed"
                );
                continue;
            };
            if old.version == new.version {
                ensure!(
                    old.content_sha256 == new.content_sha256,
                    "same version reused for changed package {}/{}",
                    old.arch,
                    old.name
                );
                continue;
            }
            let row = comparisons.remove(key).with_context(|| {
                format!("missing native comparison for {}/{}", old.arch, old.name)
            })?;
            ensure!(
                row.before == old.version && row.after == new.version,
                "native comparison is not for the downloaded package versions"
            );
            upgraded_leaf |= old.name == LEAF;
        }
        ensure!(comparisons.is_empty(), "unbound native version comparison");
        ensure!(upgraded_leaf, "fixture package version did not increase");
        Ok(())
    }

    fn verify_samples(&self) -> Result<()> {
        let mut prior_phase = Phase::BeforeClosure;
        let (mut old_before_closure, mut sampled_switch, mut new_visible) = (false, false, false);
        let mut final_manifest_visible = false;
        let mut cross_generation = 0;
        // One stable snapshot identifier must bind exactly one manifest and feed.
        let mut seen = BTreeMap::from([
            (
                self.baseline.manifest_sha256.as_str(),
                self.baseline.feed_generation,
            ),
            (self.new.manifest_sha256.as_str(), self.new.feed_generation),
        ]);
        for sample in &self.samples {
            let (phase, pre, post) = match sample {
                Sample::Stable(sample) => (
                    sample.phase,
                    &sample.pre_manifest_sha256,
                    &sample.post_manifest_sha256,
                ),
                Sample::CrossGeneration {
                    phase,
                    pre_manifest_sha256,
                    post_manifest_sha256,
                } => (*phase, pre_manifest_sha256, post_manifest_sha256),
            };
            ensure!(
                prior_phase <= phase && hex(pre, &[64]) && hex(post, &[64]),
                "invalid snapshot markers or publication phase order"
            );
            prior_phase = phase;
            sampled_switch |= phase == Phase::Switching;
            let Sample::Stable(sample) = sample else {
                ensure!(pre != post, "same-generation sample marked as crossing");
                cross_generation += 1;
                continue;
            };
            let StableSample {
                manifest_signature,
                checksums,
                checksum_entries,
                signature,
                feed_generation,
                declared_feed,
                observed_feed,
                declared_artifacts,
                observed_artifacts,
                ..
            } = sample.as_ref();
            ensure!(pre == post, "stable sample crossed generations");
            manifest_signature.verify(&self.key_fingerprint, checksums, signature)?;
            ensure!(
                *checksums == checksum_measurement(checksum_entries)?
                    && checksum_entries.get(MANIFEST) == Some(pre)
                    && checksum_entries.len() == declared_feed.len() + declared_artifacts.len() + 1
                    && declared_feed.iter().all(|(path, file)| {
                        path.starts_with("feed/")
                            && checksum_entries.get(path) == Some(&file.sha256)
                    })
                    && declared_artifacts.iter().all(|(path, file)| {
                        !path.starts_with("feed/")
                            && path != MANIFEST
                            && checksum_entries.get(path) == Some(&file.sha256)
                    }),
                "sample manifest, artifacts or feed did not match the signed checksums"
            );
            ensure!(
                seen.insert(pre.as_str(), *feed_generation)
                    .is_none_or(|previous| previous == *feed_generation),
                "snapshot manifest identified two feed generations"
            );
            for release in [&self.baseline, &self.new] {
                ensure!(
                    pre != &release.manifest_sha256 || checksum_entries == &release.checksums,
                    "public snapshot checksum inventory differs from the verified release"
                );
            }
            ensure!(
                declared_feed == observed_feed,
                "same-generation mixed or incomplete feed observation"
            );
            ensure!(
                !observed_artifacts.is_empty() && declared_artifacts == observed_artifacts,
                "same-generation mixed or incomplete artifact observation"
            );
            let old = *feed_generation == self.baseline.feed_generation
                && *observed_feed == self.baseline.feed_files;
            let new = *feed_generation == self.new.feed_generation
                && *observed_feed == self.new.feed_files;
            ensure!(
                old || new,
                "same-generation feed was not a whole old or new group"
            );
            ensure!(
                !old || !new_visible,
                "old feed returned after the new group"
            );
            if phase == Phase::BeforeClosure {
                ensure!(old, "new feed published before closure completed");
                old_before_closure = true;
            }
            new_visible |= new && phase != Phase::BeforeClosure;
            final_manifest_visible |= new && pre == &self.new.manifest_sha256;
        }
        ensure!(
            old_before_closure && sampled_switch && final_manifest_visible,
            "missing effective observations of the old feed before closure and of both sides of the switch"
        );
        println!(
            "publication observations: {} stable; {cross_generation} cross-generation (excluded)",
            self.samples.len() - cross_generation
        );
        Ok(())
    }
}

type PackageVersions<'a> = BTreeMap<(&'a str, &'a str), &'a Package>;

impl Release {
    pub(super) fn leaf(&self) -> Result<&Package> {
        let mut matches = self.packages.iter().filter(|package| package.name == LEAF);
        let leaf = matches
            .next()
            .context("fixture package missing from runtime feed")?;
        ensure!(
            matches.next().is_none(),
            "duplicate fixture package across architectures"
        );
        Ok(leaf)
    }

    fn package_versions(&self) -> Result<PackageVersions<'_>> {
        let mut versions = BTreeMap::new();
        for package in &self.packages {
            ensure!(
                versions
                    .insert((package.arch.as_str(), package.name.as_str()), package)
                    .is_none(),
                "duplicate package {}/{}",
                package.arch,
                package.name
            );
        }
        Ok(versions)
    }

    fn verify(&self, format: &str, fingerprint: &str) -> Result<()> {
        let (package_suffix, index, signature) = match format {
            "rpm" => (".rpm", "repodata/repomd.xml", "repodata/repomd.xml.asc"),
            "ipk" => (".ipk", "Packages", "Packages.sig"),
            _ => bail!("unknown feed format: {format}"),
        };
        ensure!(
            self.generation > 0
                && self.feed_generation > 0
                && !self.composition.is_empty()
                && !self.repository.is_empty()
                && !self.layer_project.is_empty()
                && component(&self.arch)
                && matches!(self.release.as_str(), "kirkstone" | "scarthgap")
                && hex(&self.source_commit, &[40, 64]),
            "invalid published release identity"
        );
        for origin in [&self.image_origin, &self.sdk_origin] {
            ensure!(
                component(&origin.unit)
                    && origin.plan_id > 0
                    && origin.job > 0
                    && origin.attempt > 0,
                "invalid build manifest origin"
            );
        }
        self.manifest_signature.verify(
            fingerprint,
            self.file(CHECKSUMS)?,
            self.file(SIGNATURE)?,
        )?;
        ensure!(
            self.file(MANIFEST)?.sha256 == self.manifest_sha256
                && *self.file(CHECKSUMS)? == checksum_measurement(&self.checksums)?,
            "build manifest or checksum list digest did not match measured bytes"
        );
        let mut expected = BTreeSet::from([MANIFEST]);
        for (path, artifact) in &self.artifacts {
            ensure!(
                !path.starts_with("feed/")
                    && !matches!(path.as_str(), CHECKSUMS | SIGNATURE)
                    && expected.insert(path)
                    && self.file(path)? == &artifact.file,
                "manifest artifact did not match download: {path}"
            );
        }
        for (kind, digest) in [("image", &self.image_sha256), ("sdk", &self.sdk_sha256)] {
            ensure!(
                self.artifacts.iter().any(|(path, artifact)| {
                    artifact.file.sha256 == *digest
                        && artifact.file.size > 0
                        && (artifact.kind == kind
                            || (kind == "image"
                                && artifact.kind == "rootfs"
                                && path.ends_with(".ext4")))
                        && path.split_once('/').is_some_and(|(unit, _)| {
                            unit == if kind == "image" {
                                &self.image_origin.unit
                            } else {
                                &self.sdk_origin.unit
                            }
                        })
                }),
                "missing signed {kind} artifact"
            );
        }
        ensure!(
            self.artifacts
                .values()
                .any(|artifact| artifact.kind == "sbom" && artifact.file.size > 0),
            "missing signed SBOM"
        );
        let mut indexed_packages = BTreeSet::new();
        let mut arches = BTreeSet::new();
        for package in &self.packages {
            let basename = package
                .path
                .rsplit('/')
                .next()
                .context("package basename")?;
            ensure!(
                component(&package.arch)
                    && component(&package.name)
                    && !package.name.ends_with("-dbg")
                    && !package.name.ends_with("-src")
                    && !matches!(package.arch.as_str(), "src" | "nosrc")
                    && !package.version.is_empty()
                    && !package.version.chars().any(char::is_whitespace)
                    && hex(&package.content_sha256, &[64])
                    && basename.ends_with(package_suffix)
                    && package.path == format!("feed/{}/{basename}", package.arch)
                    && self.feed_files.get(&package.path).is_some_and(|file| {
                        file.sha256 == package.sha256 && file.size == package.size
                    })
                    && indexed_packages.insert(package.path.as_str()),
                "invalid or duplicate native package entry: {}",
                package.path
            );
            arches.insert(package.arch.as_str());
        }
        ensure!(!arches.is_empty(), "no runtime packages in signed index");
        let mut index_member_count = 0;
        for (path, file) in &self.feed_files {
            let (arch, relative) = path
                .strip_prefix("feed/")
                .and_then(|rest| rest.split_once('/'))
                .with_context(|| format!("invalid feed path: {path}"))?;
            ensure!(
                arches.contains(arch)
                    && expected.insert(path)
                    && self.file(path)? == file
                    && match format {
                        "rpm" => {
                            (relative.starts_with("repodata/") && !relative.ends_with(".rpm"))
                                || indexed_packages.contains(path.as_str())
                        }
                        "ipk" => {
                            matches!(relative, "Packages" | "Packages.gz" | "Packages.sig")
                                || indexed_packages.contains(path.as_str())
                        }
                        _ => false,
                    },
                "unindexed package or unexpected feed file: {path}"
            );
            if format == "rpm"
                && relative.starts_with("repodata/")
                && !matches!(
                    relative,
                    "repodata/repomd.xml" | "repodata/repomd.xml.asc" | "repodata/repomd.xml.key"
                )
            {
                ensure!(
                    self.index_members.get(path) == Some(file),
                    "repomd did not bind metadata {path}"
                );
                index_member_count += 1;
            }
        }
        ensure!(
            self.indexes.len() == arches.len() && self.index_signatures.len() == arches.len(),
            "missing or extra native index evidence"
        );
        for arch in arches {
            let index_path = format!("feed/{arch}/{index}");
            let signature_path = format!("feed/{arch}/{signature}");
            let index_file = self.file(&index_path)?;
            ensure!(
                self.indexes.get(arch) == Some(&index_file.sha256)
                    && self.feed_files.contains_key(&index_path)
                    && self.feed_files.contains_key(&signature_path),
                "index or signature missing from feed manifest for {arch}"
            );
            self.index_signatures
                .get(arch)
                .context("missing native index signature record")?
                .verify(fingerprint, index_file, self.file(&signature_path)?)?;
            if format == "ipk" {
                let compressed = format!("feed/{arch}/Packages.gz");
                ensure!(
                    self.feed_files.contains_key(&compressed)
                        && self.index_members.get(&compressed) == Some(index_file),
                    "missing or different expanded package index for {arch}"
                );
                index_member_count += 1;
            } else {
                let primary_prefix = format!("feed/{arch}/repodata/");
                ensure!(
                    self.feed_files
                        .contains_key(&format!("{primary_prefix}repomd.xml.key"))
                        && self.index_members.keys().any(|path| {
                            path.strip_prefix(&primary_prefix)
                                .is_some_and(|name| name.ends_with("-primary.xml.gz"))
                        }),
                    "missing primary metadata or exported repository key for {arch}"
                );
            }
        }
        ensure!(
            self.index_members.len() == index_member_count,
            "unbound index metadata"
        );
        ensure!(
            expected.len() == self.checksums.len() && expected.len() + 2 == self.inventory.len(),
            "signed checksum or download inventory is not closed"
        );
        for path in expected {
            ensure!(
                self.checksums.get(path) == Some(&self.file(path)?.sha256),
                "unsigned or incorrect checksum for {path}"
            );
        }
        Ok(())
    }

    fn file(&self, path: &str) -> Result<&File> {
        ensure!(
            path.split('/').all(component),
            "invalid published path: {path}"
        );
        let file = self
            .inventory
            .get(path)
            .with_context(|| format!("missing download: {path}"))?;
        ensure!(hex(&file.sha256, &[64]), "invalid digest for {path}");
        Ok(file)
    }
}

impl Signature {
    fn verify(&self, fingerprint: &str, data: &File, signature: &File) -> Result<()> {
        ensure!(
            self.primary_fingerprint.eq_ignore_ascii_case(fingerprint)
                && self.signed_sha256 == data.sha256
                && self.signature_sha256 == signature.sha256
                && hex(&self.signature_sha256, &[64])
                && data.size > 0
                && signature.size > 0,
            "invalid signature evidence for pinned publication key"
        );
        Ok(())
    }
}

fn checksum_measurement(entries: &BTreeMap<String, String>) -> Result<File> {
    // Product writes BTree-ordered artifact/manifest paths first, then feed
    // paths ordered by (package architecture, relative path).
    let mut sha256 = Sha256::new();
    let mut size = 0;
    let mut update = |path: &str, digest: &str| -> Result<()> {
        ensure!(
            path.split('/').all(component) && hex(digest, &[64]),
            "invalid signed checksum entry: {path}"
        );
        sha256.update(digest);
        sha256.update(b"  ");
        sha256.update(path);
        sha256.update(b"\n");
        size += (digest.len() + path.len() + 3) as u64;
        Ok(())
    };
    let mut feed = BTreeMap::new();
    for (path, digest) in entries {
        if let Some(relative) = path.strip_prefix("feed/") {
            let key = relative
                .split_once('/')
                .context("feed checksum path lacks architecture")?;
            feed.insert(key, (path, digest));
        } else {
            update(path, digest)?;
        }
    }
    for (path, digest) in feed.into_values() {
        update(path, digest)?;
    }
    Ok(File {
        sha256: lowercase_hex(&sha256.finalize()),
        size,
    })
}

fn component(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && !value.contains(['/', '\\'])
        && !value.chars().any(char::is_control)
}

fn hex(value: &str, lengths: &[usize]) -> bool {
    lengths.contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FINGERPRINT: &str = "0000000000000000000000000000000000000000";
    const ARCH: &str = "x86_64";
    const INDEX: &str = "feed/x86_64/Packages";
    const INDEX_GZIP: &str = "feed/x86_64/Packages.gz";
    const INDEX_SIGNATURE: &str = "feed/x86_64/Packages.sig";
    const PACKAGE: &str = "feed/x86_64/obsr-precise-leaf.ipk";
    const IMAGE: &str = "image/images/qemux86-64/test.ext4";
    const SDK: &str = "sdk/sdk/test.sh";
    const SBOM: &str = "image/spdx/test.spdx.json";

    fn file(text: &str) -> File {
        File {
            sha256: lowercase_hex(&Sha256::digest(text)),
            size: text.len() as u64,
        }
    }

    fn signed(data: &File, signature: &File) -> Signature {
        Signature {
            primary_fingerprint: FINGERPRINT.to_owned(),
            signed_sha256: data.sha256.clone(),
            signature_sha256: signature.sha256.clone(),
        }
    }

    fn dummy_release(generation: u64, version: &str) -> Result<Release> {
        let package = file(version);
        let index = file(&format!("Package: {LEAF}\nVersion: {version}\n"));
        let index_sig = file(&format!("signature for index {version}"));
        let manifest = file(&format!("manifest {version}"));
        let image = file(&format!("image {version}"));
        let sdk = file(&format!("SDK {version}"));
        let origin = |unit: &str| Origin {
            unit: unit.to_owned(),
            plan_id: generation,
            job: generation,
            attempt: 1,
        };
        let feed_files = BTreeMap::from([
            (INDEX.to_owned(), index.clone()),
            (INDEX_GZIP.to_owned(), file(&format!("gzip for {version}"))),
            (INDEX_SIGNATURE.to_owned(), index_sig.clone()),
            (PACKAGE.to_owned(), package.clone()),
        ]);
        let artifacts = [
            (IMAGE, "rootfs", image.clone()),
            (SDK, "sdk", sdk.clone()),
            (SBOM, "sbom", file("SPDX")),
        ]
        .into_iter()
        .map(|(path, kind, file)| {
            (
                path.to_owned(),
                Artifact {
                    file,
                    kind: kind.to_owned(),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
        let mut inventory = feed_files.clone();
        inventory.extend(
            artifacts
                .iter()
                .map(|(path, artifact)| (path.clone(), artifact.file.clone())),
        );
        inventory.insert(MANIFEST.to_owned(), manifest.clone());
        let checksums = inventory
            .iter()
            .map(|(path, file)| (path.clone(), file.sha256.clone()))
            .collect();
        let checksum_file = checksum_measurement(&checksums)?;
        let signature_file = file(&format!("signature for {version}"));
        let manifest_signature = signed(&checksum_file, &signature_file);
        inventory.insert(CHECKSUMS.to_owned(), checksum_file);
        inventory.insert(SIGNATURE.to_owned(), signature_file);
        Ok(Release {
            generation,
            composition: "test-composition".to_owned(),
            repository: "repo".to_owned(),
            arch: ARCH.to_owned(),
            release: "scarthgap".to_owned(),
            layer_project: "test-layer".to_owned(),
            source_commit: file(version).sha256[..40].to_owned(),
            image_sha256: image.sha256,
            sdk_sha256: sdk.sha256,
            image_origin: origin("image"),
            sdk_origin: origin("sdk"),
            packages: vec![Package {
                name: LEAF.to_owned(),
                arch: ARCH.to_owned(),
                version: version.to_owned(),
                path: PACKAGE.to_owned(),
                sha256: package.sha256.clone(),
                size: package.size,
                content_sha256: package.sha256,
            }],
            indexes: BTreeMap::from([(ARCH.to_owned(), index.sha256.clone())]),
            feed_generation: generation,
            manifest_sha256: manifest.sha256,
            manifest_signature,
            inventory,
            checksums,
            artifacts,
            feed_files,
            index_signatures: BTreeMap::from([(ARCH.to_owned(), signed(&index, &index_sig))]),
            index_members: BTreeMap::from([(INDEX_GZIP.to_owned(), index)]),
        })
    }

    fn stable(phase: Phase, release: &Release, manifest_sha256: &str) -> Result<Sample> {
        let mut checksum_entries = release.checksums.clone();
        checksum_entries.insert(MANIFEST.to_owned(), manifest_sha256.to_owned());
        let checksums = checksum_measurement(&checksum_entries)?;
        let signature = release.inventory[SIGNATURE].clone();
        let artifacts: BTreeMap<_, _> = release
            .artifacts
            .iter()
            .map(|(path, artifact)| (path.clone(), artifact.file.clone()))
            .collect();
        Ok(Sample::Stable(Box::new(StableSample {
            phase,
            pre_manifest_sha256: manifest_sha256.to_owned(),
            post_manifest_sha256: manifest_sha256.to_owned(),
            manifest_signature: signed(&checksums, &signature),
            checksums,
            checksum_entries,
            signature,
            feed_generation: release.feed_generation,
            declared_feed: release.feed_files.clone(),
            observed_feed: release.feed_files.clone(),
            declared_artifacts: artifacts.clone(),
            observed_artifacts: artifacts,
        })))
    }

    fn fixture() -> Result<Publication> {
        let baseline = dummy_release(1, "1.0-r0")?;
        let new = dummy_release(3, "1.0-r1")?;
        let carry = file("new manifest with old feed").sha256;
        let samples = vec![
            stable(Phase::BeforeClosure, &baseline, &baseline.manifest_sha256)?,
            stable(Phase::Switching, &baseline, &carry)?,
            Sample::CrossGeneration {
                phase: Phase::Switching,
                pre_manifest_sha256: carry,
                post_manifest_sha256: new.manifest_sha256.clone(),
            },
            stable(Phase::AfterSwitch, &new, &new.manifest_sha256)?,
        ];
        Ok(Publication {
            key_fingerprint: FINGERPRINT.to_owned(),
            baseline,
            new,
            comparisons: vec![Comparison {
                name: LEAF.to_owned(),
                arch: ARCH.to_owned(),
                before: "1.0-r0".to_owned(),
                after: "1.0-r1".to_owned(),
                tool: "opkg compare-versions".to_owned(),
                ordering: "greater".to_owned(),
            }],
            samples,
        })
    }

    #[test]
    fn e11_allows_new_manifest_to_carry_entire_old_feed() -> Result<()> {
        fixture()?.verify("ipk")
    }

    #[test]
    fn e11_rejects_signature_from_wrong_key() -> Result<()> {
        let mut evidence = fixture()?;
        evidence.baseline.manifest_signature.primary_fingerprint = "1".repeat(40);
        let error = evidence.verify("ipk").expect_err("wrong-key signature");
        assert!(format!("{error:#}").contains("invalid signature evidence"));
        Ok(())
    }

    #[test]
    fn e11_rejects_native_index_omitting_a_published_package() -> Result<()> {
        let mut evidence = fixture()?;
        let path = "feed/x86_64/unindexed.ipk";
        let package = file("published but not in Packages");
        evidence
            .new
            .checksums
            .insert(path.to_owned(), package.sha256.clone());
        evidence
            .new
            .feed_files
            .insert(path.to_owned(), package.clone());
        evidence.new.inventory.insert(path.to_owned(), package);
        let checksums = checksum_measurement(&evidence.new.checksums)?;
        evidence
            .new
            .manifest_signature
            .signed_sha256
            .clone_from(&checksums.sha256);
        evidence
            .new
            .inventory
            .insert(CHECKSUMS.to_owned(), checksums);
        let error = evidence
            .verify("ipk")
            .expect_err("unindexed downloaded package");
        assert!(format!("{error:#}").contains("unindexed package"));
        Ok(())
    }

    #[test]
    fn e11_rejects_mixed_group_at_stable_generation() -> Result<()> {
        let mut evidence = fixture()?;
        let Sample::Stable(sample) = &mut evidence.samples[1] else {
            bail!("expected stable switch observation")
        };
        sample
            .observed_feed
            .insert(PACKAGE.to_owned(), evidence.new.feed_files[PACKAGE].clone());
        let error = evidence.verify("ipk").expect_err("mixed generation");
        assert!(format!("{error:#}").contains("same-generation mixed"));
        Ok(())
    }

    #[test]
    fn e11_cross_generation_observations_alone_do_not_pass() -> Result<()> {
        let mut evidence = fixture()?;
        evidence
            .samples
            .retain(|sample| matches!(sample, Sample::CrossGeneration { .. }));
        let error = evidence.verify("ipk").expect_err("no stable capture");
        assert!(format!("{error:#}").contains("missing effective observations"));
        Ok(())
    }

    #[test]
    fn e11_rejects_stale_artifact_at_stable_generation() -> Result<()> {
        let mut evidence = fixture()?;
        let Some(Sample::Stable(sample)) = evidence.samples.last_mut() else {
            bail!("expected stable final observation")
        };
        sample
            .observed_artifacts
            .insert(IMAGE.to_owned(), evidence.baseline.inventory[IMAGE].clone());
        let error = evidence.verify("ipk").expect_err("stale image");
        assert!(format!("{error:#}").contains("same-generation mixed or incomplete artifact"));
        Ok(())
    }

    #[test]
    fn e11_rejects_same_version_for_changed_fixture_package() -> Result<()> {
        let mut evidence = fixture()?;
        evidence.new.packages[0].version = "1.0-r0".to_owned();
        let error = evidence.verify("ipk").expect_err("unchanged version");
        assert!(format!("{error:#}").contains("same version reused for changed package"));
        Ok(())
    }
}
