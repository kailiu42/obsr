//! Yocto checkpoint and build-manifest wire contracts.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use obsr_model::types::{Arch, Attempt, JobId, MultibuildName, Sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256 as Hasher};

use crate::policy::PolicyKey;

use super::feed::{CheckpointFeed, Feed, Watermarks};

const MANIFEST: &str = "build-manifest.json";
const CHECKSUMS: &str = "sha256sums";
const SIGNATURE: &str = "sha256sums.asc";
const HASH_BUFFER: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checkpoint {
    pub(super) format: Format,
    pub(super) input_generation: i64,
    pub(super) policy_digest: Sha256,
    pub(super) key: PolicyKey,
    pub(super) context: ContextSummary,
    pub(super) contexts: BTreeMap<Sha256, ContextSummary>,
    pub(super) targets: BTreeMap<String, Target>,
    #[serde(default)]
    pub(super) feed: Option<CheckpointFeed>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Format {
    Yocto,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ContextSummary {
    pub(super) digest: Sha256,
    pub(super) release: String,
    pub(super) machine: String,
    pub(super) distro: String,
    pub(super) bitbake: Value,
    pub(super) layers: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct Target {
    pub(super) unit: Option<MultibuildName>,
    pub(super) state: String,
    pub(super) details: Option<String>,
    pub(super) origin: Option<Origin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Origin {
    pub(super) plan_id: i64,
    pub(super) context_digest: Sha256,
    pub(super) job: JobId,
    pub(super) attempt: Attempt,
    pub(super) signature: Sha256,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArchManifest {
    pub(super) context: ContextSummary,
    pub(super) contexts: BTreeMap<Sha256, ContextSummary>,
    pub(super) targets: BTreeMap<String, PublishedTarget>,
    pub(super) key_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) feed: Option<Feed>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) feed_watermarks: Watermarks,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct PublishedTarget {
    #[serde(flatten)]
    pub(super) target: Target,
    /// Present when the served result came from a different provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) source_unit: Option<MultibuildName>,
    pub(super) stale: bool,
    pub(super) sbom: Option<Sbom>,
    pub(super) artifacts: Vec<Artifact>,
}

impl PublishedTarget {
    pub(super) fn served_unit(&self) -> Option<&MultibuildName> {
        self.source_unit.as_ref().or(self.target.unit.as_ref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Artifact {
    pub(super) path: String,
    pub(super) sha256: Sha256,
    pub(super) size: u64,
    pub(super) kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Kind {
    Image,
    Bmap,
    Rootfs,
    Kernel,
    Bootloader,
    Sdk,
    License,
    Sbom,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sbom {
    pub(super) format: String,
}

pub(super) fn sbom(release: &str) -> Option<Sbom> {
    // The pinned scarthgap oe-core still inherits create-spdx-2.2 by default.
    match release {
        "kirkstone" | "scarthgap" => Some(Sbom {
            format: "SPDX-2.2".to_owned(),
        }),
        _ => None,
    }
}

/// Classifies a DEPLOY_DIR-relative path. The classification is advisory;
/// selection and checksum verification never depend on it.
pub(super) fn classify(path: &str) -> Kind {
    let (directory, _) = path.split_once('/').unwrap_or((path, ""));
    let filename = path.rsplit('/').next().unwrap_or(path);
    let stem = filename
        .rsplit_once('.')
        .filter(|(_, ext)| matches!(*ext, "bz2" | "gz" | "lz4" | "xz" | "zst"))
        .map_or(filename, |(stem, _)| stem);
    let extension = stem.rsplit_once('.').map_or("", |(_, ext)| ext);
    if directory == "spdx"
        || stem.ends_with(".spdx.json")
        || stem.ends_with(".spdx.index.json")
        || stem.ends_with(".spdx.tar")
    {
        return Kind::Sbom;
    }
    if filename.ends_with(".bmap") {
        return Kind::Bmap;
    }
    match directory {
        "sdk" => Kind::Sdk,
        "licenses" => Kind::License,
        "images" => match stem.split(['-', '.']).next().unwrap_or(stem) {
            "Image" | "bzImage" | "fitImage" | "uImage" | "vmlinux" | "zImage" => Kind::Kernel,
            "bootloader" | "grub" | "syslinux" => Kind::Bootloader,
            _ if matches!(extension, "dtb" | "dtbo") => Kind::Kernel,
            _ if stem.starts_with("u-boot") || stem.starts_with("MLO") => Kind::Bootloader,
            _ if matches!(
                extension,
                "wic" | "iso" | "hddimg" | "vmdk" | "vdi" | "qcow2"
            ) =>
            {
                Kind::Image
            }
            _ if stem.contains(".rootfs.")
                || matches!(
                    extension,
                    "cpio" | "ext2" | "ext3" | "ext4" | "jffs2" | "squashfs" | "ubi" | "ubifs"
                ) =>
            {
                Kind::Rootfs
            }
            _ => Kind::Other,
        },
        _ => Kind::Other,
    }
}

#[derive(Serialize)]
struct BuildManifest<'a> {
    schema: &'static str,
    context: &'a ContextSummary,
    contexts: &'a BTreeMap<Sha256, ContextSummary>,
    targets: &'a BTreeMap<String, PublishedTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    feed: Option<&'a Feed>,
    signing: Signing<'a>,
}

#[derive(Serialize)]
struct Signing<'a> {
    key_fingerprint: &'a str,
    checksums: &'static str,
    signature: &'static str,
}

/// Write arch-local metadata. Checksum paths are relative to the snapshot tree.
pub(super) fn write(tree: &Path, arches: &BTreeMap<Arch, ArchManifest>) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::with_capacity(arches.len());
    for (arch, manifest) in arches {
        let dir = tree.join(arch.as_str());
        write_arch(&dir, manifest)
            .with_context(|| format!("write Yocto metadata in {}", dir.display()))?;
        paths.push(Path::new(arch.as_str()).join(CHECKSUMS));
    }
    Ok(paths)
}

fn write_arch(dir: &Path, manifest: &ArchManifest) -> Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join(MANIFEST);
    let mut json = BufWriter::new(File::create_new(&path)?);
    serde_json::to_writer(
        &mut json,
        &BuildManifest {
            schema: "obsr.yocto.build-manifest/1",
            context: &manifest.context,
            contexts: &manifest.contexts,
            targets: &manifest.targets,
            feed: manifest.feed.as_ref(),
            signing: Signing {
                key_fingerprint: &manifest.key_fingerprint,
                checksums: CHECKSUMS,
                signature: SIGNATURE,
            },
        },
    )?;
    writeln!(json)?;
    json.flush()?;
    let manifest_hash = hash_file(File::open(path)?)?;

    // Artifact digests have already been verified at link time. Aliases may
    // reference the same file through multiple targets, but it is listed once.
    let mut hashes = BTreeMap::from([(MANIFEST, &manifest_hash)]);
    for artifact in manifest
        .targets
        .values()
        .flat_map(|target| &target.artifacts)
    {
        let path = artifact.path.as_str();
        if let Some(previous) = hashes.insert(path, &artifact.sha256) {
            ensure!(
                previous == &artifact.sha256,
                "conflicting digests for {path}"
            );
        }
    }
    let mut checksums = BufWriter::new(File::create_new(dir.join(CHECKSUMS))?);
    for (path, digest) in hashes {
        writeln!(checksums, "{digest}  {path}")?;
    }
    if let Some(feed) = &manifest.feed {
        for file in &feed.files {
            writeln!(
                checksums,
                "{}  feed/{}/{}",
                file.sha256, file.package_arch, file.relative
            )?;
        }
    }
    checksums.flush()?;
    Ok(())
}

pub(super) fn hash_file(mut file: impl Read) -> Result<Sha256> {
    let mut hash = Hasher::new();
    let mut buffer = vec![0; HASH_BUFFER];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(len) => hash.update(&buffer[..len]),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(hex::encode(hash.finalize()).parse()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_deploy_artifacts() {
        for (path, kind) in [
            ("images/machine/core-image.rootfs.wic.zst", Kind::Image),
            ("images/machine/core-image.rootfs.wic.bmap", Kind::Bmap),
            ("images/machine/core-image.rootfs.tar.zst", Kind::Rootfs),
            ("images/machine/bzImage-machine.bin", Kind::Kernel),
            ("images/machine/u-boot.bin", Kind::Bootloader),
            ("sdk/poky-toolchain.sh", Kind::Sdk),
            ("licenses/core-image/license.manifest", Kind::License),
            ("images/machine/core-image.spdx.tar.zst", Kind::Sbom),
            ("images/machine/core-image.spdx.json", Kind::Sbom),
            ("images/machine/config.txt", Kind::Other),
        ] {
            assert_eq!(classify(path), kind, "{path}");
        }
    }

    #[test]
    fn hashes_incrementally_with_a_bounded_read() -> Result<()> {
        struct Bounded<'a>(&'a [u8]);

        impl Read for Bounded<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                assert!(buffer.len() <= HASH_BUFFER);
                self.0.read(buffer)
            }
        }

        let content: Vec<u8> = (0..=u8::MAX).cycle().take(HASH_BUFFER + 7).collect();
        let digest = hash_file(Bounded(&content))?;
        assert_eq!(digest.as_str(), hex::encode(Hasher::digest(content)));
        Ok(())
    }
}
