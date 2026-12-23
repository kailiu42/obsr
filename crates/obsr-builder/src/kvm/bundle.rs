// SPDX-License-Identifier: GPL-2.0-or-later

use std::{env::consts::ARCH, fs::File, io::Read, path::Path};

use anyhow::{Context as _, Result, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use obsr_proto::builder::{PROTOCOL_MAJOR, PROTOCOL_MINOR, v1::IsolationClass};
use rustix::fs::{CWD, Mode, OFlags, openat};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::core::TrustedProfile;

const MAX_MANIFEST: u64 = 16 * 1024;
const OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    profile: Profile,
    hardware: Hardware,
    protocol: Protocol,
    kernel: Image,
    initramfs: Image,
    firmware: Image,
    notices: Image,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    id: String,
    bootstrap_id: String,
    bootstrap_sha256: String,
    architecture: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    sha256: String,
    bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hardware {
    machine: String,
    cpu: String,
    block_device: String,
    vsock_device: String,
    firmware: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Protocol {
    transport: String,
    major: u32,
    minor: u32,
}

pub(super) const CPU: &str = "host";
pub(super) const BLOCK_DEVICE: &str = "virtio-blk-pci";
pub(super) const VSOCK_DEVICE: &str = "vhost-vsock-pci";

#[derive(Debug)]
pub(super) struct Machine {
    pub(super) binary: &'static str,
    pub(super) model: &'static str,
}

impl Machine {
    fn for_architecture(arch: &str) -> Option<Self> {
        let (binary, model) = match arch {
            "x86_64" => ("/usr/bin/qemu-system-x86_64", "q35"),
            "aarch64" => ("/usr/bin/qemu-system-aarch64", "virt,gic-version=host"),
            _ => return None,
        };
        Some(Self { binary, model })
    }
}

/// A signature-verified native boot bundle, with pinned boot-image descriptors.
#[derive(Debug)]
pub struct Bundle {
    pub(super) kernel: File,
    pub(super) initramfs: File,
    pub(super) firmware: File,
    pub(super) machine: Machine,
    profile: TrustedProfile,
    digest: [u8; 32],
}

impl Bundle {
    /// Check a detached Ed25519 signature over the exact manifest and verify all its files.
    ///
    /// `path` is the administrator-managed bundle directory. Its contents must be
    /// immutable to worker jobs; install updates as complete new directories.
    ///
    /// # Errors
    /// Rejects foreign architecture, unsupported manifest format, symlinks, bad
    /// signatures, and unverified or missing boot and redistribution material.
    pub fn load(path: &Path, public_key: [u8; 32]) -> Result<Self> {
        let dir = File::from(
            openat(CWD, path, OPEN | OFlags::DIRECTORY, Mode::empty())
                .with_context(|| format!("open guest bundle {}", path.display()))?,
        );
        let manifest = read_bounded(&dir, "manifest.json", MAX_MANIFEST)?;
        let signature = Signature::from_slice(&read_bounded(
            &dir,
            "manifest.ed25519",
            Signature::BYTE_SIZE as u64,
        )?)?;
        VerifyingKey::from_bytes(&public_key)?
            .verify_strict(&manifest, &signature)
            .context("verify guest bundle manifest signature")?;

        let parsed: Manifest = serde_json::from_slice(&manifest)?;
        ensure!(parsed.version == 1, "unsupported guest bundle format");
        let profile = parsed.profile.trusted()?;
        let machine = Machine::for_architecture(&profile.architecture)
            .context("guest bundle must match a supported native architecture")?;
        ensure!(
            parsed.hardware.machine == machine.model
                && parsed.hardware.cpu == CPU
                && parsed.hardware.block_device == BLOCK_DEVICE
                && parsed.hardware.vsock_device == VSOCK_DEVICE
                && parsed.hardware.firmware == "uefi",
            "guest bundle requires unsupported KVM hardware"
        );
        ensure!(
            parsed.protocol.transport == "af-vsock-3lane-v1"
                && parsed.protocol.major == PROTOCOL_MAJOR
                && parsed.protocol.minor == PROTOCOL_MINOR,
            "guest bundle requires unsupported builder protocol"
        );
        let kernel = verified_file(&dir, "kernel", &parsed.kernel)?;
        let initramfs = verified_file(&dir, "initramfs", &parsed.initramfs)?;
        let firmware = verified_file(&dir, "firmware", &parsed.firmware)?;
        verified_file(&dir, "notices", &parsed.notices)?;
        Ok(Self {
            kernel,
            initramfs,
            firmware,
            machine,
            profile,
            digest: Sha256::digest(&manifest).into(),
        })
    }

    /// Confirm native QEMU, KVM and vsock authorization with the pinned firmware.
    ///
    /// # Errors
    /// Fails if either device cannot be opened or native QEMU rejects the VM.
    pub fn probe(&self) -> Result<()> {
        super::qemu::probe(self)
    }

    /// Return the execution and bootstrap profile bound by the bundle manifest.
    #[must_use]
    pub const fn profile(&self) -> &TrustedProfile {
        &self.profile
    }

    /// Return the SHA-256 of the exact signed manifest bytes.
    #[must_use]
    pub const fn manifest_sha256(&self) -> [u8; 32] {
        self.digest
    }
}

impl Profile {
    fn trusted(self) -> Result<TrustedProfile> {
        ensure!(
            self.architecture == ARCH,
            "guest bundle must match a supported native architecture"
        );
        for id in [&self.id, &self.bootstrap_id] {
            ensure!(
                !id.is_empty()
                    && id.len() <= 255
                    && id.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                    }),
                "invalid guest profile identifier"
            );
        }
        Ok(TrustedProfile {
            id: self.id,
            bootstrap_id: self.bootstrap_id,
            bootstrap_sha256: digest(&self.bootstrap_sha256)?,
            isolation: IsolationClass::Kvm,
            architecture: self.architecture,
        })
    }
}

fn regular_file(dir: &File, name: &str) -> Result<File> {
    let file = File::from(
        openat(dir, name, OPEN, Mode::empty()).with_context(|| format!("open bundle {name}"))?,
    );
    ensure!(
        file.metadata()?.is_file(),
        "bundle {name} is not a regular file"
    );
    Ok(file)
}

fn read_bounded(dir: &File, name: &str, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    regular_file(dir, name)?
        .take(limit + 1)
        .read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= limit, "bundle {name} is too large");
    Ok(data)
}

fn digest(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).context("invalid bundle SHA-256")?;
    Ok(bytes)
}

fn verified_file(dir: &File, name: &str, image: &Image) -> Result<File> {
    let expected = digest(&image.sha256)?;
    let file = regular_file(dir, name)?;
    ensure!(
        image.bytes > 0 && file.metadata()?.len() == image.bytes,
        "unexpected size for bundle {name}"
    );
    let mut hasher = Sha256::new();
    let mut input = (&file).take(image.bytes);
    let mut buffer = [0; 32 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    ensure!(
        input.limit() == 0 && actual == expected,
        "SHA-256 mismatch for bundle {name}"
    );
    Ok(file)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::json;
    use std::{fs, os::unix::fs::symlink};

    use super::*;

    fn signed_bundle(path: &Path, architecture: &str) -> Result<[u8; 32]> {
        let key = SigningKey::from_bytes(&[41; 32]);
        let image = json!({ "sha256": hex::encode(Sha256::digest(b"image")), "bytes": 5 });
        for name in ["kernel", "initramfs", "firmware", "notices"] {
            fs::write(path.join(name), b"image")?;
        }
        let manifest = serde_json::to_vec(&json!({
            "version": 1,
            "profile": {
                "id": "native", "bootstrap_id": "base",
                "bootstrap_sha256": "00".repeat(32), "architecture": architecture,
            },
            "hardware": {
                "machine": Machine::for_architecture(architecture).map(|machine| machine.model).unwrap_or("unsupported"),
                "cpu": CPU, "block_device": BLOCK_DEVICE, "vsock_device": VSOCK_DEVICE, "firmware": "uefi",
            },
            "protocol": {"transport": "af-vsock-3lane-v1", "major": PROTOCOL_MAJOR, "minor": PROTOCOL_MINOR},
            "kernel": image, "initramfs": image, "firmware": image, "notices": image,
        }))?;
        fs::write(path.join("manifest.json"), &manifest)?;
        fs::write(
            path.join("manifest.ed25519"),
            key.sign(&manifest).to_bytes(),
        )?;
        Ok(key.verifying_key().to_bytes())
    }

    #[test]
    fn signed_bundle_rejects_replacements_and_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path();
        let public = signed_bundle(path, ARCH)?;
        if matches!(ARCH, "x86_64" | "aarch64") {
            assert_eq!(Bundle::load(path, public)?.profile().id, "native");
        }
        assert!(Bundle::load(path, [42; 32]).is_err());
        fs::write(path.join("kernel"), b"other")?;
        assert!(Bundle::load(path, public).is_err());
        fs::remove_file(path.join("kernel"))?;
        symlink("firmware", path.join("kernel"))?;
        assert!(Bundle::load(path, public).is_err());
        Ok(())
    }

    #[test]
    fn signature_does_not_authorize_an_unsupported_architecture() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for arch in ["ppc64le", "s390x"] {
            let public = signed_bundle(dir.path(), arch)?;
            let error = Bundle::load(dir.path(), public).expect_err("unsupported guest boot");
            assert!(error.to_string().contains("supported native architecture"));
        }
        Ok(())
    }
}
