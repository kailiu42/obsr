// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    env::consts::ARCH,
    fs::{File, Metadata},
    io::{Read, Write},
    os::unix::fs::{FileExt as _, MetadataExt as _},
    path::{Component, Path},
};

use anyhow::{Context as _, Result, bail, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use obsr_proto::builder::{PROTOCOL_MAJOR, PROTOCOL_MINOR, v1::IsolationClass};
use rustix::{
    fs::{CWD, MemfdFlags, Mode, OFlags, SealFlags, fcntl_add_seals, memfd_create, openat},
    process::geteuid,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::core::TrustedProfile;

const MAX_MANIFEST: u64 = 16 * 1024;
const MAX_NOTICE: u64 = 16 * 1024 * 1024;
const MAX_OVERLAY: u64 = 256 * 1024 * 1024;
const MAX_KERNEL: u64 = 128 * 1024 * 1024;
const MAX_INITRD: u64 = 512 * 1024 * 1024;
const OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunnerManifest {
    version: u32,
    role: String,
    architecture: String,
    profile: Profile,
    protocol: Protocol,
    overlay: Image,
    notices: Image,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FallbackManifest {
    version: u32,
    role: String,
    architecture: String,
    format: String,
    kernel: Image,
    initrd: Image,
    notices: Image,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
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
struct Protocol {
    transport: String,
    major: u32,
    minor_min: u32,
    minor_max: u32,
}

pub(super) const CPU: &str = "host";
pub(super) const BLOCK_DEVICE: &str = "virtio-blk-pci";
pub(super) const VSOCK_DEVICE: &str = "vhost-vsock-pci";
pub(super) const TRANSPORT: &str = "af-vsock-3lane-v1";

#[derive(Clone, Copy, Debug)]
pub(super) struct Machine {
    pub(super) binary: &'static str,
    pub(super) model: &'static str,
    pub(super) console: &'static str,
    format: &'static str,
}

impl Machine {
    pub(super) fn for_architecture(arch: &str) -> Option<Self> {
        let (binary, model, console, format) = match arch {
            "x86_64" => ("/usr/bin/qemu-system-x86_64", "q35", "ttyS0", "bzImage"),
            "aarch64" => (
                "/usr/bin/qemu-system-aarch64",
                "virt,gic-version=host",
                "ttyAMA0",
                "Image",
            ),
            _ => return None,
        };
        Some(Self {
            binary,
            model,
            console,
            format,
        })
    }
}

#[derive(Debug)]
pub(super) struct RunnerProfile {
    pub(super) profile: TrustedProfile,
    pub(super) overlay: File,
    pub(super) overlay_bytes: u64,
    pub(super) overlay_sha256: [u8; 32],
    pub(super) profile_sha256: [u8; 32],
    pub(super) manifest_sha256: [u8; 32],
}

impl RunnerProfile {
    pub(super) fn load(dir: &File, key: &VerifyingKey) -> Result<Self> {
        let (parsed, manifest_sha256) = manifest::<RunnerManifest>(dir, key)?;
        check_role(parsed.version, &parsed.role, &parsed.architecture, "runner")?;
        ensure!(
            parsed.protocol.transport == TRANSPORT
                && parsed.protocol.major == PROTOCOL_MAJOR
                && (parsed.protocol.minor_min..=parsed.protocol.minor_max)
                    .contains(&PROTOCOL_MINOR),
            "runner requires an incompatible guest protocol"
        );
        verify_file(dir, "notices", &parsed.notices, MAX_NOTICE, std::io::sink())?;
        let overlay = boot_memfd("obsr-runner")?;
        let overlay_sha256 =
            verify_file(dir, "runner.newc", &parsed.overlay, MAX_OVERLAY, &overlay)?;
        seal(&overlay)?;
        let profile_sha256 =
            super::overlay::validate(&overlay, parsed.overlay.bytes, &parsed.profile)?;
        Ok(Self {
            profile: parsed.profile.trusted()?,
            overlay,
            overlay_bytes: parsed.overlay.bytes,
            overlay_sha256,
            profile_sha256,
            manifest_sha256,
        })
    }
}

#[derive(Debug)]
pub(super) struct Fallback {
    pub(super) kernel: File,
    pub(super) initrd: File,
    pub(super) kernel_sha256: [u8; 32],
    pub(super) initrd_sha256: [u8; 32],
    pub(super) manifest_sha256: [u8; 32],
}

impl Fallback {
    pub(super) fn load(dir: &File, key: &VerifyingKey, machine: Machine) -> Result<Self> {
        let (parsed, manifest_sha256) = manifest::<FallbackManifest>(dir, key)?;
        check_role(
            parsed.version,
            &parsed.role,
            &parsed.architecture,
            "fallback",
        )?;
        ensure!(
            parsed.format == machine.format,
            "fallback kernel format does not match the native ISA"
        );
        verify_file(dir, "notices", &parsed.notices, MAX_NOTICE, std::io::sink())?;
        let kernel = boot_memfd("obsr-fixed-kernel")?;
        let kernel_sha256 = verify_file(dir, "kernel", &parsed.kernel, MAX_KERNEL, &kernel)?;
        seal(&kernel)?;
        validate_native_kernel(&kernel)?;
        let initrd = boot_memfd("obsr-fixed-initrd")?;
        let initrd_sha256 = verify_file(dir, "initrd", &parsed.initrd, MAX_INITRD, &initrd)?;
        super::overlay::validate_initrd(&initrd)?;
        Ok(Self {
            kernel,
            initrd,
            kernel_sha256,
            initrd_sha256,
            manifest_sha256,
        })
    }
}

fn check_role(version: u32, role: &str, arch: &str, expected: &str) -> Result<()> {
    ensure!(
        version == 2 && role == expected,
        "expected a signed v2 {expected} manifest"
    );
    ensure!(
        arch == ARCH,
        "signed {expected} must match the native architecture"
    );
    Ok(())
}

impl Profile {
    fn trusted(self) -> Result<TrustedProfile> {
        ensure!(
            self.architecture == ARCH,
            "runner profile must match the native architecture"
        );
        for id in [&self.id, &self.bootstrap_id] {
            ensure!(
                !id.is_empty()
                    && id.len() <= 255
                    && id.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                    }),
                "invalid runner profile identifier"
            );
        }
        Ok(TrustedProfile {
            id: self.id,
            bootstrap_id: self.bootstrap_id,
            bootstrap_sha256: decode_digest(&self.bootstrap_sha256)?,
            isolation: IsolationClass::Kvm,
            architecture: self.architecture,
        })
    }
}

// Only configured administrator paths are traversed. Pin every directory before
// resolving the next segment; a sticky shared ancestor may not replace a
// trusted owner's entry. The component directory itself may not be shared.
pub(super) fn directory(path: &Path) -> Result<File> {
    let path = std::path::absolute(path)?;
    let result = (|| {
        let mut dir = File::from(openat(CWD, "/", OPEN | OFlags::DIRECTORY, Mode::empty())?);
        for part in path.components() {
            match part {
                Component::RootDir => continue,
                Component::Normal(name) => {
                    trusted(&dir.metadata()?, true)?;
                    dir = File::from(openat(&dir, name, OPEN | OFlags::DIRECTORY, Mode::empty())?);
                }
                _ => bail!("boot paths must not contain parent components"),
            }
        }
        trusted(&dir.metadata()?, false)?;
        Ok(dir)
    })();
    result.with_context(|| format!("open trusted boot directory {}", path.display()))
}

pub(super) fn subdirectory(parent: &File, name: &str) -> Result<File> {
    let dir = File::from(
        openat(parent, name, OPEN | OFlags::DIRECTORY, Mode::empty())
            .with_context(|| format!("open {name} boot directory"))?,
    );
    trusted(&dir.metadata()?, false)?;
    Ok(dir)
}

fn trusted(metadata: &Metadata, ancestor: bool) -> Result<()> {
    let mode = metadata.mode();
    ensure!(
        metadata.uid() == 0 || metadata.uid() == geteuid().as_raw(),
        "boot path has an unmanaged owner"
    );
    ensure!(
        mode & 0o022 == 0 || (ancestor && mode & 0o1000 != 0),
        "boot path is writable by other users"
    );
    Ok(())
}

fn regular_file(dir: &File, name: impl AsRef<std::ffi::OsStr>) -> Result<File> {
    let name = name.as_ref();
    let file = File::from(
        openat(dir, name, OPEN, Mode::empty())
            .with_context(|| format!("open boot file {name:?}"))?,
    );
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "boot file {name:?} is not a single-linked regular file"
    );
    trusted(&metadata, false)?;
    Ok(file)
}

/// Read a hexadecimal Ed25519 public key from a trusted administrator path.
///
/// # Errors
/// Rejects non-regular files, links, writable paths and malformed keys.
pub fn read_boot_public_key(path: &Path) -> Result<[u8; 32]> {
    let path = std::path::absolute(path)?;
    let parent = path
        .parent()
        .context("missing boot public-key parent directory")?;
    let name = path
        .file_name()
        .context("missing boot public-key file name")?;
    let mut data = Vec::new();
    regular_file(&directory(parent)?, name)?
        .take(67)
        .read_to_end(&mut data)?;
    let text = data
        .strip_suffix(b"\r\n")
        .or_else(|| data.strip_suffix(b"\n"))
        .unwrap_or(&data);
    let mut bytes = [0; 32];
    hex::decode_to_slice(text, &mut bytes).context("public key must be 64 hexadecimal digits")?;
    Ok(bytes)
}

fn read_bounded(dir: &File, name: &str, cap: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    regular_file(dir, name)?
        .take(cap + 1)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= cap,
        "boot file {name} exceeds its limit"
    );
    Ok(data)
}

fn manifest<T: serde::de::DeserializeOwned>(
    dir: &File,
    key: &VerifyingKey,
) -> Result<(T, [u8; 32])> {
    let bytes = read_bounded(dir, "manifest.json", MAX_MANIFEST)?;
    let signature = Signature::from_slice(&read_bounded(
        dir,
        "manifest.ed25519",
        Signature::BYTE_SIZE as u64,
    )?)?;
    key.verify_strict(&bytes, &signature)
        .context("verify Ed25519 boot manifest")?;
    Ok((
        serde_json::from_slice(&bytes).context("parse signed v2 boot manifest")?,
        Sha256::digest(&bytes).into(),
    ))
}

fn decode_digest(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).context("invalid signed SHA-256")?;
    Ok(bytes)
}

fn verify_file(
    dir: &File,
    name: &str,
    image: &Image,
    cap: u64,
    mut out: impl Write,
) -> Result<[u8; 32]> {
    let expected = decode_digest(&image.sha256)?;
    let file = regular_file(dir, name)?;
    ensure!(
        image.bytes > 0 && image.bytes <= cap && file.metadata()?.len() == image.bytes,
        "unexpected size for boot file {name}"
    );
    let mut hasher = Sha256::new();
    let mut input = file.take(image.bytes + 1);
    let mut buffer = [0; 32 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        out.write_all(&buffer[..count])?;
    }
    let actual: [u8; 32] = hasher.finalize().into();
    ensure!(
        input.limit() == 1 && actual == expected,
        "SHA-256 mismatch for boot file {name}"
    );
    Ok(actual)
}

pub(super) fn boot_memfd(name: &str) -> Result<File> {
    Ok(File::from(memfd_create(
        name,
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?))
}

pub(super) fn seal(file: &File) -> Result<()> {
    Ok(fcntl_add_seals(
        file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?)
}

pub(super) fn validate_native_kernel(file: &File) -> Result<()> {
    match ARCH {
        "x86_64" => {
            // Linux boot protocol 2.12 introduced the two-byte xloadflags field.
            const XLOADFLAGS_PROTOCOL: u16 = 0x020c;
            const LOADED_HIGH: u8 = 0x01;
            const XLF_KERNEL_64: u16 = 0x01;

            let mut header = [0; 0x238];
            let len = file.metadata()?.len();
            ensure!(len >= header.len() as u64, "truncated bzImage header");
            file.read_exact_at(&mut header, 0)?;
            let setup = u64::from(if header[0x1f1] == 0 { 4 } else { header[0x1f1] });
            ensure!(
                header[0x1fe..0x200] == [0x55, 0xaa]
                    && &header[0x202..0x206] == b"HdrS"
                    && u16::from_le_bytes([header[0x206], header[0x207]]) >= XLOADFLAGS_PROTOCOL
                    && header[0x211] & LOADED_HIGH != 0
                    && u16::from_le_bytes([header[0x236], header[0x237]]) & XLF_KERNEL_64 != 0
                    && len > (setup + 1) * 512,
                "kernel is not a native bzImage"
            );
        }
        "aarch64" => {
            let mut header = [0; 64];
            ensure!(
                file.metadata()?.len() > header.len() as u64,
                "truncated arm64 Image header"
            );
            file.read_exact_at(&mut header, 0)?;
            ensure!(
                &header[0x38..0x3c] == b"ARM\x64" && header[0x18] & 1 == 0,
                "kernel is not an uncompressed little-endian arm64 Image"
            );
        }
        _ => bail!("unsupported native KVM architecture"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::{Value, json};

    use super::*;
    use crate::kvm::BootPlan;

    fn newc(data: &mut Vec<u8>, name: &str, mode: u32, content: &[u8]) -> Result<()> {
        let inode = data.len();
        write!(
            data,
            "070701{:08x}{mode:08x}00000000000000000000000100000000{:08x}00000000000000000000000000000000{:08x}00000000",
            inode,
            content.len(),
            name.len() + 1,
        )?;
        data.extend(name.bytes());
        data.push(0);
        data.resize(data.len().next_multiple_of(4), 0);
        data.extend(content);
        data.resize(data.len().next_multiple_of(4), 0);
        Ok(())
    }

    fn write_image(path: &Path, name: &str, content: &[u8]) -> Result<Value> {
        fs::write(path.join(name), content)?;
        Ok(json!({"sha256": hex::encode(Sha256::digest(content)), "bytes": content.len()}))
    }

    fn sign(path: &Path, manifest: &Value, key: &SigningKey) -> Result<()> {
        let raw = serde_json::to_vec(manifest)?;
        fs::write(path.join("manifest.json"), &raw)?;
        fs::write(path.join("manifest.ed25519"), key.sign(&raw).to_bytes())?;
        Ok(())
    }

    fn write_x86_64_boot_header(kernel: &mut [u8]) {
        kernel[0x1fe..0x200].copy_from_slice(&[0x55, 0xaa]);
        kernel[0x202..0x208].copy_from_slice(b"HdrS\x0c\x02");
        kernel[0x211] = 1;
        kernel[0x236..0x238].copy_from_slice(&[1, 0]);
    }

    #[test]
    fn rejects_32_bit_low_loaded_and_old_protocol_bzimages() -> Result<()> {
        if ARCH != "x86_64" {
            return Ok(());
        }
        for (offset, value, case) in [
            (0x236, 0x02, "32-bit kernel"),
            (0x211, 0x20, "low-loaded kernel"),
            (0x206, 0x0b, "protocol predating xloadflags"),
        ] {
            let mut kernel = [0; 4096];
            write_x86_64_boot_header(&mut kernel);
            kernel[offset] = value;
            let mut file = boot_memfd("obsr-test-kernel")?;
            file.write_all(&kernel)?;
            assert!(validate_native_kernel(&file).is_err(), "accepted {case}");
        }
        Ok(())
    }

    #[test]
    fn rejects_bzimage_truncated_inside_xloadflags() -> Result<()> {
        if ARCH != "x86_64" {
            return Ok(());
        }
        let mut header = [0; 0x238];
        write_x86_64_boot_header(&mut header);
        let mut file = boot_memfd("obsr-test-kernel")?;
        file.write_all(&header[..0x237])?;
        let error = validate_native_kernel(&file).expect_err("one byte of xloadflags is missing");
        assert_eq!(error.to_string(), "truncated bzImage header");
        Ok(())
    }

    #[test]
    fn signed_pair_pins_content_and_rejects_role_key_arch_and_overlay_mismatch() -> Result<()> {
        let Some(machine) = Machine::for_architecture(ARCH) else {
            return Ok(());
        };
        let dir = tempfile::tempdir()?;
        let runner = dir.path().join("runner");
        let fallback = dir.path().join("fallback");
        fs::create_dir(&runner)?;
        fs::create_dir(&fallback)?;
        let key = SigningKey::from_bytes(&[41; 32]);
        let public = key.verifying_key().to_bytes();
        let profile = json!({"id": "native", "bootstrap_id": "rpm", "architecture": ARCH,
            "bootstrap_sha256": "05".repeat(32)});
        let mut cpio = Vec::new();
        for dir in [".", "./obsr", "./usr", "./usr/bin"] {
            newc(&mut cpio, dir, 0o040755, &[])?;
        }
        let mut executable = [0u8; 120];
        executable[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        executable[16] = 2;
        executable[18] = if ARCH == "x86_64" { 62 } else { 183 };
        executable[32] = 64;
        executable[54] = 56;
        executable[56] = 1;
        executable[64] = 1;
        newc(&mut cpio, "./obsr/runner", 0o100755, &executable)?;
        newc(
            &mut cpio,
            "./obsr/profile",
            0o100644,
            &serde_json::to_vec(&profile)?,
        )?;
        for name in [
            "obsr/modprobe",
            "obsr/mkfs.ext4",
            "usr/bin/rpm",
            "usr/bin/rpmdb",
            "usr/bin/chroot",
        ] {
            newc(&mut cpio, name, 0o100755, b"tool")?;
        }
        let mut bare_initrd = Vec::new();
        newc(&mut bare_initrd, "TRAILER!!!", 0, &[])?;
        newc(&mut cpio, "TRAILER!!!", 0, &[])?;
        let mut runner_manifest = json!({
            "version": 2, "role": "runner", "architecture": ARCH, "profile": profile,
            "protocol": {"transport": TRANSPORT, "major": PROTOCOL_MAJOR,
                         "minor_min": PROTOCOL_MINOR, "minor_max": PROTOCOL_MINOR},
            "overlay": write_image(&runner, "runner.newc", &cpio)?,
            "notices": write_image(&runner, "notices", b"licenses")?,
        });
        sign(&runner, &runner_manifest, &key)?;
        let mut kernel = vec![0; 4096];
        if ARCH == "x86_64" {
            write_x86_64_boot_header(&mut kernel);
        } else {
            kernel[0x38..0x3c].copy_from_slice(b"ARM\x64");
        }
        let fallback_manifest = json!({
            "version": 2, "role": "fallback", "architecture": ARCH, "format": machine.format,
            "kernel": write_image(&fallback, "kernel", &kernel)?,
            "initrd": write_image(&fallback, "initrd", &bare_initrd)?,
            "notices": write_image(&fallback, "notices", b"licenses")?,
        });
        sign(&fallback, &fallback_manifest, &key)?;
        let boot = BootPlan::load_directory(dir.path(), public)?;
        assert_eq!(boot.profile().id, "native");
        assert!(BootPlan::load(&fallback, &runner, public).is_err());
        assert!(
            BootPlan::load_directory(
                dir.path(),
                SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes()
            )
            .is_err()
        );
        fs::write(fallback.join("kernel"), b"changed")?;
        assert!(BootPlan::load_directory(dir.path(), public).is_err());
        let mut pinned = vec![0; kernel.len()];
        boot.kernel().read_exact_at(&mut pinned, 0)?;
        assert_eq!(pinned, kernel);
        fs::remove_file(fallback.join("kernel"))?;
        symlink("notices", fallback.join("kernel"))?;
        assert!(BootPlan::load_directory(dir.path(), public).is_err());
        fs::remove_file(fallback.join("kernel"))?;
        fs::write(fallback.join("kernel"), kernel)?;
        let mut foreign = fallback_manifest.clone();
        foreign["architecture"] = json!("s390x");
        sign(&fallback, &foreign, &key)?;
        assert!(BootPlan::load_directory(dir.path(), public).is_err());
        sign(&fallback, &fallback_manifest, &key)?;
        runner_manifest["profile"]["id"] = json!("mixed-profile");
        sign(&runner, &runner_manifest, &key)?;
        assert!(
            format!(
                "{:#}",
                BootPlan::load_directory(dir.path(), public).expect_err("mixed overlay")
            )
            .contains("overlay profile differs")
        );
        Ok(())
    }
}
