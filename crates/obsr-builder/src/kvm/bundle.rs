// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    env::consts::ARCH,
    ffi::OsStr,
    fs::{self, File, Metadata},
    os::{
        fd::AsRawFd as _,
        unix::{
            ffi::OsStrExt as _,
            fs::{FileExt as _, MetadataExt as _},
        },
    },
    path::Path,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_proto::builder::v1::IsolationClass;
use rustix::{
    fs::{CWD, MemfdFlags, Mode, OFlags, SealFlags, fcntl_add_seals, memfd_create, openat},
    io::Errno,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::core::TrustedProfile;

/// Default host-managed uncompressed newc runner archive.
pub const DEFAULT_RUNNER_PATH: &str = "/usr/lib/obsr/native-runner.cpio";
/// Default dedicated guest kernel path checked when fallback paths are omitted.
pub const DEFAULT_FALLBACK_KERNEL_PATH: &str = "/boot/kernel.obs.guest";
/// Default dedicated guest initrd path checked when fallback paths are omitted.
pub const DEFAULT_FALLBACK_INITRD_PATH: &str = "/boot/initrd.obs.guest";

const MAX_OVERLAY: u64 = 256 * 1024 * 1024;
const MAX_KERNEL: u64 = 128 * 1024 * 1024;
const MAX_INITRD: u64 = 512 * 1024 * 1024;
const OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

const TRUSTED_FILESYSTEMS: &[&str] = &[
    "bcachefs", "btrfs", "erofs", "ext2", "ext3", "ext4", "f2fs", "jfs", "overlay", "ramfs",
    "reiserfs", "rootfs", "squashfs", "tmpfs", "xfs", "zfs",
];

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    id: String,
    bootstrap_id: String,
    bootstrap_sha256: String,
    architecture: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RunnerProtocol {
    pub(super) version: u32,
    pub(super) transport: String,
    pub(super) major: u32,
    pub(super) minor_min: u32,
    pub(super) minor_max: u32,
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
}

impl Machine {
    pub(super) fn for_architecture(arch: &str) -> Option<Self> {
        let (binary, model, console) = match arch {
            "x86_64" => ("/usr/bin/qemu-system-x86_64", "q35", "ttyS0"),
            "aarch64" => (
                "/usr/bin/qemu-system-aarch64",
                "virt,gic-version=host",
                "ttyAMA0",
            ),
            _ => return None,
        };
        Some(Self {
            binary,
            model,
            console,
        })
    }
}

#[derive(Debug)]
pub(super) struct PinnedSource {
    pub(super) file: File,
    pub(super) metadata: Metadata,
}

#[derive(Debug)]
pub(super) struct RunnerProfile {
    pub(super) profile: TrustedProfile,
    pub(super) overlay: File,
    pub(super) overlay_bytes: u64,
    pub(super) overlay_sha256: [u8; 32],
    pub(super) profile_sha256: [u8; 32],
}

impl RunnerProfile {
    pub(super) fn from_pinned(source: &PinnedSource) -> Result<Self> {
        let (overlay, overlay_bytes, overlay_sha256) =
            snapshot_to_memfd(source, MAX_OVERLAY, "runner", "obsr-runner")?;
        seal(&overlay)?;
        let validated = super::overlay::validate(&overlay, overlay_bytes)?;
        Ok(Self {
            profile: validated.profile,
            overlay,
            overlay_bytes,
            overlay_sha256,
            profile_sha256: validated.profile_sha256,
        })
    }
}

#[derive(Debug)]
pub(super) struct Fallback {
    pub(super) kernel: File,
    pub(super) initrd: File,
    pub(super) kernel_sha256: [u8; 32],
    pub(super) initrd_sha256: [u8; 32],
}

impl Fallback {
    pub(super) fn from_pinned(
        kernel_src: &PinnedSource,
        initrd_src: &PinnedSource,
    ) -> Result<Self> {
        let (kernel, _, kernel_sha256) = snapshot_to_memfd(
            kernel_src,
            MAX_KERNEL,
            "fallback kernel",
            "obsr-fixed-kernel",
        )?;
        seal(&kernel)?;
        validate_native_kernel(&kernel)?;
        let (initrd, _, initrd_sha256) = snapshot_to_memfd(
            initrd_src,
            MAX_INITRD,
            "fallback initrd",
            "obsr-fixed-initrd",
        )?;
        super::overlay::validate_initrd(&initrd)?;
        Ok(Self {
            kernel,
            initrd,
            kernel_sha256,
            initrd_sha256,
        })
    }
}

impl Profile {
    pub(super) fn trusted(self) -> Result<TrustedProfile> {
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

fn decode_digest(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).context("invalid SHA-256 digest in runner profile")?;
    Ok(bytes)
}

fn validate_absolute_path<'a>(path: &'a Path, role: &str) -> Result<Vec<&'a OsStr>> {
    let raw = path.as_os_str().as_bytes();
    ensure!(
        !raw.is_empty() && raw[0] == b'/',
        "{role} path must be an absolute path"
    );
    ensure!(!raw.contains(&0), "{role} path must not contain NUL bytes");
    let mut segments = Vec::new();
    for segment in raw[1..].split(|&byte| byte == b'/') {
        ensure!(
            !segment.is_empty() && segment != b"." && segment != b"..",
            "{role} path must not contain empty, '.' or '..' segments"
        );
        segments.push(OsStr::from_bytes(segment));
    }
    ensure!(
        !segments.is_empty(),
        "{role} path must name a regular file, not '/'"
    );
    Ok(segments)
}

fn check_trusted_mount(file: &File, label: &str) -> Result<()> {
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        .with_context(|| format!("read mount id for {label}"))?;
    let mnt_id: u64 = fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .map(str::trim)
        .context("missing mnt_id in /proc/self/fdinfo")?
        .parse()
        .context("invalid mnt_id in /proc/self/fdinfo")?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .context("read /proc/self/mountinfo to verify trusted boot mount")?;
    let line = mountinfo
        .lines()
        .find(|entry| {
            entry
                .split_ascii_whitespace()
                .next()
                .and_then(|id| id.parse::<u64>().ok())
                == Some(mnt_id)
        })
        .with_context(|| {
            format!("mount id {mnt_id} for {label} not found in /proc/self/mountinfo")
        })?;
    let (_, after) = line
        .split_once(" - ")
        .context("malformed /proc/self/mountinfo entry")?;
    let mut parts = after.split_ascii_whitespace();
    let fs_type = parts
        .next()
        .context("missing filesystem type in /proc/self/mountinfo")?;
    let _source = parts.next();
    let super_options = parts.next().unwrap_or("");
    ensure!(
        TRUSTED_FILESYSTEMS.contains(&fs_type),
        "{label} resides on untrusted filesystem type '{fs_type}'"
    );
    for opt in super_options.split(',') {
        if let Some(uid) = opt
            .strip_prefix("uid=")
            .or_else(|| opt.strip_prefix("user_id="))
        {
            ensure!(
                uid == "0",
                "{label} resides on a non-root user-owned mount ({opt})"
            );
        }
    }
    Ok(())
}

fn check_dir_mode(metadata: &Metadata, label: &str) -> Result<()> {
    ensure!(metadata.is_dir(), "{label} is not a directory");
    ensure!(
        metadata.mode() & 0o022 == 0,
        "{label} must not be writable by group or others"
    );
    Ok(())
}

fn trusted_dir(dir: &File, label: &str) -> Result<()> {
    let metadata = dir.metadata()?;
    check_dir_mode(&metadata, label)?;
    ensure!(metadata.uid() == 0, "{label} must be owned by root (uid 0)");
    check_trusted_mount(dir, label)
}

fn open_trusted_root() -> Result<File> {
    let root = File::from(
        openat(CWD, "/", OPEN | OFlags::DIRECTORY, Mode::empty())
            .context("open root directory '/'")?,
    );
    trusted_dir(&root, "boot ancestor '/'")?;
    Ok(root)
}

fn check_leaf_mode(metadata: &Metadata, path_display: &str, role: &str) -> Result<()> {
    if metadata.is_dir() {
        if role == "runner" {
            bail!(
                "runner path {path_display} is a directory; legacy signed runner directories are no longer supported — configure a single host-managed uncompressed newc file (default {DEFAULT_RUNNER_PATH})"
            );
        }
        bail!(
            "{role} path {path_display} is a directory; legacy signed fallback directories are no longer supported — configure regular kernel and initrd files or omit both for {DEFAULT_FALLBACK_KERNEL_PATH} and {DEFAULT_FALLBACK_INITRD_PATH}"
        );
    }
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "{role} {path_display} must be a single-linked regular file"
    );
    ensure!(
        metadata.mode() & 0o022 == 0,
        "{role} {path_display} must not be writable by group or others"
    );
    Ok(())
}

fn check_trusted_leaf(file: File, path_display: &str, role: &str) -> Result<PinnedSource> {
    let metadata = file.metadata()?;
    check_leaf_mode(&metadata, path_display, role)?;
    ensure!(
        metadata.uid() == 0,
        "{role} {path_display} must be owned by root (uid 0)"
    );
    check_trusted_mount(&file, path_display)?;
    Ok(PinnedSource { file, metadata })
}

pub(super) fn open_trusted_file(path: &Path, role: &str) -> Result<PinnedSource> {
    let segments = validate_absolute_path(path, role)?;
    let display = path.display().to_string();
    let result = (|| {
        let mut dir = open_trusted_root()?;
        let (leaf, parents) = segments
            .split_last()
            .context("boot path is missing its file name")?;
        for parent in parents {
            dir = File::from(
                openat(&dir, *parent, OPEN | OFlags::DIRECTORY, Mode::empty())
                    .with_context(|| format!("open boot ancestor {:?}", parent))?,
            );
            trusted_dir(&dir, &format!("boot ancestor {:?}", parent))?;
        }
        let file = File::from(openat(&dir, *leaf, OPEN, Mode::empty())?);
        check_trusted_leaf(file, &display, role)
    })();
    result.with_context(|| format!("open host-managed {role} {display}"))
}

pub(super) fn open_dedicated_fallback() -> Result<(PinnedSource, PinnedSource)> {
    let root = open_trusted_root()?;
    let boot = File::from(
        openat(&root, "boot", OPEN | OFlags::DIRECTORY, Mode::empty())
            .context("open host-managed /boot directory for dedicated guest kernel pair")?,
    );
    trusted_dir(&boot, "/boot")?;

    let kernel_res = openat(&boot, "kernel.obs.guest", OPEN, Mode::empty());
    let initrd_res = openat(&boot, "initrd.obs.guest", OPEN, Mode::empty());
    match (kernel_res, initrd_res) {
        (Ok(kernel_fd), Ok(initrd_fd)) => {
            let kernel = check_trusted_leaf(
                File::from(kernel_fd),
                DEFAULT_FALLBACK_KERNEL_PATH,
                "fallback kernel",
            )?;
            let initrd = check_trusted_leaf(
                File::from(initrd_fd),
                DEFAULT_FALLBACK_INITRD_PATH,
                "fallback initrd",
            )?;
            Ok((kernel, initrd))
        }
        (Err(Errno::NOENT), Err(Errno::NOENT)) => {
            bail!(
                "dedicated fallback boot pair {DEFAULT_FALLBACK_KERNEL_PATH} and {DEFAULT_FALLBACK_INITRD_PATH} not found; generic host kernels are not auto-discovered — install the dedicated pair or explicitly configure fallback_kernel and fallback_initrd"
            )
        }
        (Err(Errno::NOENT), Ok(_)) => {
            bail!(
                "incomplete dedicated fallback pair in /boot: {DEFAULT_FALLBACK_KERNEL_PATH} is missing while {DEFAULT_FALLBACK_INITRD_PATH} exists — install both files or explicitly configure fallback_kernel and fallback_initrd"
            )
        }
        (Ok(_), Err(Errno::NOENT)) => {
            bail!(
                "incomplete dedicated fallback pair in /boot: {DEFAULT_FALLBACK_INITRD_PATH} is missing while {DEFAULT_FALLBACK_KERNEL_PATH} exists — install both files or explicitly configure fallback_kernel and fallback_initrd"
            )
        }
        (Err(error), _) => Err(error).with_context(|| {
            format!("open dedicated fallback kernel {DEFAULT_FALLBACK_KERNEL_PATH}")
        }),
        (_, Err(error)) => Err(error).with_context(|| {
            format!("open dedicated fallback initrd {DEFAULT_FALLBACK_INITRD_PATH}")
        }),
    }
}

fn same_snapshot_metadata(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
        && before.uid() == after.uid()
        && before.gid() == after.gid()
        && before.mode() == after.mode()
        && before.nlink() == after.nlink()
}

fn hash_pinned_bounded(file: &File, cap: u64, name: &str) -> Result<(u64, [u8; 32])> {
    let mut offset = 0u64;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 32 * 1024];
    loop {
        let remaining = cap.saturating_add(1).saturating_sub(offset);
        let to_read = buffer
            .len()
            .min(usize::try_from(remaining).unwrap_or(buffer.len()));
        if to_read == 0 {
            break;
        }
        let count = file
            .read_at(&mut buffer[..to_read], offset)
            .with_context(|| format!("re-read pinned boot file {name}"))?;
        if count == 0 {
            break;
        }
        offset = offset
            .checked_add(count as u64)
            .context("boot file offset overflow")?;
        ensure!(
            offset <= cap,
            "boot file {name} exceeds its {cap}-byte limit"
        );
        hasher.update(&buffer[..count]);
    }
    Ok((offset, hasher.finalize().into()))
}

fn snapshot_to_memfd(
    source: &PinnedSource,
    cap: u64,
    name: &str,
    memfd_name: &str,
) -> Result<(File, u64, [u8; 32])> {
    let expected_len = source.metadata.len();
    ensure!(
        expected_len > 0 && expected_len <= cap,
        "boot file {name} size {expected_len} is out of bounds (1..={cap})"
    );
    let out = boot_memfd(memfd_name)?;
    let mut offset = 0u64;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 32 * 1024];
    loop {
        let remaining = cap.saturating_add(1).saturating_sub(offset);
        let to_read = buffer
            .len()
            .min(usize::try_from(remaining).unwrap_or(buffer.len()));
        if to_read == 0 {
            break;
        }
        let count = source
            .file
            .read_at(&mut buffer[..to_read], offset)
            .with_context(|| format!("read pinned boot file {name}"))?;
        if count == 0 {
            break;
        }
        let start = offset;
        offset = offset
            .checked_add(count as u64)
            .context("boot file offset overflow")?;
        ensure!(
            offset <= cap,
            "boot file {name} exceeds its {cap}-byte limit"
        );
        hasher.update(&buffer[..count]);
        out.write_all_at(&buffer[..count], start)
            .with_context(|| format!("write sealed snapshot for {name}"))?;
    }
    ensure!(
        offset == expected_len,
        "boot file {name} changed size while copying snapshot"
    );
    let digest: [u8; 32] = hasher.finalize().into();

    let after = source.file.metadata()?;
    ensure!(
        same_snapshot_metadata(&source.metadata, &after),
        "boot file {name} metadata changed during snapshot copy"
    );
    let (recheck_len, recheck_digest) = hash_pinned_bounded(&source.file, cap, name)?;
    ensure!(
        recheck_len == expected_len && recheck_digest == digest,
        "boot file {name} content changed during snapshot copy"
    );
    let final_meta = source.file.metadata()?;
    ensure!(
        same_snapshot_metadata(&source.metadata, &final_meta),
        "boot file {name} metadata changed during snapshot verification"
    );
    Ok((out, expected_len, digest))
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
pub(super) mod test_fixtures {
    use std::io::Write as _;

    use anyhow::Result;
    use obsr_proto::builder::{PROTOCOL_MAJOR, PROTOCOL_MINOR};
    use serde_json::json;

    use super::*;

    pub(crate) fn newc(data: &mut Vec<u8>, name: &str, mode: u32, content: &[u8]) -> Result<()> {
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

    pub(crate) fn write_x86_64_boot_header(kernel: &mut [u8]) {
        kernel[0x1fe..0x200].copy_from_slice(&[0x55, 0xaa]);
        kernel[0x202..0x208].copy_from_slice(b"HdrS\x0c\x02");
        kernel[0x211] = 1;
        kernel[0x236..0x238].copy_from_slice(&[1, 0]);
    }

    pub(crate) fn native_kernel(tag: u8) -> Vec<u8> {
        let mut kernel = vec![0u8; 4096];
        if ARCH == "x86_64" {
            write_x86_64_boot_header(&mut kernel);
        } else {
            kernel[0x38..0x3c].copy_from_slice(b"ARM\x64");
        }
        kernel[4095] = tag;
        kernel
    }

    pub(crate) fn bare_initrd(extra_file: Option<&str>) -> Result<Vec<u8>> {
        let mut initrd = Vec::new();
        if let Some(name) = extra_file {
            newc(&mut initrd, name, 0o100644, b"initrd-marker")?;
        }
        newc(&mut initrd, "TRAILER!!!", 0, &[])?;
        Ok(initrd)
    }

    pub(crate) fn runner_archive(profile_id: &str, arch: &str) -> Result<Vec<u8>> {
        let profile = json!({
            "id": profile_id,
            "bootstrap_id": "rpm",
            "architecture": arch,
            "bootstrap_sha256": "05".repeat(32),
        });
        let protocol = json!({
            "version": 1,
            "transport": TRANSPORT,
            "major": PROTOCOL_MAJOR,
            "minor_min": PROTOCOL_MINOR,
            "minor_max": PROTOCOL_MINOR,
        });
        let mut cpio = Vec::new();
        for dir in [".", "./obsr", "./usr", "./usr/bin"] {
            newc(&mut cpio, dir, 0o040755, &[])?;
        }
        let mut executable = [0u8; 120];
        executable[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        executable[16] = 2;
        executable[18] = if arch == "x86_64" { 62 } else { 183 };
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
        newc(
            &mut cpio,
            "./obsr/protocol",
            0o100644,
            &serde_json::to_vec(&protocol)?,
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
        newc(&mut cpio, "TRAILER!!!", 0, &[])?;
        Ok(cpio)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write as _,
        os::unix::fs::{PermissionsExt as _, symlink},
        process::Command,
    };

    use rustix::process::geteuid;

    use super::{test_fixtures::*, *};
    use crate::kvm::BootPlan;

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
    fn rejects_relative_dot_dotdot_nul_symlinks_and_untrusted_paths() -> Result<()> {
        for bad in [
            "relative/runner.cpio",
            "/usr/lib/./native-runner.cpio",
            "/usr/lib/../native-runner.cpio",
            "/usr//lib/native-runner.cpio",
            "/",
        ] {
            assert!(
                validate_absolute_path(Path::new(bad), "runner").is_err(),
                "accepted bad path {bad:?}"
            );
        }
        let nul = OsStr::from_bytes(b"/usr/lib/obsr\0runner.cpio");
        assert!(validate_absolute_path(Path::new(nul), "runner").is_err());

        // On a normal non-root test host, a tempdir under /tmp fails root/writable checks.
        let dir = tempfile::tempdir()?;
        let runner = dir.path().join("runner.cpio");
        let kernel = dir.path().join("kernel");
        let initrd = dir.path().join("initrd");
        fs::write(&runner, runner_archive("native", ARCH)?)?;
        fs::write(&kernel, native_kernel(1))?;
        fs::write(&initrd, bare_initrd(None)?)?;
        if !geteuid().is_root() {
            assert!(BootPlan::load(Some(&runner), Some((&kernel, &initrd))).is_err());
        }
        Ok(())
    }

    #[test]
    fn snapshot_detects_in_place_mutation_and_size_caps() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("artifact");
        fs::write(&path, b"abcdef123456")?;
        let file = File::open(&path)?;
        let before = file.metadata()?;
        let pinned = PinnedSource {
            file,
            metadata: before,
        };
        // Exceeding cap is rejected.
        assert!(snapshot_to_memfd(&pinned, 4, "test", "obsr-test-cap").is_err());

        // Modifying the file size after pinning metadata is detected.
        fs::write(&path, b"ABCDEF1234567890")?;
        let err = snapshot_to_memfd(&pinned, 64, "test", "obsr-test-size")
            .expect_err("size change must be rejected");
        assert!(
            err.to_string().contains("changed"),
            "unexpected error: {err:#}"
        );

        // Same-length in-place mutation after clock tick is also detected via metadata.
        fs::write(&path, b"abcdef123456")?;
        let file2 = File::open(&path)?;
        let pinned2 = PinnedSource {
            metadata: file2.metadata()?,
            file: file2,
        };
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&path, b"ABCDEF123456")?;
        let err = snapshot_to_memfd(&pinned2, 64, "test", "obsr-test-mut")
            .expect_err("in-place mutation must be rejected");
        assert!(
            err.to_string().contains("changed"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn production_load_rejects_unprivileged_userns_mount() -> Result<()> {
        if std::env::var_os("OBSR_TEST_IN_USERNS").is_none() {
            if Machine::for_architecture(ARCH).is_none() || geteuid().is_root() {
                return Ok(());
            }
            let exe = std::env::current_exe()?;
            let root = tempfile::tempdir()?;
            let probe = Command::new("unshare")
                .args([
                    "-r",
                    "-m",
                    "sh",
                    "-c",
                    "mount -t tmpfs -o mode=0755 tmpfs \"$1\"",
                    "sh",
                ])
                .arg(root.path())
                .status();
            let Ok(status) = probe else {
                return Ok(());
            };
            if !status.success() {
                return Ok(());
            }
            let script = r#"set -eu
ROOT="$1"
EXE="$2"
mount -t tmpfs -o mode=0755 tmpfs "$ROOT"
mkdir -p "$ROOT/old" "$ROOT/proc" "$ROOT/boot" "$ROOT/mnt/obsr" "$ROOT/tmp"
chmod 1777 "$ROOT/tmp"
mount --rbind /proc "$ROOT/proc"
for d in usr lib lib64 bin; do
  if [ -d "/$d" ] && [ ! -L "/$d" ]; then
    mkdir -p "$ROOT/$d"
    mount --rbind "/$d" "$ROOT/$d"
  elif [ -L "/$d" ]; then
    ln -s "$(readlink "/$d")" "$ROOT/$d"
  fi
done
cd "$ROOT"
pivot_root . old
exec "/old$EXE" --exact kvm::bundle::tests::production_load_rejects_unprivileged_userns_mount --nocapture
"#;
            let output = Command::new("unshare")
                .args(["-r", "-m", "sh", "-c", script, "sh"])
                .arg(root.path())
                .arg(&exe)
                .env("OBSR_TEST_IN_USERNS", "1")
                .output()?;
            assert!(
                output.status.success(),
                "userns rejection test failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }

        // Inside an unprivileged user namespace, a user-mounted tmpfs has uid!=0
        // in /proc/self/mountinfo and MUST be rejected by production BootPlan::load.
        let runner_path = Path::new("/mnt/obsr/native-runner.cpio");
        fs::write(runner_path, runner_archive("native", ARCH)?)?;
        fs::set_permissions(runner_path, fs::Permissions::from_mode(0o644))?;
        fs::write(DEFAULT_FALLBACK_KERNEL_PATH, native_kernel(7))?;
        fs::set_permissions(
            DEFAULT_FALLBACK_KERNEL_PATH,
            fs::Permissions::from_mode(0o644),
        )?;
        fs::write(DEFAULT_FALLBACK_INITRD_PATH, bare_initrd(None)?)?;
        fs::set_permissions(
            DEFAULT_FALLBACK_INITRD_PATH,
            fs::Permissions::from_mode(0o644),
        )?;
        let err = BootPlan::load(Some(runner_path), None)
            .expect_err("unprivileged userns tmpfs mount must be rejected");
        assert!(
            format!("{err:#}").contains("non-root user-owned mount"),
            "{err:#}"
        );
        Ok(())
    }

    fn open_in_test_root(root_fd: &File, path: &Path, role: &str) -> Result<PinnedSource> {
        let segments = validate_absolute_path(path, role)?;
        let display = path.display().to_string();
        let (leaf, parents) = segments
            .split_last()
            .context("boot path is missing its file name")?;
        check_dir_mode(&root_fd.metadata()?, "boot ancestor '/'")?;
        let mut dir = root_fd.try_clone()?;
        for parent in parents {
            dir = File::from(openat(
                &dir,
                *parent,
                OPEN | OFlags::DIRECTORY,
                Mode::empty(),
            )?);
            check_dir_mode(&dir.metadata()?, &format!("boot ancestor {:?}", parent))?;
        }
        let file = File::from(openat(&dir, *leaf, OPEN, Mode::empty())?);
        let metadata = file.metadata()?;
        check_leaf_mode(&metadata, &display, role)?;
        Ok(PinnedSource { file, metadata })
    }

    fn open_dedicated_fallback_in_test_root(
        root_fd: &File,
    ) -> Result<(PinnedSource, PinnedSource)> {
        let boot = File::from(openat(
            root_fd,
            "boot",
            OPEN | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
        check_dir_mode(&boot.metadata()?, "/boot")?;
        let kernel_res = openat(&boot, "kernel.obs.guest", OPEN, Mode::empty());
        let initrd_res = openat(&boot, "initrd.obs.guest", OPEN, Mode::empty());
        match (kernel_res, initrd_res) {
            (Ok(kernel_fd), Ok(initrd_fd)) => {
                let kernel = File::from(kernel_fd);
                let kernel_meta = kernel.metadata()?;
                check_leaf_mode(
                    &kernel_meta,
                    DEFAULT_FALLBACK_KERNEL_PATH,
                    "fallback kernel",
                )?;
                let initrd = File::from(initrd_fd);
                let initrd_meta = initrd.metadata()?;
                check_leaf_mode(
                    &initrd_meta,
                    DEFAULT_FALLBACK_INITRD_PATH,
                    "fallback initrd",
                )?;
                Ok((
                    PinnedSource {
                        file: kernel,
                        metadata: kernel_meta,
                    },
                    PinnedSource {
                        file: initrd,
                        metadata: initrd_meta,
                    },
                ))
            }
            (Err(Errno::NOENT), Err(Errno::NOENT)) => {
                bail!("generic host kernels are not auto-discovered")
            }
            (Err(Errno::NOENT), Ok(_)) | (Ok(_), Err(Errno::NOENT)) => {
                bail!("incomplete dedicated fallback pair")
            }
            (Err(e), _) | (_, Err(e)) => Err(e.into()),
        }
    }

    #[test]
    fn traversal_discovery_permissions_links_fifos_and_replacement_checks() -> Result<()> {
        let Some(machine) = Machine::for_architecture(ARCH) else {
            return Ok(());
        };
        let root = tempfile::tempdir()?;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755))?;
        let boot_dir = root.path().join("boot");
        let obsr_dir = root.path().join("usr/lib/obsr");
        fs::create_dir(&boot_dir)?;
        fs::create_dir_all(&obsr_dir)?;
        for d in [
            root.path().join("usr"),
            root.path().join("usr/lib"),
            obsr_dir.clone(),
            boot_dir.clone(),
        ] {
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755))?;
        }
        let root_fd = File::from(openat(
            CWD,
            root.path(),
            OPEN | OFlags::DIRECTORY,
            Mode::empty(),
        )?);

        let runner_bytes = runner_archive("native", ARCH)?;
        let kernel_bytes = native_kernel(7);
        let initrd_bytes = bare_initrd(None)?;
        let runner_real = root.path().join("usr/lib/obsr/native-runner.cpio");
        fs::write(&runner_real, &runner_bytes)?;
        fs::set_permissions(&runner_real, fs::Permissions::from_mode(0o644))?;

        // 1. Generic /boot/vmlinuz + /boot/initrd are NOT auto-discovered.
        fs::write(boot_dir.join("vmlinuz"), &kernel_bytes)?;
        fs::write(boot_dir.join("initrd"), &initrd_bytes)?;
        fs::set_permissions(boot_dir.join("vmlinuz"), fs::Permissions::from_mode(0o644))?;
        fs::set_permissions(boot_dir.join("initrd"), fs::Permissions::from_mode(0o644))?;
        let err = open_dedicated_fallback_in_test_root(&root_fd)
            .expect_err("generic kernels must not be auto-discovered");
        assert!(format!("{err:#}").contains("generic host kernels are not auto-discovered"));

        // 2. Half-pair in /boot fails.
        fs::write(boot_dir.join("kernel.obs.guest"), &kernel_bytes)?;
        fs::set_permissions(
            boot_dir.join("kernel.obs.guest"),
            fs::Permissions::from_mode(0o644),
        )?;
        let err = open_dedicated_fallback_in_test_root(&root_fd)
            .expect_err("half-pair in /boot must fail");
        assert!(format!("{err:#}").contains("incomplete dedicated fallback pair"));

        // 3. Complete dedicated pair succeeds and pins sealed memfd snapshots.
        fs::write(boot_dir.join("initrd.obs.guest"), &initrd_bytes)?;
        fs::set_permissions(
            boot_dir.join("initrd.obs.guest"),
            fs::Permissions::from_mode(0o644),
        )?;
        let runner_src = open_in_test_root(&root_fd, Path::new(DEFAULT_RUNNER_PATH), "runner")?;
        let (kernel_src, initrd_src) = open_dedicated_fallback_in_test_root(&root_fd)?;
        let plan = BootPlan::from_pinned(machine, &runner_src, &kernel_src, &initrd_src)?;
        assert_eq!(plan.profile().id, "native");

        // Replacing kernel at path after load does not affect the pinned sealed memfd.
        fs::write(boot_dir.join("kernel.obs.guest"), b"replaced-after-load")?;
        let mut pinned_kernel = vec![0u8; kernel_bytes.len()];
        plan.kernel().read_exact_at(&mut pinned_kernel, 0)?;
        assert_eq!(pinned_kernel, kernel_bytes);

        // 4. Legacy directory at runner path reports migration error.
        let legacy_dir = root.path().join("usr/lib/obsr/legacy-runner");
        fs::create_dir(&legacy_dir)?;
        fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o755))?;
        let err = open_in_test_root(&root_fd, Path::new("/usr/lib/obsr/legacy-runner"), "runner")
            .expect_err("legacy directory must be rejected");
        assert!(format!("{err:#}").contains("legacy signed runner directories"));

        // 5. Group-writable ancestor directory is rejected.
        fs::set_permissions(&obsr_dir, fs::Permissions::from_mode(0o775))?;
        assert!(open_in_test_root(&root_fd, Path::new(DEFAULT_RUNNER_PATH), "runner").is_err());
        fs::set_permissions(&obsr_dir, fs::Permissions::from_mode(0o755))?;

        // 6. Symlink leaf and hardlink leaf are rejected.
        let link_path = obsr_dir.join("runner-link.cpio");
        symlink(&runner_real, &link_path)?;
        assert!(
            open_in_test_root(
                &root_fd,
                Path::new("/usr/lib/obsr/runner-link.cpio"),
                "runner"
            )
            .is_err()
        );
        let hardlink_path = obsr_dir.join("runner-hardlink.cpio");
        fs::hard_link(&runner_real, &hardlink_path)?;
        assert!(open_in_test_root(&root_fd, Path::new(DEFAULT_RUNNER_PATH), "runner").is_err());
        fs::remove_file(&hardlink_path)?;

        // 7. FIFO leaf is rejected without blocking.
        let fifo_path = obsr_dir.join("runner.fifo");
        assert!(Command::new("mkfifo").arg(&fifo_path).status()?.success());
        assert!(
            open_in_test_root(&root_fd, Path::new("/usr/lib/obsr/runner.fifo"), "runner").is_err()
        );

        // 8. Explicit generic /boot/vmlinuz + /boot/initrd pair works.
        let exp_k = open_in_test_root(&root_fd, Path::new("/boot/vmlinuz"), "fallback kernel")?;
        let exp_i = open_in_test_root(&root_fd, Path::new("/boot/initrd"), "fallback initrd")?;
        let runner_src2 = open_in_test_root(&root_fd, Path::new(DEFAULT_RUNNER_PATH), "runner")?;
        let explicit = BootPlan::from_pinned(machine, &runner_src2, &exp_k, &exp_i)?;
        assert_eq!(explicit.composition_sha256(), plan.composition_sha256());

        Ok(())
    }
}
