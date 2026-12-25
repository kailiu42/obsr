// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    fs,
    io::{self, Write as _},
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};

fn newc(data: &mut Vec<u8>, name: &str, mode: u32, content: &[u8]) -> io::Result<()> {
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

pub(super) fn runner_archive(arch: &str, profile_id: &str) -> io::Result<Vec<u8>> {
    let profile = format!(
        r#"{{"id":"{profile_id}","bootstrap_id":"rpm","bootstrap_sha256":"{}","architecture":"{arch}"}}"#,
        "05".repeat(32)
    );
    let protocol =
        r#"{"version":1,"transport":"af-vsock-3lane-v1","major":1,"minor_min":0,"minor_max":0}"#;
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
    newc(&mut cpio, "./obsr/profile", 0o100644, profile.as_bytes())?;
    newc(&mut cpio, "./obsr/protocol", 0o100644, protocol.as_bytes())?;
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

pub(super) fn kernel_image(arch: &str, tag: u8) -> Vec<u8> {
    let mut kernel = vec![0u8; 4096];
    if arch == "x86_64" {
        kernel[0x1fe..0x200].copy_from_slice(&[0x55, 0xaa]);
        kernel[0x202..0x208].copy_from_slice(b"HdrS\x0c\x02");
        kernel[0x211] = 1;
        kernel[0x236..0x238].copy_from_slice(&[1, 0]);
    } else {
        kernel[0x38..0x3c].copy_from_slice(b"ARM\x64");
    }
    kernel[4095] = tag;
    kernel
}

fn initrd_image(extra_file: Option<&str>) -> io::Result<Vec<u8>> {
    let mut initrd = Vec::new();
    if let Some(name) = extra_file {
        newc(&mut initrd, name, 0o100644, b"initrd-marker")?;
    }
    newc(&mut initrd, "TRAILER!!!", 0, &[])?;
    Ok(initrd)
}

/// Synthesize a valid host-managed runner archive, kernel, and initrd under `root`.
///
/// The synthetic images satisfy `BootPlan` validation without calling bundle scripts,
/// and are not bootable.
pub fn install(
    root: &Path,
    arch: &str,
    profile_id: &str,
    kernel_tag: u8,
    initrd_extra: Option<&str>,
) -> io::Result<(PathBuf, PathBuf, PathBuf)> {
    let runner = root.join("native-runner.cpio");
    let kernel = root.join("kernel");
    let initrd = root.join("initrd");
    fs::write(&runner, runner_archive(arch, profile_id)?)?;
    fs::write(&kernel, kernel_image(arch, kernel_tag))?;
    fs::write(&initrd, initrd_image(initrd_extra)?)?;
    for path in [&runner, &kernel, &initrd] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    Ok((runner, kernel, initrd))
}
