// SPDX-License-Identifier: GPL-2.0-or-later

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    net::Shutdown,
    os::{
        fd::OwnedFd,
        unix::{net::UnixStream, process::CommandExt as _},
    },
    process::{Command, ExitStatus, Stdio},
    time::Duration,
};

use anyhow::{Context as _, Result};
use obsr_builder::kvm::extract::CHILD_ARG;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn entry(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) -> Result<()> {
    let inode = out.len();
    write!(
        out,
        "070701{inode:08x}{mode:08x}00000000000000000000000100000000{:08x}00000000000000000000000000000000{:08x}00000000",
        data.len(),
        name.len() + 1,
    )?;
    out.extend(name.bytes());
    out.push(0);
    out.resize(out.len().next_multiple_of(4), 0);
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
    Ok(())
}

fn project_initrd(mkfs: bool) -> Result<Vec<u8>> {
    // Small ELF headers suffice here: this tests selection and composition,
    // not executing the (already trusted by its project) guest tools.
    let mut elf = [0_u8; 121];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16] = 2;
    let machine = if cfg!(target_arch = "x86_64") {
        62_u16
    } else {
        183
    };
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    elf[20] = 1;
    elf[32] = 64;
    elf[52] = 64;
    elf[54] = 56;
    elf[56] = 1;
    elf[64] = 1; // PT_LOAD
    elf[68] = 5; // PF_X | PF_R
    elf[96] = 121; // p_filesz
    elf[104] = 121; // p_memsz
    let mut image = Vec::new();
    for name in ["usr", "usr/sbin"] {
        entry(&mut image, name, 0o040755, &[])?;
    }
    entry(&mut image, "usr/sbin/modprobe", 0o100755, &elf)?;
    if mkfs {
        entry(&mut image, "usr/sbin/mkfs.ext4", 0o100755, &elf)?;
    }
    entry(&mut image, "TRAILER!!!", 0, &[])?;
    Ok(image)
}

fn compose(raw: &[u8], fresh_root: bool) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut initrd = tempfile::tempfile()?;
    initrd.write_all(raw)?;
    let (mut channel, child_channel) = UnixStream::pair()?;
    channel.set_write_timeout(Some(Duration::from_secs(10)))?;
    channel.set_read_timeout(Some(Duration::from_secs(10)))?;
    let grant = 16 * 1024 * 1024;
    let agent = include_bytes!(env!("OBSR_EMBEDDED_AGENT"));
    // Cargo may keep jobserver FDs open for the test executable. The worker's
    // restricted child deliberately rejects unexpected inherited descriptors.
    let mut cmd = Command::new("/bin/bash");
    cmd.args([
        "-c",
        r#"
            for entry in /proc/self/fd/*; do
                fd=${entry##*/}
                if (( fd > 2 )); then
                    exec {fd}>&-
                fi
            done
            exec "$@"
        "#,
        "obsr-boot-material-test",
        env!("CARGO_BIN_EXE_obsr-worker"),
        CHILD_ARG,
    ])
    .arg("material")
    .arg(std::process::id().to_string())
    .arg((192_u64 * 1024 * 1024).to_string())
    .arg((raw.len() + grant).to_string())
    .env_clear()
    .stdin(Stdio::from(OwnedFd::from(child_channel)))
    .stdout(Stdio::from(File::open("/dev/null")?))
    .stderr(Stdio::from(initrd.try_clone()?));
    if rustix::process::geteuid().is_root() {
        cmd.uid(65_534).gid(65_534);
    }
    let metadata =
        serde_json::to_vec(&json!({"candidates": [], "grant": grant, "fresh_root": fresh_root}))?;
    let mut child = cmd.spawn()?;
    drop(cmd);
    let exchange = (|| -> Result<Vec<u8>> {
        channel.write_all(&(metadata.len() as u32).to_le_bytes())?;
        channel.write_all(&metadata)?;
        channel.write_all(agent)?;
        channel.shutdown(Shutdown::Write)?;
        let mut reply = Vec::new();
        channel.take(8192).read_to_end(&mut reply)?;
        Ok(reply)
    })();
    if exchange.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let mut contents = Vec::new();
    initrd.seek(SeekFrom::Start(0))?;
    initrd.read_to_end(&mut contents)?;
    Ok((status, exchange?, contents))
}

#[test]
fn restricted_child_reuses_existing_tools_without_project_rpm_extraction() -> Result<()> {
    let raw = project_initrd(true)?;
    let (status, reply, contents) = compose(&raw, true)?;
    assert!(
        status.success(),
        "{status}: {}",
        String::from_utf8_lossy(&reply)
    );
    let overlay = contents
        .strip_prefix(raw.as_slice())
        .context("project archive altered")?;
    let reply: Value = serde_json::from_slice(&reply)?;
    assert_eq!(
        reply["overlay_sha256"],
        json!(Sha256::digest(overlay).as_slice())
    );
    assert_eq!(reply["agent_rpm_sha256"], Value::Null);
    assert!(
        overlay
            .windows(b"/usr/sbin/modprobe".len())
            .any(|v| v == b"/usr/sbin/modprobe")
    );
    assert!(
        overlay
            .windows(b"/usr/sbin/mkfs.ext4".len())
            .any(|v| v == b"/usr/sbin/mkfs.ext4")
    );
    assert!(
        !overlay
            .windows(b"obsr/tools/".len())
            .any(|v| v == b"obsr/tools/")
    );
    Ok(())
}

#[test]
fn restricted_child_requires_mkfs_only_when_creating_a_root() -> Result<()> {
    let raw = project_initrd(false)?;
    let (status, reply, contents) = compose(&raw, true)?;
    assert_eq!(
        status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&reply)
    );
    assert!(str::from_utf8(&reply)?.contains("mkfs.ext4"));
    assert_eq!(
        contents, raw,
        "invalid boot input must not add a partial overlay"
    );

    let (status, reply, contents) = compose(&raw, false)?;
    assert!(
        status.success(),
        "{status}: {}",
        String::from_utf8_lossy(&reply)
    );
    assert!(contents.len() > raw.len());
    Ok(())
}
