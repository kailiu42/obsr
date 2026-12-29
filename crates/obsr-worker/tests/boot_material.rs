// SPDX-License-Identifier: GPL-2.0-or-later

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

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
use obsr_proto::builder::v1::RecipeFormat;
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

fn project_initrd() -> Result<Vec<u8>> {
    let mut image = Vec::new();
    entry(&mut image, "sbin", 0o040755, &[])?;
    entry(&mut image, "sbin/modprobe", 0o100755, b"project kmod")?;
    entry(&mut image, "sbin/mkfs.ext4", 0o100755, b"project mkfs")?;
    entry(&mut image, "TRAILER!!!", 0, &[])?;
    image.push(0); // The input can end at an unaligned offset.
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
    let metadata = serde_json::to_vec(&json!({
        "candidate": null,
        "format": RecipeFormat::Rpm as i32,
        "grant": grant,
        "fresh_root": fresh_root,
    }))?;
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
fn restricted_child_adds_only_the_runner_profile_and_tool_descriptor() -> Result<()> {
    let raw = project_initrd()?;
    for (fresh, expected_formatter) in [(true, json!("/sbin/mkfs.ext4")), (false, Value::Null)] {
        let (status, reply, contents) = compose(&raw, fresh)?;
        assert!(
            status.success(),
            "{status}: {}",
            String::from_utf8_lossy(&reply)
        );
        let overlay = contents
            .strip_prefix(raw.as_slice())
            .context("project archive altered")?
            .strip_prefix(&[0; 3])
            .context("missing archive alignment")?;
        let reply: Value = serde_json::from_slice(&reply)?;
        assert_eq!(
            reply["overlay_sha256"],
            json!(Sha256::digest(overlay).as_slice())
        );
        assert_eq!(reply["overlay_bytes"], json!(overlay.len()));
        assert_eq!(reply["agent_object_sha256"], Value::Null);

        let fields = |header: &[u8], offset: usize| -> Result<usize> {
            Ok(usize::from_str_radix(
                str::from_utf8(&header[offset..offset + 8])?,
                16,
            )?)
        };
        let mut members = Vec::new();
        let mut offset = 0;
        loop {
            let header = &overlay[offset..offset + 110];
            assert_eq!(&header[..6], b"070701");
            offset += header.len();
            let name_end = offset + fields(header, 94)?;
            let name = str::from_utf8(&overlay[offset..name_end - 1])?;
            offset = name_end.next_multiple_of(4);
            let data_end = offset + fields(header, 54)?;
            if name == "TRAILER!!!" {
                assert_eq!(data_end, overlay.len());
                break;
            }
            members.push(name);
            if name == "obsr/early-tools" {
                assert_eq!(
                    serde_json::from_slice::<Value>(&overlay[offset..data_end])?,
                    json!({"modprobe": "/sbin/modprobe", "mkfs_ext4": expected_formatter})
                );
            }
            offset = data_end.next_multiple_of(4);
        }
        assert_eq!(
            members,
            ["obsr", "obsr/early-tools", "obsr/profile", "obsr/runner"]
        );
    }
    Ok(())
}

#[test]
fn restricted_child_classifies_unsupported_initramfs_as_project_input() -> Result<()> {
    let raw = b"not an initramfs";
    let (status, reply, contents) = compose(raw, true)?;
    assert_eq!(
        status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&reply)
    );
    assert!(str::from_utf8(&reply)?.contains("unsupported kernel initramfs"));
    assert_eq!(
        contents, raw,
        "invalid boot input must not add a partial overlay"
    );
    Ok(())
}
