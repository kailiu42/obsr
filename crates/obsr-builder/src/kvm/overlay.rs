// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    collections::HashMap,
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::FileExt as _,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_proto::builder::{PROTOCOL_MAJOR, PROTOCOL_MINOR};
use sha2::{Digest as _, Sha256};

use super::bundle::{Profile, RunnerProtocol, TRANSPORT, seal};
use crate::core::TrustedProfile;

const HEADER_BYTES: usize = 110;
const PATH_BYTES: u32 = 4096;
const MAX_METADATA_BYTES: u32 = 4096;
const MAX_ENTRIES: usize = 65_536;
const MAX_SYMLINK_HOPS: usize = 40;
const RUNNER: &str = "obsr/runner";
const PROFILE: &str = "obsr/profile";
const PROTOCOL: &str = "obsr/protocol";
const MODULE_TREES: [&str; 4] = [
    "lib/modules",
    "lib64/modules",
    "usr/lib/modules",
    "usr/lib64/modules",
];

#[derive(Debug)]
enum Entry {
    Directory,
    Regular { executable: bool },
    Symlink(String),
    Console,
}

#[derive(Debug)]
pub(super) struct ValidatedOverlay {
    pub(super) profile: TrustedProfile,
    pub(super) profile_sha256: [u8; 32],
}

pub(super) fn validate(file: &File, bytes: u64) -> Result<ValidatedOverlay> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(0))?;
    let mut offset = 0u64;
    let mut entries = HashMap::new();
    let mut profile: Option<(Profile, [u8; 32])> = None;
    let mut protocol: Option<RunnerProtocol> = None;
    loop {
        let mut header = [0; HEADER_BYTES];
        reader
            .read_exact(&mut header)
            .context("runner newc header/trailer is missing")?;
        ensure!(
            &header[..6] == b"070701",
            "runner overlay must use uncompressed newc"
        );
        let mut fields = [0u32; 13];
        for (field, raw) in fields.iter_mut().zip(header[6..].as_chunks::<8>().0) {
            ensure!(
                raw.iter().all(u8::is_ascii_hexdigit),
                "invalid runner newc field"
            );
            *field = u32::from_str_radix(std::str::from_utf8(raw)?, 16)?;
        }
        let [
            _,
            mode,
            uid,
            gid,
            links,
            _,
            len,
            _,
            _,
            major,
            minor,
            name_len,
            checksum,
        ] = fields;
        ensure!(
            (2..=PATH_BYTES).contains(&name_len) && checksum == 0,
            "invalid runner newc name size or checksum"
        );
        let mut name = vec![0; name_len as usize];
        reader.read_exact(&mut name)?;
        let name = name
            .strip_suffix(&[0])
            .context("runner newc name is not terminated")?;
        let name = std::str::from_utf8(name)?;
        offset += HEADER_BYTES as u64 + u64::from(name_len);
        zeroes(&mut reader, padding(offset))?;
        offset += padding(offset);
        let start = offset;
        let end = start + u64::from(len);
        offset = end + padding(end);
        ensure!(offset <= bytes, "truncated runner newc entry");
        if name == "TRAILER!!!" {
            ensure!(len == 0, "invalid runner newc trailer");
            zeroes(&mut reader, bytes - offset)?;
            break;
        }
        ensure!(
            entries.len() < MAX_ENTRIES && uid == 0 && gid == 0 && mode & 0o6000 == 0,
            "runner newc entry limit or ownership violation"
        );
        let name = name.strip_prefix("./").unwrap_or(name);
        let name = if name == "." { "" } else { name };
        ensure!(
            name.is_empty() || valid_path(name),
            "invalid runner archive path"
        );
        ensure!(
            name != "init"
                && !MODULE_TREES.into_iter().any(|tree| name == tree
                    || name
                        .strip_prefix(tree)
                        .is_some_and(|tail| tail.starts_with('/'))),
            "runner overlay cannot replace init or ship kernel modules"
        );
        let entry = match mode & 0o170000 {
            0o040000 if len == 0 => Entry::Directory,
            0o100000 if links == 1 => {
                let executable = mode & 0o111 != 0;
                match name {
                    RUNNER => {
                        ensure!(executable, "runner is not executable");
                        static_runner(file, start, u64::from(len))?;
                        reader.seek(SeekFrom::Start(end))?;
                    }
                    PROFILE => {
                        ensure!(
                            len <= MAX_METADATA_BYTES,
                            "runner /obsr/profile exceeds its 4096-byte limit"
                        );
                        let mut data = vec![0; len as usize];
                        reader.read_exact(&mut data)?;
                        let parsed: Profile =
                            serde_json::from_slice(&data).context("parse runner /obsr/profile")?;
                        let digest: [u8; 32] = Sha256::digest(&data).into();
                        ensure!(
                            profile.replace((parsed, digest)).is_none(),
                            "duplicate /obsr/profile in runner overlay"
                        );
                    }
                    PROTOCOL => {
                        ensure!(
                            len <= MAX_METADATA_BYTES,
                            "runner /obsr/protocol exceeds its 4096-byte limit"
                        );
                        let mut data = vec![0; len as usize];
                        reader.read_exact(&mut data)?;
                        let parsed: RunnerProtocol =
                            serde_json::from_slice(&data).context("parse runner /obsr/protocol")?;
                        validate_protocol(&parsed)?;
                        ensure!(
                            protocol.replace(parsed).is_none(),
                            "duplicate /obsr/protocol in runner overlay"
                        );
                    }
                    _ => {
                        reader.seek(SeekFrom::Start(end))?;
                    }
                }
                Entry::Regular { executable }
            }
            0o120000 if links == 1 && (1..PATH_BYTES).contains(&len) => {
                let mut target = vec![0; len as usize];
                reader.read_exact(&mut target)?;
                ensure!(
                    !target.iter().any(u8::is_ascii_control),
                    "invalid runner symlink target"
                );
                Entry::Symlink(String::from_utf8(target)?)
            }
            0o020000 if name == "dev/console" && links == 1 && (major, minor, len) == (5, 1, 0) => {
                Entry::Console
            }
            _ => bail!("unsupported entry type or hardlink in runner overlay"),
        };
        ensure!(
            !name.is_empty() || matches!(entry, Entry::Directory),
            "runner archive root is not a directory"
        );
        ensure!(
            entries.insert(name.to_owned(), entry).is_none(),
            "duplicate runner archive path"
        );
        zeroes(&mut reader, padding(end))?;
    }
    for path in entries.keys() {
        if let Some((parent, _)) = path.rsplit_once('/') {
            ensure!(
                matches!(entries.get(parent), Some(Entry::Directory)),
                "runner overlay requires explicit directory ancestors"
            );
        }
    }
    for name in [RUNNER, "obsr/modprobe", "obsr/mkfs.ext4"] {
        ensure!(
            matches!(entries.get(name), Some(Entry::Regular { executable: true })),
            "runner overlay is missing executable {name}"
        );
    }
    for name in ["usr/bin/rpm", "usr/bin/rpmdb", "usr/bin/chroot"] {
        validate_tool(&entries, name)?;
    }
    protocol.context("runner overlay is missing /obsr/protocol")?;
    let (profile, profile_sha256) = profile.context("runner overlay is missing /obsr/profile")?;
    Ok(ValidatedOverlay {
        profile: profile.trusted()?,
        profile_sha256,
    })
}

fn validate_protocol(protocol: &RunnerProtocol) -> Result<()> {
    ensure!(
        protocol.version == 1,
        "unsupported runner /obsr/protocol version {}",
        protocol.version
    );
    ensure!(
        protocol.transport == TRANSPORT
            && protocol.major == PROTOCOL_MAJOR
            && protocol.minor_min <= protocol.minor_max
            && (protocol.minor_min..=protocol.minor_max).contains(&PROTOCOL_MINOR),
        "runner requires an incompatible guest protocol"
    );
    Ok(())
}

fn valid_path(path: &str) -> bool {
    path.split('/')
        .all(|part| !matches!(part, "" | "." | "..") && !part.bytes().any(|b| b.is_ascii_control()))
}

fn validate_tool(entries: &HashMap<String, Entry>, name: &str) -> Result<()> {
    let mut pending: Vec<_> = name.rsplit('/').collect();
    let mut path = String::new();
    let mut hops = 0;
    while let Some(part) = pending.pop() {
        if matches!(part, "" | ".") {
            continue;
        }
        if part == ".." {
            ensure!(
                !path.is_empty(),
                "runner tool symlink escapes the overlay: {name}"
            );
            path.truncate(path.rfind('/').unwrap_or(0));
            continue;
        }
        let parent_len = path.len();
        if parent_len != 0 {
            path.push('/');
        }
        path.push_str(part);
        let entry = entries
            .get(&path)
            .with_context(|| format!("runner overlay is missing executable {name}: no {path}"))?;
        if let Entry::Symlink(target) = entry {
            hops += 1;
            ensure!(
                hops <= MAX_SYMLINK_HOPS,
                "runner tool has too many symlinks: {name}"
            );
            if target.starts_with('/') {
                path.clear();
            } else {
                path.truncate(parent_len);
            }
            pending.extend(target.rsplit('/'));
        }
    }
    ensure!(
        matches!(
            entries.get(&path),
            Some(Entry::Regular { executable: true })
        ),
        "runner overlay is missing executable {name}"
    );
    Ok(())
}

fn static_runner(file: &File, offset: u64, len: u64) -> Result<()> {
    let mut header = [0; 64];
    ensure!(len >= header.len() as u64, "truncated ELF runner");
    file.read_exact_at(&mut header, offset)?;
    let machine = match std::env::consts::ARCH {
        "x86_64" => 62,
        "aarch64" => 183,
        _ => bail!("unsupported native runner architecture"),
    };
    let le16 = |n| u16::from_le_bytes([header[n], header[n + 1]]);
    let phoff = u64::from_le_bytes(header[32..40].try_into()?);
    let count = le16(56);
    ensure!(
        &header[..7] == b"\x7fELF\x02\x01\x01"
            && matches!(le16(16), 2 | 3)
            && le16(18) == machine
            && le16(54) == 56
            && (1..=1024).contains(&count)
            && phoff
                .checked_add(u64::from(count) * 56)
                .is_some_and(|end| end <= len),
        "runner must be a native ELF64 executable"
    );
    let mut load = false;
    for index in 0..u64::from(count) {
        let mut kind = [0; 4];
        file.read_exact_at(&mut kind, offset + phoff + index * 56)?;
        match u32::from_le_bytes(kind) {
            1 => load = true,
            3 => bail!("runner must be statically linked (unexpected ELF interpreter)"),
            _ => (),
        }
    }
    ensure!(load, "runner has no loadable segment");
    Ok(())
}

const fn padding(bytes: u64) -> u64 {
    (4 - bytes % 4) % 4
}

fn zeroes(reader: &mut impl Read, mut count: u64) -> Result<()> {
    let mut buf = [0; 4096];
    while count > 0 {
        let n = count.min(buf.len() as u64) as usize;
        reader.read_exact(&mut buf[..n])?;
        ensure!(
            buf[..n].iter().all(|&b| b == 0),
            "nonzero newc padding or trailing data"
        );
        count -= n as u64;
    }
    Ok(())
}

pub(super) fn validate_initrd(initrd: &File) -> Result<()> {
    let bytes = initrd.metadata()?.len();
    let mut magic = [0; 6];
    ensure!(bytes >= magic.len() as u64, "truncated kernel initrd");
    initrd.read_exact_at(&mut magic, 0)?;
    ensure!(
        matches!(&magic, b"070701" | b"070702" | b"\xfd7zXZ\0")
            || magic.starts_with(b"\x1f\x8b")
            || magic.starts_with(b"\x28\xb5\x2f\xfd")
            || magic.starts_with(b"BZh")
            || magic.starts_with(b"\x02\x21\x4c\x18")
            || magic.starts_with(b"\x89LZO\0\r")
            || magic.starts_with(b"\x5d\0\0"),
        "unsupported kernel initramfs format"
    );
    Ok(())
}

pub(super) fn combine(initrd: &File, overlay: &File, overlay_bytes: u64) -> Result<u64> {
    let bytes = initrd.metadata()?.len();
    let final_len = bytes
        .checked_add(padding(bytes))
        .and_then(|n| n.checked_add(overlay_bytes))
        .context("combined initramfs length overflow")?;
    let mut out = initrd;
    out.seek(SeekFrom::Start(bytes))?;
    out.write_all(&[0; 3][..padding(bytes) as usize])?;
    let mut offset = 0;
    let mut buf = [0u8; 32 * 1024];
    while offset < overlay_bytes {
        let n = (overlay_bytes - offset).min(buf.len() as u64) as usize;
        overlay.read_exact_at(&mut buf[..n], offset)?;
        out.write_all(&buf[..n])?;
        offset += n as u64;
    }
    seal(initrd)?;
    Ok(final_len)
}

#[cfg(test)]
mod tests {
    use std::env::consts::ARCH;

    use flate2::{Compression, read::GzDecoder, write::GzEncoder};
    use serde_json::{Value, json};

    use super::*;
    use crate::kvm::bundle::boot_memfd;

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

    fn elf_for(machine: u16) -> [u8; 120] {
        let mut elf = [0u8; 120];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 2;
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        elf[32] = 64;
        elf[54] = 56;
        elf[56] = 1;
        elf[64] = 1;
        elf
    }

    fn default_profile(arch: &str) -> Value {
        json!({
            "id": "native",
            "bootstrap_id": "rpm",
            "architecture": arch,
            "bootstrap_sha256": "05".repeat(32),
        })
    }

    fn default_protocol() -> Value {
        json!({
            "version": 1,
            "transport": TRANSPORT,
            "major": PROTOCOL_MAJOR,
            "minor_min": PROTOCOL_MINOR,
            "minor_max": PROTOCOL_MINOR,
        })
    }

    fn build_overlay(
        machine: u16,
        profile: Option<&[u8]>,
        protocol: Option<&[u8]>,
        extra: &[(&str, u32, &[u8])],
    ) -> Result<Vec<u8>> {
        let mut cpio = Vec::new();
        for dir in [
            ".",
            "./obsr",
            "./usr",
            "./usr/bin",
            "./usr/libexec",
            "./usr/libexec/inner",
        ] {
            newc(&mut cpio, dir, 0o040755, &[])?;
        }
        newc(&mut cpio, "./obsr/runner", 0o100755, &elf_for(machine))?;
        if let Some(bytes) = profile {
            newc(&mut cpio, "./obsr/profile", 0o100644, bytes)?;
        }
        if let Some(bytes) = protocol {
            newc(&mut cpio, "./obsr/protocol", 0o100644, bytes)?;
        }
        for name in [
            "obsr/modprobe",
            "obsr/mkfs.ext4",
            "usr/bin/rpm-real",
            "usr/rpmdb-real",
            "usr/bin/chroot",
        ] {
            newc(&mut cpio, name, 0o100755, b"tool")?;
        }
        newc(&mut cpio, "bin", 0o120777, b"usr/bin")?;
        newc(&mut cpio, "usr/bin/rpm", 0o120777, b"/bin/rpm-real")?;
        newc(&mut cpio, "alias", 0o120777, b"usr/libexec/inner")?;
        newc(
            &mut cpio,
            "usr/bin/rpmdb",
            0o120777,
            b"../../alias/../../rpmdb-real",
        )?;
        for &(name, mode, body) in extra {
            newc(&mut cpio, name, mode, body)?;
        }
        newc(&mut cpio, "TRAILER!!!", 0, &[])?;
        Ok(cpio)
    }

    fn to_memfd(bytes: &[u8]) -> Result<File> {
        let mut file = boot_memfd("test-overlay")?;
        file.write_all(bytes)?;
        Ok(file)
    }

    #[test]
    fn accepts_packaged_tools_with_directory_aliases_and_parent_components() -> Result<()> {
        let machine = match ARCH {
            "x86_64" => 62,
            "aarch64" => 183,
            _ => return Ok(()),
        };
        let profile_bytes = serde_json::to_vec(&default_profile(ARCH))?;
        let protocol_bytes = serde_json::to_vec(&default_protocol())?;
        let cpio = build_overlay(machine, Some(&profile_bytes), Some(&protocol_bytes), &[])?;
        let overlay = to_memfd(&cpio)?;
        let validated = validate(&overlay, cpio.len() as u64)?;
        assert_eq!(validated.profile.id, "native");
        assert_eq!(validated.profile.architecture, ARCH);
        assert_eq!(
            validated.profile_sha256,
            <[u8; 32]>::from(Sha256::digest(&profile_bytes))
        );
        Ok(())
    }

    #[test]
    fn rejects_missing_duplicate_oversized_or_incompatible_metadata_and_arch() -> Result<()> {
        let (machine, wrong_machine) = match ARCH {
            "x86_64" => (62, 183),
            "aarch64" => (183, 62),
            _ => return Ok(()),
        };
        let profile_bytes = serde_json::to_vec(&default_profile(ARCH))?;
        let protocol_bytes = serde_json::to_vec(&default_protocol())?;

        // Missing /obsr/profile
        let missing_profile = build_overlay(machine, None, Some(&protocol_bytes), &[])?;
        assert!(
            validate(&to_memfd(&missing_profile)?, missing_profile.len() as u64)
                .unwrap_err()
                .to_string()
                .contains("/obsr/profile")
        );

        // Missing /obsr/protocol
        let missing_protocol = build_overlay(machine, Some(&profile_bytes), None, &[])?;
        assert!(
            validate(&to_memfd(&missing_protocol)?, missing_protocol.len() as u64)
                .unwrap_err()
                .to_string()
                .contains("/obsr/protocol")
        );

        // Duplicate /obsr/profile and /obsr/protocol
        for dup in [
            ("obsr/profile", &profile_bytes[..]),
            ("obsr/protocol", &protocol_bytes[..]),
        ] {
            let duplicated = build_overlay(
                machine,
                Some(&profile_bytes),
                Some(&protocol_bytes),
                &[(dup.0, 0o100644, dup.1)],
            )?;
            assert!(
                validate(&to_memfd(&duplicated)?, duplicated.len() as u64).is_err(),
                "accepted duplicate {}",
                dup.0
            );
        }

        // Oversized /obsr/protocol (>4096 B)
        let huge = vec![b' '; 4097];
        let oversized = build_overlay(machine, Some(&profile_bytes), Some(&huge), &[])?;
        assert!(
            validate(&to_memfd(&oversized)?, oversized.len() as u64)
                .unwrap_err()
                .to_string()
                .contains("4096")
        );

        // Incompatible protocol version, transport, major, minor range
        for bad_proto in [
            json!({"version": 2, "transport": TRANSPORT, "major": PROTOCOL_MAJOR, "minor_min": PROTOCOL_MINOR, "minor_max": PROTOCOL_MINOR}),
            json!({"version": 1, "transport": "wrong", "major": PROTOCOL_MAJOR, "minor_min": PROTOCOL_MINOR, "minor_max": PROTOCOL_MINOR}),
            json!({"version": 1, "transport": TRANSPORT, "major": PROTOCOL_MAJOR + 1, "minor_min": PROTOCOL_MINOR, "minor_max": PROTOCOL_MINOR}),
            json!({"version": 1, "transport": TRANSPORT, "major": PROTOCOL_MAJOR, "minor_min": PROTOCOL_MINOR + 1, "minor_max": PROTOCOL_MINOR + 2}),
            json!({"version": 1, "transport": TRANSPORT, "major": PROTOCOL_MAJOR, "minor_min": PROTOCOL_MINOR + 1, "minor_max": PROTOCOL_MINOR}),
        ] {
            let bytes = serde_json::to_vec(&bad_proto)?;
            let cpio = build_overlay(machine, Some(&profile_bytes), Some(&bytes), &[])?;
            assert!(
                validate(&to_memfd(&cpio)?, cpio.len() as u64).is_err(),
                "accepted bad protocol {bad_proto}"
            );
        }

        // Wrong ELF ISA
        let wrong_elf = build_overlay(
            wrong_machine,
            Some(&profile_bytes),
            Some(&protocol_bytes),
            &[],
        )?;
        assert!(validate(&to_memfd(&wrong_elf)?, wrong_elf.len() as u64).is_err());

        // Wrong profile architecture
        let wrong_arch = serde_json::to_vec(&default_profile("s390x"))?;
        let wrong_profile = build_overlay(machine, Some(&wrong_arch), Some(&protocol_bytes), &[])?;
        assert!(validate(&to_memfd(&wrong_profile)?, wrong_profile.len() as u64).is_err());
        Ok(())
    }

    #[test]
    fn tool_hop_limit_includes_directory_aliases() -> Result<()> {
        let mut entries = HashMap::from([
            ("tools".into(), Entry::Directory),
            ("tools/rpm".into(), Entry::Regular { executable: true }),
        ]);
        for hop in 1..40 {
            entries.insert(hop.to_string(), Entry::Symlink((hop + 1).to_string()));
        }
        entries.insert("40".into(), Entry::Symlink("tools".into()));
        validate_tool(&entries, "1/rpm")?;
        entries.insert("alias".into(), Entry::Symlink("1".into()));
        assert!(
            validate_tool(&entries, "alias/rpm")
                .expect_err("more than 40 symlinks")
                .to_string()
                .contains("too many symlinks")
        );
        Ok(())
    }

    #[test]
    fn combination_preserves_compressed_members_and_appends_at_aligned_offset() -> Result<()> {
        let overlay_bytes = b"070701host-managed-runner";
        let mut overlay = boot_memfd("test-overlay")?;
        overlay.write_all(overlay_bytes)?;
        for extra in 0..4 {
            let input = [b'.'; 17];
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&input)?;
            let mut encoded = encoder.finish()?;
            let compressed_len = encoded.len();
            encoded.extend_from_slice(&[0; 3][..extra]);
            let original_len = encoded.len();
            let mut initrd = boot_memfd("test-initrd")?;
            initrd.write_all(&encoded)?;
            let combined_len = combine(&initrd, &overlay, overlay_bytes.len() as u64)?;
            let overlay_start = original_len.next_multiple_of(4);
            let mut combined = vec![0; usize::try_from(combined_len)?];
            initrd.read_exact_at(&mut combined, 0)?;
            assert_eq!(&combined[..original_len], encoded);
            assert!(
                combined[original_len..overlay_start]
                    .iter()
                    .all(|&byte| byte == 0)
            );
            assert_eq!(&combined[overlay_start..], overlay_bytes);
            let mut data = Vec::new();
            GzDecoder::new(&combined[..compressed_len]).read_to_end(&mut data)?;
            assert_eq!(data, input);
            assert!(initrd.write_all(b"late mutation").is_err());
        }
        let mut invalid = boot_memfd("test-invalid-initrd")?;
        invalid.write_all(b"not an initramfs")?;
        assert!(validate_initrd(&invalid).is_err());
        Ok(())
    }
}
