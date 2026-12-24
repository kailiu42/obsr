// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    collections::HashMap,
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::FileExt as _,
};

use anyhow::{Context as _, Result, bail, ensure};
use sha2::{Digest as _, Sha256};

use super::bundle::{Profile, seal};

const HEADER_BYTES: usize = 110;
const PATH_BYTES: u32 = 4096;
const MAX_ENTRIES: usize = 65_536;
const MAX_SYMLINK_HOPS: usize = 40;
const RUNNER: &str = "obsr/runner";
const PROFILE: &str = "obsr/profile";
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

pub(super) fn validate(file: &File, bytes: u64, profile: &Profile) -> Result<[u8; 32]> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(0))?;
    let mut offset = 0u64;
    let mut entries = HashMap::new();
    let mut profile_sha256 = None;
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
                        ensure!(len <= 4096, "runner profile exceeds its limit");
                        let mut data = vec![0; len as usize];
                        reader.read_exact(&mut data)?;
                        ensure!(
                            serde_json::from_slice::<Profile>(&data)? == *profile,
                            "overlay profile differs from the signed runner profile"
                        );
                        profile_sha256 = Some(Sha256::digest(&data).into());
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
    profile_sha256.context("runner overlay is missing its signed profile")
}

fn valid_path(path: &str) -> bool {
    path.split('/')
        .all(|part| !matches!(part, "" | "." | "..") && !part.bytes().any(|b| b.is_ascii_control()))
}

fn validate_tool(entries: &HashMap<String, Entry>, name: &str) -> Result<()> {
    let mut pending: Vec<_> = name.rsplit('/').collect();
    let mut path = String::new();
    let mut hops = 0;
    // Expand links before processing the remaining components, as overlay.py does.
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
    use std::{
        fs,
        os::unix::fs::{PermissionsExt as _, symlink},
        process::Command,
    };

    use flate2::{Compression, read::GzDecoder, write::GzEncoder};

    use super::*;
    use crate::kvm::bundle::boot_memfd;

    #[test]
    fn accepts_packaged_tools_with_directory_aliases_and_parent_components() -> Result<()> {
        let arch = std::env::consts::ARCH;
        let machine = match arch {
            "x86_64" => 62,
            "aarch64" => 183,
            _ => return Ok(()),
        };
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("usr/bin"))?;
        fs::create_dir_all(root.join("usr/libexec/inner"))?;
        symlink("usr/bin", root.join("bin"))?;
        symlink("/bin/rpm-real", root.join("usr/bin/rpm"))?;
        symlink("usr/libexec/inner", root.join("alias"))?;
        symlink("../../alias/../../rpmdb-real", root.join("usr/bin/rpmdb"))?;
        for name in ["usr/bin/rpm-real", "usr/rpmdb-real", "usr/bin/chroot"] {
            let path = root.join(name);
            fs::write(&path, b"tool fixture")?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }

        let runner = dir.path().join("runner");
        let mut elf = [0; 120];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 2;
        elf[18] = machine;
        elf[32] = 64;
        elf[54] = 56;
        elf[56] = 1;
        elf[64] = 1;
        fs::write(&runner, elf)?;
        let profile_path = dir.path().join("profile");
        let profile_data = serde_json::to_vec(&serde_json::json!({
            "id": "native",
            "bootstrap_id": "rpm",
            "architecture": arch,
            "bootstrap_sha256": "05".repeat(32),
        }))?;
        fs::write(&profile_path, &profile_data)?;
        let profile: Profile = serde_json::from_slice(&profile_data)?;

        let overlay = boot_memfd("test-packaged-overlay")?;
        let output = Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../obsr-guest-agent/bundle/overlay.py"
            ))
            .arg(&root)
            .arg(&runner)
            .arg(&profile_path)
            .arg(root.join("usr/bin/chroot"))
            .arg(root.join("usr/bin/chroot"))
            .stdout(overlay.try_clone()?)
            .output()
            .context("run overlay.py with test tooling")?;
        assert!(
            output.status.success(),
            "overlay.py failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            validate(&overlay, overlay.metadata()?.len(), &profile)?,
            <[u8; 32]>::from(Sha256::digest(&profile_data))
        );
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
        let overlay_bytes = b"070701signed-runner";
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
