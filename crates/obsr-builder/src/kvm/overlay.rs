// SPDX-License-Identifier: GPL-2.0-or-later

use std::{borrow::Cow, collections::BTreeMap, fs::File, io, os::unix::fs::FileExt as _};

use anyhow::{Context as _, Result, ensure};
use sha2::{Digest as _, Sha256};

const HEADER_BYTES: u64 = 110;
const DIRECTORY: u32 = 0o040755;
const FILE: u32 = 0o100644;
const EXECUTABLE: u32 = 0o100755;
const SYMLINK: u32 = 0o120777;

struct Entry<'a> {
    mode: u32,
    bytes: Cow<'a, [u8]>,
}

/// Inode numbers and record order are derived entirely from the member names.
#[derive(Default)]
pub(super) struct Archive<'a>(BTreeMap<String, Entry<'a>>);

#[derive(Debug, thiserror::Error)]
#[error("append boot overlay")]
pub(super) struct OutputError(#[source] io::Error);

impl<'a> Archive<'a> {
    pub(super) fn file(&mut self, path: &str, bytes: &'a [u8], executable: bool) -> Result<()> {
        self.insert(
            path,
            Entry {
                mode: if executable { EXECUTABLE } else { FILE },
                bytes: Cow::Borrowed(bytes),
            },
        )
    }

    pub(super) fn symlink(&mut self, path: &str, target: &str) -> Result<()> {
        ensure!(
            target.starts_with("obsr/tools/") && safe_path(target),
            "invalid private tool alias: {target}"
        );
        let mut bytes = Vec::with_capacity(target.len() + 1);
        bytes.push(b'/');
        bytes.extend_from_slice(target.as_bytes());
        self.insert(
            path,
            Entry {
                mode: SYMLINK,
                bytes: Cow::Owned(bytes),
            },
        )
    }

    fn insert(&mut self, path: &str, entry: Entry<'a>) -> Result<()> {
        ensure!(
            path.starts_with("obsr/") && path.len() < 4096 && safe_path(path),
            "invalid private newc path: {path}"
        );
        let mut prefix = path;
        while let Some((dir, _)) = prefix.rsplit_once('/') {
            let entry = self.0.entry(dir.to_owned()).or_insert(Entry {
                mode: DIRECTORY,
                bytes: Cow::Borrowed(&[]),
            });
            ensure!(
                entry.mode == DIRECTORY,
                "newc ancestor is not a directory: {dir}"
            );
            prefix = dir;
        }
        if let Some(existing) = self.0.get(path) {
            ensure!(
                existing.mode == entry.mode && existing.bytes == entry.bytes,
                "conflicting newc members: {path}"
            );
        } else {
            self.0.insert(path.to_owned(), entry);
        }
        Ok(())
    }

    pub(super) fn append(&self, initrd: &File, grant: u64) -> Result<([u8; 32], u64)> {
        let raw_len = file_len(initrd).map_err(OutputError)?;
        let pad = padding(raw_len);
        let trailer = Entry {
            mode: 0,
            bytes: Cow::Borrowed(&[]),
        };
        let entries = self
            .0
            .iter()
            .map(|(path, item)| (path.as_str(), item))
            .chain([("TRAILER!!!", &trailer)]);
        let len = entries.clone().try_fold(0u64, |total, (path, item)| {
            let name = HEADER_BYTES + path.len() as u64 + 1;
            let size = u64::from(u32::try_from(item.bytes.len())?);
            total
                .checked_add(name + padding(name) + size + padding(size))
                .context("boot overlay size overflow")
        })?;
        let appended = len.checked_add(pad).context("boot overlay size overflow")?;
        ensure!(appended <= grant, "boot overlay exceeds staging grant");
        raw_len
            .checked_add(appended)
            .context("combined initramfs size overflow")?;
        initrd
            .write_all_at(&[0; 3][..pad as usize], raw_len)
            .map_err(OutputError)?;
        let mut offset = raw_len + pad;
        let mut hash = Sha256::new();
        let mut write = |bytes: &[u8]| -> Result<()> {
            initrd.write_all_at(bytes, offset).map_err(OutputError)?;
            offset += bytes.len() as u64;
            hash.update(bytes);
            Ok(())
        };
        for (index, (path, item)) in entries.enumerate() {
            let ino = u32::try_from(index + 1)?;
            let links = if item.mode == DIRECTORY { 2 } else { 1 };
            let name = path.len() + 1;
            let size = item.bytes.len();
            let mode = item.mode;
            let header = format!(
                "070701{ino:08x}{mode:08x}0000000000000000{links:08x}00000000{size:08x}00000000000000000000000000000000{name:08x}00000000"
            );
            write(header.as_bytes())?;
            write(path.as_bytes())?;
            write(&[0; 4][..1 + padding(HEADER_BYTES + name as u64) as usize])?;
            write(&item.bytes)?;
            write(&[0; 3][..padding(size as u64) as usize])?;
        }
        Ok((hash.finalize().into(), len))
    }
}

pub(super) fn safe_path(path: &str) -> bool {
    path.split('/').all(|part| {
        !matches!(part, "" | "." | "..")
            && part.len() <= 255
            && !part.bytes().any(|byte| byte.is_ascii_control())
    })
}

const fn padding(bytes: u64) -> u64 {
    (4 - bytes % 4) % 4
}

fn file_len(file: &File) -> io::Result<u64> {
    let size = rustix::fs::fstat(file)?.st_size;
    u64::try_from(size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative initrd size"))
}

pub(super) fn validate_initrd(initrd: &File) -> Result<()> {
    let bytes = file_len(initrd)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn writes_same_overlay_regardless_of_insert_order_after_padding_raw_initrd() -> Result<()> {
        let compose = |names: [&str; 2]| -> Result<_> {
            let mut file = tempfile::tempfile()?;
            file.write_all(b"raw")?;
            let mut archive = Archive::default();
            for path in names {
                archive.file(path, path.as_bytes(), true)?;
            }
            let (digest, bytes) = archive.append(&file, 4096)?;
            let mut output = vec![0; file_len(&file)? as usize];
            file.read_exact_at(&mut output, 0)?;
            assert_eq!(&output[..10], b"raw\0\x30\x37\x30\x37\x30\x31");
            assert_eq!(&output[114..119], b"obsr\0");
            assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&output[4..])));
            assert_eq!(bytes as usize, output.len() - 4);
            Ok(output)
        };
        assert_eq!(
            compose(["obsr/tools/b", "obsr/a"])?,
            compose(["obsr/a", "obsr/tools/b"])?
        );
        Ok(())
    }

    #[test]
    fn insufficient_grant_leaves_raw_initrd_unchanged() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        file.write_all(b"raw")?;
        let mut archive = Archive::default();
        archive.file("obsr/runner", b"agent", true)?;
        assert!(archive.append(&file, 1).is_err());
        assert_eq!(file.metadata()?.len(), 3);
        Ok(())
    }
}
