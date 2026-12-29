// SPDX-License-Identifier: GPL-2.0-or-later

use std::{fs::File, io, os::unix::fs::FileExt as _};

use anyhow::{Result, ensure};

pub(super) const INITRD_MAX_BYTES: u64 = 512 * 1024 * 1024;

pub(super) fn file_len(file: &File) -> io::Result<u64> {
    let size = rustix::fs::fstat(file)?.st_size;
    u64::try_from(size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative initrd size"))
}

/// Recognize a bounded project initramfs without decoding its contents. The
/// matching kernel unpacks the original bytes and provides the boot tools.
pub(super) fn validate_initrd(initrd: &File) -> Result<()> {
    let bytes = file_len(initrd)?;
    let mut magic = [0; 6];
    ensure!(bytes >= magic.len() as u64, "truncated kernel initrd");
    ensure!(
        bytes <= INITRD_MAX_BYTES,
        "project initramfs exceeds input limit"
    );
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

    #[test]
    fn rejects_an_oversized_initramfs_even_with_recognized_magic() -> Result<()> {
        let image = tempfile::tempfile()?;
        image.write_all_at(b"070701", 0)?;
        image.set_len(INITRD_MAX_BYTES + 1)?;
        assert!(validate_initrd(&image).is_err_and(|err| err.to_string().contains("input limit")));
        Ok(())
    }
}
