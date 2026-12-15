//! Decode OBS newc binary archives into a private staging directory.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read as _, Write as _};
use std::path::Path;

use sha2::{Digest as _, Sha256};

use crate::remote::build::validate_binary_name;

// Match the repostore's batch size and bound both the download and its staged files.
pub(super) const BATCH_SIZE: usize = 64;
pub(super) const MAX_ARCHIVE_SIZE: u64 = 4 * 1024 * 1024 * 1024;
pub(super) const MAX_PACKAGE_SIZE: u64 = 2 * 1024 * 1024 * 1024;
pub(super) const MAX_FILENAME: usize = 255;
const HEADER_SIZE: usize = 110;
const CPIO_BLOCK_SIZE: usize = 512;
const MAX_ERRORS: u64 = 64 * 1024;

pub(super) struct Member {
    pub(super) name: String,
    pub(super) digest: [u8; 32],
}

pub(super) fn unpack(
    archive: &Path,
    directory: &Path,
    max_members: usize,
) -> io::Result<Vec<Member>> {
    let archive = File::open(archive)?;
    if archive.metadata()?.len() > MAX_ARCHIVE_SIZE {
        return Err(invalid("cpio archive exceeds the size limit"));
    }
    let mut reader = BufReader::new(archive);
    let mut members = Vec::with_capacity(max_members);
    let mut buffer = [0; 16 * 1024];
    loop {
        let mut header = [0; HEADER_SIZE];
        reader.read_exact(&mut header)?;
        let crc = match &header[..6] {
            b"070701" => false,
            b"070702" => true,
            _ => return Err(invalid("invalid cpio newc magic")),
        };
        let mut fields = [0; 13];
        for (value, field) in fields.iter_mut().zip(header[6..].as_chunks::<8>().0) {
            *value = field
                .iter()
                .try_fold(0, |value, &byte| {
                    Some((value << 4) | char::from(byte).to_digit(16)?)
                })
                .ok_or_else(|| invalid("invalid cpio hexadecimal field"))?;
        }
        let [
            _,
            mode,
            _,
            _,
            nlink,
            _,
            size,
            _,
            _,
            high,
            low,
            name_len,
            check,
        ] = fields;
        // OBS stores lengths at or above the newc sentinel in the rdev fields.
        let size = if size == u32::MAX {
            (u64::from(high) << 32) | u64::from(low)
        } else {
            u64::from(size)
        };
        // Some OBS writers include the alignment NULs in the advertised name length.
        let mut name_field = [0; MAX_FILENAME + 4];
        let name_field = name_field
            .get_mut(..name_len as usize)
            .ok_or_else(|| invalid("cpio filename is too long"))?;
        reader.read_exact(name_field)?;
        let end = name_field
            .iter()
            .position(|&byte| byte == 0)
            .filter(|end| *end <= MAX_FILENAME)
            .ok_or_else(|| invalid("invalid cpio filename terminator"))?;
        if name_field[end..].iter().any(|&byte| byte != 0) {
            return Err(invalid("invalid cpio filename padding"));
        }
        let name = str::from_utf8(&name_field[..end])
            .map_err(|_| invalid("cpio filename is not UTF-8"))?;
        validate_binary_name(name).map_err(|error| invalid(error.to_string()))?;
        padding(&mut reader, HEADER_SIZE as u64 + u64::from(name_len))?;
        if name == "TRAILER!!!" {
            if size != 0 || check != 0 {
                return Err(invalid("invalid cpio trailer"));
            }
            let mut tail = [0; CPIO_BLOCK_SIZE];
            let mut len = 0;
            while len < tail.len() {
                let read = reader.read(&mut tail[len..])?;
                if read == 0 {
                    break;
                }
                len += read;
            }
            if len == tail.len() || tail[..len].iter().any(|&byte| byte != 0) {
                return Err(invalid("unexpected data after cpio trailer"));
            }
            return Ok(members);
        }
        // OBS uses 1; Python osc's newc writer uses 0 for standalone files.
        if mode & 0o170000 != 0o100000 || nlink > 1 || (!crc && check != 0) {
            return Err(invalid(format!("invalid cpio file header for {name:?}")));
        }
        if name == ".errors" {
            if size > MAX_ERRORS {
                return Err(invalid("cpio .errors exceeds the size limit"));
            }
            let mut message = vec![0; size as usize];
            reader.read_exact(&mut message)?;
            return Err(invalid(format!(
                "cpio .errors: {:?}",
                String::from_utf8_lossy(&message).trim_end()
            )));
        }
        if members.len() == max_members || size > MAX_PACKAGE_SIZE {
            return Err(invalid(format!("cpio member limit exceeded at {name:?}")));
        }
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(name))
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    invalid(format!("repeated cpio member {name:?}"))
                } else {
                    error
                }
            })?;
        let mut digest = Sha256::new();
        let mut sum = 0_u32;
        let mut remaining = size;
        while remaining != 0 {
            let len = remaining.min(buffer.len() as u64) as usize;
            let chunk = &mut buffer[..len];
            reader.read_exact(chunk)?;
            staged.write_all(chunk)?;
            digest.update(&*chunk);
            if crc {
                for &byte in chunk.iter() {
                    sum = sum.wrapping_add(u32::from(byte));
                }
            }
            remaining -= len as u64;
        }
        if crc && sum != check {
            return Err(invalid(format!("cpio checksum mismatch for {name:?}")));
        }
        padding(&mut reader, size)?;
        members.push(Member {
            name: name.to_owned(),
            digest: digest.finalize().into(),
        });
    }
}

fn padding(reader: &mut impl io::Read, size: u64) -> io::Result<()> {
    let mut pad = [0; 3];
    let expected = &mut pad[..(size.wrapping_neg() & 3) as usize];
    reader.read_exact(expected)?;
    if expected.iter().any(|&byte| byte != 0) {
        return Err(invalid("nonzero cpio padding"));
    }
    Ok(())
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(archive: &mut Vec<u8>, name: &str, contents: &[u8]) {
        archive.extend_from_slice(b"070701");
        for field in [
            0,
            0o100644,
            0,
            0,
            1,
            0,
            contents.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ] {
            archive.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        archive.extend_from_slice(name.as_bytes());
        archive.push(0);
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(contents);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }

    #[test]
    fn trusts_only_a_complete_archive_without_errors_or_duplicate_members() {
        for (mode, expected) in [
            ("complete", None),
            ("missing-trailer", Some("truncated")),
            ("truncated-file", Some("truncated")),
            ("repeated", Some("repeated cpio member")),
            ("error", Some("pkg: not available")),
            ("extra-data", Some("unexpected data after cpio trailer")),
            ("path", Some("invalid binary filename")),
            ("oversized", Some("cpio member limit exceeded")),
        ] {
            let dir = tempfile::tempdir().expect("private test directory");
            let staging = dir.path().join("staged");
            std::fs::create_dir(&staging).expect("staging directory");
            let mut bytes = Vec::new();
            member(
                &mut bytes,
                if mode == "path" {
                    "../escape"
                } else {
                    "pkg.deb"
                },
                b"package data",
            );
            match mode {
                "truncated-file" => {
                    bytes.pop();
                }
                "repeated" => member(&mut bytes, "pkg.deb", b"more data"),
                "error" => member(&mut bytes, ".errors", b"pkg: not available\n"),
                "oversized" => {
                    bytes[54..62].copy_from_slice(b"ffffffff");
                    bytes[78..86].copy_from_slice(b"00000001");
                }
                _ => {}
            }
            if !matches!(mode, "missing-trailer" | "truncated-file") {
                member(&mut bytes, "TRAILER!!!", b"");
            }
            if mode == "extra-data" {
                bytes.push(b'x');
            }
            let archive = dir.path().join("archive");
            std::fs::write(&archive, bytes).expect("archive response");
            match (unpack(&archive, &staging, 2), expected) {
                (Ok(members), None) => {
                    assert_eq!(members[0].name, "pkg.deb");
                    let digest: [u8; 32] = Sha256::digest(b"package data").into();
                    assert_eq!(members[0].digest, digest);
                    assert_eq!(
                        std::fs::read(staging.join("pkg.deb")).expect("staged package"),
                        b"package data"
                    );
                }
                (Err(error), Some("truncated")) => {
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof,
                        "{mode}: {error}"
                    );
                }
                (Err(error), Some(expected)) => {
                    assert!(error.to_string().contains(expected), "{mode}: {error}");
                }
                (Ok(_), Some(expected)) => panic!("{mode}: expected {expected}"),
                (Err(error), None) => panic!("{mode}: {error}"),
            }
            assert!(!dir.path().join("escape").exists());
        }
    }

    #[test]
    fn validates_newc_crc_and_accepts_zero_block_padding() {
        let dir = tempfile::tempdir().expect("private test directory");
        let archive = dir.path().join("archive");
        let mut bytes = Vec::new();
        member(&mut bytes, "pkg.deb", b"pkg");
        bytes[..6].copy_from_slice(b"070702");
        bytes[38..46].copy_from_slice(b"00000000");
        bytes[102..110].copy_from_slice(b"00000142");
        member(&mut bytes, "TRAILER!!!", b"");
        bytes.resize(bytes.len().next_multiple_of(CPIO_BLOCK_SIZE), 0);
        for (name, corrupt_crc) in [("valid", false), ("invalid", true)] {
            let staging = dir.path().join(name);
            std::fs::create_dir(&staging).expect("staging directory");
            if corrupt_crc {
                bytes[102..110].copy_from_slice(b"00000141");
            }
            std::fs::write(&archive, &bytes).expect("archive response");
            let result = unpack(&archive, &staging, 1);
            if corrupt_crc {
                let Err(error) = result else {
                    panic!("invalid CRC was accepted");
                };
                assert!(error.to_string().contains("cpio checksum mismatch"));
            } else {
                assert_eq!(result.expect("valid archive")[0].name, "pkg.deb");
            }
        }
    }
}
