//! Staging and integrity checks shared by checkout, update, and merge.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::time::{Duration, SystemTime};

use md5::{Digest as _, Md5};
use obsr_model::types::Md5 as Checksum;
use reqwest::Response;
use tempfile::{Builder, NamedTempFile};

use super::WcError;
use crate::api::ApiError;

pub(super) async fn fetch(
    mut response: Response,
    target: &Path,
    expected: Option<&Checksum>,
    mtime: Option<u64>,
) -> Result<(), WcError> {
    let mut temp = stage(target)?;
    let mut digest = expected.map(|_| Md5::new());
    let length = response.content_length();
    let mut received = 0;
    while let Some(chunk) = response.chunk().await.map_err(ApiError::from)? {
        temp.write_all(&chunk)?;
        received += chunk.len() as u64;
        if let Some(digest) = &mut digest {
            digest.update(&chunk);
        }
    }
    if let Some(length) = length.filter(|length| *length != received) {
        return Err(WcError::Invalid(format!(
            "incomplete download of '{}': received {received} bytes, expected {length}",
            target.display()
        )));
    }
    if let (Some(digest), Some(expected)) = (digest, expected)
        && !matches_digest(digest, expected)
    {
        return Err(WcError::Invalid(format!(
            "MD5 mismatch for '{}'",
            target.display()
        )));
    }
    publish(temp, target, mtime, target)
}

pub(super) fn matches_file(path: &Path, expected: &Checksum) -> io::Result<bool> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(matches_digest(hash(&mut file)?, expected))
}

pub(super) fn same_contents(a: &Path, b: &Path) -> io::Result<bool> {
    Ok(hash(&mut File::open(a)?)?.finalize() == hash(&mut File::open(b)?)?.finalize())
}

fn hash(file: &mut File) -> io::Result<Md5> {
    let mut digest = Md5::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(digest);
        }
        digest.update(&buffer[..read]);
    }
}

fn matches_digest(digest: Md5, expected: &Checksum) -> bool {
    const HEX: &[u8] = b"0123456789abcdef";
    let hash = digest.finalize();
    hash.iter()
        .zip(expected.as_str().as_bytes().as_chunks::<2>().0)
        .all(|(byte, pair)| {
            HEX[(byte >> 4) as usize].eq_ignore_ascii_case(&pair[0])
                && HEX[(byte & 15) as usize].eq_ignore_ascii_case(&pair[1])
        })
}

pub(super) fn stage(target: &Path) -> io::Result<NamedTempFile> {
    let dir = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = Builder::new();
    if let Some(name) = target.file_name() {
        builder.prefix(name);
    }
    builder.suffix("osctmp").tempfile_in(dir)
}

pub(super) fn publish(
    temp: NamedTempFile,
    target: &Path,
    mtime: Option<u64>,
    mode_source: &Path,
) -> Result<(), WcError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = match mode_source.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => metadata.permissions().mode() & 0o777,
            Ok(_) => 0o644,
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0o644,
            Err(error) => return Err(error.into()),
        };
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode_source;
    if let Some(mtime) = mtime.filter(|mtime| *mtime != 0) {
        let modified = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(mtime))
            .ok_or_else(|| WcError::Invalid(format!("invalid modification time {mtime}")))?;
        temp.as_file().set_modified(modified)?;
    }
    temp.persist(target).map_err(|error| error.error)?;
    Ok(())
}

pub(super) fn copy(from: &Path, to: &Path, mtime: Option<u64>) -> Result<(), WcError> {
    let mut temp = stage(to)?;
    io::copy(&mut File::open(from)?, &mut temp)?;
    publish(temp, to, mtime, to)
}

pub(super) fn unlink(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}
