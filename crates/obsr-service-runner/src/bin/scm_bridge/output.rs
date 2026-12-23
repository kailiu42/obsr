use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use obsr_model::scm::{CommitSha, ScmUrl};
use obsr_model::types::FileName;
use sha2::{Digest, Sha256};

use crate::wire::{BridgeFailure, BridgeFile, BridgeScope, payload_name};

pub(super) struct Limits {
    pub(super) bytes: u64,
    pub(super) files: usize,
    pub(super) file_bytes: u64,
}

impl Limits {
    pub(super) fn from_env(file_bytes: u64) -> Result<Self, BridgeFailure> {
        fn parse<T: std::str::FromStr>(key: &str) -> Result<T, BridgeFailure> {
            env::var(key)
                .ok()
                .and_then(|value| value.parse().ok())
                .ok_or(BridgeFailure::InvalidResult)
        }
        Ok(Self {
            bytes: parse("OBSR_FILE_BYTES")?,
            files: parse("OBSR_FILE_COUNT")?,
            file_bytes,
        })
    }
}

pub(super) fn prepare(
    raw: &Path,
    staged: &Path,
    scope: BridgeScope,
    source: &ScmUrl,
    commit: &CommitSha,
    limits: &Limits,
) -> Result<Vec<BridgeFile>, BridgeFailure> {
    if limits.files == 0 {
        return Err(BridgeFailure::LimitExceeded);
    }
    let mut entries = BTreeMap::new();
    let mut bytes = 0_u64;
    for entry in fs::read_dir(raw).map_err(|_| BridgeFailure::InvalidResult)? {
        let entry = entry.map_err(|_| BridgeFailure::InvalidResult)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| BridgeFailure::UnsafePath)?;
        let kind = entry
            .file_type()
            .map_err(|_| BridgeFailure::InvalidResult)?;
        match name.as_str() {
            "_service_error" => return Err(BridgeFailure::FetchFailed),
            ".git"
                if matches!(scope, BridgeScope::Package)
                    && source.subdir().is_none()
                    && kind.is_dir() =>
            {
                continue;
            }
            ".gitattributes" if matches!(scope, BridgeScope::Package) => continue,
            _ => {}
        }
        if !kind.is_file() || name.parse::<FileName>().is_err() {
            return Err(BridgeFailure::UnsafePath);
        }
        let size = entry
            .metadata()
            .map_err(|_| BridgeFailure::InvalidResult)?
            .len();
        bytes = bytes
            .checked_add(size)
            .ok_or(BridgeFailure::LimitExceeded)?;
        // Reserve one transfer entry for the receipt.
        if size > limits.file_bytes
            || bytes > limits.bytes
            || entries.len().saturating_add(1) >= limits.files
        {
            return Err(BridgeFailure::LimitExceeded);
        }
        entries.insert(name, (entry.path(), size));
    }
    validate(&entries, scope, source, commit)?;
    let mut files = Vec::with_capacity(entries.len());
    for (index, (name, (path, size))) in entries.into_iter().enumerate() {
        let digest = copy_file(&path, &staged.join(payload_name(index)), size)
            .map_err(|_| BridgeFailure::InvalidResult)?;
        files.push(BridgeFile {
            name,
            size,
            sha256: hex::encode(digest)
                .try_into()
                .map_err(|_| BridgeFailure::InvalidResult)?,
        });
    }
    Ok(files)
}

fn validate(
    entries: &BTreeMap<String, (PathBuf, u64)>,
    scope: BridgeScope,
    source: &ScmUrl,
    commit: &CommitSha,
) -> Result<(), BridgeFailure> {
    let obsinfo = entries.get("_scmsync.obsinfo");
    if match obsinfo {
        None => !source.options().no_obs_info(),
        Some((_, bytes)) => source.options().no_obs_info() || *bytes == 0,
    } {
        return Err(BridgeFailure::InvalidResult);
    }
    if matches!(scope, BridgeScope::Package) {
        let (path, size) = entries
            .get("_service_info")
            .ok_or(BridgeFailure::InvalidResult)?;
        let marker = sha_marker(path, *size)?;
        if source.subdir().is_none() && &marker != commit {
            return Err(BridgeFailure::InvalidResult);
        }
        return Ok(());
    }
    let only_build = source.options().only_build();
    for (name, (path, size)) in entries {
        if matches!(name.as_str(), "_config" | "_scmsync.obsinfo") {
            continue;
        }
        let (package, suffix) = name.rsplit_once('.').ok_or(BridgeFailure::InvalidResult)?;
        let has = |suffix| entries.contains_key(&format!("{package}.{suffix}"));
        let selected = only_build.is_empty() || only_build.iter().any(|name| name == package);
        let valid = match suffix {
            "info" => {
                sha_marker(path, *size)?;
                has("xml") == selected && !has("link")
            }
            "xml" => *size > 0 && selected && (has("info") ^ has("link")),
            "link" => *size > 0 && selected && has("xml") && !has("info"),
            _ => false,
        };
        if !valid || package.is_empty() {
            return Err(BridgeFailure::InvalidResult);
        }
    }
    Ok(())
}

fn sha_marker(path: &Path, size: u64) -> Result<CommitSha, BridgeFailure> {
    if !matches!(size, 41 | 65) {
        return Err(BridgeFailure::InvalidResult);
    }
    let mut marker = String::new();
    File::open(path)
        .and_then(|file| file.take(66).read_to_string(&mut marker))
        .map_err(|_| BridgeFailure::InvalidResult)?;
    marker
        .strip_suffix('\n')
        .and_then(|value| value.parse().ok())
        .ok_or(BridgeFailure::InvalidResult)
}

fn copy_file(path: &Path, output: &Path, size: u64) -> io::Result<[u8; 32]> {
    let mut src = File::open(path)?.take(size.saturating_add(1));
    let mut dst = File::create_new(output)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    let mut remaining = size;
    loop {
        let read = src.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(read as u64)
            .ok_or(io::ErrorKind::InvalidData)?;
        let data = &buffer[..read];
        dst.write_all(data)?;
        digest.update(data);
    }
    if remaining != 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(digest.finalize().into())
}
