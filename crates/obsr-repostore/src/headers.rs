//! Package headers shared by build imports and repository uploads.

use std::path::Path;

use obsr_db::build::binaries::{BinaryDeps, BinaryFile, BinaryKind, BinaryPackage};
use obsr_model::types::FileName;
use obsr_solv::{BinRef, BinaryInfo, Pool, SolvError};

pub(crate) const SUFFIXES: [&str; 6] = [
    "rpm",
    "deb",
    "pkg.tar.gz",
    "pkg.tar.xz",
    "pkg.tar.zst",
    "apk",
];

pub(crate) fn binary_suffix(name: &str) -> Option<(&str, &'static str)> {
    SUFFIXES.into_iter().find_map(|suffix| {
        let stem = name.strip_suffix(suffix)?.strip_suffix('.')?;
        Some((stem, suffix))
    })
}

pub(crate) fn is_arch_package(suffix: &str) -> bool {
    matches!(suffix, "pkg.tar.gz" | "pkg.tar.xz" | "pkg.tar.zst")
}

pub(crate) fn provider_suffix(name: &str) -> Option<&'static str> {
    if [".src.rpm", ".nosrc.rpm", ".patch.rpm"]
        .into_iter()
        .any(|suffix| name.ends_with(suffix))
    {
        return None;
    }
    binary_suffix(name).map(|(_, suffix)| suffix)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FailureDetail {
    Summary,
    Filename,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HeaderError {
    #[error("cannot read package header")]
    Read {
        filename: Option<FileName>,
        #[source]
        source: SolvError,
    },
    #[error("solver returned a missing package")]
    Missing,
    #[error("solver omitted package path")]
    MissingPath,
    #[error("solver returned an unexpected package filename")]
    UnexpectedPath,
    #[error("multiple package headers for a result file")]
    Multiple,
    #[error("package header contains invalid binary metadata")]
    Metadata(FileName),
}

impl HeaderError {
    pub(crate) fn invalid_filename(&self) -> Option<&FileName> {
        match self {
            Self::Read { filename, .. } => filename.as_ref(),
            Self::Metadata(filename) => Some(filename),
            _ => None,
        }
    }
}

/// Files must be sorted by filename, with each kind initially set to `Other`.
pub(crate) fn extract(
    dir: &Path,
    files: &mut [BinaryFile],
    detail: FailureDetail,
) -> Result<(), HeaderError> {
    let mut pool = Pool::new();
    let bins: Vec<_> = files
        .iter()
        .map(|file| BinRef {
            path: Path::new(file.filename.as_str()),
            id: file.sha256.as_str(),
        })
        .collect();
    let repo = pool
        .repo_from_bins("import", dir, &bins)
        .map_err(|source| HeaderError::Read {
            filename: match detail {
                FailureDetail::Summary => None,
                FailureDetail::Filename => {
                    first_unreadable(dir, &bins).map(|index| files[index].filename.clone())
                }
            },
            source,
        })?;
    for id in pool.packages(repo) {
        let pkg = pool.pkg(id).ok_or(HeaderError::Missing)?;
        let mut header = pkg.data();
        let filename = header.path.take().ok_or(HeaderError::MissingPath)?;
        let index = files
            .binary_search_by(|file| file.filename.as_str().cmp(&filename))
            .map_err(|_| HeaderError::UnexpectedPath)?;
        let file = &mut files[index];
        if !matches!(file.kind, BinaryKind::Other) {
            return Err(HeaderError::Multiple);
        }
        let header =
            convert_header(header).ok_or_else(|| HeaderError::Metadata(file.filename.clone()))?;
        file.kind = BinaryKind::Package(Box::new(header));
    }
    Ok(())
}

fn first_unreadable(dir: &Path, mut bins: &[BinRef<'_>]) -> Option<usize> {
    // The batch API reports a solver error without a structured path.
    // Bisect a failed batch to identify the first invalid file without
    // inspecting native error text or creating a repository per member.
    let mut offset = 0;
    while bins.len() > 1 {
        let mid = bins.len() / 2;
        let (left, right) = bins.split_at(mid);
        if Pool::new().repo_from_bins("probe", dir, left).is_err() {
            bins = left;
        } else {
            offset += mid;
            bins = right;
        }
    }
    (!bins.is_empty()).then_some(offset)
}

fn convert_header(info: BinaryInfo) -> Option<BinaryPackage> {
    Some(BinaryPackage {
        name: info.name,
        epoch: info
            .epoch
            .map(|epoch| epoch.parse())
            .transpose()
            .ok()?
            .unwrap_or_default(),
        version: info.version,
        release: info.release.unwrap_or_default(),
        arch: info.arch.try_into().ok()?,
        hdrmd5: info.hdrmd5?.try_into().ok()?,
        deps: BinaryDeps {
            provides: info.provides,
            requires: info.requires,
            conflicts: info.conflicts,
            obsoletes: info.obsoletes,
            recommends: info.recommends,
            supplements: info.supplements,
            suggests: info.suggests,
            enhances: info.enhances,
            source: info.source,
        },
    })
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    text
}

#[cfg(test)]
mod tests {
    use obsr_db::build::binaries::BinaryOrigin;
    use obsr_model::types::Sha256;
    use time::OffsetDateTime;

    use super::*;

    #[test]
    fn identifies_the_broken_artifact_within_a_batch() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let valid = include_bytes!("../tests/data/fixture-1.rpm");
        let artifacts: [(&str, &[u8]); 3] =
            [("a.meta", b""), ("b.rpm", valid), ("c.rpm", &valid[..9])];
        let sha256: Sha256 = "0".repeat(64).try_into()?;
        let mut files = Vec::new();
        for (name, data) in artifacts {
            std::fs::write(dir.path().join(name), data)?;
            files.push(BinaryFile {
                filename: name.try_into()?,
                kind: BinaryKind::Other,
                sha256: sha256.clone(),
                size: data.len() as u64,
                mtime: OffsetDateTime::UNIX_EPOCH,
                origin: BinaryOrigin::Upload,
            });
        }
        let error = extract(dir.path(), &mut files, FailureDetail::Filename)
            .expect_err("a truncated RPM should fail the entire batch");
        assert_eq!(
            error.invalid_filename().map(FileName::as_str),
            Some("c.rpm")
        );
        Ok(())
    }
}
