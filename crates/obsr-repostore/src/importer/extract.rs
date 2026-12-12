use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use obsr_db::build::binaries::{BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage};
use obsr_db::build::jobs::{BuildImport, JobAttempt};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{StoreError, Volume, VolumePath};
use obsr_model::types::FileName;
use obsr_solv::{BinRef, BinaryInfo, Pool};

pub(super) const LOG: &str = "logfile";
pub(super) const META: &str = "meta";
pub(super) const GENERATED: &str = "_generated_buildreqs";

#[derive(Debug)]
pub(super) struct InvalidResult(pub(super) &'static str);

impl fmt::Display for InvalidResult {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.0)
    }
}

impl std::error::Error for InvalidResult {}

/// Metadata/log names are consumed by the importer, not the binary catalog.
pub(super) fn flattened(import: &BuildImport) -> Result<BTreeMap<&str, &str>> {
    let mut names = BTreeMap::new();
    for file in &import.manifest {
        if obsr_proto::dataplane::validate_result_name(&file.name).is_err() {
            return Err(InvalidResult("result manifest contains an invalid filename").into());
        }
        let name = file.name.rsplit('/').next().unwrap_or(&file.name);
        if names.insert(name, file.name.as_str()).is_some() {
            return Err(InvalidResult("duplicate basename in build results").into());
        }
    }
    Ok(names)
}

pub(super) fn sealed_file(job: JobAttempt, name: &str) -> Result<VolumePath> {
    Ok(RepoLayout::job_file(job.id, job.attempt, name)?)
}

pub(super) fn checked_file(error: StoreError) -> anyhow::Error {
    match error {
        StoreError::NotFound | StoreError::UnexpectedEntry => {
            InvalidResult("committed result file is missing or not regular").into()
        }
        error => error.into(),
    }
}

pub(super) fn catalogued(name: &str) -> bool {
    !name.starts_with('.') && !matches!(name, LOG | META)
}

pub(super) async fn binaries(
    volume: &Volume,
    root: &Path,
    view: &VolumePath,
    job: JobAttempt,
    names: &BTreeMap<&str, &str>,
) -> Result<Vec<BinaryFile>> {
    let mut files = Vec::new();
    for &name in names.keys().filter(|&&name| catalogued(name)) {
        let filename: FileName = name
            .try_into()
            .map_err(|_| InvalidResult("invalid result basename"))?;
        // These hard links are private staging objects; every later read uses
        // the same immutable inode even if a signer replaced the sealed path.
        let path = view.join(name)?;
        let info = volume.digest_object(&path).await?;
        let mtime = volume.open_object(&path).await?.mtime();
        files.push(BinaryFile {
            filename,
            kind: BinaryKind::Other,
            sha256: lower_hex(&info.sha256).try_into()?,
            size: info.size,
            mtime: mtime.into(),
            origin: BinaryOrigin::Job {
                id: job.id,
                attempt: job.attempt,
            },
        });
    }
    if files.is_empty() {
        return Ok(files);
    }
    let dir = root.join(view.as_str());
    tokio::task::spawn_blocking(move || extract_headers(dir, files)).await?
}

fn extract_headers(dir: PathBuf, mut files: Vec<BinaryFile>) -> Result<Vec<BinaryFile>> {
    let mut pool = Pool::new();
    let bins: Vec<_> = files
        .iter()
        .map(|file| BinRef {
            path: Path::new(file.filename.as_str()),
            id: file.sha256.as_str(),
        })
        .collect();
    let repo = pool
        .repo_from_bins("import", &dir, &bins)
        .map_err(|error| {
            tracing::debug!(%error, "could not read build result package header");
            InvalidResult("cannot parse build result package header")
        })?;
    let mut seen = HashSet::new();
    for id in pool.packages(repo) {
        let pkg = pool.pkg(id).context("solver returned a missing package")?;
        let mut header = pkg.data();
        let filename = header.path.take().context("solver omitted package path")?;
        let position = files
            .binary_search_by(|file| file.filename.as_str().cmp(&filename))
            .map_err(|_| InvalidResult("solver returned an unexpected package filename"))?;
        if !seen.insert(position) {
            return Err(InvalidResult("multiple package headers for a result file").into());
        }
        files[position].kind = BinaryKind::Package(Box::new(convert_header(header)?));
    }
    Ok(files)
}

fn convert_header(info: BinaryInfo) -> Result<BinaryPackage> {
    let invalid = || InvalidResult("package header contains invalid binary metadata");
    Ok(BinaryPackage {
        name: info.name,
        epoch: info
            .epoch
            .map(|epoch| epoch.parse())
            .transpose()
            .map_err(|_| invalid())?
            .unwrap_or_default(),
        version: info.version,
        release: info.release.unwrap_or_default(),
        arch: info.arch.try_into().map_err(|_| invalid())?,
        hdrmd5: info
            .hdrmd5
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?,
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

pub(super) fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    text
}
