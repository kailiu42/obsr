use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use anyhow::Result;
use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryOrigin};
use obsr_db::build::jobs::{BuildImport, JobAttempt, ResultFile};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{
    PublishedFormat, PublishedKind, PublishedPath, StoreError, Volume, VolumePath,
};
use obsr_model::types::Sha256;
use sqlx::PgTransaction;
use time::OffsetDateTime;

use crate::headers::{self, FailureDetail, HeaderError, lower_hex};
use crate::state::RepostoreState;

use super::signed;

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
pub(super) fn flattened(import: &BuildImport) -> Result<BTreeMap<&str, &ResultFile>> {
    let mut names = BTreeMap::new();
    for file in &import.manifest {
        if obsr_proto::dataplane::validate_result_name(&file.name).is_err() {
            return Err(InvalidResult("result manifest contains an invalid filename").into());
        }
        if names.insert(basename(&file.name), file).is_some() {
            return Err(InvalidResult("duplicate basename in build results").into());
        }
    }
    Ok(names)
}

pub(super) fn basename(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(_, basename)| basename)
}

pub(super) fn sealed_file(job: JobAttempt, name: &str) -> Result<VolumePath> {
    RepoLayout::job_file(job.id, job.attempt, name).map_err(checked_file)
}

pub(super) fn checked_file(error: StoreError) -> anyhow::Error {
    match error {
        StoreError::NotFound | StoreError::UnexpectedEntry => {
            InvalidResult("committed result file is missing or not regular").into()
        }
        StoreError::CrossDevice | StoreError::InvalidPath => {
            InvalidResult("committed result file is outside its volume or attempt").into()
        }
        error => error.into(),
    }
}

pub(super) fn catalogued(name: &str) -> bool {
    !name.starts_with('.') && !matches!(name, LOG | META)
}

pub(super) async fn binaries(
    state: &RepostoreState,
    tx: &mut PgTransaction<'_>,
    view: &VolumePath,
    import: &BuildImport,
    names: &BTreeMap<&str, &ResultFile>,
) -> Result<Vec<BinaryFile>> {
    let volume = &state.volume;
    let mut files = signed::stage(volume, tx, view, import, names).await?;
    for (&name, file) in names
        .iter()
        .filter(|(name, _)| catalogued(name) && signed::format(name).is_none())
    {
        let path = view.join(name).map_err(checked_file)?;
        stage_file(volume, import.job, &file.name, &path).await?;
        // These hard links are private staging objects; every later read uses
        // the same immutable inode even if a signer replaced the sealed path.
        let object = volume.open_object(&path).await?;
        let (object, sha256) = object.sha256().await?;
        files.push(binary(
            import.job,
            name,
            lower_hex(&sha256).try_into()?,
            object.len(),
            object.mtime().into(),
        )?);
    }
    if files.is_empty() {
        return Ok(files);
    }
    files.sort_unstable_by(|a, b| a.filename.cmp(&b.filename));
    let dir = state.root.join(view.as_str());
    tokio::task::spawn_blocking(move || extract_headers(&dir, files)).await?
}

pub(super) async fn stage_file(
    volume: &Volume,
    job: JobAttempt,
    source: &str,
    dest: &VolumePath,
) -> Result<()> {
    let source = sealed_file(job, source)?;
    volume
        .link_replace(&source, dest)
        .await
        .map_err(checked_file)
}

pub(super) fn binary(
    job: JobAttempt,
    name: &str,
    sha256: Sha256,
    size: u64,
    mtime: OffsetDateTime,
) -> Result<BinaryFile> {
    Ok(BinaryFile {
        filename: name
            .try_into()
            .map_err(|_| InvalidResult("invalid result basename"))?,
        kind: BinaryKind::Other,
        sha256,
        size,
        mtime,
        origin: BinaryOrigin::Job {
            id: job.id,
            attempt: job.attempt,
        },
    })
}

fn extract_headers(dir: &Path, mut files: Vec<BinaryFile>) -> Result<Vec<BinaryFile>> {
    headers::extract(dir, &mut files, FailureDetail::Summary).map_err(
        |error| -> anyhow::Error {
            match error {
                HeaderError::Read { source, .. } => {
                    tracing::debug!(%source, "could not read build result package header");
                    InvalidResult("cannot parse build result package header").into()
                }
                HeaderError::Missing | HeaderError::MissingPath => anyhow::Error::new(error),
                HeaderError::UnexpectedPath => {
                    InvalidResult("solver returned an unexpected package filename").into()
                }
                HeaderError::Multiple => {
                    InvalidResult("multiple package headers for a result file").into()
                }
                HeaderError::Metadata(_) => {
                    InvalidResult("package header contains invalid binary metadata").into()
                }
            }
        },
    )?;
    for file in &mut files {
        if let BinaryKind::Package(header) = &file.kind
            && is_debug(file.filename.as_str(), &header.name)
        {
            file.kind = BinaryKind::Other;
        }
    }
    Ok(files)
}

fn is_debug(filename: &str, package_name: &str) -> bool {
    let format = match headers::binary_suffix(filename) {
        Some((_, "rpm")) => PublishedFormat::RpmMd,
        Some((_, "deb")) => PublishedFormat::Debian,
        Some((_, "pkg.tar.gz" | "pkg.tar.xz" | "pkg.tar.zst")) => PublishedFormat::Arch,
        Some((_, "apk")) => PublishedFormat::Apk,
        _ => return false,
    };
    // RPM already uses the header name; the lexical RPM policy also matches
    // '-debuginfo-' within ordinary package names.
    format.is_debug_package(package_name)
        || (format != PublishedFormat::RpmMd
            && PublishedPath::classify(format, filename) == Some(PublishedKind::SourceOrDebug))
}
