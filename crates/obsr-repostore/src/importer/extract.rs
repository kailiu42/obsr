use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use anyhow::Result;
use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryOrigin};
use obsr_db::build::jobs::{BuildImport, JobAttempt};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{StoreError, Volume, VolumePath};
use obsr_model::types::FileName;

use crate::headers::{self, FailureDetail, HeaderError, lower_hex};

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
    tokio::task::spawn_blocking(move || {
        headers::extract(&dir, &mut files, FailureDetail::Summary).map_err(
            |error| match error {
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
            },
        )?;
        Ok(files)
    })
    .await?
}
