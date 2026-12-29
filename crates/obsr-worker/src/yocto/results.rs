//! Validate sandbox reports and snapshot the files to be uploaded by the worker.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use obsr_model::yocto::{
    YoctoBuildArtifact as Artifact, YoctoBuildOutput as Report, YoctoUnitResult as UnitResult,
    YoctoUnitStatus as Status,
};
use obsr_proto::dataplane::validate_result_name;
use obsr_proto::worker::v1::{
    JobOutcome, YoctoBlocked, YoctoBuildArtifact, YoctoBuildOutput, YoctoFailed, YoctoSucceeded,
    YoctoTask, YoctoUnitResult, yocto_unit_result,
};
use obsr_storage_client::v1::MAX_RESULT_FILES;
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{Mode, OFlags, ResolveFlags, open, openat2};
use rustix::io::Errno;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempDir};

// The commit also carries a manifest with every artifact path, digest and size.
pub(crate) const MAX_REPORT_BYTES: usize = obsr_proto::MAX_MESSAGE_BYTES / 2;
const MAX_LOG_INDEX_BYTES: u64 = 4 * 1024 * 1024;
const CONFINED: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);
const DIR_FLAGS: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Debug)]
pub(crate) struct Collected {
    pub(crate) output: YoctoBuildOutput,
    pub(crate) files: BTreeMap<String, PathBuf>,
    pub(crate) outcome: JobOutcome,
}

pub(crate) async fn collect(
    task: &YoctoTask,
    work: &Path,
    root: &Path,
    stdout: &[u8],
    unit_limit: u64,
    total_limit: u64,
    max_artifact_bytes: u64,
) -> Result<Collected> {
    ensure!(
        stdout.len() <= MAX_REPORT_BYTES,
        "Yocto stdout exceeds the report size limit"
    );
    // Deserialization errors can quote untrusted field values. Do not surface them.
    let report: Report =
        serde_json::from_slice(stdout).map_err(|_| anyhow::anyhow!("invalid Yocto report JSON"))?;
    let outcome = validate_report(task, &report, max_artifact_bytes)?;
    let (work, root, units) = (work.to_owned(), root.to_owned(), task.units.clone());
    tokio::task::spawn_blocking(move || {
        let staging = if report.artifacts.is_empty() {
            None
        } else {
            Some(tempfile::tempdir_in(&root).context("creating private Yocto upload directory")?)
        };
        let files = if let Some(dir) = &staging {
            stage_artifacts(&work, dir.path(), &report.artifacts)?
        } else {
            BTreeMap::new()
        };
        append_logs(&units, &work, &root, unit_limit, total_limit)?;
        if let Some(dir) = staging {
            // The slot owns these files through upload and removes them on cleanup.
            let _ = TempDir::keep(dir);
        }
        Ok(Collected {
            output: wire_output(report),
            files,
            outcome,
        })
    })
    .await
    .context("joining Yocto result collection")?
}

pub(crate) async fn logs(
    task: &YoctoTask,
    work: &Path,
    root: &Path,
    unit_limit: u64,
    total_limit: u64,
) -> Result<()> {
    let (work, root, units) = (work.to_owned(), root.to_owned(), task.units.clone());
    tokio::task::spawn_blocking(move || append_logs(&units, &work, &root, unit_limit, total_limit))
        .await
        .context("joining Yocto diagnostic collection")?
}

fn validate_report(
    task: &YoctoTask,
    report: &Report,
    max_artifact_bytes: u64,
) -> Result<JobOutcome> {
    // YoctoSchemaVersion validates the runner's report independently of the
    // request version: v2 check policy jobs still produce v1 reports.
    ensure!(
        !task.units.is_empty() && task.units.len() == report.units.len(),
        "Yocto report does not cover the assigned units"
    );
    let mut members: HashMap<_, _> = task
        .units
        .iter()
        .map(|unit| (unit.as_str(), None))
        .collect();
    let mut outcome = JobOutcome::Succeeded;
    for result in &report.units {
        let unit = result.unit.as_str();
        ensure!(
            members
                .get_mut(unit)
                .is_some_and(|status| status.replace(&result.status).is_none()),
            "unknown or duplicate Yocto result unit"
        );
        match &result.status {
            Status::Succeeded { .. } => continue,
            Status::Failed { details, .. } => ensure!(
                !details.as_deref().is_some_and(|text| text.contains('\0')),
                "Yocto failure details contain a NUL"
            ),
            Status::Blocked { dependency } => ensure!(
                dependency.as_str() != unit,
                "Yocto report names a unit as its own blocker"
            ),
        }
        outcome = JobOutcome::Failed;
    }
    for result in &report.units {
        // A blocker can be outside the assigned units; only the importer has
        // the pinned plan needed to verify the dependency edge.
        if let Status::Blocked { dependency } = &result.status {
            ensure!(
                !matches!(
                    members.get(dependency.as_str()),
                    Some(Some(Status::Succeeded { .. }))
                ),
                "Yocto report names a successful unit as its blocker"
            );
        }
    }

    ensure!(
        report.artifacts.len() <= MAX_RESULT_FILES - 2,
        "too many Yocto result files"
    );
    let mut paths = HashSet::with_capacity(report.artifacts.len());
    let mut remaining = max_artifact_bytes;
    for artifact in &report.artifacts {
        let path = artifact.path.as_str();
        validate_result_name(path).context("invalid Yocto artifact path")?;
        ensure!(
            !matches!(
                path.split('/').next(),
                Some("meta" | "logfile" | ".job" | ".success-job" | ".success-transfer")
            ) && !path
                .as_bytes()
                .last_chunk::<4>()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(b".wic")),
            "reserved Yocto artifact path"
        );
        ensure!(
            matches!(
                members.get(artifact.unit.as_str()),
                Some(Some(Status::Succeeded { .. }))
            ) && paths.insert(path),
            "invalid or duplicate Yocto artifact owner"
        );
        remaining = remaining
            .checked_sub(artifact.size)
            .context("Yocto artifacts exceed the attempt size limit")?;
    }
    ensure!(
        paths.iter().all(|path| {
            path.match_indices('/')
                .all(|(end, _)| !paths.contains(&path[..end]))
        }),
        "Yocto artifact path is both a file and a directory"
    );
    Ok(outcome)
}

fn wire_output(report: Report) -> YoctoBuildOutput {
    let units = report
        .units
        .into_iter()
        .map(|UnitResult { unit, status }| YoctoUnitResult {
            unit: unit.into(),
            status: Some(match status {
                Status::Succeeded { actual_signature } => {
                    yocto_unit_result::Status::Succeeded(YoctoSucceeded {
                        actual_signature: actual_signature.into(),
                    })
                }
                Status::Failed {
                    actual_signature,
                    details,
                } => yocto_unit_result::Status::Failed(YoctoFailed {
                    actual_signature: actual_signature.map(Into::into),
                    details,
                }),
                Status::Blocked { dependency } => {
                    yocto_unit_result::Status::Blocked(YoctoBlocked {
                        dependency: dependency.into(),
                    })
                }
            }),
        })
        .collect();
    let artifacts = report
        .artifacts
        .into_iter()
        .map(|artifact| YoctoBuildArtifact {
            unit: artifact.unit.into(),
            path: artifact.path.to_string(),
            sha256: artifact.sha256.into(),
            size: artifact.size,
        })
        .collect();
    YoctoBuildOutput {
        schema_version: report.schema_version.into(),
        units,
        artifacts,
    }
}

fn child_dir(work: &Path, name: &str) -> rustix::io::Result<OwnedFd> {
    let work = open(work, DIR_FLAGS, Mode::empty())?;
    openat2(work, name, DIR_FLAGS, Mode::empty(), CONFINED)
}

fn regular_file(dir: impl AsFd, path: &str) -> Result<(File, u64)> {
    let file = File::from(openat2(
        dir,
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        CONFINED,
    )?);
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "not a regular Yocto output file");
    Ok((file, metadata.len()))
}

fn stage_artifacts(
    work: &Path,
    staging: &Path,
    artifacts: &[Artifact],
) -> Result<BTreeMap<String, PathBuf>> {
    let source = child_dir(work, "artifacts").context("opening Yocto artifact directory")?;
    let mut buf = [0; 64 * 1024];
    let mut files = BTreeMap::new();
    for (index, artifact) in artifacts.iter().enumerate() {
        let name = artifact.path.as_str();
        let (mut reader, length) =
            regular_file(&source, name).context("opening reported Yocto artifact")?;
        ensure!(
            length == artifact.size,
            "Yocto artifact size does not match the report"
        );
        // Staged paths are host-generated; the sandbox never sees this directory.
        let path = staging.join(index.to_string());
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .context("creating verified Yocto upload file")?;
        let mut digest = Sha256::new();
        let mut remaining = artifact.size;
        while remaining > 0 {
            let n = remaining.min(buf.len() as u64) as usize;
            let chunk = &mut buf[..n];
            reader.read_exact(chunk).context("reading Yocto artifact")?;
            writer.write_all(chunk).context("staging Yocto artifact")?;
            digest.update(chunk);
            remaining -= n as u64;
        }
        ensure!(
            reader.read(&mut buf[..1])? == 0,
            "Yocto artifact grew while being staged"
        );
        let mut actual = [0; 64];
        hex::encode_to_slice(digest.finalize(), &mut actual)?;
        ensure!(
            actual.as_slice() == artifact.sha256.as_str().as_bytes(),
            "Yocto artifact SHA-256 does not match the report"
        );
        files.insert(name.to_owned(), path);
    }
    Ok(files)
}

#[derive(Serialize)]
struct LogIndex<'a> {
    version: u32,
    logs: Vec<LogRange<'a>>,
}

#[derive(Serialize)]
struct LogRange<'a> {
    unit: &'a str,
    offset: u64,
    size: u64,
}

fn append_logs(
    units: &[String],
    work: &Path,
    root: &Path,
    unit_limit: u64,
    total_limit: u64,
) -> Result<()> {
    // The live reader may already hold the inode; append without replacing it.
    let mut log = OpenOptions::new()
        .append(true)
        .open(root.join(".build.log"))
        .context("opening drained Yocto build log")?;
    let length = log.metadata()?.len();
    let prefix = length.min(total_limit);
    if prefix != length {
        log.set_len(prefix)?;
    }

    let result = (|| {
        let mut index = LogIndex {
            version: 1,
            logs: Vec::new(),
        };
        if prefix < total_limit && unit_limit != 0 {
            match child_dir(work, "logs") {
                Ok(dir) => {
                    let mut offset = prefix;
                    for unit in units {
                        if offset == total_limit {
                            break;
                        }
                        ensure!(!unit.contains('/'), "invalid Yocto diagnostic unit");
                        let name = format!("{unit}.log");
                        validate_result_name(&name).context("invalid Yocto diagnostic filename")?;
                        let part = match regular_file(&dir, &name) {
                            Ok((part, _)) => part,
                            Err(error) if error.downcast_ref::<Errno>() == Some(&Errno::NOENT) => {
                                continue;
                            }
                            Err(error) => return Err(error).context("opening Yocto unit log"),
                        };
                        let limit = unit_limit.min(total_limit - offset);
                        let size = io::copy(&mut part.take(limit), &mut log)
                            .context("appending Yocto unit log")?;
                        if size != 0 {
                            index.logs.push(LogRange { unit, offset, size });
                            offset += size;
                        }
                    }
                }
                Err(Errno::NOENT) => (),
                Err(error) => return Err(error).context("opening Yocto unit logs directory"),
            }
        }
        let mut meta = NamedTempFile::new_in(root).context("creating Yocto build log index")?;
        {
            let mut writer = BufWriter::new(meta.as_file_mut());
            serde_json::to_writer(&mut writer, &index).context("writing Yocto build log index")?;
            writer.flush()?;
        }
        ensure!(
            meta.as_file().metadata()?.len() <= MAX_LOG_INDEX_BYTES,
            "Yocto build log index exceeds the size limit"
        );
        meta.persist(root.join(".build.meta"))
            .context("publishing Yocto build log index")?;
        Ok(())
    })();
    if result.is_err() {
        log.set_len(prefix)
            .context("restoring drained Yocto build log")?;
    }
    result
}

#[cfg(test)]
mod tests;
