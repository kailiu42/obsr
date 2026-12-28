//! Validate reports and exchange bounded BitBake attribution archives.

use std::{
    cell::LazyCell,
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::File,
    io::{self, Read, Write},
    os::fd::AsFd,
    path::Path,
};

use anyhow::{Context as _, Result, ensure};
use obsr_model::yocto::{YoctoPlanOutput, YoctoSchemaVersion};
use obsr_storage_client::cache::{
    AttributionKind,
    attribution::{
        ArchiveBudget, ArchiveError, DiffArchiveLimits, PathEncoding, read_archive, task_name,
        unit_name,
    },
};
use obsr_yocto::plan::PlanLimits;
use rustix::{
    fs::{self, Dir, Mode, OFlags, ResolveFlags},
    path::DecInt,
};
use ruzstd::{
    decoding::StreamingDecoder,
    encoding::{CompressionLevel, compress_to_vec},
};
use serde::{Deserialize, Deserializer, de};
use sha2::{Digest as _, Sha256};
use tar::{Builder, EntryType, Header};

use crate::{config, transfer::Uploads};

pub(crate) const TARGET_LIMIT: usize = 64 * 1024;
pub(crate) const SIGDATA_TAR_LIMIT: usize = 64 * 1024 * 1024;
pub(crate) const PREVIOUS_COMPRESSED_LIMIT: usize = SIGDATA_TAR_LIMIT + 1024 * 1024;
const ARCHIVE_FILE_LIMIT: usize = 16_384;
const MAX_DIFF_BYTES: usize = 256 * 1024 * 1024;
#[cfg(test)]
const BLOCK: usize = 512;
const SIGDATA_LIMITS: DiffArchiveLimits = DiffArchiveLimits {
    max_entries: ARCHIVE_FILE_LIMIT,
    max_file_bytes: SIGDATA_TAR_LIMIT,
    max_archive_bytes: SIGDATA_TAR_LIMIT,
};
const LONG_NAME_RECORD: &str = "././@LongLink";
const LONG_NAME_FILE: &str = "sigdata-file";
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

#[derive(Clone, Copy, Debug)]
pub(crate) struct DiffLimits {
    pub file_bytes: usize,
    pub total_bytes: usize,
}

impl Default for DiffLimits {
    fn default() -> Self {
        Self {
            file_bytes: 1024 * 1024,
            total_bytes: 64 * 1024 * 1024,
        }
    }
}

impl DiffLimits {
    pub(crate) fn from_env() -> Result<Self> {
        let defaults = Self::default();
        Self::checked(
            config::number("DIFF_FILE_BYTES", defaults.file_bytes)?,
            config::number("DIFF_TOTAL_BYTES", defaults.total_bytes)?,
        )
    }

    fn checked(file_bytes: usize, total_bytes: usize) -> Result<Self> {
        ensure!(
            (1..=total_bytes).contains(&file_bytes) && total_bytes <= MAX_DIFF_BYTES,
            "planner diff limits must satisfy 0 < DIFF_FILE_BYTES <= DIFF_TOTAL_BYTES <= 256 MiB"
        );
        Ok(Self {
            file_bytes,
            total_bytes,
        })
    }

    fn archive_limits(self) -> DiffArchiveLimits {
        DiffArchiveLimits {
            max_entries: ARCHIVE_FILE_LIMIT,
            max_file_bytes: self.file_bytes,
            max_archive_bytes: self.total_bytes,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum OutputError {
    #[error("planner output exceeds the configured limit")]
    TooLarge,
    #[error("invalid planner output: {0:#}")]
    Invalid(#[source] anyhow::Error),
}

pub(crate) struct ValidatedOutput {
    pub(crate) plan_sha256: String,
    pub(crate) plan: Vec<u8>,
    pub(crate) sigdata: Vec<u8>,
    pub(crate) diff: Option<Vec<u8>>,
    pub(crate) target_overrides: BTreeMap<String, String>,
}

pub(crate) fn validate(
    uploads: Uploads,
    targets: &[String],
    plan_limit: usize,
    diff_limits: DiffLimits,
) -> Result<ValidatedOutput, OutputError> {
    if uploads.output.len() > plan_limit.min(PlanLimits::default().max_bytes)
        || uploads.targets.len() > TARGET_LIMIT
        || uploads.sigdata.len() > SIGDATA_TAR_LIMIT
        || uploads
            .diff
            .as_ref()
            .is_some_and(|diff| diff.len() > diff_limits.total_bytes)
    {
        return Err(OutputError::TooLarge);
    }
    let target_overrides =
        bindings(&uploads.output, &uploads.targets, targets).map_err(OutputError::Invalid)?;
    read_archive(
        uploads.sigdata.as_ref(),
        AttributionKind::Sigdata,
        SIGDATA_LIMITS,
        |_, _, _, _| Ok(()),
    )
    .map_err(classify_archive)?;
    let diff = if let Some(diff) = uploads.diff {
        read_archive(
            diff.as_ref(),
            AttributionKind::Diff,
            diff_limits.archive_limits(),
            |_, _, _, _| Ok(()),
        )
        .map_err(classify_archive)?;
        Some(compress_to_vec(diff.as_ref(), CompressionLevel::Fastest))
    } else {
        None
    };
    let plan = compress_to_vec(uploads.output.as_ref(), CompressionLevel::Fastest);
    let plan_sha256 = hex::encode(Sha256::digest(&plan));
    let sigdata = compress_to_vec(uploads.sigdata.as_ref(), CompressionLevel::Fastest);
    Ok(ValidatedOutput {
        plan_sha256,
        plan,
        sigdata,
        diff,
        target_overrides,
    })
}

fn classify_archive(error: ArchiveError) -> OutputError {
    match error {
        ArchiveError::TooManyEntries
        | ArchiveError::FileTooLarge
        | ArchiveError::ArchiveTooLarge => OutputError::TooLarge,
        ArchiveError::Format(_) | ArchiveError::Io(_) => OutputError::Invalid(error.into()),
    }
}

fn invalid_archive(message: &'static str) -> OutputError {
    OutputError::Invalid(anyhow::Error::msg(message))
}

fn archive_open_error(error: rustix::io::Errno) -> anyhow::Error {
    match error {
        rustix::io::Errno::LOOP
        | rustix::io::Errno::NOTDIR
        | rustix::io::Errno::XDEV
        | rustix::io::Errno::ACCESS
        | rustix::io::Errno::PERM => OutputError::Invalid(error.into()).into(),
        other => other.into(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetReport {
    #[serde(rename = "schema_version")]
    _version: YoctoSchemaVersion,
    #[serde(deserialize_with = "unique_bindings")]
    targets: BTreeMap<String, String>,
}

fn unique_bindings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    struct Visitor;
    impl<'de> de::Visitor<'de> for Visitor {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map of distinct target names to plan unit names")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut bindings = BTreeMap::new();
            while let Some((target, unit)) = map.next_entry()? {
                if bindings.insert(target, unit).is_some() {
                    return Err(de::Error::custom("duplicate target binding"));
                }
            }
            Ok(bindings)
        }
    }
    deserializer.deserialize_map(Visitor)
}

fn bindings(
    plan: &[u8],
    targets: &[u8],
    configured: &[String],
) -> Result<BTreeMap<String, String>> {
    let plan: YoctoPlanOutput = serde_json::from_slice(plan).context("plan report")?;
    let TargetReport { targets, .. } = serde_json::from_slice(targets).context("target report")?;
    let units: BTreeSet<_> = plan.units.iter().map(|unit| unit.unit.as_str()).collect();
    for (target, unit) in &targets {
        ensure!(
            configured.contains(target),
            "binding for unconfigured target"
        );
        ensure!(
            !plan.skipped_targets.contains_key(target),
            "binding for skipped target"
        );
        ensure!(
            units.contains(unit.as_str()),
            "target binding names an absent unit"
        );
    }
    Ok(targets)
}

#[derive(Debug)]
pub(crate) struct AttributionSizes {
    pub(crate) sigdata: usize,
    pub(crate) diff: Option<usize>,
}

/// Split the runner's exact sigdata directory into two deterministic archives.
pub(crate) fn pack_attribution(
    work: &Path,
    diff_limits: DiffLimits,
    sigdata_sink: impl Write,
    diff_sink: impl Write,
) -> Result<AttributionSizes> {
    let work = fs::open(work, DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
    let root = match fs::openat2(&work, "tmp/obsr-sigdata", DIRECTORY, Mode::empty(), RESOLVE) {
        Ok(root) => Some(root),
        Err(rustix::io::Errno::NOENT) => None,
        Err(error) => {
            return Err(archive_open_error(error)).context("opening runner sigdata directory");
        }
    };
    let mut sigdata_budget =
        ArchiveBudget::new(AttributionKind::Sigdata, SIGDATA_LIMITS).map_err(classify_archive)?;
    let mut sigdata_tar = Builder::new(sigdata_sink);
    let mut diff_tar = LazyCell::new(|| Builder::new(diff_sink));
    // A diff budget is only required when there is a diff to write.
    let mut diff_budget = ArchiveBudget::new(AttributionKind::Diff, diff_limits.archive_limits());
    if let Some(root) = root {
        let proc_fds = fs::open("/proc/self/fd", DIRECTORY, Mode::empty())?;
        for unit in names(&root, ARCHIVE_FILE_LIMIT, unit_name)? {
            let dir = fs::openat2(&root, unit.as_str(), DIRECTORY, Mode::empty(), RESOLVE)
                .map_err(archive_open_error)
                .context("opening sigdata unit directory")?;
            for filename in names(&dir, 2 * ARCHIVE_FILE_LIMIT, |name| {
                task_name(AttributionKind::Sigdata, name).is_some()
                    || task_name(AttributionKind::Diff, name).is_some()
            })? {
                if task_name(AttributionKind::Diff, &filename).is_some() {
                    let budget = match diff_budget {
                        Ok(ref mut budget) => budget,
                        Err(error) => return Err(classify_archive(error).into()),
                    };
                    append_attribution(&mut *diff_tar, budget, &proc_fds, &dir, &unit, &filename)?;
                } else {
                    append_attribution(
                        &mut sigdata_tar,
                        &mut sigdata_budget,
                        &proc_fds,
                        &dir,
                        &unit,
                        &filename,
                    )?;
                }
            }
        }
    }
    sigdata_tar.finish()?;
    Ok(AttributionSizes {
        sigdata: sigdata_budget.bytes(),
        diff: if let Some(tar) = LazyCell::get_mut(&mut diff_tar) {
            tar.finish()?;
            Some(diff_budget.map_err(classify_archive)?.bytes())
        } else {
            None
        },
    })
}

fn append_attribution(
    tar: &mut Builder<impl Write>,
    budget: &mut ArchiveBudget,
    proc_fds: &impl AsFd,
    dir: &impl AsFd,
    unit: &str,
    filename: &str,
) -> Result<()> {
    // Inspect the inode without opening a special file, then read the same
    // pinned inode rather than resolving the runner-controlled name again.
    let fd = fs::openat2(
        dir,
        filename,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )
    .map_err(archive_open_error)
    .context("opening attribution file")?;
    let metadata = fs::fstat(&fd)?;
    ensure!(
        fs::FileType::from_raw_mode(metadata.st_mode).is_file() && metadata.st_nlink == 1,
        invalid_archive("attribution entry is not a single-link regular file")
    );
    let size = u64::try_from(metadata.st_size).context("invalid attribution file size")?;
    let encoding = budget
        .reserve_entry(unit, filename, size)
        .map_err(classify_archive)?;
    let file = fs::openat(
        proc_fds,
        DecInt::from_fd(&fd),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(archive_open_error)
    .context("reading attribution file")?;
    let path = format!("{unit}/{filename}");
    let mut header = Header::new_ustar();
    if encoding == PathEncoding::GnuLongName {
        // Emit one NUL-terminated filename immediately before its file.
        let mut name = Header::new_gnu();
        name.as_mut_bytes()[..LONG_NAME_RECORD.len()].copy_from_slice(LONG_NAME_RECORD.as_bytes());
        name.set_entry_type(EntryType::new(b'L'));
        name.set_size((path.len() + 1) as u64);
        name.set_cksum();
        tar.append(&name, path.as_bytes().chain(&[0_u8][..]))?;
        header.set_path(LONG_NAME_FILE)?;
    } else {
        header.set_path(path)?;
    }
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o600);
    header.set_size(size);
    header.set_cksum();
    let mut data = File::from(file).take(size);
    tar.append(&header, &mut data)?;
    ensure!(
        data.limit() == 0,
        invalid_archive("attribution file shrank while being read")
    );
    Ok(())
}

fn names(directory: &impl AsFd, limit: usize, valid: impl Fn(&str) -> bool) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| invalid_archive("attribution name is not UTF-8"))?;
        if matches!(name, "." | "..") {
            continue;
        }
        if !valid(name) {
            return Err(invalid_archive("invalid attribution path component").into());
        }
        if names.len() == limit {
            return Err(OutputError::TooLarge.into());
        }
        names.push(name.to_owned());
    }
    names.sort_unstable();
    Ok(names)
}

fn previous_archive(compressed: &[u8]) -> Result<impl Read + '_> {
    if compressed.len() > PREVIOUS_COMPRESSED_LIMIT {
        return Err(OutputError::TooLarge.into());
    }
    StreamingDecoder::new_with_max_window_size(compressed, SIGDATA_TAR_LIMIT as u64)
        .context("opening previous sigdata archive")
}

pub(crate) fn previous_index(compressed: &[u8]) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    read_archive(
        previous_archive(compressed)?,
        AttributionKind::Sigdata,
        SIGDATA_LIMITS,
        |unit, task, _, _| {
            paths.push(format!("{unit}/{task}.sigdata"));
            Ok(())
        },
    )
    .map_err(classify_archive)?;
    Ok(paths)
}

pub(crate) fn extract_previous(compressed: &[u8], destination: &Path) -> Result<()> {
    let destination = fs::open(destination, DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
    read_archive(
        previous_archive(compressed)?,
        AttributionKind::Sigdata,
        SIGDATA_LIMITS,
        |unit, task, _, bytes| {
            match fs::mkdirat(&destination, unit, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
            let file = fs::openat2(
                &destination,
                format!("{unit}/{task}.sigdata"),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
                RESOLVE,
            )?;
            io::copy(bytes, &mut File::from(file))?;
            Ok(())
        },
    )
    .map_err(classify_archive)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    fn archives(work: &Path, limits: DiffLimits) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let mut sigdata = Vec::new();
        let mut diff = Vec::new();
        let sizes = pack_attribution(work, limits, &mut sigdata, &mut diff)?;
        assert_eq!(sizes.sigdata, sigdata.len());
        if let Some(size) = sizes.diff {
            assert_eq!(size, diff.len());
        } else {
            assert!(diff.is_empty());
        }
        Ok((sigdata, sizes.diff.map(|_| diff)))
    }

    #[test]
    fn diff_limits_enforce_the_positive_ordered_256_mib_bound() {
        assert!(DiffLimits::checked(1, 1).is_ok());
        assert!(DiffLimits::checked(MAX_DIFF_BYTES, MAX_DIFF_BYTES).is_ok());
        for (file, total) in [(0, 1), (1, 0), (2, 1), (1, MAX_DIFF_BYTES + 1)] {
            assert!(DiffLimits::checked(file, total).is_err());
        }
    }

    fn uploads(sigdata: Vec<u8>, diff: Option<Vec<u8>>) -> Uploads {
        Uploads {
            output: Bytes::from_static(br#"{"schema_version":1,"units":[]}"#),
            targets: Bytes::from_static(br#"{"schema_version":1,"targets":{}}"#),
            sigdata: sigdata.into(),
            diff: diff.map(Bytes::from),
        }
    }

    #[test]
    fn mixed_native_output_keeps_diffs_out_of_previous_sigdata() -> Result<()> {
        let work = tempfile::tempdir()?;
        let unit = "long".repeat(50);
        let root = work.path().join("tmp/obsr-sigdata").join(&unit);
        std::fs::create_dir_all(&root)?;
        std::fs::write(root.join("do_build.sigdata"), b"signature")?;
        std::fs::write(root.join("do_build.diff"), b"line\n")?;
        let limits = DiffLimits {
            file_bytes: 5,
            total_bytes: 6 * BLOCK,
        };
        let (sigdata, diff) = archives(work.path(), limits)?;
        let output = validate(uploads(sigdata, diff), &[], 1024, limits)?;
        assert_eq!(
            previous_index(&output.sigdata)?,
            [format!("{unit}/do_build.sigdata")]
        );
        let diff = output.diff.context("missing native diff")?;
        let mut entries = Vec::new();
        read_archive(
            StreamingDecoder::new(diff.as_slice())?,
            AttributionKind::Diff,
            limits.archive_limits(),
            |unit, task, _, data| {
                let mut contents = Vec::new();
                data.read_to_end(&mut contents)?;
                entries.push((format!("{unit}/{task}.diff"), contents));
                Ok(())
            },
        )?;
        assert_eq!(
            entries,
            [(format!("{unit}/do_build.diff"), b"line\n".to_vec())]
        );
        Ok(())
    }

    #[test]
    fn packed_attribution_round_trips_through_shared_reader() -> Result<()> {
        let work = tempfile::tempdir()?;
        let long_unit = "z".repeat(156);
        for (unit, task, sigdata, diff) in [
            (
                long_unit.as_str(),
                "do_install",
                "long signature",
                "long diff",
            ),
            ("a", "do_build", "signature", "diff"),
        ] {
            let dir = work.path().join("tmp/obsr-sigdata").join(unit);
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join(format!("{task}.sigdata")), sigdata)?;
            std::fs::write(dir.join(format!("{task}.diff")), diff)?;
        }

        let limits = DiffLimits::default();
        let (sigdata, diff) = archives(work.path(), limits)?;
        for (tar, kind, limits, expected) in [
            (
                sigdata,
                AttributionKind::Sigdata,
                SIGDATA_LIMITS,
                ["signature", "long signature"],
            ),
            (
                diff.context("missing packed diff")?,
                AttributionKind::Diff,
                limits.archive_limits(),
                ["diff", "long diff"],
            ),
        ] {
            let mut entries = Vec::new();
            read_archive(tar.as_slice(), kind, limits, |unit, task, size, data| {
                let mut body = String::new();
                data.read_to_string(&mut body)?;
                entries.push((unit.to_owned(), task.to_owned(), size, body));
                Ok(())
            })?;
            assert_eq!(
                entries,
                [
                    (
                        "a".to_owned(),
                        "do_build".to_owned(),
                        expected[0].len() as u64,
                        expected[0].to_owned(),
                    ),
                    (
                        long_unit.clone(),
                        "do_install".to_owned(),
                        expected[1].len() as u64,
                        expected[1].to_owned(),
                    ),
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn diff_sender_and_validator_enforce_independent_file_and_tar_bounds() -> Result<()> {
        let work = tempfile::tempdir()?;
        let root = work.path().join("tmp/obsr-sigdata/unit");
        std::fs::create_dir_all(&root)?;
        std::fs::write(root.join("do_some.diff"), b"12345")?;
        std::fs::write(root.join("do_other.diff"), b"1")?;
        let (sigdata, diff) = archives(work.path(), DiffLimits::default())?;
        for limits in [
            DiffLimits {
                file_bytes: 4,
                total_bytes: 6 * BLOCK,
            },
            DiffLimits {
                file_bytes: 5,
                total_bytes: 6 * BLOCK - 1,
            },
        ] {
            let error = archives(work.path(), limits).unwrap_err();
            assert!(matches!(
                error.downcast_ref::<OutputError>(),
                Some(OutputError::TooLarge)
            ));
            assert!(matches!(
                validate(uploads(sigdata.clone(), diff.clone()), &[], 1024, limits),
                Err(OutputError::TooLarge)
            ));
        }
        Ok(())
    }

    #[test]
    fn native_diff_reader_rejects_extra_files_and_links() -> Result<()> {
        let work = tempfile::tempdir()?;
        let root = work.path().join("tmp/obsr-sigdata/unit");
        std::fs::create_dir_all(&root)?;
        let source = work.path().join("source");
        std::fs::write(&source, b"not report output")?;
        let entry = root.join("do_build.diff");

        std::os::unix::fs::symlink(&source, &entry)?;
        let limits = DiffLimits::default();
        let assert_invalid = || {
            assert!(matches!(
                archives(work.path(), limits)
                    .unwrap_err()
                    .downcast_ref::<OutputError>(),
                Some(OutputError::Invalid(_))
            ));
        };
        assert_invalid();
        std::fs::remove_file(&entry)?;
        std::fs::hard_link(&source, &entry)?;
        assert_invalid();
        std::fs::remove_file(&entry)?;
        std::fs::rename(&source, root.join("extra.txt"))?;
        assert_invalid();
        Ok(())
    }

    #[test]
    fn diff_upload_rejects_links_and_sigdata_entries() -> Result<()> {
        let work = tempfile::tempdir()?;
        let limits = DiffLimits::default();
        let (sigdata, _) = archives(work.path(), limits)?;
        for (path, kind) in [
            ("unit/do_build.sigdata", EntryType::Regular),
            ("unit/do_build.diff", EntryType::Symlink),
            ("unit/do_build.diff", EntryType::Link),
        ] {
            let mut header = Header::new_ustar();
            header.set_path(path)?;
            header.set_entry_type(kind);
            if kind != EntryType::Regular {
                header.set_link_name("other")?;
            }
            header.set_size(0);
            header.set_cksum();
            let mut tar = Builder::new(Vec::new());
            tar.append(&header, io::empty())?;
            assert!(matches!(
                validate(
                    uploads(sigdata.clone(), Some(tar.into_inner()?)),
                    &[],
                    1024,
                    limits
                ),
                Err(OutputError::Invalid(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn uploads_reject_invalid_archive_structure() -> Result<()> {
        let work = tempfile::tempdir()?;
        let limits = DiffLimits::default();
        let (empty_sigdata, _) = archives(work.path(), limits)?;
        let sigdata_root = work.path().join("tmp/obsr-sigdata");
        let long_unit = "z".repeat(156);
        for unit in ["a", "b", long_unit.as_str()] {
            let dir = sigdata_root.join(unit);
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join("do_build.diff"), [])?;
        }
        let (_, diff) = archives(work.path(), limits)?;
        let diff = diff.context("missing packed diff")?;
        let mut unordered = diff.clone();
        let (first, rest) = unordered.split_at_mut(BLOCK);
        first.swap_with_slice(&mut rest[..BLOCK]);
        let mut bad_long_name = diff.clone();
        // The long-name record follows the two ordinary zero-length files.
        bad_long_name[3 * BLOCK + long_unit.len() + "/do_build.diff".len()] = b'x';
        let mut trailing = diff;
        trailing.push(0);

        for (case, bytes) in [
            ("unordered diff", unordered),
            ("invalid long name", bad_long_name),
            ("trailing bytes", trailing),
            ("explicitly empty diff", empty_sigdata.clone()),
        ] {
            assert!(
                matches!(
                    validate(
                        uploads(empty_sigdata.clone(), Some(bytes)),
                        &[],
                        1024,
                        limits
                    ),
                    Err(OutputError::Invalid(_))
                ),
                "{case}"
            );
        }
        let validated = validate(uploads(empty_sigdata, None), &[], 1024, limits)?;
        assert!(validated.diff.is_none());
        assert!(previous_index(&validated.sigdata)?.is_empty());
        Ok(())
    }

    #[test]
    fn sigdata_round_trip_and_order_are_deterministic() -> Result<()> {
        let work = tempfile::tempdir()?;
        let previous = tempfile::tempdir()?;
        for (unit, contents) in [("z", "last"), ("a+", "second"), ("a", "first")] {
            let dir = work.path().join("tmp/obsr-sigdata").join(unit);
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join("do_build.sigdata"), contents)?;
        }
        let long_unit = "long".repeat(50);
        let long_dir = work.path().join("tmp/obsr-sigdata").join(&long_unit);
        std::fs::create_dir_all(&long_dir)?;
        std::fs::write(long_dir.join("do_build.sigdata"), "long unit")?;
        let (tar, diff) = archives(work.path(), DiffLimits::default())?;
        assert!(diff.is_none());
        assert_eq!(tar, archives(work.path(), DiffLimits::default())?.0);
        let compressed = compress_to_vec(tar.as_slice(), CompressionLevel::Fastest);
        assert_eq!(
            previous_index(&compressed)?,
            [
                "a/do_build.sigdata".to_owned(),
                "a+/do_build.sigdata".to_owned(),
                format!("{long_unit}/do_build.sigdata"),
                "z/do_build.sigdata".to_owned(),
            ]
        );
        extract_previous(&compressed, previous.path())?;
        assert_eq!(
            std::fs::read(previous.path().join("a+/do_build.sigdata"))?,
            b"second"
        );
        assert_eq!(
            std::fs::read(previous.path().join(long_unit).join("do_build.sigdata"))?,
            b"long unit"
        );
        Ok(())
    }

    #[test]
    fn rejects_symlink_ancestors_and_archive_links() -> Result<()> {
        let work = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::fs::create_dir(outside.path().join("obsr-sigdata"))?;
        std::os::unix::fs::symlink(outside.path(), work.path().join("tmp"))?;
        let error = archives(work.path(), DiffLimits::default()).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<OutputError>(),
            Some(OutputError::Invalid(_))
        ));

        let mut header = Header::new_ustar();
        header.set_path("unit/do_build.sigdata")?;
        header.set_entry_type(EntryType::Symlink);
        header.set_link_name("../outside")?;
        header.set_size(0);
        header.set_cksum();
        let mut tar = Builder::new(Vec::new());
        tar.append(&header, io::empty())?;
        let compressed = compress_to_vec(tar.into_inner()?.as_slice(), CompressionLevel::Fastest);
        assert!(previous_index(&compressed).is_err());
        Ok(())
    }

    #[test]
    fn target_report_rejects_duplicate_unknown_and_absent_bindings() {
        let plan = br#"{"schema_version":1,"units":[{"unit":"linux","pn":"linux","kind":"recipe","layer":"Kernel","recipe_path":"linux.bb","signature":"0000000000000000000000000000000000000000000000000000000000000000"}]}"#;
        let configured = ["virtual/kernel".to_owned()];
        let valid = br#"{"schema_version":1,"targets":{"virtual/kernel":"linux"}}"#;
        assert_eq!(
            bindings(plan, valid, &configured).unwrap()["virtual/kernel"],
            "linux"
        );
        for targets in [
            r#"{"schema_version":1,"targets":{"virtual/kernel":"other","virtual/kernel":"linux"}}"#,
            r#"{"schema_version":1,"targets":{"stranger":"linux"}}"#,
            r#"{"schema_version":1,"targets":{"virtual/kernel":"other"}}"#,
        ] {
            assert!(bindings(plan, targets.as_bytes(), &configured).is_err());
        }
    }

    #[test]
    fn archive_rejects_traversal_and_bounds_declared_content_before_reading() -> Result<()> {
        let mut header = Header::new_ustar();
        let path = b"../do_build.sigdata";
        header.as_mut_bytes()[..path.len()].copy_from_slice(path);
        header.set_entry_type(EntryType::Regular);
        header.set_size(0);
        header.set_cksum();
        let validate_header = |header: &Header| {
            validate(
                uploads(header.as_bytes().to_vec(), None),
                &[],
                1024,
                DiffLimits::default(),
            )
        };
        assert!(matches!(
            validate_header(&header),
            Err(OutputError::Invalid(_))
        ));

        let mut header = Header::new_ustar();
        header.set_path("unit/do_build.sigdata")?;
        header.set_entry_type(EntryType::Regular);
        header.set_size(SIGDATA_TAR_LIMIT as u64);
        header.set_cksum();
        assert!(matches!(
            validate_header(&header),
            Err(OutputError::TooLarge)
        ));
        Ok(())
    }
}
