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
const BLOCK: usize = 512;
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
}

#[derive(Clone, Copy)]
enum ArchiveKind {
    Sigdata,
    Diff(DiffLimits),
}

impl ArchiveKind {
    fn limits(self) -> (usize, usize) {
        match self {
            Self::Sigdata => (SIGDATA_TAR_LIMIT, SIGDATA_TAR_LIMIT),
            Self::Diff(limits) => (limits.file_bytes, limits.total_bytes),
        }
    }

    fn accepts(self, name: &str) -> bool {
        task_filename(
            name,
            match self {
                Self::Sigdata => ".sigdata",
                Self::Diff(_) => ".diff",
            },
        )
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
    walk_archive(
        &mut uploads.sigdata.as_ref(),
        ArchiveKind::Sigdata,
        |_, _| Ok(()),
    )
    .map_err(classify_archive)?;
    let diff = if let Some(diff) = uploads.diff {
        walk_archive(
            &mut diff.as_ref(),
            ArchiveKind::Diff(diff_limits),
            |_, _| Ok(()),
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

fn classify_archive(error: anyhow::Error) -> OutputError {
    match error.downcast::<OutputError>() {
        Ok(error) => error,
        Err(error) => OutputError::Invalid(error),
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
    let mut sigdata = AttributionTar::new(ArchiveKind::Sigdata, sigdata_sink);
    let diff_kind = ArchiveKind::Diff(diff_limits);
    let mut diff = LazyCell::new(|| AttributionTar::new(diff_kind, diff_sink));
    if let Some(root) = root {
        let proc_fds = fs::open("/proc/self/fd", DIRECTORY, Mode::empty())?;
        for unit in names(&root, ARCHIVE_FILE_LIMIT, unit_name)? {
            let dir = fs::openat2(&root, unit.as_str(), DIRECTORY, Mode::empty(), RESOLVE)
                .map_err(archive_open_error)
                .context("opening sigdata unit directory")?;
            for filename in names(&dir, 2 * ARCHIVE_FILE_LIMIT, |name| {
                sigdata.kind.accepts(name) || diff_kind.accepts(name)
            })? {
                if diff_kind.accepts(&filename) {
                    diff.append(&proc_fds, &dir, &unit, &filename)?;
                } else {
                    sigdata.append(&proc_fds, &dir, &unit, &filename)?;
                }
            }
        }
    }
    Ok(AttributionSizes {
        sigdata: sigdata.finish()?,
        diff: LazyCell::get_mut(&mut diff)
            .map(AttributionTar::finish)
            .transpose()?,
    })
}

struct AttributionTar<W: Write> {
    kind: ArchiveKind,
    tar: Builder<W>,
    bytes: usize,
    count: usize,
}

impl<W: Write> AttributionTar<W> {
    fn new(kind: ArchiveKind, sink: W) -> Self {
        Self {
            kind,
            tar: Builder::new(sink),
            bytes: 2 * BLOCK,
            count: 0,
        }
    }

    fn append(
        &mut self,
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
        let long_name = !ustar_path(unit, filename);
        account(self.kind, &mut self.bytes, &mut self.count, size, long_name)?;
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
        if long_name {
            // The reader accepts GNU long-name metadata only immediately
            // before a regular file, with one NUL-terminated filename.
            let mut name = Header::new_gnu();
            name.as_mut_bytes()[..LONG_NAME_RECORD.len()]
                .copy_from_slice(LONG_NAME_RECORD.as_bytes());
            name.set_entry_type(EntryType::new(b'L'));
            name.set_size((path.len() + 1) as u64);
            name.set_cksum();
            self.tar.append(&name, path.as_bytes().chain(&[0_u8][..]))?;
            header.set_path(LONG_NAME_FILE)?;
        } else {
            header.set_path(path)?;
        }
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o600);
        header.set_size(size);
        header.set_cksum();
        let mut data = File::from(file).take(size);
        self.tar.append(&header, &mut data)?;
        ensure!(
            data.limit() == 0,
            invalid_archive("attribution file shrank while being read")
        );
        Ok(())
    }

    fn finish(&mut self) -> Result<usize> {
        self.tar.finish()?;
        Ok(self.bytes)
    }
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

fn unit_name(name: &str) -> bool {
    let token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-');
    let (base, flavor) = name.split_once(':').unwrap_or((name, ""));
    name.len() <= 200
        && base
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && base.bytes().all(token)
        && (!name.contains(':') || (!flavor.is_empty() && flavor.bytes().all(token)))
}

fn task_filename(name: &str, extension: &str) -> bool {
    name.len() <= 255
        && name
            .strip_prefix("do_")
            .and_then(|task| task.strip_suffix(extension))
            .is_some_and(|task| {
                !task.is_empty() && task.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
}

fn ustar_path(unit: &str, filename: &str) -> bool {
    unit.len() <= 155 && filename.len() <= 100
}

fn account(
    kind: ArchiveKind,
    total: &mut usize,
    count: &mut usize,
    size: u64,
    long_name: bool,
) -> Result<()> {
    let (file_limit, total_limit) = kind.limits();
    let size = usize::try_from(size).map_err(|_| OutputError::TooLarge)?;
    if *count == ARCHIVE_FILE_LIMIT || size > file_limit {
        return Err(OutputError::TooLarge.into());
    }
    let overhead = BLOCK + usize::from(long_name) * 2 * BLOCK;
    *total = size
        .checked_next_multiple_of(BLOCK)
        .and_then(|size| total.checked_add(overhead)?.checked_add(size))
        .filter(|total| *total <= total_limit)
        .ok_or(OutputError::TooLarge)?;
    *count += 1;
    Ok(())
}

fn checked_header(block: &[u8; BLOCK]) -> Result<&Header> {
    let header = Header::from_byte_slice(block);
    let checksum: u32 = block[..148]
        .iter()
        .chain(&block[156..])
        .map(|&b| u32::from(b))
        .sum();
    ensure!(
        header.cksum()? == checksum + 8 * u32::from(b' '),
        "invalid attribution checksum"
    );
    Ok(header)
}

/// Read only our archive dialect, without honoring link targets, sparse files,
/// PAX overrides, or extraction metadata.
fn walk_archive(
    input: &mut impl Read,
    kind: ArchiveKind,
    mut consume: impl FnMut(&str, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let mut total = 2 * BLOCK;
    let mut count = 0;
    let mut previous = String::new();
    let mut block = [0; BLOCK];
    loop {
        input
            .read_exact(&mut block)
            .context("reading attribution header")?;
        if block.iter().all(|&b| b == 0) {
            input.read_exact(&mut block)?;
            ensure!(
                block.iter().all(|&b| b == 0),
                "invalid attribution terminator"
            );
            ensure!(
                input.read(&mut block[..1])? == 0,
                "trailing attribution bytes"
            );
            ensure!(
                count != 0 || matches!(kind, ArchiveKind::Sigdata),
                "empty diff archive"
            );
            return Ok(());
        }
        let mut header = checked_header(&block)?;
        let mut name_block = [0; BLOCK];
        let mut long_name = None;
        if header.entry_type() == EntryType::new(b'L') {
            ensure!(
                header.as_gnu().is_some()
                    && header.path_bytes().as_ref() == LONG_NAME_RECORD.as_bytes(),
                "invalid attribution long-name marker"
            );
            let size = header.size()?;
            ensure!(
                (2..=BLOCK as u64).contains(&size),
                "invalid attribution long-name size"
            );
            input.read_exact(&mut name_block)?;
            let end = size as usize - 1;
            ensure!(
                name_block[end..].iter().all(|&b| b == 0),
                "invalid attribution long-name padding"
            );
            long_name = Some(&name_block[..end]);
            input.read_exact(&mut block)?;
            header = checked_header(&block)?;
        }
        ensure!(
            header.as_ustar().is_some()
                && header.entry_type() == EntryType::Regular
                && header.link_name_bytes().is_none(),
            "attribution archive requires regular USTAR files"
        );
        let header_path = header.path_bytes();
        let path = if let Some(name) = long_name {
            ensure!(
                header_path.as_ref() == LONG_NAME_FILE.as_bytes(),
                "invalid attribution long-name entry"
            );
            name
        } else {
            header_path.as_ref()
        };
        let path = std::str::from_utf8(path)?;
        let (unit, task) = path
            .split_once('/')
            .context("missing attribution unit directory")?;
        ensure!(
            unit_name(unit) && kind.accepts(task),
            "invalid attribution path"
        );
        ensure!(
            long_name.is_some() != ustar_path(unit, task),
            "noncanonical attribution entry name"
        );
        // Compare by path components (the sender sorts directories and then files).
        ensure!(
            previous.is_empty() || previous.split_once('/') < Some((unit, task)),
            "duplicate or unordered attribution entry"
        );
        previous.clear();
        previous.push_str(path);
        let size = header.size()?;
        account(kind, &mut total, &mut count, size, long_name.is_some())?;
        let mut data = (&mut *input).take(size);
        consume(path, &mut data)?;
        io::copy(&mut data, &mut io::sink())?;
        ensure!(data.limit() == 0, "truncated attribution file");
        let padding = ((BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64) as usize;
        input.read_exact(&mut block[..padding])?;
        ensure!(
            block[..padding].iter().all(|&b| b == 0),
            "nonzero attribution padding"
        );
    }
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
    walk_archive(
        &mut previous_archive(compressed)?,
        ArchiveKind::Sigdata,
        |path, _| {
            paths.push(path.to_owned());
            Ok(())
        },
    )?;
    Ok(paths)
}

pub(crate) fn extract_previous(compressed: &[u8], destination: &Path) -> Result<()> {
    let destination = fs::open(destination, DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
    walk_archive(
        &mut previous_archive(compressed)?,
        ArchiveKind::Sigdata,
        |path, bytes| {
            let (unit, _) = path
                .split_once('/')
                .context("missing sigdata unit directory")?;
            match fs::mkdirat(&destination, unit, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
            let file = fs::openat2(
                &destination,
                path,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
                RESOLVE,
            )?;
            io::copy(bytes, &mut File::from(file))?;
            Ok(())
        },
    )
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
        let mut tar = Vec::new();
        StreamingDecoder::new(diff.as_slice())?.read_to_end(&mut tar)?;
        let mut entries = Vec::new();
        walk_archive(
            &mut tar.as_slice(),
            ArchiveKind::Diff(limits),
            |path, data| {
                let mut contents = Vec::new();
                data.read_to_end(&mut contents)?;
                entries.push((path.to_owned(), contents));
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
            walk_archive(
                &mut header.as_bytes().as_slice(),
                ArchiveKind::Sigdata,
                |_, _| Ok(()),
            )
        };
        assert!(validate_header(&header).is_err());

        let mut header = Header::new_ustar();
        header.set_path("unit/do_build.sigdata")?;
        header.set_entry_type(EntryType::Regular);
        header.set_size(SIGDATA_TAR_LIMIT as u64);
        header.set_cksum();
        let error = validate_header(&header).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<OutputError>(),
            Some(OutputError::TooLarge)
        ));
        Ok(())
    }
}
