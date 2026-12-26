//! Validate reports and exchange only bounded, regular sigdata files.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::File,
    io::{self, Read},
    path::Path,
};

use anyhow::{Context as _, Result, ensure};
use obsr_model::yocto::{YoctoPlanOutput, YoctoSchemaVersion};
use obsr_yocto::plan::PlanLimits;
use rustix::fs::{self, Dir, Mode, OFlags, ResolveFlags};
use ruzstd::{
    decoding::StreamingDecoder,
    encoding::{CompressionLevel, compress_to_vec},
};
use serde::{Deserialize, Deserializer, de};
use sha2::{Digest as _, Sha256};
use tar::{Builder, EntryType, Header};

use crate::transfer::Uploads;

pub(crate) const TARGET_LIMIT: usize = 64 * 1024;
pub(crate) const SIGDATA_TAR_LIMIT: usize = 64 * 1024 * 1024;
pub(crate) const PREVIOUS_COMPRESSED_LIMIT: usize = SIGDATA_TAR_LIMIT + 1024 * 1024;
const SIGDATA_FILE_LIMIT: usize = 16_384;
const BLOCK: usize = 512;
const LONG_NAME_RECORD: &str = "././@LongLink";
const LONG_NAME_FILE: &str = "sigdata-file";
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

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
    pub(crate) target_overrides: BTreeMap<String, String>,
}

pub(crate) fn validate(
    uploads: Uploads,
    targets: &[String],
    plan_limit: usize,
) -> Result<ValidatedOutput, OutputError> {
    if uploads.output.len() > plan_limit.min(PlanLimits::default().max_bytes)
        || uploads.targets.len() > TARGET_LIMIT
        || uploads.sigdata.len() > SIGDATA_TAR_LIMIT
    {
        return Err(OutputError::TooLarge);
    }
    let target_overrides =
        bindings(&uploads.output, &uploads.targets, targets).map_err(OutputError::Invalid)?;
    walk_archive(&mut uploads.sigdata.as_ref(), |_, _| Ok(())).map_err(classify_archive)?;
    let plan = compress_to_vec(uploads.output.as_ref(), CompressionLevel::Fastest);
    let plan_sha256 = hex::encode(Sha256::digest(&plan));
    let sigdata = compress_to_vec(uploads.sigdata.as_ref(), CompressionLevel::Fastest);
    Ok(ValidatedOutput {
        plan_sha256,
        plan,
        sigdata,
        target_overrides,
    })
}

fn classify_archive(error: anyhow::Error) -> OutputError {
    match error.downcast::<OutputError>() {
        Ok(error) => error,
        Err(error) => OutputError::Invalid(error),
    }
}

fn invalid_sigdata(message: &'static str) -> OutputError {
    OutputError::Invalid(anyhow::Error::msg(message))
}

fn sigdata_open_error(error: rustix::io::Errno) -> anyhow::Error {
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

/// Build a deterministic tar archive from the runner's exact sigdata directory.
pub(crate) fn pack_sigdata(work: &Path) -> Result<Vec<u8>> {
    let work = fs::open(work, DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
    let root = match fs::openat2(&work, "tmp/obsr-sigdata", DIRECTORY, Mode::empty(), RESOLVE) {
        Ok(root) => Some(root),
        Err(rustix::io::Errno::NOENT) => None,
        Err(error) => {
            return Err(sigdata_open_error(error)).context("opening runner sigdata directory");
        }
    };
    let mut tar = Builder::new(Vec::new());
    let mut archive_bytes = 2 * BLOCK;
    let mut file_count = 0;
    if let Some(root) = root {
        for unit in names(&root, unit_name)? {
            let dir = fs::openat2(&root, unit.as_str(), DIRECTORY, Mode::empty(), RESOLVE)
                .map_err(sigdata_open_error)
                .context("opening sigdata unit directory")?;
            for filename in names(&dir, task_filename)? {
                let path = format!("{unit}/{filename}");
                let fd = fs::openat2(
                    &dir,
                    filename.as_str(),
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                    RESOLVE,
                )
                .map_err(sigdata_open_error)
                .context("opening sigdata file")?;
                let file = File::from(fd);
                let metadata = file.metadata()?;
                if !metadata.is_file() {
                    return Err(invalid_sigdata("sigdata entry is not a regular file").into());
                }
                let long_name = !ustar_path(&unit, &filename);
                account(
                    &mut archive_bytes,
                    &mut file_count,
                    metadata.len(),
                    long_name,
                )?;
                let mut header = Header::new_ustar();
                if long_name {
                    // GNU long-name metadata has no payload other than one NUL-terminated
                    // filename. The reader accepts it only immediately before a regular file.
                    let mut name = Header::new_gnu();
                    name.as_mut_bytes()[..LONG_NAME_RECORD.len()]
                        .copy_from_slice(LONG_NAME_RECORD.as_bytes());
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
                header.set_size(metadata.len());
                header.set_cksum();
                tar.append(&header, file.take(metadata.len()))?;
            }
        }
    }
    let bytes = tar.into_inner()?;
    if bytes.len() != archive_bytes {
        return Err(invalid_sigdata("sigdata changed while being read").into());
    }
    Ok(bytes)
}

fn names(directory: &impl std::os::fd::AsFd, valid: fn(&str) -> bool) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| invalid_sigdata("sigdata name is not UTF-8"))?;
        if matches!(name, "." | "..") {
            continue;
        }
        if !valid(name) {
            return Err(invalid_sigdata("invalid sigdata path component").into());
        }
        if names.len() == SIGDATA_FILE_LIMIT {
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

fn task_filename(name: &str) -> bool {
    name.len() <= 255
        && name
            .strip_prefix("do_")
            .and_then(|task| task.strip_suffix(".sigdata"))
            .is_some_and(|task| {
                !task.is_empty() && task.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
}

fn ustar_path(unit: &str, filename: &str) -> bool {
    unit.len() <= 155 && filename.len() <= 100
}

fn account(total: &mut usize, count: &mut usize, size: u64, long_name: bool) -> Result<()> {
    let size = usize::try_from(size).map_err(|_| OutputError::TooLarge)?;
    if *count == SIGDATA_FILE_LIMIT || size > SIGDATA_TAR_LIMIT {
        return Err(OutputError::TooLarge.into());
    }
    *count += 1;
    *total += BLOCK + size.next_multiple_of(BLOCK) + usize::from(long_name) * 2 * BLOCK;
    if *total > SIGDATA_TAR_LIMIT {
        return Err(OutputError::TooLarge.into());
    }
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
        "invalid sigdata checksum"
    );
    Ok(header)
}

/// Read only our archive dialect, without honoring link targets, sparse files,
/// PAX overrides, or extraction metadata.
fn walk_archive(
    input: &mut impl Read,
    mut consume: impl FnMut(&str, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let mut total = 2 * BLOCK;
    let mut count = 0;
    let mut previous = String::new();
    let mut block = [0; BLOCK];
    loop {
        input
            .read_exact(&mut block)
            .context("reading sigdata header")?;
        if block.iter().all(|&b| b == 0) {
            input.read_exact(&mut block)?;
            ensure!(block.iter().all(|&b| b == 0), "invalid sigdata terminator");
            ensure!(input.read(&mut block[..1])? == 0, "trailing sigdata bytes");
            return Ok(());
        }
        let mut header = checked_header(&block)?;
        let mut name_block = [0; BLOCK];
        let mut long_name = None;
        if header.entry_type() == EntryType::new(b'L') {
            ensure!(
                header.as_gnu().is_some()
                    && header.path_bytes().as_ref() == LONG_NAME_RECORD.as_bytes(),
                "invalid sigdata long-name marker"
            );
            let size = header.size()?;
            ensure!(
                (2..=BLOCK as u64).contains(&size),
                "invalid sigdata long-name size"
            );
            input.read_exact(&mut name_block)?;
            let end = size as usize - 1;
            ensure!(
                name_block[end..].iter().all(|&b| b == 0),
                "invalid sigdata long-name padding"
            );
            long_name = Some(&name_block[..end]);
            input.read_exact(&mut block)?;
            header = checked_header(&block)?;
        }
        ensure!(
            header.as_ustar().is_some() && header.entry_type() == EntryType::Regular,
            "sigdata archive requires regular USTAR files"
        );
        let header_path = header.path_bytes();
        let path = if let Some(name) = long_name {
            ensure!(
                header_path.as_ref() == LONG_NAME_FILE.as_bytes(),
                "invalid sigdata long-name entry"
            );
            name
        } else {
            header_path.as_ref()
        };
        let path = std::str::from_utf8(path)?;
        let (unit, task) = path
            .split_once('/')
            .context("missing sigdata unit directory")?;
        ensure!(
            unit_name(unit) && task_filename(task),
            "invalid sigdata path"
        );
        ensure!(
            long_name.is_some() != ustar_path(unit, task),
            "noncanonical sigdata entry name"
        );
        // Compare by path components (the sender sorts directories and then files).
        ensure!(
            previous.is_empty() || previous.split_once('/') < Some((unit, task)),
            "duplicate or unordered sigdata entry"
        );
        previous.clear();
        previous.push_str(path);
        let size = header.size()?;
        account(&mut total, &mut count, size, long_name.is_some())?;
        let mut data = (&mut *input).take(size);
        consume(path, &mut data)?;
        io::copy(&mut data, &mut io::sink())?;
        ensure!(data.limit() == 0, "truncated sigdata file");
        let padding = ((BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64) as usize;
        input.read_exact(&mut block[..padding])?;
        ensure!(
            block[..padding].iter().all(|&b| b == 0),
            "nonzero sigdata padding"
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
    walk_archive(&mut previous_archive(compressed)?, |path, _| {
        paths.push(path.to_owned());
        Ok(())
    })?;
    Ok(paths)
}

pub(crate) fn extract_previous(compressed: &[u8], destination: &Path) -> Result<()> {
    let destination = fs::open(destination, DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
    walk_archive(&mut previous_archive(compressed)?, |path, bytes| {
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let tar = pack_sigdata(work.path())?;
        assert_eq!(tar, pack_sigdata(work.path())?);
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
        let error = pack_sigdata(work.path()).unwrap_err();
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
        assert!(walk_archive(&mut header.as_bytes().as_slice(), |_, _| Ok(())).is_err());

        let mut header = Header::new_ustar();
        header.set_path("unit/do_build.sigdata")?;
        header.set_entry_type(EntryType::Regular);
        header.set_size(SIGDATA_TAR_LIMIT as u64);
        header.set_cksum();
        let error = walk_archive(&mut header.as_bytes().as_slice(), |_, _| Ok(())).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<OutputError>(),
            Some(OutputError::TooLarge)
        ));
        Ok(())
    }
}
