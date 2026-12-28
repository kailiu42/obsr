//! Streaming validation and write-side sizing of Yocto attribution archives.

use std::io::{self, ErrorKind, Read};

use tar::{EntryType, Header};

use super::AttributionKind;

const BLOCK: usize = 512;
const TERMINATOR_BYTES: usize = 2 * BLOCK;
const LONG_NAME_RECORD: &[u8] = b"././@LongLink";
const LONG_NAME_FILE: &[u8] = b"sigdata-file";

/// Limits on the uncompressed archive and the regular files it contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffArchiveLimits {
    /// Maximum number of files (not counting GNU name records).
    pub max_entries: usize,
    /// Maximum size of an individual file, excluding tar padding.
    pub max_file_bytes: usize,
    /// Maximum size of the archive, including headers, padding and terminators.
    pub max_archive_bytes: usize,
}

/// Why an attribution archive could not be read or sized.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    /// The regular-file count has reached the configured limit.
    #[error("too many attribution files")]
    TooManyEntries,
    /// A single file exceeds the configured limit.
    #[error("attribution file exceeds size limit")]
    FileTooLarge,
    /// The archive, including tar overhead, exceeds the configured limit.
    #[error("attribution archive exceeds size limit")]
    ArchiveTooLarge,
    /// Invalid archive structure, metadata, or path.
    #[error("{0}")]
    Format(#[source] io::Error),
    /// An error reading the input or returned by the visitor, including EOF
    /// before the announced data or required tar blocks are complete.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Canonical tar encoding of a validated attribution path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEncoding {
    /// One regular USTAR header.
    Ustar,
    /// A GNU long-name record and its data block before the USTAR header.
    GnuLongName,
}

/// Uncompressed tar byte and entry budget for one attribution archive.
///
/// This accounts for bytes and validates individual paths; the writer is
/// responsible for ordering entries and emitting the selected encoding.
#[derive(Debug)]
pub struct ArchiveBudget {
    kind: AttributionKind,
    limits: DiffArchiveLimits,
    bytes: usize,
    count: usize,
}

impl ArchiveBudget {
    /// Reserve space for the two terminating zero blocks.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::ArchiveTooLarge`] if the end blocks do not fit.
    pub fn new(kind: AttributionKind, limits: DiffArchiveLimits) -> Result<Self, ArchiveError> {
        if limits.max_archive_bytes < TERMINATOR_BYTES {
            return Err(ArchiveError::ArchiveTooLarge);
        }
        Ok(Self {
            kind,
            limits,
            bytes: TERMINATOR_BYTES,
            count: 0,
        })
    }

    /// Validate the path and reserve one entry before reading or writing its body.
    ///
    /// # Errors
    ///
    /// An invalid path or any exceeded limit leaves the budget unchanged.
    pub fn reserve_entry(
        &mut self,
        unit: &str,
        filename: &str,
        size: u64,
    ) -> Result<PathEncoding, ArchiveError> {
        validate_path(self.kind, unit, filename)?;
        let encoding = if ustar_path(unit, filename) {
            PathEncoding::Ustar
        } else {
            PathEncoding::GnuLongName
        };
        let with_metadata = self.check_metadata(encoding)?;
        self.reserve_body(with_metadata, size)?;
        Ok(encoding)
    }

    /// Total reserved bytes, including the two terminating zero blocks.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    fn check_metadata(&self, encoding: PathEncoding) -> Result<usize, ArchiveError> {
        if self.count == self.limits.max_entries {
            return Err(ArchiveError::TooManyEntries);
        }
        let overhead = match encoding {
            PathEncoding::Ustar => BLOCK,
            PathEncoding::GnuLongName => 3 * BLOCK,
        };
        self.add_bytes(self.bytes, overhead)
    }

    fn reserve_body(&mut self, with_metadata: usize, size: u64) -> Result<usize, ArchiveError> {
        let file_bytes = usize::try_from(size)
            .ok()
            .filter(|&bytes| bytes <= self.limits.max_file_bytes)
            .ok_or(ArchiveError::FileTooLarge)?;
        let padded_bytes = file_bytes
            .checked_next_multiple_of(BLOCK)
            .ok_or(ArchiveError::ArchiveTooLarge)?;
        self.bytes = self.add_bytes(with_metadata, padded_bytes)?;
        self.count += 1;
        Ok(padded_bytes - file_bytes)
    }

    fn add_bytes(&self, total: usize, bytes: usize) -> Result<usize, ArchiveError> {
        total
            .checked_add(bytes)
            .filter(|&total| total <= self.limits.max_archive_bytes)
            .ok_or(ArchiveError::ArchiveTooLarge)
    }
}

/// Read a nonempty planner diff archive, visiting each regular file in order.
///
/// The visitor receives the unit, task (including `do_`, excluding `.diff`),
/// original byte count, and a reader bounded to that file. Unread file bytes
/// are drained without buffering the file. The archive is only fully validated
/// once this function returns successfully.
///
/// # Errors
///
/// Returns an error for invalid format, exceeded limits, premature EOF, or an
/// error from the input or visitor.
pub fn read_diff_archive(
    reader: impl Read,
    limits: DiffArchiveLimits,
    visit: impl FnMut(&str, &str, u64, &mut dyn Read) -> io::Result<()>,
) -> io::Result<()> {
    read_archive(reader, AttributionKind::Diff, limits, visit).map_err(|error| match error {
        ArchiveError::TooManyEntries => invalid("too many diff files"),
        ArchiveError::FileTooLarge => invalid("diff file exceeds size limit"),
        ArchiveError::ArchiveTooLarge => invalid("diff archive exceeds size limit"),
        ArchiveError::Format(error) | ArchiveError::Io(error) => error,
    })
}

/// Read a planner attribution archive in strict `(unit, filename)` order.
///
/// A sigdata archive may be empty; a diff archive must contain at least one
/// file. Each visitor call receives the unit, task (with `do_` and without the
/// suffix), original byte count, and a reader bounded to that file. Unread
/// data is drained without buffering the file. Treat the result as validated
/// only after this function returns successfully, including verification of EOF.
///
/// # Errors
///
/// Returns a typed limit error, a format error, or an error from reading the
/// input or calling the visitor.
pub fn read_archive(
    mut reader: impl Read,
    kind: AttributionKind,
    limits: DiffArchiveLimits,
    mut visit: impl FnMut(&str, &str, u64, &mut dyn Read) -> io::Result<()>,
) -> Result<(), ArchiveError> {
    let mut budget = ArchiveBudget::new(kind, limits)?;
    let mut previous = String::new();
    let mut block = [0; BLOCK];
    loop {
        reader.read_exact(&mut block)?;
        if all_zero(&block) {
            if kind == AttributionKind::Diff && budget.count == 0 {
                return Err(format_error("empty diff archive"));
            }
            return finish(&mut reader, &mut block);
        }
        let mut with_metadata = budget.check_metadata(PathEncoding::Ustar)?;

        let mut header = checked_header(&block)?;
        let mut name_block = [0; BLOCK];
        let long_name = if header.entry_type() == EntryType::new(b'L') {
            // The marker and its one padded data block precede the file header.
            with_metadata = budget.check_metadata(PathEncoding::GnuLongName)?;
            let name = read_long_name(&mut reader, header, &mut name_block)?;
            reader.read_exact(&mut block)?;
            header = checked_header(&block)?;
            Some(name)
        } else {
            None
        };
        let Some(ustar) = header.as_ustar().filter(|_| {
            header.entry_type() == EntryType::Regular && header.link_name_bytes().is_none()
        }) else {
            return Err(format_error(
                "attribution archive requires regular USTAR files",
            ));
        };

        // Borrow the two fields separately to avoid joining the USTAR path.
        let prefix = tar_field(&ustar.prefix);
        let name = tar_field(&ustar.name);
        let (unit, filename) = match long_name {
            Some(path) if prefix.is_empty() && name == LONG_NAME_FILE => split_path(path)?,
            Some(_) => return Err(format_error("invalid attribution long-name file")),
            None if prefix.is_empty() => split_path(name)?,
            None => (path_str(prefix)?, path_str(name)?),
        };
        let task = validate_path(kind, unit, filename)?;
        if long_name.is_some() == ustar_path(unit, filename) {
            return Err(format_error("noncanonical attribution path encoding"));
        }
        // The writer sorts directories and then files, not joined paths.
        if previous.split_once('/') >= Some((unit, filename)) {
            return Err(format_error("duplicate or unordered attribution file"));
        }
        previous.clear();
        previous.push_str(unit);
        previous.push('/');
        previous.push_str(filename);

        let size = header.size().map_err(ArchiveError::Format)?;
        let padding_bytes = budget.reserve_body(with_metadata, size)?;

        let mut data = (&mut reader).take(size);
        visit(unit, task, size, &mut data)?;
        io::copy(&mut data, &mut io::sink())?;
        if data.limit() != 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                match kind {
                    AttributionKind::Diff => "truncated diff file",
                    AttributionKind::Sigdata => "truncated sigdata file",
                },
            )
            .into());
        }
        let padding = &mut block[..padding_bytes];
        reader.read_exact(padding)?;
        if !all_zero(padding) {
            return Err(format_error("nonzero attribution file padding"));
        }
    }
}

fn checked_header(block: &[u8; BLOCK]) -> Result<&Header, ArchiveError> {
    let header = Header::from_byte_slice(block);
    let checksum = block[..148]
        .iter()
        .chain(&block[156..])
        .map(|&byte| u32::from(byte))
        .sum::<u32>()
        + 8 * u32::from(b' ');
    if header.cksum().map_err(ArchiveError::Format)? != checksum {
        return Err(format_error("invalid attribution header checksum"));
    }
    Ok(header)
}

fn read_long_name<'a>(
    reader: &mut impl Read,
    header: &Header,
    block: &'a mut [u8; BLOCK],
) -> Result<&'a [u8], ArchiveError> {
    if header.as_gnu().is_none() || header.path_bytes().as_ref() != LONG_NAME_RECORD {
        return Err(format_error("invalid attribution long-name marker"));
    }
    let size = header.size().map_err(ArchiveError::Format)?;
    if !(2..=BLOCK as u64).contains(&size) {
        return Err(format_error("invalid attribution long-name size"));
    }
    reader.read_exact(block)?;
    let (name, padding) = block.split_at(size as usize - 1);
    if !all_zero(padding) {
        return Err(format_error(
            "invalid attribution long-name terminator or padding",
        ));
    }
    Ok(name)
}

fn tar_field(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())]
}

fn path_str(bytes: &[u8]) -> Result<&str, ArchiveError> {
    std::str::from_utf8(bytes).map_err(|_| format_error("attribution path is not UTF-8"))
}

fn split_path(bytes: &[u8]) -> Result<(&str, &str), ArchiveError> {
    path_str(bytes)?
        .split_once('/')
        .ok_or_else(|| format_error("attribution path has no unit directory"))
}

fn validate_path<'a>(
    kind: AttributionKind,
    unit: &str,
    filename: &'a str,
) -> Result<&'a str, ArchiveError> {
    if !unit_name(unit) {
        return Err(format_error("invalid attribution unit"));
    }
    task_name(kind, filename).ok_or_else(|| format_error("invalid attribution task"))
}

/// Whether a directory name is a valid attribution unit (with optional flavor).
#[must_use]
pub fn unit_name(name: &str) -> bool {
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

/// Validate the filename and return the task, including `do_` but not the suffix.
#[must_use]
pub fn task_name(kind: AttributionKind, filename: &str) -> Option<&str> {
    let task = filename.strip_suffix(match kind {
        AttributionKind::Sigdata => ".sigdata",
        AttributionKind::Diff => ".diff",
    })?;
    let token = task.strip_prefix("do_")?;
    (filename.len() <= 255
        && !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    .then_some(task)
}

/// Whether a validated unit and filename fit the canonical USTAR path fields.
#[must_use]
pub fn ustar_path(unit: &str, filename: &str) -> bool {
    unit.len() <= 155 && filename.len() <= 100
}

fn finish(reader: &mut impl Read, block: &mut [u8; BLOCK]) -> Result<(), ArchiveError> {
    reader.read_exact(block)?;
    if !all_zero(block) {
        return Err(format_error("invalid attribution archive terminator"));
    }
    loop {
        match reader.read(&mut block[..1]) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(format_error("trailing attribution archive bytes")),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn all_zero(block: &[u8]) -> bool {
    block.iter().all(|&byte| byte == 0)
}

fn format_error(message: &'static str) -> ArchiveError {
    ArchiveError::Format(invalid(message))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: DiffArchiveLimits = DiffArchiveLimits {
        max_entries: 8,
        max_file_bytes: 1024,
        max_archive_bytes: 16 * 1024,
    };

    fn regular(path: &str, size: u64) -> Header {
        let mut header = Header::new_ustar();
        header.set_path(path).unwrap();
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o600);
        header.set_size(size);
        header.set_cksum();
        header
    }

    fn archive(entries: &[(&str, &str, &[u8])]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for &(unit, filename, data) in entries {
            let path = format!("{unit}/{filename}");
            if unit.len() > 155 || filename.len() > 100 {
                let mut name = Header::new_gnu();
                name.as_mut_bytes()[..LONG_NAME_RECORD.len()].copy_from_slice(LONG_NAME_RECORD);
                name.set_entry_type(EntryType::new(b'L'));
                name.set_size(path.len() as u64 + 1);
                name.set_cksum();
                tar.append(&name, path.as_bytes().chain(&[0][..])).unwrap();
                tar.append(&regular("sigdata-file", data.len() as u64), data)
                    .unwrap();
            } else {
                tar.append(&regular(&path, data.len() as u64), data)
                    .unwrap();
            }
        }
        tar.into_inner().unwrap()
    }

    fn parse(bytes: &[u8], limits: DiffArchiveLimits) -> io::Result<()> {
        read_diff_archive(bytes, limits, |_, _, _, _| Ok(()))
    }

    fn rejects(bytes: &[u8]) {
        rejects_with_limits(bytes, LIMITS);
    }

    #[track_caller]
    fn rejects_with_limits(bytes: &[u8], limits: DiffArchiveLimits) {
        assert_eq!(
            parse(bytes, limits).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    fn replace_header(bytes: &mut [u8], offset: usize, edit: impl FnOnce(&mut Header)) {
        let mut header = Header::from_byte_slice(&bytes[offset..offset + BLOCK]).clone();
        edit(&mut header);
        header.set_cksum();
        bytes[offset..offset + BLOCK].copy_from_slice(header.as_bytes());
    }

    #[test]
    fn reads_writer_format_and_drains_unread_bytes() {
        let ustar_unit = "x".repeat(155);
        let long_unit = "y".repeat(200);
        let ustar_task = format!("do_{}.diff", "t".repeat(92));
        let long_task = format!("do_{}.diff", "t".repeat(247));
        let entries: &[(&str, &str, &[u8])] = &[
            ("foo", "do_build.diff", b"\xff not UTF-8"),
            ("foo+", "do_build.diff", b"next file"),
            ("foo+:native", "do_2.diff", b""),
            (&ustar_unit, &ustar_task, b"ustar boundary"),
            (&long_unit, "do_build.diff", b"long unit"),
            ("z", &long_task, b"long task"),
        ];
        let bytes = archive(entries);
        let mut expected = entries.iter();
        read_diff_archive(bytes.as_slice(), LIMITS, |unit, task, size, entry| {
            let &(expected_unit, filename, data) = expected.next().unwrap();
            assert_eq!(unit, expected_unit);
            assert_eq!(Some(task), filename.strip_suffix(".diff"));
            assert_eq!(size, data.len() as u64);
            if unit == "foo" {
                let mut prefix = [0];
                entry.read_exact(&mut prefix)?;
                assert_eq!(prefix, [0xff]);
            } else {
                let mut body = Vec::new();
                entry.read_to_end(&mut body)?;
                assert_eq!(body, data);
            }
            Ok(())
        })
        .unwrap();
        assert!(expected.next().is_none());
    }

    #[test]
    fn enforces_each_limit_including_metadata_and_padding() {
        let long_unit = "x".repeat(156);
        let bytes = archive(&[
            ("foo", "do_build.diff", &[0; BLOCK + 1]),
            (&long_unit, "do_build.diff", b""),
        ]);
        let exact = DiffArchiveLimits {
            max_entries: 2,
            max_file_bytes: BLOCK + 1,
            max_archive_bytes: 8 * BLOCK,
        };
        assert_eq!(bytes.len(), exact.max_archive_bytes);
        parse(&bytes, exact).unwrap();
        for limits in [
            DiffArchiveLimits {
                max_entries: 1,
                ..exact
            },
            DiffArchiveLimits {
                max_file_bytes: BLOCK,
                ..exact
            },
            DiffArchiveLimits {
                max_archive_bytes: bytes.len() - 1,
                ..exact
            },
            DiffArchiveLimits {
                max_archive_bytes: TERMINATOR_BYTES - 1,
                ..exact
            },
        ] {
            rejects_with_limits(&bytes, limits);
        }
    }

    #[test]
    fn checks_real_eof_at_exact_archive_limit() {
        struct LateError;

        impl Read for LateError {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(ErrorKind::InvalidData, "late input error"))
            }
        }

        let mut bytes = archive(&[("foo", "do_build.diff", b"ab")]);
        let limits = DiffArchiveLimits {
            max_archive_bytes: bytes.len(),
            ..LIMITS
        };
        let input = bytes.as_slice().chain(LateError);
        let error = read_diff_archive(input, limits, |_, _, _, _| Ok(())).unwrap_err();
        assert_eq!(error.to_string(), "late input error");

        bytes.push(0);
        rejects_with_limits(&bytes, limits);
    }

    #[test]
    fn rejects_unsupported_entry_types_and_forged_link_name() {
        let original = archive(&[("foo", "do_build.diff", b"")]);
        for kind in *b"125KSgx" {
            let mut bytes = original.clone();
            replace_header(&mut bytes, 0, |header| {
                header.set_entry_type(EntryType::new(kind));
            });
            rejects(&bytes);
        }
        let mut bytes = original.clone();
        replace_header(&mut bytes, 0, |header| {
            header.set_link_name("target").unwrap();
        });
        rejects(&bytes);

        let mut bytes = original;
        replace_header(&mut bytes, 0, |header| {
            *header = Header::new_gnu();
            header.set_path("foo/do_build.diff").unwrap();
            header.set_size(0);
        });
        rejects(&bytes);
    }

    #[test]
    fn rejects_invalid_paths() {
        let original = archive(&[("foo", "do_build.diff", b"")]);
        for path in [
            &b"../do_build.diff"[..],
            b"/foo/do_build.diff",
            b"foo/sub/do_build.diff",
            b"foo:/do_build.diff",
            b"foo:bar:baz/do_build.diff",
            b"foo!/do_build.diff",
            b"\xff/do_build.diff",
            b"foo/do_.diff",
            b"foo/do_x-y.diff",
            b"foo/do_x.sigdata",
            b"foo/build.diff",
        ] {
            let mut bytes = original.clone();
            replace_header(&mut bytes, 0, |header| {
                let name = &mut header.as_mut_bytes()[..100];
                name.fill(0);
                name[..path.len()].copy_from_slice(path);
            });
            rejects(&bytes);
        }
        for (unit, filename) in [
            ("x".repeat(201), "do_x.diff".to_owned()),
            ("x".to_owned(), format!("do_{}.diff", "t".repeat(248))),
        ] {
            rejects(&archive(&[(&unit, &filename, b"")]));
        }
    }

    #[test]
    fn rejects_unordered_or_repeated_files() {
        let first = ("foo", "do_build.diff", &b""[..]);
        let last = ("foo", "do_z.diff", &b""[..]);
        rejects(&archive(&[last, first]));
        rejects(&archive(&[first, first]));
        rejects(&archive(&[("foo+", first.1, first.2), first]));
    }

    #[test]
    fn rejects_malformed_or_unnecessary_gnu_names() {
        let unit = "x".repeat(156);
        let original = archive(&[(&unit, "do_build.diff", b"")]);
        for size in [0, 1, 513] {
            let mut bytes = original.clone();
            replace_header(&mut bytes, 0, |header| header.set_size(size));
            rejects(&bytes);
        }
        let mut bytes = original.clone();
        replace_header(&mut bytes, 0, |header| header.as_mut_bytes()[0] = b'x');
        rejects(&bytes);
        let mut bytes = original.clone();
        replace_header(&mut bytes, 0, |header| {
            let size = header.size().unwrap();
            *header = regular("././@LongLink", size);
            header.set_entry_type(EntryType::new(b'L'));
        });
        rejects(&bytes);
        let mut bytes = original.clone();
        replace_header(&mut bytes, 2 * BLOCK, |header| {
            header.set_path("other").unwrap();
        });
        rejects(&bytes);
        let mut bytes = original.clone();
        bytes.copy_within(..BLOCK, 2 * BLOCK);
        rejects(&bytes);
        let mut bytes = original.clone();
        bytes[BLOCK + unit.len() + "/do_build.diff".len()] = b'x';
        rejects(&bytes);
        let mut bytes = original.clone();
        bytes[2 * BLOCK - 1] = b'x';
        rejects(&bytes);
        let mut bytes = original;
        let short = b"foo/do_build.diff";
        replace_header(&mut bytes, 0, |header| {
            header.set_size(short.len() as u64 + 1);
        });
        bytes[BLOCK..2 * BLOCK].fill(0);
        bytes[BLOCK..BLOCK + short.len()].copy_from_slice(short);
        rejects(&bytes);
    }

    #[test]
    fn rejects_bad_checksum_padding_terminators_and_truncation() {
        let original = archive(&[("foo", "do_build.diff", b"ab")]);
        for offset in [0, BLOCK + 2, 3 * BLOCK] {
            let mut bytes = original.clone();
            bytes[offset] = b'x';
            rejects(&bytes);
        }
        for end in [BLOCK - 1, BLOCK + 1, 2 * BLOCK - 1, 3 * BLOCK] {
            assert_eq!(
                parse(&original[..end], LIMITS).unwrap_err().kind(),
                ErrorKind::UnexpectedEof,
            );
        }
        let mut bytes = original;
        bytes.push(0);
        rejects(&bytes);
        rejects(&archive(&[]));
    }
}
