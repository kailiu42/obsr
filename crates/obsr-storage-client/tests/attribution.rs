#![cfg(feature = "attribution")]

use std::{
    fmt,
    io::{self, ErrorKind, Read},
};

use obsr_storage_client::cache::{
    AttributionKind::{self, Diff, Sigdata},
    attribution::{
        ArchiveBudget, ArchiveError, DiffArchiveLimits, PathEncoding, read_archive,
        read_diff_archive,
    },
};
use tar::{Builder, EntryType, Header};

const BLOCK: usize = 512;
const LIMITS: DiffArchiveLimits = DiffArchiveLimits {
    max_entries: 8,
    max_file_bytes: 2 * BLOCK,
    max_archive_bytes: 16 * BLOCK,
};
const MODES: [(AttributionKind, &str); 2] = [(Sigdata, ".sigdata"), (Diff, ".diff")];

fn regular(path: &str, size: u64) -> Header {
    let mut header = Header::new_ustar();
    header.set_path(path).expect("fixture USTAR path fits");
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o600);
    header.set_size(size);
    header.set_cksum();
    header
}

fn ustar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    for &(path, data) in entries {
        builder
            .append(&regular(path, data.len() as u64), data)
            .expect("append fixture USTAR entry");
    }
    builder.into_inner().expect("finish fixture archive")
}

fn gnu(path: &str) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    let mut marker = Header::new_gnu();
    let marker_path = b"././@LongLink";
    marker.as_mut_bytes()[..marker_path.len()].copy_from_slice(marker_path);
    marker.set_entry_type(EntryType::GNULongName);
    marker.set_size(path.len() as u64 + 1);
    marker.set_cksum();
    builder
        .append(&marker, path.as_bytes().chain(&[0][..]))
        .expect("append fixture long-name record");
    builder
        .append(&regular("sigdata-file", 0), &[][..])
        .expect("append fixture placeholder file");
    builder.into_inner().expect("finish fixture archive")
}

fn parse(
    input: impl Read,
    kind: AttributionKind,
    limits: DiffArchiveLimits,
) -> Result<(), ArchiveError> {
    read_archive(input, kind, limits, |_, _, _, _| Ok(()))
}

#[track_caller]
fn rejects_format(bytes: &[u8], kind: AttributionKind) {
    let result = parse(bytes, kind, LIMITS);
    assert!(
        matches!(&result, Err(ArchiveError::Format(_))),
        "{result:?}"
    );
}

#[track_caller]
fn rejects_truncation(bytes: &[u8], kind: AttributionKind) {
    let result = parse(bytes, kind, LIMITS);
    assert!(
        matches!(&result, Err(ArchiveError::Io(error)) if error.kind() == ErrorKind::UnexpectedEof),
        "{result:?}"
    );
}

#[test]
fn modes_accept_only_their_suffix_and_strip_it_for_the_visitor() {
    let sigdata = ustar(&[("recipe:flavor/do_build.sigdata", b"signature")]);
    let diff = ustar(&[("recipe:flavor/do_build.diff", b"change")]);
    for (kind, bytes, contents) in [
        (Sigdata, sigdata.as_slice(), &b"signature"[..]),
        (Diff, diff.as_slice(), &b"change"[..]),
    ] {
        let mut visited = false;
        read_archive(bytes, kind, LIMITS, |unit, task, size, data| {
            assert!(!visited);
            assert_eq!(
                (unit, task, size),
                ("recipe:flavor", "do_build", contents.len() as u64)
            );
            let mut actual = Vec::new();
            data.read_to_end(&mut actual)?;
            assert_eq!(actual, contents);
            visited = true;
            Ok(())
        })
        .expect("read archive with matching suffix");
        assert!(visited);
    }
    rejects_format(&sigdata, Diff);
    rejects_format(&diff, Sigdata);
}

#[test]
fn empty_sigdata_requires_exactly_two_terminators_but_empty_diff_is_invalid() {
    let empty = ustar(&[]);
    let exact = DiffArchiveLimits {
        max_entries: 0,
        max_file_bytes: 0,
        max_archive_bytes: 2 * BLOCK,
    };
    assert_eq!(empty.len(), 2 * BLOCK);
    read_archive(empty.as_slice(), Sigdata, exact, |_, _, _, _| {
        panic!("empty archive must not visit a file")
    })
    .expect("read empty sigdata archive at exact byte limit");
    rejects_format(&empty, Diff);
    rejects_truncation(&empty[..BLOCK], Sigdata);
    assert!(matches!(
        parse(
            NoMoreReads,
            Sigdata,
            DiffArchiveLimits {
                max_archive_bytes: 2 * BLOCK - 1,
                ..exact
            }
        ),
        Err(ArchiveError::ArchiveTooLarge)
    ));
}

#[test]
fn path_encoding_and_name_length_boundaries_apply_to_both_modes() {
    for (kind, suffix) in MODES {
        let filename = |len| format!("do_{}{suffix}", "t".repeat(len - 3 - suffix.len()));
        for (unit_len, file_len) in [(155, 100), (156, 100), (155, 101), (200, 255)] {
            let unit = "u".repeat(unit_len);
            let filename = filename(file_len);
            let path = format!("{unit}/{filename}");
            let bytes = if (unit_len, file_len) == (155, 100) {
                ustar(&[(&path, b"")])
            } else {
                gnu(&path)
            };

            let mut visited = false;
            read_archive(
                bytes.as_slice(),
                kind,
                LIMITS,
                |actual_unit, task, size, _| {
                    assert!(!visited);
                    assert_eq!(
                        (actual_unit, task, size),
                        (unit.as_str(), &filename[..file_len - suffix.len()], 0)
                    );
                    visited = true;
                    Ok(())
                },
            )
            .expect("read the canonical boundary-length path");
            assert!(visited);
        }

        for (unit_len, file_len) in [(155, 100), (201, 100), (155, 256)] {
            let path = format!("{}/{}", "u".repeat(unit_len), filename(file_len));
            rejects_format(&gnu(&path), kind);
        }

        let mut bytes = gnu(&format!("{}/do_x{suffix}", "u".repeat(156)));
        bytes[2 * BLOCK..3 * BLOCK].copy_from_slice(regular("wrong-placeholder", 0).as_bytes());
        rejects_format(&bytes, kind);
    }
}

#[test]
fn order_is_by_unit_then_filename_not_joined_path() {
    for (kind, suffix) in MODES {
        let first = format!("foo/do_a{suffix}");
        let second = format!("foo/do_z{suffix}");
        let third = format!("foo+/do_x{suffix}");
        let a = (first.as_str(), &b""[..]);
        let b = (second.as_str(), &b""[..]);
        let c = (third.as_str(), &b""[..]);
        parse(ustar(&[a, b, c]).as_slice(), kind, LIMITS).expect("read tuple-sorted entries");
        for entries in [[b, a], [c, b], [a, a]] {
            rejects_format(&ustar(&entries), kind);
        }
    }
}

#[test]
fn links_and_regular_headers_with_link_targets_are_invalid() {
    for (kind, suffix) in MODES {
        for entry_type in [EntryType::Link, EntryType::Symlink, EntryType::Regular] {
            let path = format!("unit/do_build{suffix}");
            let mut header = regular(&path, 0);
            header.set_entry_type(entry_type);
            header
                .set_link_name("target")
                .expect("set fixture link target");
            header.set_cksum();
            let mut builder = Builder::new(Vec::new());
            builder
                .append(&header, &[][..])
                .expect("append fixture link");
            rejects_format(&builder.into_inner().expect("finish fixture archive"), kind);
        }
    }
}

#[test]
fn framing_rejects_truncation_nonzero_padding_and_trailing_bytes() {
    let original = ustar(&[("unit/do_build.sigdata", b"ab")]);
    for end in [BLOCK - 1, BLOCK + 1, 2 * BLOCK - 1, 3 * BLOCK] {
        rejects_truncation(&original[..end], Sigdata);
    }
    let mut bad_padding = original.clone();
    bad_padding[BLOCK + 2] = 1;
    rejects_format(&bad_padding, Sigdata);
    let mut trailing = original;
    trailing.push(0);
    rejects_format(&trailing, Sigdata);

    let long_name = format!("{}/do_x.sigdata", "u".repeat(156));
    let mut bytes = gnu(&long_name);
    rejects_truncation(&bytes[..2 * BLOCK - 1], Sigdata);
    bytes[2 * BLOCK - 1] = 1;
    rejects_format(&bytes, Sigdata);
}

#[test]
fn callback_can_stop_early_and_cannot_read_past_its_file() {
    let bytes = ustar(&[
        ("unit/do_a.sigdata", b"left unread"),
        ("unit/do_b.sigdata", b"\xfflast"),
    ]);
    let mut visited = 0;
    read_archive(
        bytes.as_slice(),
        Sigdata,
        LIMITS,
        |unit, task, size, file| {
            assert_eq!(unit, "unit");
            match visited {
                0 => {
                    assert_eq!((task, size), ("do_a", 11));
                    let mut first = [0];
                    file.read_exact(&mut first)?;
                    assert_eq!(&first, b"l");
                }
                1 => {
                    assert_eq!((task, size), ("do_b", 5));
                    let mut contents = Vec::new();
                    file.read_to_end(&mut contents)?;
                    assert_eq!(contents, b"\xfflast");
                }
                _ => panic!("unexpected file {task}"),
            }
            visited += 1;
            Ok(())
        },
    )
    .expect("drain the first body and read the second");
    assert_eq!(visited, 2);
}

#[derive(Debug, PartialEq, Eq)]
struct Marker(&'static str);

impl fmt::Display for Marker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for Marker {}

struct Fails(&'static str);

impl Read for Fails {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::InvalidData, Marker(self.0)))
    }
}

struct NoMoreReads;

impl Read for NoMoreReads {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("archive reader crossed the limit boundary")
    }
}

#[track_caller]
fn assert_original_error(error: &io::Error, context: &'static str) {
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<Marker>()),
        Some(&Marker(context))
    );
}

#[track_caller]
fn assert_io(result: Result<(), ArchiveError>, context: &'static str) {
    let Err(ArchiveError::Io(error)) = result else {
        panic!("expected original I/O error for {context}: {result:?}");
    };
    assert_original_error(&error, context);
}

#[test]
fn format_errors_are_distinct_from_original_input_and_callback_errors() {
    let bytes = ustar(&[("unit/do_build.sigdata", b"abc")]);
    for (end, context) in [
        (BLOCK - 1, "input during header"),
        (BLOCK + 1, "input during drain"),
        (bytes.len(), "input during trailing-byte probe"),
    ] {
        assert_io(
            parse(bytes[..end].chain(Fails(context)), Sigdata, LIMITS),
            context,
        );
    }
    assert_io(
        read_archive(
            bytes[..BLOCK].chain(Fails("input during callback")),
            Sigdata,
            LIMITS,
            |_, _, _, file| file.read_exact(&mut [0]),
        ),
        "input during callback",
    );
    assert_io(
        read_archive(bytes.as_slice(), Sigdata, LIMITS, |_, _, _, _| {
            Err(io::Error::new(ErrorKind::InvalidData, Marker("callback")))
        }),
        "callback",
    );

    let mut bad_checksum = bytes;
    bad_checksum[0] ^= 1;
    rejects_format(&bad_checksum, Sigdata);

    let mut bad_size = regular("unit/do_build.sigdata", 0);
    bad_size.as_mut_bytes()[124..136].fill(b'x');
    bad_size.set_cksum();
    rejects_format(bad_size.as_bytes(), Sigdata);
}

#[test]
fn exact_reader_limits_include_headers_long_name_record_padding_and_terminators() {
    let payload = [0; BLOCK + 1];
    let mut bytes = ustar(&[("a/do_x.diff", &payload)]);
    bytes.truncate(3 * BLOCK);
    bytes.extend(gnu(&format!("{}/do_y.diff", "u".repeat(156))));
    let exact = DiffArchiveLimits {
        max_entries: 2,
        max_file_bytes: BLOCK + 1,
        max_archive_bytes: 8 * BLOCK,
    };
    assert_eq!(bytes.len(), 8 * BLOCK);
    parse(bytes.as_slice(), Diff, exact).expect("read archive at its exact limits");

    let read = |limits| parse(bytes.as_slice(), Diff, limits);
    assert!(matches!(
        read(DiffArchiveLimits {
            max_entries: 1,
            ..exact
        }),
        Err(ArchiveError::TooManyEntries)
    ));
    assert!(matches!(
        read(DiffArchiveLimits {
            max_file_bytes: BLOCK,
            ..exact
        }),
        Err(ArchiveError::FileTooLarge)
    ));
    assert!(matches!(
        read(DiffArchiveLimits {
            max_archive_bytes: 8 * BLOCK - 1,
            ..exact
        }),
        Err(ArchiveError::ArchiveTooLarge)
    ));
}

#[test]
fn limits_are_checked_before_body_io_or_gnu_metadata_io() {
    let header = regular("unit/do_build.sigdata", 1);
    let marker = gnu(&format!("{}/do_y.sigdata", "u".repeat(156)));
    let regular_input = || header.as_bytes()[..].chain(NoMoreReads);
    let gnu_input = || marker[..BLOCK].chain(NoMoreReads);
    let never_visit = |_: &str, _: &str, _: u64, _: &mut dyn Read| -> io::Result<()> {
        panic!("limit exceeded before callback")
    };
    assert!(matches!(
        read_archive(
            regular_input(),
            Sigdata,
            DiffArchiveLimits {
                max_file_bytes: 0,
                ..LIMITS
            },
            never_visit
        ),
        Err(ArchiveError::FileTooLarge)
    ));
    assert!(matches!(
        read_archive(
            regular_input(),
            Sigdata,
            DiffArchiveLimits {
                max_archive_bytes: 4 * BLOCK - 1,
                ..LIMITS
            },
            never_visit
        ),
        Err(ArchiveError::ArchiveTooLarge)
    ));
    assert!(matches!(
        parse(
            gnu_input(),
            Sigdata,
            DiffArchiveLimits {
                max_entries: 0,
                ..LIMITS
            }
        ),
        Err(ArchiveError::TooManyEntries)
    ));
    assert!(matches!(
        parse(
            gnu_input(),
            Sigdata,
            DiffArchiveLimits {
                max_archive_bytes: 5 * BLOCK - 1,
                ..LIMITS
            }
        ),
        Err(ArchiveError::ArchiveTooLarge)
    ));
}

#[test]
fn size_overflow_is_typed_and_does_not_consume_budget() {
    let limits = DiffArchiveLimits {
        max_entries: 1,
        max_file_bytes: usize::MAX,
        max_archive_bytes: usize::MAX,
    };
    let mut budget = ArchiveBudget::new(Diff, limits).expect("reserve diff end blocks");
    // The first size overflows when rounding to a block; the second is
    // aligned already, but overflows when the metadata is added.
    for size in [usize::MAX, usize::MAX - (BLOCK - 1)] {
        let header = regular("unit/do_build.diff", size as u64);
        assert!(matches!(
            parse(header.as_bytes()[..].chain(NoMoreReads), Diff, limits),
            Err(ArchiveError::ArchiveTooLarge)
        ));
        assert!(matches!(
            budget.reserve_entry("unit", "do_build.diff", size as u64),
            Err(ArchiveError::ArchiveTooLarge)
        ));
        assert_eq!(budget.bytes(), 2 * BLOCK);
    }
    assert!(matches!(
        budget.reserve_entry("unit", "do_build.diff", 0),
        Ok(PathEncoding::Ustar)
    ));
    assert_eq!(budget.bytes(), 3 * BLOCK);
}

#[test]
fn budget_reservations_are_atomic_and_report_the_path_encoding() {
    let limits = DiffArchiveLimits {
        max_entries: 2,
        max_file_bytes: 1,
        max_archive_bytes: 7 * BLOCK,
    };
    let long_unit = "u".repeat(156);
    let filename = "do_build.sigdata";
    let mut budget = ArchiveBudget::new(Sigdata, limits).expect("reserve sigdata end blocks");
    assert_eq!(budget.bytes(), 2 * BLOCK);
    assert!(matches!(
        budget.reserve_entry("recipe", filename, 1),
        Ok(PathEncoding::Ustar)
    ));
    assert_eq!(budget.bytes(), 4 * BLOCK);
    assert!(matches!(
        budget.reserve_entry(&long_unit, "do_build.diff", 0),
        Err(ArchiveError::Format(_))
    ));
    assert_eq!(budget.bytes(), 4 * BLOCK);
    assert!(matches!(
        budget.reserve_entry(&long_unit, filename, 2),
        Err(ArchiveError::FileTooLarge)
    ));
    assert_eq!(budget.bytes(), 4 * BLOCK);
    assert!(matches!(
        budget.reserve_entry(&long_unit, filename, 1),
        Err(ArchiveError::ArchiveTooLarge)
    ));
    assert_eq!(budget.bytes(), 4 * BLOCK);

    assert!(matches!(
        budget.reserve_entry(&long_unit, filename, 0),
        Ok(PathEncoding::GnuLongName)
    ));
    assert_eq!(budget.bytes(), 7 * BLOCK);
    assert!(matches!(
        budget.reserve_entry("z", filename, 0),
        Err(ArchiveError::TooManyEntries)
    ));
    assert_eq!(budget.bytes(), 7 * BLOCK);
}

#[test]
fn legacy_diff_adapter_keeps_io_error_kinds_and_original_errors() {
    let bytes = ustar(&[("unit/do_build.diff", b"diff")]);
    let read = |input, limits| read_diff_archive(input, limits, |_, _, _, _| Ok(()));
    for limits in [
        DiffArchiveLimits {
            max_entries: 0,
            ..LIMITS
        },
        DiffArchiveLimits {
            max_file_bytes: 3,
            ..LIMITS
        },
        DiffArchiveLimits {
            max_archive_bytes: 4 * BLOCK - 1,
            ..LIMITS
        },
    ] {
        assert_eq!(
            read(bytes.as_slice(), limits).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
    assert_eq!(
        read(&bytes[..BLOCK + 1], LIMITS).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    let original = read_diff_archive(
        bytes.as_slice().chain(Fails("legacy input")),
        LIMITS,
        |_, _, _, _| Ok(()),
    )
    .unwrap_err();
    assert_original_error(&original, "legacy input");
}
