use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use axum::http::StatusCode;
use bzip2::read::MultiBzDecoder;
use flate2::read::MultiGzDecoder;
use lzma_rust2::{LzmaReader, XzReader};
use md5::{Digest, Md5};
use obsr_storage_client::server::response::ApiError;
use ruzstd::decoding::StreamingDecoder;
use sha2::Sha256;
use zip::ZipReadOptions;
use zip::unstable::read::ZipIterable;

use super::format::{Delta, DisplayLimit};
use super::{
    Budget, DiffEntry, DiffOptions, Renames, State, charge, limit_error, lower_hex, pairs,
};

const MAX_DECODER_KIB: u32 = 32 * 1024;
const MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;
const DECODED_LIMIT: &str = "archive data exceeds the decoded byte limit";
const ENTRY_LIMIT: &str = "too many archive entries";

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Zip,
    Tar(Option<Codec>),
}

#[derive(Clone, Copy)]
pub(super) enum Codec {
    Gzip,
    Bzip2,
    Xz,
    Lzma,
    Zstd,
}

const SUFFIXES: &[(&str, Kind)] = &[
    (".tar.gz", Kind::Tar(Some(Codec::Gzip))),
    (".tar.bz2", Kind::Tar(Some(Codec::Bzip2))),
    (".tar.xz", Kind::Tar(Some(Codec::Xz))),
    (".tar.lzma", Kind::Tar(Some(Codec::Lzma))),
    (".tar.zstd", Kind::Tar(Some(Codec::Zstd))),
    (".tar.zst", Kind::Tar(Some(Codec::Zstd))),
    (".tar", Kind::Tar(None)),
    (".tgz", Kind::Tar(Some(Codec::Gzip))),
    (".tbz", Kind::Tar(Some(Codec::Bzip2))),
    (".tbz2", Kind::Tar(Some(Codec::Bzip2))),
    (".txz", Kind::Tar(Some(Codec::Xz))),
    (".zip", Kind::Zip),
];

pub(super) fn base_name(name: &str) -> Option<&str> {
    SUFFIXES
        .iter()
        .find_map(|&(suffix, _)| name.strip_suffix(suffix))
}

pub(super) fn kind(name: &str) -> Option<Kind> {
    SUFFIXES
        .iter()
        .find_map(|&(suffix, kind)| name.ends_with(suffix).then_some(kind))
}

pub(super) fn uncompress<'a>(
    name: &str,
    input: &'a [u8],
    budget: &mut Budget,
) -> Result<Cow<'a, [u8]>, ApiError> {
    let codec = [
        (".gz", Codec::Gzip),
        (".bz2", Codec::Bzip2),
        (".xz", Codec::Xz),
        (".lzma", Codec::Lzma),
        (".zst", Codec::Zstd),
        (".zstd", Codec::Zstd),
    ]
    .into_iter()
    .find_map(|(suffix, codec)| name.ends_with(suffix).then_some(codec));
    codec.map_or_else(
        || Ok(Cow::Borrowed(input)),
        |codec| decode(codec, input, budget).map(Cow::Owned),
    )
}

fn decode(codec: Codec, input: &[u8], budget: &mut Budget) -> Result<Vec<u8>, ApiError> {
    let left = &mut budget.decoded;
    let mut out = Vec::new();
    match codec {
        Codec::Gzip => read_capped(MultiGzDecoder::new(input), left, &mut out)?,
        Codec::Bzip2 => read_capped(MultiBzDecoder::new(input), left, &mut out)?,
        Codec::Xz => read_capped(
            XzReader::new_mem_limit(input, true, MAX_DECODER_KIB),
            left,
            &mut out,
        )?,
        Codec::Lzma => read_capped(
            LzmaReader::new_mem_limit(input, MAX_DECODER_KIB, None).map_err(invalid)?,
            left,
            &mut out,
        )?,
        Codec::Zstd => {
            let mut rest = input;
            while !rest.is_empty() {
                // The stream adapter reads one frame. Skip optional padding
                // frames without sending them through the decoder.
                if let [0x50..=0x5f, 0x2a, 0x4d, 0x18, len @ ..] = rest {
                    let len = len
                        .first_chunk::<4>()
                        .ok_or_else(|| invalid("short skippable frame"))?;
                    let len = u32::from_le_bytes(*len) as usize;
                    rest = rest
                        .get(8..)
                        .and_then(|bytes| bytes.get(len..))
                        .ok_or_else(|| invalid("short skippable frame"))?;
                    continue;
                }
                let mut frame = StreamingDecoder::new_with_max_window_size(
                    rest,
                    u64::from(MAX_DECODER_KIB) * 1024,
                )
                .map_err(invalid)?;
                read_capped(&mut frame, left, &mut out)?;
                rest = frame.into_inner();
            }
        }
    }
    Ok(out)
}

pub(super) struct Member {
    meta: DiffEntry,
    content: Vec<u8>,
    identity: (bool, [u8; 32]),
}

fn member(content: Vec<u8>, regular: bool) -> Member {
    let md5 = lower_hex(&Md5::digest(&content));
    Member {
        meta: DiffEntry {
            md5,
            size: content.len() as u64,
        },
        identity: (regular, Sha256::digest(&content).into()),
        content,
    }
}

pub(super) fn read(
    kind: Kind,
    input: &[u8],
    budget: &mut Budget,
) -> Result<BTreeMap<String, Member>, ApiError> {
    let entries = match kind {
        Kind::Zip => zip_entries(input, budget)?,
        Kind::Tar(Some(codec)) => {
            let decoded = decode(codec, input, budget)?;
            tar_entries(&decoded, budget)?
        }
        Kind::Tar(None) => tar_entries(input, budget)?,
    };
    Ok(normalize(entries))
}

fn tar_entries(input: &[u8], budget: &mut Budget) -> Result<Vec<(String, Member)>, ApiError> {
    let mut archive = tar::Archive::new(input);
    let mut files = Vec::new();
    for entry in archive.entries().map_err(invalid)? {
        charge(&mut budget.entries, 1, ENTRY_LIMIT)?;
        let mut entry = entry.map_err(invalid)?;
        let name = archive_name(&String::from_utf8_lossy(&entry.path_bytes()), budget)?;
        let kind = entry.header().entry_type();
        let regular = kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse();
        let content = if regular {
            let size = entry.size();
            entry_content(&mut entry, size, budget)?
        } else if kind.is_dir() {
            b"(directory)\n".to_vec()
        } else if kind.is_symlink() || kind.is_hard_link() {
            let link = entry
                .link_name_bytes()
                .ok_or_else(|| invalid("missing tar link target"))?;
            charge(
                &mut budget.archive_names,
                link.len(),
                "archive member names exceed the diff byte limit",
            )?;
            link_description(
                if kind.is_symlink() {
                    "symlink"
                } else {
                    "hard link"
                },
                &link,
            )
        } else {
            format!("(archive entry type {})\n", kind.as_byte()).into_bytes()
        };
        files.push((name, member(content, regular)));
    }
    Ok(files)
}

fn zip_entries(input: &[u8], budget: &mut Budget) -> Result<Vec<(String, Member)>, ApiError> {
    // The iterable reader parses one central directory entry at a time. The
    // ordinary reader builds an index before the caller can apply a count cap.
    let mut archive = ZipIterable::try_new(Cursor::new(input), Default::default())
        .map_err(invalid)?
        .enforce_header_consistency(true);
    charge(&mut budget.entries, archive.len(), ENTRY_LIMIT)?;
    let mut files = Vec::new();
    let mut entries = archive
        .files_with_cloned_reader(ZipReadOptions::new())
        .map_err(invalid)?;
    while let Some(entry) = entries.next() {
        let mut entry = entry.map_err(invalid)?;
        let name = archive_name(&entry.name().map_err(invalid)?, budget)?;
        let regular = entry.is_file();
        let size = entry.size();
        let encoded = usize::try_from(entry.compressed_size())
            .map_err(|_| limit_error("ZIP entry exceeds the encoded byte limit"))?;
        charge(
            &mut budget.zip_encoded,
            encoded,
            "ZIP entries exceed the total encoded byte limit",
        )?;
        let content = if entry.is_dir() {
            b"(directory)\n".to_vec()
        } else {
            let data = entry_content(&mut entry, size, budget)?;
            if entry.is_symlink() {
                link_description("symlink", &data)
            } else {
                data
            }
        };
        files.push((name, member(content, regular)));
    }
    Ok(files)
}

fn link_description(kind: &str, path: &[u8]) -> Vec<u8> {
    format!("({kind} to {})\n", String::from_utf8_lossy(path)).into_bytes()
}

fn entry_content(
    reader: &mut impl Read,
    size: u64,
    budget: &mut Budget,
) -> Result<Vec<u8>, ApiError> {
    let size = usize::try_from(size)
        .ok()
        .filter(|&size| size <= MAX_ENTRY_BYTES)
        .ok_or_else(|| limit_error("archive entry exceeds the per-entry byte limit"))?;
    let mut remaining = size.min(budget.decoded);
    let mut out = Vec::new();
    read_capped(reader, &mut remaining, &mut out)?;
    if out.len() != size {
        return Err(invalid("archive entry size mismatch"));
    }
    charge(&mut budget.decoded, size, DECODED_LIMIT)?;
    Ok(out)
}

fn read_capped(reader: impl Read, left: &mut usize, out: &mut Vec<u8>) -> Result<(), ApiError> {
    let start = out.len();
    reader
        .take(*left as u64 + 1)
        .read_to_end(out)
        .map_err(invalid)?;
    charge(left, out.len() - start, DECODED_LIMIT)
}

fn archive_name(name: &str, budget: &mut Budget) -> Result<String, ApiError> {
    charge(
        &mut budget.archive_names,
        name.len(),
        "archive member names exceed the diff byte limit",
    )?;
    let name = name.trim_start_matches("./").trim_end_matches('/');
    if name.starts_with('/') || name.split('/').any(|part| part == "..") || name.contains('\0') {
        return Err(invalid("invalid archive member name"));
    }
    Ok(name.to_owned())
}

fn normalize(entries: Vec<(String, Member)>) -> BTreeMap<String, Member> {
    let root = entries
        .iter()
        .find_map(|(name, _)| name.split_once('/').map(|(root, _)| root));
    let root = root.filter(|root| {
        entries.iter().all(|(name, entry)| {
            name.is_empty()
                || name == "."
                || (name == root && !entry.identity.0)
                || name
                    .strip_prefix(root)
                    .is_some_and(|tail| tail.starts_with('/'))
        })
    });
    let root_len = root.map_or(0, |root| root.len() + 1);
    let mut result = BTreeMap::new();
    for (mut name, entry) in entries {
        if name.len() < root_len || name.is_empty() || name == "." {
            continue;
        }
        if root_len != 0 {
            name.drain(..root_len);
        }
        if name
            .split('/')
            .any(|part| matches!(part, "CVS" | ".cvsignore" | ".svn" | ".svnignore"))
        {
            continue;
        }
        // Like the source server's archive listing, use the last entry for
        // duplicate paths. Every record has already counted toward the caps.
        result.insert(name, entry);
    }
    result
}

pub(super) struct MemberDiff<'a> {
    pub(super) old: Option<(String, &'a DiffEntry)>,
    pub(super) new: Option<(String, &'a DiffEntry)>,
    pub(super) state: State,
    pub(super) delta: Option<Delta>,
}

pub(super) struct MemberDiffs<'a> {
    pub(super) files: Vec<MemberDiff<'a>>,
    pub(super) skipped: Option<Delta>,
}

pub(super) fn compare<'a>(
    old: (&str, &'a BTreeMap<String, Member>),
    new: (&str, &'a BTreeMap<String, Member>),
    options: &DiffOptions,
    filters: Option<&BTreeSet<String>>,
    budget: &mut Budget,
) -> Result<MemberDiffs<'a>, ApiError> {
    let mut files = Vec::new();
    let mut bytes = 0usize;
    let mut shown = 0usize;
    let mut lines = 0usize;
    let mut skipped = false;
    for change in pairs(
        old.1,
        new.1,
        |member| (&member.identity, member.meta.size),
        Renames::Exact,
    ) {
        let name_bytes = change
            .old
            .as_ref()
            .map_or(0, |name| old.0.len() + 1 + name.len())
            + change
                .new
                .as_ref()
                .map_or(0, |name| new.0.len() + 1 + name.len());
        charge(
            &mut budget.archive_paths,
            name_bytes,
            "qualified archive member names exceed the diff byte limit",
        )?;
        let left = change
            .old
            .map(|name| (format!("{}/{name}", old.0), &old.1[&name]));
        let right = change
            .new
            .map(|name| (format!("{}/{name}", new.0), &new.1[&name]));
        let selected = filters.is_none_or(|filters| {
            left.iter()
                .chain(&right)
                .any(|(name, _)| filters.contains(name))
        });
        if !selected {
            continue;
        }
        let mut delta = None;
        if change.state != State::Renamed {
            let before = left
                .as_ref()
                .map_or(&[][..], |(_, member)| member.content.as_slice());
            let after = right
                .as_ref()
                .map_or(&[][..], |(_, member)| member.content.as_slice());
            let value = Delta::compiled(
                before,
                after,
                DisplayLimit::from_option(options.file_limit),
                3,
                budget,
            )?;
            bytes += value.body.len();
            shown += value.shown;
            lines += value.lines;
            delta = Some(value);
        } else {
            shown += 1;
            lines += 1;
        }
        if options.tar_limit != 0
            && (shown > options.tar_limit || bytes > options.tar_limit.saturating_mul(80))
        {
            files.clear();
            skipped = true;
        }
        if !skipped {
            if bytes > super::format::MAX_OUTPUT_BYTES {
                return Err(limit_error("archive diff exceeds the output byte limit"));
            }
            files.push(MemberDiff {
                old: left.map(|(name, member)| (name, &member.meta)),
                new: right.map(|(name, member)| (name, &member.meta)),
                state: change.state,
                delta,
            });
        }
    }
    Ok(MemberDiffs {
        files,
        skipped: skipped.then(|| Delta::skipped(lines)),
    })
}

fn invalid(err: impl std::fmt::Display) -> ApiError {
    tracing::debug!(%err, "cannot read source archive");
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_archive",
        "cannot read source archive",
    )
}
