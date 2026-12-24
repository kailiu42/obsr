// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek};

use anyhow::{Context as _, Result, ensure};
use rpm::{IndexSignatureTag, IndexTag, PackageMetadata};

use super::super::ROOT_STAMP;

const INDEX_SIZE: usize = 16;
const MAX_STORE: usize = 32 * 1024 * 1024;
const MAX_STRINGS: usize = 1 << 19;

pub(super) fn read(file: &mut File) -> Result<PackageMetadata> {
    let length = file.metadata()?.len();
    file.rewind()?;
    read_metadata(file, length, length)
}

pub(crate) fn read_boot_rpm(
    mut input: impl Read,
    length: u64,
    header_limit: u64,
    nevra: &obsr_proto::builder::v1::Nevra,
    hdrmd5: Option<&[u8]>,
) -> Result<PackageMetadata> {
    let metadata = read_metadata(&mut input, length, header_limit)?;
    verify_nevra(&metadata, nevra)?;
    if let Some(pin) = hdrmd5 {
        verify_hdrmd5(&metadata, pin)?;
    }
    Ok(metadata)
}

fn read_metadata(input: &mut impl Read, length: u64, header_limit: u64) -> Result<PackageMetadata> {
    let mut lead = [0; rpm::LEAD_SIZE as usize];
    let mut remaining = header_limit.min(length.saturating_sub(1));
    remaining = remaining
        .checked_sub(lead.len() as u64)
        .context("truncated RPM lead")?;
    input.read_exact(&mut lead)?;
    let signature = read_header(input, &mut remaining, true)?;
    let main = read_header(input, &mut remaining, false)?;
    let mut data = lead
        .as_slice()
        .chain(signature.as_slice())
        .chain(main.as_slice());
    Ok(PackageMetadata::parse(&mut data)?)
}

pub(super) fn verify_nevra(
    metadata: &PackageMetadata,
    declared: &obsr_proto::builder::v1::Nevra,
) -> Result<()> {
    ensure!(!metadata.is_source_package(), "dependency is a source RPM");
    ensure!(declared.name == metadata.get_name()?, "RPM name mismatch");
    for (field, want, actual) in [
        (
            "version",
            declared.version.as_deref(),
            metadata.get_version()?,
        ),
        (
            "release",
            declared.release.as_deref(),
            metadata.get_release()?,
        ),
        ("arch", declared.arch.as_deref(), metadata.get_arch()?),
    ] {
        ensure!(
            want.is_none_or(|want| want == actual),
            "RPM {field} mismatch"
        );
    }
    if let Some(epoch) = &declared.epoch {
        let actual = match metadata.get_epoch() {
            Ok(value) => value,
            Err(rpm::Error::TagNotFound(_)) => 0,
            Err(error) => return Err(error.into()),
        };
        ensure!(epoch.parse::<u32>()? == actual, "RPM epoch mismatch");
    } else if metadata.header.entry_is_present(IndexTag::RPMTAG_EPOCH) {
        ensure!(
            metadata.get_epoch()? == 0,
            "RPM epoch missing from declared NEVRA"
        );
    }
    Ok(())
}

pub(super) fn verify_hdrmd5(metadata: &PackageMetadata, expected: &[u8]) -> Result<()> {
    let header = &metadata.signature;
    let legacy = IndexSignatureTag::RPMSIGTAG_MD5;
    if header.entry_is_present(legacy) {
        ensure!(
            header.get_entry_data_as_binary(legacy)? == expected,
            "RPM hdrmd5 mismatch"
        );
    } else {
        // OBS wraps the first 16 bytes of the SHA-256 header digest as hdrmd5
        // on newer RPMs. Whole-object verification is done independently.
        let digest = header.get_entry_data_as_string(IndexSignatureTag::RPMSIGTAG_SHA256)?;
        ensure!(
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "malformed RPM header SHA-256 tag"
        );
        for (pair, expected) in digest.as_bytes()[..32]
            .as_chunks::<2>()
            .0
            .iter()
            .zip(expected)
        {
            let pair = std::str::from_utf8(pair)?;
            ensure!(
                u8::from_str_radix(pair, 16)? == *expected,
                "RPM hdrmd5 mismatch"
            );
        }
        ensure!(expected.len() == 16, "malformed declared RPM hdrmd5");
    }
    Ok(())
}

pub(super) fn verify_inventory(metadata: &PackageMetadata) -> Result<()> {
    for (directory, name) in metadata.get_file_paths_split()? {
        ensure!(
            directory.starts_with('/')
                && (!name.contains('/') || (directory == "/" && name == "/")),
            "malformed RPM file name"
        );
        if directory == "/" && name == "/" {
            continue;
        }
        verify_path_components(directory.split('/').chain([name]))?;
    }
    // RPM also accepts an older representation containing complete paths.
    if metadata
        .header
        .entry_is_present(IndexTag::RPMTAG_OLDFILENAMES)
    {
        for name in metadata
            .header
            .get_entry_data_as_string_array(IndexTag::RPMTAG_OLDFILENAMES)?
        {
            ensure!(name.starts_with('/'), "relative RPM file name");
            verify_path_components(name.split('/'))?;
        }
    }
    Ok(())
}

fn verify_path_components<'a>(components: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut components = components
        .into_iter()
        .filter(|part| !matches!(*part, "" | "."));
    if let Some(first) = components.next() {
        ensure!(
            !matches!(first, ".." | ".obsr" | "obsr-build" | ROOT_STAMP)
                && components.all(|part| part != ".."),
            "RPM payload path crosses a reserved build path or uses traversal"
        );
    }
    Ok(())
}

// Gate the RPM crate's allocations and store slicing before decoding. Entries
// own disjoint regions, apart from the leading index for the region trailer.
fn read_header(input: &mut impl Read, remaining: &mut u64, signature: bool) -> Result<Vec<u8>> {
    let mut intro = [0; INDEX_SIZE];
    *remaining = remaining
        .checked_sub(INDEX_SIZE as u64)
        .context("truncated or oversized RPM header")?;
    input.read_exact(&mut intro)?;
    ensure!(word(&intro, 0) == 0x8eade801, "invalid RPM header magic");
    let count = word(&intro, 8) as usize;
    let store_len = word(&intro, 12) as usize;
    ensure!(
        count <= if signature { 32 } else { 65_535 },
        "oversized RPM index"
    );
    ensure!(store_len <= MAX_STORE, "oversized RPM header store");
    let index_len = count * INDEX_SIZE;
    let pad = if signature {
        store_len.next_multiple_of(8) - store_len
    } else {
        0
    };
    let rest = index_len + store_len + pad;
    *remaining = remaining
        .checked_sub(rest as u64)
        .context("truncated or oversized RPM header")?;
    let mut raw = vec![0; INDEX_SIZE + rest];
    raw[..INDEX_SIZE].copy_from_slice(&intro);
    input.read_exact(&mut raw[INDEX_SIZE..])?;
    let (index, tail) = raw[INDEX_SIZE..].split_at(index_len);
    validate_index(index.as_chunks::<INDEX_SIZE>().0, &tail[..store_len])?;
    Ok(raw)
}

fn validate_index(index: &[[u8; INDEX_SIZE]], store: &[u8]) -> Result<()> {
    let mut end = 0;
    let mut strings_left = MAX_STRINGS;
    let mut trailer = None;
    let mut tags = BTreeSet::new();
    for (i, entry) in index.iter().enumerate() {
        let tag = word(entry, 0);
        let kind = word(entry, 4);
        let start = word(entry, 8) as usize;
        let count = word(entry, 12) as usize;
        ensure!(tags.insert(tag), "duplicate RPM header tag");
        ensure!(
            start >= end && start <= store.len(),
            "invalid RPM tag offset"
        );
        if i == 0 && matches!(tag, rpm::HEADER_SIGNATURES | rpm::HEADER_IMMUTABLE) {
            ensure!(
                kind == 7 && count == INDEX_SIZE && count <= store.len() - start,
                "invalid RPM region trailer"
            );
            trailer = Some(start..start + count);
            continue;
        }
        end = match kind {
            6 | 8 | 9 => {
                ensure!(
                    count > 0 && (kind != 6 || count == 1),
                    "invalid RPM string count"
                );
                strings_left = strings_left
                    .checked_sub(count)
                    .context("too many RPM strings")?;
                let mut cursor = start;
                for _ in 0..count {
                    cursor += store[cursor..]
                        .iter()
                        .position(|&byte| byte == 0)
                        .context("unterminated RPM string")?
                        + 1;
                }
                cursor
            }
            0..=5 | 7 => {
                let width = match kind {
                    0 => 0,
                    3 => 2,
                    4 => 4,
                    5 => 8,
                    _ => 1,
                };
                let size = count.checked_mul(width).context("invalid RPM array size")?;
                ensure!(size <= store.len() - start, "invalid RPM array size");
                start + size
            }
            _ => anyhow::bail!("invalid RPM tag type {kind}"),
        };
        ensure!(
            trailer
                .as_ref()
                .is_none_or(|range| start >= range.end || end <= range.start),
            "RPM tag overlaps region trailer"
        );
    }
    Ok(())
}

fn word(bytes: &[u8; INDEX_SIZE], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}
