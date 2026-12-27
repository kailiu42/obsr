//! Bounded RPM header parsing, signature replacement, and verification.

use std::borrow::Cow;
use std::io::{self, Read, Write};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{Packet, PacketParser, SignatureType, SignatureVersion};
use rpm::{
    Header, HeaderEntry, IndexData, IndexSignatureTag as Tag, IndexTag, LEAD_SIZE, PackageMetadata,
    RpmFormat, SignatureHeaderBuilder,
};

const LEGACY_PAYLOAD_TAGS: [Tag; 3] = [
    Tag::RPMSIGTAG_MD5,
    Tag::RPMSIGTAG_PAYLOADSIZE,
    Tag::RPMSIGTAG_LONGARCHIVESIZE,
];
const INDEX_HEADER_BYTES: usize = 16;
const INDEX_ENTRY_BYTES: usize = 16;
const RPM_HEADER_MAGIC: [u8; 4] = [0x8e, 0xad, 0xe8, 1];
// Bounds from librpm's hdrblobVerifyLengths in lib/header.cc.
const MAX_SIGNATURE_ENTRIES: u32 = 32;
const MAX_SIGNATURE_STORE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MAIN_HEADER_ENTRIES: u32 = u16::MAX as u32;
const MAX_MAIN_HEADER_STORE_BYTES: u64 = 0x0fff_ffff;
// Re-audit on rpm upgrades: 0.30.2 Header::parse_header materializes a whole
// legacy array for one invalid item. UTF-8 main headers stay lazy, bounded by
// MAX_MAIN_HEADER_STORE_BYTES. Signature arrays can still be materialized by
// raw_signatures and SignatureHeaderBuilder::from_existing regardless of encoding.
// 2^20 × 24 B ≈ 24 MiB of String descriptors per header on 64-bit targets
// (up to 2× for Vec growth), with CONCURRENCY = 4 claims per shard.
const MAX_HEADER_STRINGS: usize = 1 << 20;

/// Exact signed bytes and decoded metadata, excluding the package payload.
#[derive(Debug)]
pub struct RpmHeaders {
    /// Original lead including reserved bytes.
    pub lead: [u8; LEAD_SIZE as usize],
    /// Parsed package metadata.
    pub metadata: PackageMetadata,
    /// Main header as stored in the package.
    pub header: Vec<u8>,
}

impl RpmHeaders {
    /// Reads exactly through the main header, leaving the payload unread.
    ///
    /// # Errors
    /// Returns invalid data for malformed or oversized headers, or an I/O error.
    pub fn read(file: &mut impl Read, file_len: u64) -> io::Result<Self> {
        let invalid = |message| malformed(format!("invalid RPM: {message}"));
        let mut lead = [0; LEAD_SIZE as usize];
        file.read_exact(&mut lead)?;
        let signature = read_header(file, file_len, u64::from(LEAD_SIZE), HeaderKind::Signature)?;
        let header_offset = u64::from(LEAD_SIZE) + signature.len() as u64;
        let header = read_header(file, file_len, header_offset, HeaderKind::Main)?;
        let mut input = lead
            .as_slice()
            .chain(signature.as_slice())
            .chain(header.as_slice());
        let metadata = PackageMetadata::parse(&mut input)
            .map_err(|error| malformed(format!("cannot parse RPM metadata: {error}")))?;
        let offsets = metadata.get_package_segment_offsets();
        if offsets.header != header_offset
            || offsets.payload != header_offset + header.len() as u64
            || metadata
                .header_bytes()
                .map_err(|_| invalid("cannot encode header"))?
                != header
        {
            return Err(invalid(
                "original header is not preserved by the RPM parser",
            ));
        }
        Ok(Self {
            lead,
            metadata,
            header,
        })
    }

    /// Returns the package epoch, defaulting to zero only if the tag is absent.
    ///
    /// # Errors
    /// Returns an error for an invalid epoch tag.
    pub fn epoch(&self) -> Result<u32, rpm::Error> {
        match self.metadata.get_epoch() {
            Err(rpm::Error::TagNotFound(_)) => Ok(0),
            value => value,
        }
    }

    /// Classifies a source RPM without allocating its potentially large directory table.
    #[must_use]
    pub fn is_source_package(&self) -> bool {
        let header = &self.metadata.header;
        if header.entry_is_present(IndexTag::RPMTAG_SOURCEPACKAGE) {
            return true;
        }
        if header.entry_is_present(IndexTag::RPMTAG_SOURCERPM) {
            return false;
        }
        // Older source RPMs put all files in one empty directory. Inspect
        // its index and the first byte instead of decoding the string array.
        let Some((intro, body)) = self.header.split_first_chunk::<INDEX_HEADER_BYTES>() else {
            return false;
        };
        let len = (word(intro, 8) as usize).saturating_mul(INDEX_ENTRY_BYTES);
        let Some((indexes, store)) = body.split_at_checked(len) else {
            return false;
        };
        indexes
            .as_chunks::<INDEX_ENTRY_BYTES>()
            .0
            .iter()
            .find(|entry| word(*entry, 0) == u32::from(IndexTag::RPMTAG_DIRNAMES))
            .is_some_and(|entry| {
                matches!(word(entry, 4), 6 | 8 | 9)
                    && word(entry, 12) == 1
                    && store.get(word(entry, 8) as usize) == Some(&0)
            })
    }

    /// Check the embedded signature against the expected key and signing time.
    #[must_use]
    pub fn verifies_signature(&self, key: &SignedPublicKey, created: u32) -> bool {
        header_signature(&self.metadata)
            .is_some_and(|signature| verifies(&signature, key, created, &self.header))
    }

    /// Installs the packet in the signature header and serializes the lead and
    /// aligned signature header only. Append the original main header and payload.
    ///
    /// # Errors
    /// Returns invalid data for an invalid packet or original signature header,
    /// or an error if the replacement header cannot be encoded.
    pub fn signed_prefix(&mut self, signature: Vec<u8>) -> io::Result<Vec<u8>> {
        validate_signature(&signature)?;
        let format = format(&self.metadata);
        let builder = SignatureHeaderBuilder::from_existing(&self.metadata.signature)
            .map_err(|error| malformed(format!("cannot read old RPM signature header: {error}")))?;
        let unsigned = builder
            .format(format)
            .clear_signatures()
            .calculate_digests(&self.header)
            .build()
            .map_err(|error| io::Error::other(format!("building RPM signature header: {error}")))?;
        self.metadata.signature =
            signature_header(unsigned, &self.metadata.signature, format, signature)?;
        let prefix_len = self.metadata.get_package_segment_offsets().header as usize;
        let mut writer = PrefixWriter {
            bytes: Vec::with_capacity(prefix_len),
            len: prefix_len,
        };
        self.metadata
            .write(&mut writer)
            .map_err(|error| io::Error::other(format!("encoding RPM signature header: {error}")))?;
        writer.bytes[..self.lead.len()].copy_from_slice(&self.lead);
        Ok(writer.bytes)
    }
}

fn validate_signature(bytes: &[u8]) -> io::Result<()> {
    let mut packets = PacketParser::new(bytes);
    if let Some(Ok(Packet::Signature(sig))) = packets.next()
        && packets.into_inner().is_empty()
        && sig.version() == SignatureVersion::V4
        && sig.typ() == Some(SignatureType::Binary)
        && sig.hash_alg() == Some(HashAlgorithm::Sha256)
        && sig
            .config()
            .is_some_and(|config| config.pub_alg == PublicKeyAlgorithm::RSA)
    {
        return Ok(());
    }
    Err(malformed("expected one v4 binary RSA/SHA-256 signature"))
}

fn signature_header(
    unsigned: Header<Tag>,
    original: &Header<Tag>,
    format: RpmFormat,
    signature: Vec<u8>,
) -> io::Result<Header<Tag>> {
    let openpgp = HeaderEntry::new(
        Tag::RPMSIGTAG_OPENPGP.into(),
        IndexData::StringArray(vec![STANDARD.encode(&signature)]),
    );
    let rsa = (format == RpmFormat::V4)
        .then(|| HeaderEntry::new(Tag::RPMSIGTAG_RSA.into(), IndexData::Bin(signature)));
    // Header and payload bytes are unchanged. Keep legacy integrity metadata for packages
    // predating the payload digest in the main header; the builder drops these tags.
    let preserved = LEGACY_PAYLOAD_TAGS.into_iter().filter_map(|tag| {
        original
            .entry(tag)
            .ok()
            .map(|data| HeaderEntry::new(tag.into(), data))
    });
    let entries = unsigned
        .get_all_entries()
        .map_err(|error| io::Error::other(format!("reading rebuilt RPM tags: {error}")))?;
    Ok(Header::from_entries(
        entries
            .into_iter()
            .filter(|(tag, _)| *tag != u32::from(Tag::HEADER_SIGNATURES))
            .map(|(tag, data)| HeaderEntry::new(tag, data))
            .chain(preserved)
            .chain([openpgp])
            .chain(rsa),
        Tag::HEADER_SIGNATURES,
    ))
}

/// Check a detached RPM signature packet against the exact main header bytes.
#[must_use]
pub fn verifies(bytes: &[u8], key: &SignedPublicKey, created: u32, data: &[u8]) -> bool {
    let Ok(mut packets) = DetachedSignature::from_bytes_many(bytes) else {
        return false;
    };
    let Some(Ok(detached)) = packets.next() else {
        return false;
    };
    detached.signature.version() == SignatureVersion::V4
        && detached.signature.typ() == Some(SignatureType::Binary)
        && detached.signature.hash_alg() == Some(HashAlgorithm::Sha256)
        && detached
            .signature
            .created()
            .is_some_and(|time| time.as_secs() == created)
        && packets.next().is_none()
        && detached.verify(&key.primary_key, data).is_ok()
}

// The RPM crate exposes the aligned signature header through PackageMetadata::write only.
// Drop its re-serialized main header: the original bytes are the ones we verified and sign.
struct PrefixWriter {
    bytes: Vec<u8>,
    len: usize,
}

impl Write for PrefixWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let available = self.len - self.bytes.len();
        self.bytes
            .extend_from_slice(&bytes[..bytes.len().min(available)]);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Returns the one unambiguous header signature accepted by the shard signer.
/// Legacy RSA and modern OpenPGP readers must see the same packet.
#[must_use]
pub fn header_signature(metadata: &PackageMetadata) -> Option<Cow<'_, [u8]>> {
    let header = &metadata.signature;
    if [Tag::RPMSIGTAG_DSA, Tag::RPMSIGTAG_PGP, Tag::RPMSIGTAG_GPG]
        .iter()
        .any(|&tag| header.entry_is_present(tag))
    {
        return None;
    }
    let mut signatures = metadata.raw_signatures().ok()?;
    let signature = signatures.pop()?;
    if !signatures.is_empty() {
        return None;
    }
    let legacy = header.get_entry_data_as_binary(Tag::RPMSIGTAG_RSA).ok();
    match format(metadata) {
        RpmFormat::V4 if legacy != Some(signature.as_ref()) => None,
        RpmFormat::V6 if legacy.is_some() => None,
        _ => Some(signature),
    }
}

/// Chooses the signature header layout for a package.
#[must_use]
pub fn format(metadata: &PackageMetadata) -> RpmFormat {
    if matches!(
        metadata
            .header
            .get_entry_data_as_u32(IndexTag::RPMTAG_RPMFORMAT),
        Ok(6)
    ) || metadata.signature.entry_is_present(Tag::RPMSIGTAG_RESERVED)
    {
        RpmFormat::V6
    } else {
        RpmFormat::V4
    }
}

fn malformed(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[derive(Clone, Copy)]
enum HeaderKind {
    Signature,
    Main,
}

// Check the two on-disk structures before passing them to the RPM parser,
// which allocates from the declared length and indexes into the store directly.
fn read_header(
    file: &mut impl Read,
    file_len: u64,
    offset: u64,
    kind: HeaderKind,
) -> Result<Vec<u8>, io::Error> {
    let invalid = || malformed("RPM header extends outside the file or its tag store");
    let mut intro = [0; INDEX_HEADER_BYTES];
    file.read_exact(&mut intro)?;
    if !intro.starts_with(&RPM_HEADER_MAGIC) {
        return Err(malformed("invalid RPM header magic or version"));
    }
    let entries = word(&intro, 8);
    let entries_len = u64::from(entries) * INDEX_ENTRY_BYTES as u64;
    let store_len = u64::from(word(&intro, 12));
    let (max_entries, max_store, padding) = match kind {
        HeaderKind::Signature => (
            MAX_SIGNATURE_ENTRIES,
            MAX_SIGNATURE_STORE_BYTES,
            (8 - store_len % 8) % 8,
        ),
        HeaderKind::Main => (MAX_MAIN_HEADER_ENTRIES, MAX_MAIN_HEADER_STORE_BYTES, 0),
    };
    let length = INDEX_HEADER_BYTES as u64 + entries_len + store_len + padding;
    if entries > max_entries || store_len > max_store || offset + length > file_len {
        return Err(invalid());
    }
    let mut raw = vec![0; length as usize];
    raw[..intro.len()].copy_from_slice(&intro);
    file.read_exact(&mut raw[intro.len()..])?;
    let (entries, data) = raw[intro.len()..].split_at(entries_len as usize);
    validate_entries(
        entries.as_chunks::<INDEX_ENTRY_BYTES>().0,
        &data[..store_len as usize],
        kind,
    )?;
    Ok(raw)
}

// Match rpm's encoding_is_utf8 exactly, even when the tag follows the array.
// Offsets have not yet passed structural validation.
fn declares_utf8(entries: &[[u8; INDEX_ENTRY_BYTES]], store: &[u8]) -> bool {
    entries.iter().any(|entry| {
        word(entry, 0) == u32::from(IndexTag::RPMTAG_ENCODING)
            && word(entry, 4) == 6
            && store
                .get(word(entry, 8) as usize..)
                .is_some_and(|s| s.starts_with(b"utf-8\0"))
    })
}

fn validate_entries(
    entries: &[[u8; INDEX_ENTRY_BYTES]],
    store: &[u8],
    header: HeaderKind,
) -> Result<(), io::Error> {
    let invalid = || malformed("invalid or overlapping RPM header entries");
    let signature = matches!(header, HeaderKind::Signature);
    let check_lossy = !signature && !declares_utf8(entries, store);
    let mut end = 0;
    let mut strings_left = MAX_HEADER_STRINGS;
    // The first region index points *forward* to a binary trailer. It is not
    // part of the ordinary ascending data sequence, but owns its 16 bytes.
    let mut trailer = None;
    for (index, entry) in entries.iter().enumerate() {
        let start = word(entry, 8) as usize;
        let count = word(entry, 12) as usize;
        let kind = word(entry, 4);
        if start < end || start > store.len() {
            return Err(invalid());
        }
        if index == 0
            && matches!(
                word(entry, 0),
                rpm::HEADER_SIGNATURES | rpm::HEADER_IMMUTABLE
            )
        {
            if kind != 7 || count != INDEX_ENTRY_BYTES || count > store.len() - start {
                return Err(invalid());
            }
            trailer = Some(start..start + count);
            continue;
        }
        // Monotone, disjoint ranges bound both total decoded bytes and scan
        // time by the store length, including for legacy string arrays.
        end = match kind {
            6 | 8 | 9 => {
                if count == 0 || (kind == 6 && count != 1) {
                    return Err(invalid());
                }
                let mut charge = signature;
                let mut cursor = start;
                for _ in 0..count {
                    let nul = store[cursor..]
                        .iter()
                        .position(|&b| b == 0)
                        .ok_or_else(invalid)?;
                    if check_lossy && !charge {
                        charge = std::str::from_utf8(&store[cursor..cursor + nul]).is_err();
                    }
                    cursor += nul + 1;
                }
                if charge {
                    strings_left = strings_left
                        .checked_sub(count)
                        .ok_or_else(|| malformed("too many strings in RPM header"))?;
                }
                cursor
            }
            1..=5 | 7 => {
                let width = match kind {
                    3 => 2,
                    4 => 4,
                    5 => 8,
                    _ => 1,
                };
                if count > (store.len() - start) / width {
                    return Err(invalid());
                }
                start + count * width
            }
            _ => return Err(invalid()),
        };
        if trailer
            .as_ref()
            .is_some_and(|range| start < range.end && end > range.start)
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(
        *bytes[offset..]
            .first_chunk()
            .expect("RPM index field is four bytes"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry(tag: u32, kind: u32, offset: u32, count: u32) -> [u8; INDEX_ENTRY_BYTES] {
        [tag, kind, offset, count]
            .map(u32::to_be_bytes)
            .as_flattened()
            .try_into()
            .expect("four index fields")
    }

    #[test]
    fn validates_string_extents_and_excludes_the_region_trailer() {
        let mut store = b"ab\0c\0\0".to_vec();
        store.extend([0; INDEX_ENTRY_BYTES]);
        let region = entry(rpm::HEADER_IMMUTABLE, 7, 6, 16);
        let first = entry(1000, 6, 0, 1);
        let array = entry(1001, 8, 3, 2);
        for kind in [HeaderKind::Signature, HeaderKind::Main] {
            validate_entries(&[region, first, array], &store, kind)
                .expect("adjacent strings before trailer");
            for entries in [
                [region, first, entry(1001, 8, 1, 2)],
                [region, array, entry(1002, 9, 3, 2)],
                [region, array, first],
                [region, first, entry(1001, 8, 3, 3)],
                [region, entry(1000, 4, 0, 1), entry(1001, 7, 3, 1)],
            ] {
                assert!(matches!(
                    validate_entries(&entries, &store, kind),
                    Err(error) if error.kind() == io::ErrorKind::InvalidData
                ));
            }
            assert!(matches!(
                validate_entries(&[array], b"ab\0c\0x", kind),
                Err(error) if error.kind() == io::ErrorKind::InvalidData
            ));
        }
    }

    #[test]
    fn limits_lossy_string_expansion_across_the_whole_header() {
        let limit = MAX_HEADER_STRINGS as u32;
        let mut store = vec![0; MAX_HEADER_STRINGS + 2];
        store[0] = 0xff;
        let array = entry(1000, 8, 0, limit);
        let pair = [array, entry(1001, 9, limit + 1, 1)];
        for kind in [HeaderKind::Signature, HeaderKind::Main] {
            validate_entries(&[array], &store, kind).expect("at the string budget");
            assert!(matches!(
                validate_entries(&[entry(1000, 8, 0, limit + 1)], &store, kind),
                Err(error) if error.kind() == io::ErrorKind::InvalidData
            ));
        }
        assert!(matches!(
            validate_entries(&pair, &store, HeaderKind::Signature),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
        validate_entries(&pair, &store, HeaderKind::Main).expect("valid second entry stays lazy");
        store.splice(MAX_HEADER_STRINGS + 1.., [0xff, 0]);
        assert!(matches!(
            validate_entries(&pair, &store, HeaderKind::Main),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn utf8_main_header_skips_the_string_budget() {
        let count = MAX_HEADER_STRINGS as u32 + 1;
        let mut store = vec![0; MAX_HEADER_STRINGS + 2];
        store[MAX_HEADER_STRINGS] = 0xff;
        let array = entry(1000, 8, 0, count);
        let encoding = entry(5062, 6, count + 1, 1);
        store.extend_from_slice(b"utf-8\0");
        validate_entries(&[array, encoding], &store, HeaderKind::Main).expect("lazy main header");
        assert!(matches!(
            validate_entries(&[array, encoding], &store, HeaderKind::Signature),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
        for (tag, value) in [
            (encoding, b"UTF-8\0".as_slice()),
            (encoding, b"utf-8x\0"),
            (entry(5062, 8, count + 1, 1), b"utf-8\0"),
            (entry(5063, 6, count + 1, 1), b"utf-8\0"),
        ] {
            store.truncate(count as usize + 1);
            store.extend_from_slice(value);
            assert!(matches!(
                validate_entries(&[array, tag], &store, HeaderKind::Main),
                Err(error) if error.kind() == io::ErrorKind::InvalidData
            ));
        }
        assert!(matches!(
            validate_entries(&[entry(5062, 6, u32::MAX, 1)], &store, HeaderKind::Main),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
    }
}
