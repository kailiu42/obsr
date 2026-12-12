use std::fs::File;
use std::io::{self, Read as _, Write};

use anyhow::Context as _;
use obsr_storage_client::sign::openpgp::{Detached, SigParams};
use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{SignatureType, SignatureVersion};
use rpm::{
    Header, HeaderEntry, IndexSignatureTag as Tag, IndexTag, LEAD_SIZE, PackageMetadata, RpmFormat,
    SignatureHeaderBuilder,
};

use super::steps::StepError;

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
const LEGACY_PAYLOAD_TAGS: [Tag; 3] = [
    Tag::RPMSIGTAG_MD5,
    Tag::RPMSIGTAG_PAYLOADSIZE,
    Tag::RPMSIGTAG_LONGARCHIVESIZE,
];

#[derive(Debug)]
pub(super) struct RpmFile {
    lead: [u8; LEAD_SIZE as usize],
    metadata: PackageMetadata,
    pub(super) header: Vec<u8>,
    pub(super) payload: File,
}

impl RpmFile {
    pub(super) fn read(mut file: File, file_len: u64) -> Result<Self, StepError> {
        let invalid = |message| StepError::permanent(format!("invalid RPM: {message}"));
        let mut lead = [0; LEAD_SIZE as usize];
        file.read_exact(&mut lead).map_err(read_error)?;
        let signature = read_header(
            &mut file,
            file_len,
            u64::from(LEAD_SIZE),
            HeaderKind::Signature,
        )?;
        let header_offset = u64::from(LEAD_SIZE) + signature.len() as u64;
        let header = read_header(&mut file, file_len, header_offset, HeaderKind::Main)?;
        let mut input = lead
            .as_slice()
            .chain(signature.as_slice())
            .chain(header.as_slice());
        let metadata = PackageMetadata::parse(&mut input)
            .map_err(|error| StepError::permanent(format!("cannot parse RPM metadata: {error}")))?;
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
            payload: file,
        })
    }

    pub(super) fn build_time(&self) -> Result<u64, StepError> {
        self.metadata
            .get_build_time()
            .map_err(|_| StepError::permanent("RPM header has no valid build time"))
    }

    pub(super) fn already_signed(&self, key: &Detached<SigParams>, created: u32) -> bool {
        let header = &self.metadata.signature;
        if [Tag::RPMSIGTAG_DSA, Tag::RPMSIGTAG_PGP, Tag::RPMSIGTAG_GPG]
            .iter()
            .any(|&tag| header.entry_is_present(tag))
        {
            return false;
        }
        let Ok(signatures) = self.metadata.raw_signatures() else {
            return false;
        };
        let [signature] = signatures.as_slice() else {
            return false;
        };
        let legacy = header.get_entry_data_as_binary(Tag::RPMSIGTAG_RSA).ok();
        // A modern reader and a legacy reader must see the same signature.
        match format(&self.metadata) {
            RpmFormat::V4 if legacy != Some(signature.as_ref()) => return false,
            RpmFormat::V6 if legacy.is_some() => return false,
            _ => {}
        }
        verifies(signature, key.public_key(), created, &self.header)
    }

    pub(super) fn signed_prefix(&mut self, signature: Vec<u8>) -> Result<Vec<u8>, StepError> {
        let format = format(&self.metadata);
        let builder =
            SignatureHeaderBuilder::from_existing(&self.metadata.signature).map_err(|error| {
                StepError::permanent(format!("cannot read old RPM signature header: {error}"))
            })?;
        let signature = builder
            .format(format)
            .clear_signatures()
            .add_openpgp_signature(signature)
            .calculate_digests(&self.header)
            .build()
            .context("building RPM signature header")
            .map_err(StepError::retry)?;
        self.metadata.signature = keep_payload_tags(signature, &self.metadata.signature)?;
        let prefix_len = self.metadata.get_package_segment_offsets().header as usize;
        let mut writer = PrefixWriter {
            bytes: Vec::with_capacity(prefix_len),
            len: prefix_len,
        };
        self.metadata
            .write(&mut writer)
            .context("encoding RPM signature header")
            .map_err(StepError::retry)?;
        writer.bytes[..self.lead.len()].copy_from_slice(&self.lead);
        Ok(writer.bytes)
    }
}

fn keep_payload_tags(
    signed: Header<Tag>,
    original: &Header<Tag>,
) -> Result<Header<Tag>, StepError> {
    // Header and payload bytes are unchanged. Keep legacy integrity metadata for packages
    // predating the payload digest in the main header; the builder drops these tags.
    let mut preserved = LEGACY_PAYLOAD_TAGS
        .into_iter()
        .filter_map(|tag| {
            original
                .entry(tag)
                .ok()
                .map(|data| HeaderEntry::new(tag.into(), data))
        })
        .peekable();
    if preserved.peek().is_none() {
        return Ok(signed);
    }
    let entries = signed
        .get_all_entries()
        .context("reading rebuilt RPM tags")
        .map_err(StepError::retry)?;
    Ok(Header::from_entries(
        entries
            .into_iter()
            .filter(|(tag, _)| *tag != u32::from(Tag::HEADER_SIGNATURES))
            .map(|(tag, data)| HeaderEntry::new(tag, data))
            .chain(preserved),
        Tag::HEADER_SIGNATURES,
    ))
}

fn format(metadata: &PackageMetadata) -> RpmFormat {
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

pub(super) fn verifies(bytes: &[u8], key: &SignedPublicKey, created: u32, data: &[u8]) -> bool {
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

#[derive(Clone, Copy)]
enum HeaderKind {
    Signature,
    Main,
}

// Check the two on-disk structures before passing them to the RPM parser,
// which allocates from the declared length and indexes into the store directly.
fn read_header(
    file: &mut File,
    file_len: u64,
    offset: u64,
    kind: HeaderKind,
) -> Result<Vec<u8>, StepError> {
    let invalid = || StepError::permanent("RPM header extends outside the file or its tag store");
    let mut intro = [0; INDEX_HEADER_BYTES];
    file.read_exact(&mut intro).map_err(read_error)?;
    if !intro.starts_with(&RPM_HEADER_MAGIC) {
        return Err(StepError::permanent("invalid RPM header magic or version"));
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
    file.read_exact(&mut raw[intro.len()..])
        .map_err(read_error)?;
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
) -> Result<(), StepError> {
    let invalid = || StepError::permanent("invalid or overlapping RPM header entries");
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
                        .ok_or_else(|| StepError::permanent("too many strings in RPM header"))?;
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

fn read_error(error: io::Error) -> StepError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        StepError::permanent("truncated RPM metadata")
    } else {
        StepError::retry(error)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Seek as _;

    use obsr_storage_client::sign::proto::SignatureType as WireType;
    use obsr_storage_client::sign::testing::TestSigner;
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../../tests/data/fixture-1.rpm");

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
                    Err(StepError::Permanent(_))
                ));
            }
            assert!(matches!(
                validate_entries(&[array], b"ab\0c\0x", kind),
                Err(StepError::Permanent(_))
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
                Err(StepError::Permanent(_))
            ));
        }
        assert!(matches!(
            validate_entries(&pair, &store, HeaderKind::Signature),
            Err(StepError::Permanent(_))
        ));
        validate_entries(&pair, &store, HeaderKind::Main).expect("valid second entry stays lazy");
        store.splice(MAX_HEADER_STRINGS + 1.., [0xff, 0]);
        assert!(matches!(
            validate_entries(&pair, &store, HeaderKind::Main),
            Err(StepError::Permanent(_))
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
            Err(StepError::Permanent(_))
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
                Err(StepError::Permanent(_))
            ));
        }
        assert!(matches!(
            validate_entries(&[entry(5062, 6, u32::MAX, 1)], &store, HeaderKind::Main),
            Err(StepError::Permanent(_))
        ));
    }

    fn fixture_with_names(names: Vec<String>, encoding: bool) -> anyhow::Result<Vec<u8>> {
        let mut payload = FIXTURE;
        let mut metadata = PackageMetadata::parse(&mut payload)?;
        let names_tag = u32::from(IndexTag::RPMTAG_BASENAMES);
        let entries = metadata.header.get_all_entries()?;
        metadata.header = Header::from_entries(
            entries
                .into_iter()
                .filter(|(tag, _)| {
                    *tag != rpm::HEADER_IMMUTABLE
                        && *tag != names_tag
                        && (encoding || *tag != u32::from(IndexTag::RPMTAG_ENCODING))
                })
                .map(|(tag, data)| HeaderEntry::new(tag, data))
                .chain([HeaderEntry::new(
                    names_tag,
                    rpm::IndexData::StringArray(names),
                )]),
            IndexTag::RPMTAG_HEADERIMMUTABLE,
        );
        let mut bytes = Vec::new();
        metadata.write(&mut bytes)?;
        bytes.extend_from_slice(payload);
        Ok(bytes)
    }

    #[test]
    fn rpm_materializes_strings_only_for_lossy_legacy_headers() -> anyhow::Result<()> {
        let marker = "marker-name";
        for encoding in [true, false] {
            let mut bytes = fixture_with_names(vec![marker.into()], encoding)?;
            let pos = bytes
                .windows(marker.len())
                .position(|s| s == marker.as_bytes())
                .expect("marker in header");
            bytes[pos] = 0xff;
            let parsed = PackageMetadata::parse(&mut bytes.as_slice())?;
            let names = parsed
                .header
                .get_entry_data_as_string_array(IndexTag::RPMTAG_BASENAMES);
            if encoding {
                assert!(matches!(names, Err(rpm::Error::InvalidUtf8 { .. })));
            } else {
                assert_eq!(names?, ["\u{fffd}arker-name"]);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn signs_a_utf8_header_with_more_strings_than_the_lossy_budget() -> anyhow::Result<()> {
        let bytes = fixture_with_names(vec![String::new(); MAX_HEADER_STRINGS + 1], true)?;
        let mut file = tempfile::tempfile()?;
        file.write_all(&bytes)?;
        file.rewind()?;
        let mut rpm = RpmFile::read(file, bytes.len() as u64)?;
        let created = rpm.build_time()? as u32;
        let signer = TestSigner::new().await?;
        let client = signer.client();
        let key = client
            .prepare("Test", WireType::Binary, Some(created))
            .await?;
        let signature = key.digest(&rpm.header)?.sign(&client).await?.to_binary()?;
        let mut output = rpm.signed_prefix(signature)?;
        output.extend_from_slice(&rpm.header);
        rpm.payload.read_to_end(&mut output)?;
        let rebuilt = PackageMetadata::parse(&mut output.as_slice())?;
        assert_eq!(rebuilt.header_bytes()?, rpm.header);
        let (public, _) = SignedPublicKey::from_string(signer.public_key())?;
        let signatures = rebuilt.raw_signatures()?;
        assert_eq!(signatures.len(), 1);
        assert!(verifies(&signatures[0], &public, created, &rpm.header));
        Ok(())
    }

    #[tokio::test]
    async fn preserves_original_lead_header_and_payload_when_rebuilding_v4_signature()
    -> anyhow::Result<()> {
        let mut input = FIXTURE;
        let original = PackageMetadata::parse(&mut input)?;
        let offsets = original.get_package_segment_offsets();
        let header = &FIXTURE[offsets.header as usize..offsets.payload as usize];
        let tail = &FIXTURE[offsets.payload as usize..];
        let signer = TestSigner::new().await?;
        let client = signer.client();
        let signed = client
            .prepare(
                "Test",
                WireType::Binary,
                Some(original.get_build_time()? as u32),
            )
            .await?
            .digest(header)?
            .sign(&client)
            .await?;
        let signature = signed.to_binary()?;
        let source = tempfile::tempfile()?;
        let inputs = (any::<u8>(), prop::collection::vec(any::<u8>(), 0..256));
        TestRunner::new(Config::with_source_file(file!()))
            .run(&inputs, |(reserved, tail_extra)| {
                let mut input = source.try_clone()?;
                input.set_len(0)?;
                input.rewind()?;
                let mut lead = [0; LEAD_SIZE as usize];
                lead.copy_from_slice(&FIXTURE[..LEAD_SIZE as usize]);
                let last = lead.len() - 1;
                // Legacy producers may leave nonzero bytes in the lead's reserved area.
                lead[last] = reserved;
                input.write_all(&lead)?;
                input.write_all(&FIXTURE[lead.len()..])?;
                input.write_all(&tail_extra)?;
                input.rewind()?;
                let len = input.metadata()?.len();
                let mut rpm = RpmFile::read(input, len)?;
                let mut output = rpm.signed_prefix(signature.clone())?;
                output.extend_from_slice(&rpm.header);
                rpm.payload.read_to_end(&mut output)?;
                prop_assert_eq!(&output[..lead.len()], &lead);
                let rebuilt = PackageMetadata::parse(&mut output.as_slice())?;
                let offsets = rebuilt.get_package_segment_offsets();
                let payload_offset = offsets.payload as usize;
                prop_assert_eq!(&output[offsets.header as usize..payload_offset], header);
                prop_assert_eq!(&output[payload_offset..payload_offset + tail.len()], tail);
                prop_assert_eq!(
                    &output[payload_offset + tail.len()..],
                    tail_extra.as_slice()
                );
                let legacy = rebuilt
                    .signature
                    .get_entry_data_as_binary(Tag::RPMSIGTAG_RSA)?;
                prop_assert_eq!(legacy, signature.as_slice());
                for tag in LEGACY_PAYLOAD_TAGS {
                    prop_assert_eq!(
                        rebuilt.signature.entry(tag).ok(),
                        original.signature.entry(tag).ok()
                    );
                }
                Ok(())
            })
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        Ok(())
    }
}
