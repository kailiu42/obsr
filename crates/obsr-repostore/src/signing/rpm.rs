use std::fs::File;
use std::io::{self, Read as _, Write};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_storage_client::sign::openpgp::{Detached, SigParams};
use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{Packet, PacketParser, SignatureType, SignatureVersion};
use rpm::{
    Header, HeaderEntry, IndexData, IndexSignatureTag as Tag, IndexTag, LEAD_SIZE, PackageMetadata,
    RpmFormat, SignatureHeaderBuilder,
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
// One invalid UTF-8 item can make rpm allocate a String for every array item.
// Budget 24 MiB of String descriptors per header on 64-bit shards (four claims).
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
        let signature = read_header(&mut file, file_len, u64::from(LEAD_SIZE), true)?;
        let header_offset = u64::from(LEAD_SIZE) + signature.len() as u64;
        let header = read_header(&mut file, file_len, header_offset, false)?;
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
        validate_signature(&signature)?;
        let format = format(&self.metadata);
        let builder =
            SignatureHeaderBuilder::from_existing(&self.metadata.signature).map_err(|error| {
                StepError::permanent(format!("cannot read old RPM signature header: {error}"))
            })?;
        let unsigned = builder
            .format(format)
            .clear_signatures()
            .calculate_digests(&self.header)
            .build()
            .context("building RPM signature header")
            .map_err(StepError::retry)?;
        self.metadata.signature =
            signature_header(unsigned, &self.metadata.signature, format, signature)?;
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

fn validate_signature(bytes: &[u8]) -> Result<(), StepError> {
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
    Err(StepError::permanent(
        "expected one v4 binary RSA/SHA-256 signature",
    ))
}

fn signature_header(
    unsigned: Header<Tag>,
    original: &Header<Tag>,
    format: RpmFormat,
    signature: Vec<u8>,
) -> Result<Header<Tag>, StepError> {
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
        .context("reading rebuilt RPM tags")
        .map_err(StepError::retry)?;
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

// Check the two on-disk structures before passing them to the RPM parser,
// which allocates from the declared length and indexes into the store directly.
fn read_header(
    file: &mut File,
    file_len: u64,
    offset: u64,
    padded: bool,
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
    let padding = if padded { (8 - store_len % 8) % 8 } else { 0 };
    let length = INDEX_HEADER_BYTES as u64 + entries_len + store_len + padding;
    let (max_entries, max_store) = if padded {
        (MAX_SIGNATURE_ENTRIES, MAX_SIGNATURE_STORE_BYTES)
    } else {
        (MAX_MAIN_HEADER_ENTRIES, MAX_MAIN_HEADER_STORE_BYTES)
    };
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
    )?;
    Ok(raw)
}

fn validate_entries(entries: &[[u8; INDEX_ENTRY_BYTES]], store: &[u8]) -> Result<(), StepError> {
    let invalid = || StepError::permanent("invalid or overlapping RPM header entries");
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
                strings_left = strings_left
                    .checked_sub(count)
                    .ok_or_else(|| StepError::permanent("too many strings in RPM header"))?;
                let mut cursor = start;
                for _ in 0..count {
                    let nul = store[cursor..]
                        .iter()
                        .position(|&b| b == 0)
                        .ok_or_else(invalid)?;
                    cursor += nul + 1;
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

    // Minimal v4 binary RSA/SHA-256 packet for testing serialization, not verification.
    const SIGNATURE: &[u8] = &[
        0xc2, 29, 4, 0, 1, 8, 0, 6, 5, 2, 0x65, 0, 0, 0, 0, 10, 9, 16, 1, 2, 3, 4, 5, 6, 7, 8, 0,
        0, 0, 1, 1,
    ];

    fn fixture(name: &str) -> anyhow::Result<RpmFile> {
        let file = File::open(format!(
            "{}/tests/data/{name}.rpm",
            env!("CARGO_MANIFEST_DIR")
        ))?;
        let len = file.metadata()?.len();
        Ok(RpmFile::read(file, len)?)
    }

    #[test]
    fn matches_rpm_rs_signed_prefix() -> anyhow::Result<()> {
        use sha2::{Digest as _, Sha256};

        for (name, expected) in [
            (
                "fixture-1",
                [
                    160, 3, 69, 146, 252, 241, 62, 21, 236, 96, 128, 244, 3, 105, 72, 191, 192,
                    130, 11, 121, 243, 211, 117, 191, 127, 233, 54, 186, 115, 159, 218, 0,
                ],
            ),
            (
                "fixture-2",
                [
                    188, 183, 77, 225, 176, 112, 244, 92, 18, 253, 128, 26, 13, 120, 119, 190, 150,
                    50, 11, 158, 80, 200, 82, 198, 59, 91, 185, 150, 182, 217, 206, 148,
                ],
            ),
        ] {
            let prefix = fixture(name)?.signed_prefix(SIGNATURE.to_vec())?;
            assert_eq!(Sha256::digest(prefix).as_slice(), expected, "{name}");
        }
        Ok(())
    }

    #[test]
    fn v6_writes_only_the_modern_signature() -> anyhow::Result<()> {
        let mut rpm = fixture("fixture-1")?;
        rpm.metadata.signature = SignatureHeaderBuilder::new()
            .format(RpmFormat::V6)
            .calculate_digests(&rpm.header)
            .build()?;
        let prefix = rpm.signed_prefix(SIGNATURE.to_vec())?;
        let rebuilt = PackageMetadata::parse(&mut prefix.as_slice().chain(rpm.header.as_slice()))?;
        assert!(rebuilt.signature.entry_is_present(Tag::RPMSIGTAG_OPENPGP));
        assert!(!rebuilt.signature.entry_is_present(Tag::RPMSIGTAG_RSA));
        assert!(!rebuilt.signature.entry_is_present(Tag::RPMSIGTAG_SHA1));
        let signatures = rebuilt.raw_signatures()?;
        assert_eq!(signatures.len(), 1);
        assert_eq!(signatures[0].as_ref(), SIGNATURE);
        Ok(())
    }

    #[test]
    fn rejects_invalid_packets_before_replacing_signature_header() -> anyhow::Result<()> {
        let mut rpm = fixture("fixture-1")?;
        let original = rpm.metadata.signature.get_all_entries()?;
        let mut dsa = SIGNATURE.to_vec();
        dsa[4] = 17; // DSA has two MPIs.
        dsa.extend([0, 1, 1]);
        dsa[1] += 3;
        let mut sha1 = SIGNATURE.to_vec();
        sha1[5] = 2;
        for packet in [
            dsa,
            sha1,
            SIGNATURE.repeat(2),
            SIGNATURE[..10].to_vec(),
            [SIGNATURE, &[0xc2]].concat(),
        ] {
            assert!(matches!(
                rpm.signed_prefix(packet),
                Err(StepError::Permanent(_))
            ));
            assert_eq!(rpm.metadata.signature.get_all_entries()?, original);
        }
        Ok(())
    }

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
        validate_entries(&[region, first, array], &store).expect("adjacent strings before trailer");
        for entries in [
            [region, first, entry(1001, 8, 1, 2)],
            [region, array, entry(1002, 9, 3, 2)],
            [region, array, first],
            [region, first, entry(1001, 8, 3, 3)],
            [region, entry(1000, 4, 0, 1), entry(1001, 7, 3, 1)],
        ] {
            assert!(matches!(
                validate_entries(&entries, &store),
                Err(StepError::Permanent(_))
            ));
        }
        assert!(matches!(
            validate_entries(&[array], b"ab\0c\0x"),
            Err(StepError::Permanent(_))
        ));
    }

    #[test]
    fn limits_lossy_string_expansion_across_the_whole_header() {
        let limit = MAX_HEADER_STRINGS as u32;
        let mut store = vec![0; MAX_HEADER_STRINGS + 2];
        store[0] = 0xff;
        let array = entry(1000, 8, 0, limit);
        validate_entries(&[array], &store).expect("at the string budget");
        for entries in [
            &[entry(1000, 8, 0, limit + 1)][..],
            &[array, entry(1001, 9, limit + 1, 1)],
        ] {
            assert!(matches!(
                validate_entries(entries, &store),
                Err(StepError::Permanent(_))
            ));
        }
    }

    #[tokio::test]
    async fn preserves_original_lead_header_and_payload_when_rebuilding_v4_signature()
    -> anyhow::Result<()> {
        const FIXTURE: &[u8] = include_bytes!("../../tests/data/fixture-1.rpm");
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
