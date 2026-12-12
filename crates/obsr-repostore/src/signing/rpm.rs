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
    let entries = &raw[intro.len()..intro.len() + entries_len as usize];
    let mut eager_bytes = 0;
    for entry in entries.as_chunks::<INDEX_ENTRY_BYTES>().0 {
        let entry_offset = u64::from(word(entry, 8));
        let count = u64::from(word(entry, 12));
        let kind = word(entry, 4);
        let bytes = match kind {
            1 | 2 | 7..=9 => count,
            3 => count * 2,
            4 => count * 4,
            5 => count * 8,
            6 => 1,
            _ => 0,
        };
        if (1..=5).contains(&kind) {
            eager_bytes += bytes;
        }
        // The dependency eagerly allocates numeric tags and verifies binary bounds lazily.
        if entry_offset + bytes > store_len || eager_bytes > store_len {
            return Err(invalid());
        }
    }
    Ok(raw)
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
