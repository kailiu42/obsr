use std::fs::File;
use std::io;

use obsr_storage_client::sign::openpgp::{Detached, SigParams};
use obsr_storage_client::sign::rpm::RpmHeaders;

use super::steps::StepError;

#[derive(Debug)]
pub(super) struct RpmFile {
    pub(super) headers: RpmHeaders,
    pub(super) payload: File,
}

#[derive(PartialEq, Eq)]
pub(super) struct RpmIdentity<'a> {
    name: &'a str,
    epoch: u32,
    version: &'a str,
    release: &'a str,
    arch: &'a str,
    source: bool,
}

impl RpmFile {
    pub(super) fn read(mut file: File, file_len: u64) -> Result<Self, StepError> {
        Ok(Self {
            headers: RpmHeaders::read(&mut file, file_len).map_err(read_error)?,
            payload: file,
        })
    }

    pub(super) fn build_time(&self) -> Result<u64, StepError> {
        self.headers
            .metadata
            .get_build_time()
            .map_err(|_| StepError::permanent("RPM header has no valid build time"))
    }

    pub(super) fn identity(&self) -> Result<RpmIdentity<'_>, StepError> {
        let rpm = &self.headers.metadata;
        let invalid = |_| StepError::permanent("invalid RPM identity in pesign result");
        Ok(RpmIdentity {
            name: rpm.get_name().map_err(invalid)?,
            epoch: self.headers.epoch().map_err(invalid)?,
            version: rpm.get_version().map_err(invalid)?,
            release: rpm.get_release().map_err(invalid)?,
            arch: rpm.get_arch().map_err(invalid)?,
            source: self.headers.is_source_package(),
        })
    }

    pub(super) fn already_signed(&self, key: &Detached<SigParams>, created: u32) -> bool {
        self.headers.verifies_signature(key.public_key(), created)
    }

    pub(super) fn signed_prefix(&mut self, signature: Vec<u8>) -> Result<Vec<u8>, StepError> {
        self.headers.signed_prefix(signature).map_err(read_error)
    }
}

fn read_error(error: io::Error) -> StepError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => StepError::permanent("truncated RPM metadata"),
        io::ErrorKind::InvalidData => StepError::permanent(error.to_string()),
        _ => StepError::retry(error),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Seek as _, Write as _};

    use obsr_storage_client::sign::proto::SignatureType as WireType;
    use obsr_storage_client::sign::rpm::verifies;
    use obsr_storage_client::sign::testing::TestSigner;
    use pgp::composed::{Deserializable as _, SignedPublicKey};
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};
    use rpm::{
        Header, HeaderEntry, IndexSignatureTag as Tag, IndexTag, LEAD_SIZE, PackageMetadata,
        RpmFormat, SignatureHeaderBuilder,
    };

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
        rpm.headers.metadata.signature = SignatureHeaderBuilder::new()
            .format(RpmFormat::V6)
            .calculate_digests(&rpm.headers.header)
            .build()?;
        let prefix = rpm.signed_prefix(SIGNATURE.to_vec())?;
        let rebuilt =
            PackageMetadata::parse(&mut prefix.as_slice().chain(rpm.headers.header.as_slice()))?;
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
        let original = rpm.headers.metadata.signature.get_all_entries()?;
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
            assert_eq!(rpm.headers.metadata.signature.get_all_entries()?, original);
        }
        Ok(())
    }

    const FIXTURE: &[u8] = include_bytes!("../../tests/data/fixture-1.rpm");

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
        let bytes = fixture_with_names(vec![String::new(); (1 << 20) + 1], true)?;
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
        let signature = key
            .digest(&rpm.headers.header)?
            .sign(&client)
            .await?
            .to_binary()?;
        let mut output = rpm.signed_prefix(signature)?;
        output.extend_from_slice(&rpm.headers.header);
        rpm.payload.read_to_end(&mut output)?;
        let rebuilt = PackageMetadata::parse(&mut output.as_slice())?;
        assert_eq!(rebuilt.header_bytes()?, rpm.headers.header);
        let (public, _) = SignedPublicKey::from_string(signer.public_key())?;
        let signatures = rebuilt.raw_signatures()?;
        assert_eq!(signatures.len(), 1);
        assert!(verifies(
            &signatures[0],
            &public,
            created,
            &rpm.headers.header
        ));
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
                output.extend_from_slice(&rpm.headers.header);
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
                for tag in [
                    Tag::RPMSIGTAG_MD5,
                    Tag::RPMSIGTAG_PAYLOADSIZE,
                    Tag::RPMSIGTAG_LONGARCHIVESIZE,
                ] {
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
