//! Validates the dispatcher-provided OpenPGP certificate before handing it to a build.

use std::{
    fmt,
    io::{self, Read as _},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use obsr_proto::MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES as MAX_ARMOR;
use pgp::{
    armor::{BlockType, Dearmor, DearmorOptions},
    composed::SignedPublicSubKey,
    packet::{
        Packet, PacketHeader, PublicKey, PublicSubkey, Signature, SignatureType, UserAttribute,
        UserId,
    },
    ser::Serialize,
    types::{KeyDetails, KeyVersion, PacketLength, Tag},
};
use thiserror::Error;
use tokio::{fs, io::AsyncWriteExt as _};

pub(crate) const FILE_NAME: &str = "_pubkey";

pub(crate) fn source_name_conflicts(name: &str) -> bool {
    name == FILE_NAME
        || (name.starts_with("_service:") && name.rsplit(':').next() == Some(FILE_NAME))
}

const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";

/// The original armor of a validated project OpenPGP certificate.
pub(crate) struct ProjectPublicKey(Vec<u8>);

impl fmt::Debug for ProjectPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectPublicKey").finish_non_exhaustive()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{}", self.reason())]
pub(crate) enum PublicKeyError {
    TooLarge,
    Invalid,
}

impl PublicKeyError {
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::TooLarge => "project public key response exceeds its size limit",
            Self::Invalid => "invalid project OpenPGP public key",
        }
    }
}

use PublicKeyError::Invalid;

impl ProjectPublicKey {
    pub(crate) fn parse(armor: Vec<u8>) -> Result<Self, PublicKeyError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Invalid)?;
        Self::parse_at(armor, now.as_secs())
    }

    fn parse_at(armor: Vec<u8>, now: u64) -> Result<Self, PublicKeyError> {
        if armor.len() > MAX_ARMOR {
            return Err(PublicKeyError::TooLarge);
        }
        let decoded = decode_armor(&armor)?;
        validate_certificate(&decoded, now)?;
        Ok(Self(armor))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Writes the key in a private source directory without replacing any entry.
    pub(crate) async fn write_new(&self, source_dir: &Path) -> io::Result<()> {
        let mut file = fs::File::create_new(source_dir.join(FILE_NAME)).await?;
        file.write_all(self.as_bytes()).await?;
        file.flush().await
    }
}

fn decode_armor(armor: &[u8]) -> Result<Vec<u8>, PublicKeyError> {
    if !armor
        .iter()
        .all(|&b| matches!(b, b'\t' | b'\n' | b'\r' | b' '..=b'~'))
    {
        return Err(Invalid);
    }
    let text = std::str::from_utf8(armor).map_err(|_| Invalid)?;
    let mut lines = text.lines();
    if lines.next() != Some(BEGIN) || lines.next_back() != Some(END) {
        return Err(Invalid);
    }
    let mut reader = Dearmor::with_options(
        armor,
        DearmorOptions::new()
            .set_limit(MAX_ARMOR)
            .enable_crc24_check(),
    );
    reader.read_header().map_err(|_| Invalid)?;
    if reader.typ != Some(BlockType::PublicKey) {
        return Err(Invalid);
    }
    let mut decoded = Vec::new();
    reader.read_to_end(&mut decoded).map_err(|_| Invalid)?;
    let (_, _, checksum, mut rest) = reader.into_parts();
    if rest.read(&mut [0]).map_err(|_| Invalid)? != 0
        || !lines.any(|line| line.trim_ascii().is_empty())
    {
        return Err(Invalid);
    }
    if checksum.is_some()
        && !lines.next_back().is_some_and(|line| {
            line.strip_prefix('=')
                .is_some_and(|sum| sum.len() == 4 && sum.bytes().all(is_base64_digit))
        })
    {
        return Err(Invalid);
    }
    // Dearmor can accept extra '=' tokens as part of the footer. Require
    // exactly the data and terminal padding implied by the decoded length.
    let mut encoded = lines
        .flat_map(str::bytes)
        .filter(|b| !b.is_ascii_whitespace());
    let padding = (3 - decoded.len() % 3) % 3;
    let digits = decoded.len().div_ceil(3) * 4 - padding;
    if !(0..digits).all(|_| encoded.next().is_some_and(is_base64_digit))
        || !(0..padding).all(|_| encoded.next() == Some(b'='))
        || encoded.next().is_some()
    {
        return Err(Invalid);
    }
    Ok(decoded)
}

fn is_base64_digit(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
}

fn read_packet(input: &mut &[u8]) -> Result<Packet, PublicKeyError> {
    // The general packet iterator can treat a truncated header as EOF.
    let header = PacketHeader::try_from_reader(&mut *input).map_err(|_| Invalid)?;
    let PacketLength::Fixed(len) = header.packet_length() else {
        return Err(Invalid);
    };
    let (mut body, rest) = input.split_at_checked(len as usize).ok_or(Invalid)?;
    *input = rest;
    let packet = match header.tag() {
        Tag::PublicKey => PublicKey::try_from_reader(header, &mut body).map(Packet::PublicKey),
        Tag::UserId => UserId::try_from_reader(header, &mut body).map(Packet::UserId),
        Tag::UserAttribute => {
            UserAttribute::try_from_reader(header, &mut body).map(Packet::UserAttribute)
        }
        Tag::PublicSubkey => {
            PublicSubkey::try_from_reader(header, &mut body).map(Packet::PublicSubkey)
        }
        Tag::Signature => Signature::try_from_reader(header, &mut body).map(Packet::Signature),
        _ => return Err(Invalid),
    }
    .map_err(|_| Invalid)?;
    if !body.is_empty() {
        return Err(Invalid);
    }
    Ok(packet)
}

fn take_signatures(
    packets: &mut std::iter::Peekable<impl Iterator<Item = Result<Packet, PublicKeyError>>>,
) -> Vec<Signature> {
    let mut signatures = Vec::new();
    while let Some(Ok(Packet::Signature(sig))) =
        packets.next_if(|packet| matches!(packet, Ok(Packet::Signature(_))))
    {
        signatures.push(sig);
    }
    signatures
}

fn validate_certificate(mut input: &[u8], now: u64) -> Result<(), PublicKeyError> {
    let Packet::PublicKey(primary) = read_packet(&mut input)? else {
        return Err(Invalid);
    };
    let created = u64::from(primary.created_at().as_secs());
    if created > now || !matches!(primary.version(), KeyVersion::V4 | KeyVersion::V6) {
        return Err(Invalid);
    }

    let mut packets =
        std::iter::from_fn(|| (!input.is_empty()).then(|| read_packet(&mut input))).peekable();
    let mut direct = None;
    for sig in take_signatures(&mut packets) {
        // A primary revocation cannot establish a usable certificate.
        if sig.typ() != Some(SignatureType::Key) || sig.verify_key(&primary).is_err() {
            return Err(Invalid);
        }
        prefer_newest(&mut direct, sig, now);
    }
    let mut identity: Option<Signature> = None;
    let mut saw_subkey = false;
    while let Some(component) = packets.next() {
        let component = component?;
        let signatures = take_signatures(&mut packets);
        match component {
            Packet::UserId(id) if !saw_subkey => {
                if let Some(sig) = identity_binding(&primary, signatures, Tag::UserId, &id, now)?
                    && identity.as_ref().is_none_or(|prev| {
                        (prev.is_primary(), prev.created()) <= (sig.is_primary(), sig.created())
                    })
                {
                    identity = Some(sig);
                }
            }
            Packet::UserAttribute(attr) if !saw_subkey => {
                if let Some(sig) =
                    identity_binding(&primary, signatures, Tag::UserAttribute, &attr, now)?
                    && identity
                        .as_ref()
                        .is_none_or(|prev| prev.created() <= sig.created() && !prev.is_primary())
                {
                    identity = Some(sig);
                }
            }
            Packet::PublicSubkey(key) if key.version() == primary.version() => {
                saw_subkey = true;
                // An expired or revoked subkey does not invalidate the primary
                // certificate, but its binding or revocation must be authentic.
                SignedPublicSubKey { key, signatures }
                    .verify_bindings(&primary)
                    .map_err(|_| Invalid)?;
            }
            _ => return Err(Invalid),
        }
    }

    // Match the dispatcher's primary-key validity rules. The fingerprint and
    // any DB expiry override are checked there against authoritative metadata.
    let effective = match (primary.version(), direct, identity) {
        (KeyVersion::V6, direct, _) => direct,
        (_, Some(direct), Some(identity)) if direct.created() >= identity.created() => Some(direct),
        (_, direct, identity) => identity.or(direct),
    }
    .ok_or(Invalid)?;
    let signed = u64::from(effective.created().ok_or(Invalid)?.as_secs());
    if effective
        .signature_expiration_time()
        .and_then(|duration| duration.as_secs())
        .is_some_and(|seconds| now >= signed + u64::from(seconds))
        || effective
            .key_expiration_time()
            .and_then(|duration| duration.as_secs())
            .is_some_and(|seconds| now >= created + u64::from(seconds))
    {
        return Err(Invalid);
    }
    Ok(())
}

fn identity_binding(
    key: &PublicKey,
    signatures: Vec<Signature>,
    tag: Tag,
    component: &impl Serialize,
    now: u64,
) -> Result<Option<Signature>, PublicKeyError> {
    let mut newest = None;
    let mut revoked = false;
    for sig in signatures {
        if !sig.is_certification() {
            return Err(Invalid);
        }
        if sig.verify_certification(key, tag, component).is_err() {
            // Third-party certifications may be carried but cannot establish
            // the identity; a failed self-certification is an invalid key.
            let fingerprints = sig.issuer_fingerprint();
            let ids = sig.issuer_key_id();
            if (fingerprints.is_empty() && ids.is_empty())
                || fingerprints.contains(&&key.fingerprint())
                || ids.contains(&&key.legacy_key_id())
            {
                return Err(Invalid);
            }
        } else if sig.typ() == Some(SignatureType::CertRevocation) {
            revoked = true;
        } else {
            prefer_newest(&mut newest, sig, now);
        }
    }
    if revoked {
        Ok(None)
    } else {
        Ok(Some(newest.ok_or(Invalid)?))
    }
}

fn prefer_newest(best: &mut Option<Signature>, sig: Signature, now: u64) {
    if sig
        .created()
        .is_some_and(|created| u64::from(created.as_secs()) <= now)
        && best
            .as_ref()
            .is_none_or(|prev| prev.created() <= sig.created())
    {
        *best = Some(sig);
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use super::*;

    // GnuPG Ed25519 public export: 2025-01-01, valid for 20,000 days.
    const FIXTURE: &str = include_str!("../tests/fixtures/project-public-key.asc");
    const CREATED: u64 = 1_735_689_600;
    const EXPIRES: u64 = CREATED + 20_000 * 86_400;
    // GnuPG public export after importing its generated primary-key revocation.
    const REVOKED: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEZ3SFgBYJKwYBBAHaRw8BAQdAsFd5zPJ8guYZNblbRbH/cavsfFvokBSZKaIG
9tUBM3SIeAQgFgoAIBYhBC2V4qjT+XCv/SqEOVmfBmLPBb0oBQJndIWAAh0AAAoJ
EFmfBmLPBb0ooN8A/2hNhwrzZ2Mvvk5drsJ4KcOTUdURMUGmc+Rn35UEOffFAP4g
K0o/383JRI0KbL+yP8q/Z0/5a75xywXn01cp0HBzCLQsUmV2b2tlZCBPQlNSIHRl
c3Qga2V5IDxyZXZva2VkQGV4YW1wbGUudGVzdD6IkwQTFgoAOxYhBC2V4qjT+XCv
/SqEOVmfBmLPBb0oBQJndIWAAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheA
AAoJEFmfBmLPBb0orBAA/RYhQqgw24Hofllz8m6VxOMIJ7r0bhhoPaJOV5B0ZL/V
AP4uS5RgmqxTZm4pkYn5VOz09oy/ExQehFg+MraBHHZGBg==
=JdiJ
-----END PGP PUBLIC KEY BLOCK-----
";

    fn parse(armor: &str) -> Result<ProjectPublicKey, PublicKeyError> {
        ProjectPublicKey::parse_at(armor.as_bytes().to_vec(), CREATED)
    }

    fn rearmor(decoded: &[u8]) -> String {
        format!("{BEGIN}\n\n{}\n{END}\n", STANDARD.encode(decoded))
    }

    #[tokio::test]
    async fn preserves_wire_bytes_and_does_not_replace_a_source() {
        let wire = FIXTURE
            .replacen("\n\n", "\nComment: original wire bytes\n\n", 1)
            .replace('\n', "\r\n");
        let key = parse(&wire).unwrap();
        assert_eq!(key.as_bytes(), wire.as_bytes());
        assert_eq!(format!("{key:?}"), "ProjectPublicKey { .. }");

        let dir = tempfile::tempdir().unwrap();
        key.write_new(dir.path()).await.unwrap();
        let path = dir.path().join(FILE_NAME);
        assert_eq!(fs::read(&path).await.unwrap(), wire.as_bytes());
        let original = parse(FIXTURE).unwrap();
        assert_eq!(
            original.write_new(dir.path()).await.unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&path).await.unwrap(), wire.as_bytes());
    }

    #[test]
    fn rejects_extra_armor_and_invalid_ascii_encoding() {
        for armor in [
            format!("{FIXTURE}{FIXTURE}"),
            format!("{FIXTURE}\n"),
            format!("leading data\n{FIXTURE}"),
            format!("{FIXTURE}trailing data"),
            FIXTURE.replace("PUBLIC", "PRIVATE"),
            FIXTURE.replace("=g2C6", "=A2C6"),
            FIXTURE.replace("=g2C6", "=="),
            FIXTURE.replace("=g2C6", "Comment: \u{a0}"),
        ] {
            assert_eq!(parse(&armor).unwrap_err(), Invalid);
        }
    }

    #[test]
    fn enforces_the_armor_limit_in_bytes() {
        let overhead = FIXTURE.len() + "Comment: \n".len();
        let comment = "x".repeat(MAX_ARMOR - overhead);
        let bounded = FIXTURE.replacen("\n\n", &format!("\nComment: {comment}\n\n"), 1);
        assert_eq!(bounded.len(), MAX_ARMOR);
        assert_eq!(parse(&bounded).unwrap().as_bytes(), bounded.as_bytes());
        assert_eq!(
            parse(&bounded.replacen("Comment: ", "Comment: ax", 1)).unwrap_err(),
            PublicKeyError::TooLarge
        );
    }

    #[test]
    fn rejects_secret_mixed_and_incompletely_framed_packets() {
        let decoded = decode_armor(FIXTURE.as_bytes()).unwrap();
        assert!(parse(&rearmor(&decoded)).is_ok()); // Armor without a checksum is legal.
        let mut secret_tag = decoded.clone();
        secret_tag[0] = 0x94; // Old-format Secret Key tag and one-octet length.
        assert_eq!(parse(&rearmor(&secret_tag)).unwrap_err(), Invalid);

        for tail in [
            decoded.as_slice(),
            &[0xc5, 0],    // Secret Key.
            &[0xc7, 0],    // Secret Subkey.
            &[0xc2],       // Truncated signature header.
            &[0xc2, 8, 4], // Truncated signature body.
        ] {
            let mixed = [decoded.as_slice(), tail].concat();
            assert_eq!(parse(&rearmor(&mixed)).unwrap_err(), Invalid);
        }
    }

    #[test]
    fn requires_an_authentic_current_primary_key() {
        let wire = || FIXTURE.as_bytes().to_vec();
        assert_eq!(
            ProjectPublicKey::parse_at(wire(), CREATED - 1).unwrap_err(),
            Invalid
        );
        assert!(ProjectPublicKey::parse_at(wire(), EXPIRES - 1).is_ok());
        assert_eq!(
            ProjectPublicKey::parse_at(wire(), EXPIRES).unwrap_err(),
            Invalid
        );

        let mut decoded = decode_armor(FIXTURE.as_bytes()).unwrap();
        let id = decoded
            .windows(b"worker@example.test".len())
            .position(|part| part == b"worker@example.test")
            .unwrap();
        decoded[id] = b'W';
        assert_eq!(parse(&rearmor(&decoded)).unwrap_err(), Invalid);
    }

    #[test]
    fn rejects_an_authentic_primary_revocation() {
        let decoded = decode_armor(REVOKED.as_bytes()).unwrap();
        let mut rest = decoded.as_slice();
        let Packet::PublicKey(primary) = read_packet(&mut rest).unwrap() else {
            panic!("test key must begin with a public primary key");
        };
        let primary_len = decoded.len() - rest.len();
        let Packet::Signature(revocation) = read_packet(&mut rest).unwrap() else {
            panic!("test key must contain a revocation after the primary key");
        };
        assert_eq!(revocation.typ(), Some(SignatureType::KeyRevocation));
        revocation.verify_key(&primary).unwrap();
        assert!(parse(&rearmor(&[&decoded[..primary_len], rest].concat())).is_ok());
        assert_eq!(parse(REVOKED).unwrap_err(), Invalid);
    }

    #[test]
    fn reserves_only_the_direct_name_and_its_service_aliases() {
        assert!(source_name_conflicts("_pubkey"));
        assert!(source_name_conflicts("_service:fetch:_pubkey"));
        assert!(!source_name_conflicts("fetch:_pubkey"));
        assert!(!source_name_conflicts("_service:_pubkey:spec"));
        assert!(!source_name_conflicts("_pubkey.asc"));
    }
}
