//! Read-only OpenPGP certificate lookup for an authorized build attempt.

use std::io::Read;

use obsr_db::sign::{PgSigningKeys, SigningKeyRepository};
use obsr_proto::MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES;
use pgp::armor::{BlockType, Dearmor, DearmorOptions};
use pgp::composed::{SignedKeyDetails, SignedPublicKey, SignedPublicSubKey};
use pgp::packet::{Packet, PacketHeader, PublicKey, Signature, SignatureType};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, PacketLength, SignedUser, SignedUserAttribute, Tag};
use tonic::Status;

use crate::{Gateway, capability::Authorized, unavailable};

const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";
const MAX_ARMOR: usize = MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES;

pub(crate) async fn get(g: &Gateway, a: &Authorized) -> Result<Vec<u8>, Status> {
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    let key = PgSigningKeys
        .resolve(&mut conn, a.inputs.prpa.project())
        .await
        .map_err(unavailable)?
        .ok_or_else(|| Status::not_found("no effective project signing key"))?;
    drop(conn);

    let now = g.0.clock.now();
    if key.expires_at.is_some_and(|expiry| now >= expiry) {
        return Err(invalid_status());
    }
    validate(&key.public_key, &key.fingerprint, now.unix_timestamp()).map_err(|_| invalid_status())
}

fn invalid_status() -> Status {
    Status::internal("effective project OpenPGP public key is invalid")
}

#[derive(Debug)]
struct InvalidKey;

fn decode_armor(armor: &str) -> Result<Vec<u8>, InvalidKey> {
    if armor.len() > MAX_ARMOR
        || !armor.is_ascii()
        || armor.lines().next() != Some(BEGIN)
        || armor.lines().last() != Some(END)
    {
        return Err(InvalidKey);
    }
    let mut reader = Dearmor::with_options(
        armor.as_bytes(),
        DearmorOptions::new()
            .set_limit(MAX_ARMOR)
            .enable_crc24_check(),
    );
    reader.read_header().map_err(|_| InvalidKey)?;
    if reader.typ != Some(BlockType::PublicKey) {
        return Err(InvalidKey);
    }
    let mut decoded = Vec::with_capacity(armor.len() * 3 / 4);
    reader.read_to_end(&mut decoded).map_err(|_| InvalidKey)?;
    let (_, _, _, mut rest) = reader.into_parts();
    if rest.read(&mut [0]).map_err(|_| InvalidKey)? != 0 {
        return Err(InvalidKey);
    }
    Ok(decoded)
}

fn read_packet(input: &mut &[u8]) -> Result<Packet, InvalidKey> {
    // The general iterator treats truncated headers as EOF. Here even one
    // trailing octet is an error, and non-public packet bodies are never parsed.
    let header = PacketHeader::try_from_reader(&mut *input).map_err(|_| InvalidKey)?;
    if !matches!(
        header.tag(),
        Tag::PublicKey | Tag::UserId | Tag::UserAttribute | Tag::PublicSubkey | Tag::Signature
    ) {
        return Err(InvalidKey);
    }
    let PacketLength::Fixed(len) = header.packet_length() else {
        return Err(InvalidKey);
    };
    let (body, rest) = input.split_at_checked(len as usize).ok_or(InvalidKey)?;
    *input = rest;
    Packet::from_reader(header, body).map_err(|_| InvalidKey)
}

fn parse_certificate(mut input: &[u8]) -> Result<SignedPublicKey, InvalidKey> {
    let Packet::PublicKey(primary_key) = read_packet(&mut input)? else {
        return Err(InvalidKey);
    };
    let mut packets =
        std::iter::from_fn(|| (!input.is_empty()).then(|| read_packet(&mut input))).peekable();
    let mut details = SignedKeyDetails {
        revocation_signatures: Vec::new(),
        direct_signatures: take_signatures(&mut packets),
        users: Vec::new(),
        user_attributes: Vec::new(),
    };
    let mut public_subkeys = Vec::new();
    while let Some(component) = packets.next() {
        let component = component?;
        let signatures = take_signatures(&mut packets);
        if signatures.is_empty() {
            return Err(InvalidKey);
        }
        match component {
            Packet::UserId(id) if public_subkeys.is_empty() => {
                details.users.push(SignedUser { id, signatures });
            }
            Packet::UserAttribute(attr) if public_subkeys.is_empty() => {
                details
                    .user_attributes
                    .push(SignedUserAttribute { attr, signatures });
            }
            Packet::PublicSubkey(key) if key.version() == primary_key.version() => {
                public_subkeys.push(SignedPublicSubKey { key, signatures });
            }
            _ => return Err(InvalidKey),
        }
    }
    Ok(SignedPublicKey {
        primary_key,
        details,
        public_subkeys,
    })
}

fn take_signatures(
    packets: &mut std::iter::Peekable<impl Iterator<Item = Result<Packet, InvalidKey>>>,
) -> Vec<Signature> {
    let mut signatures = Vec::new();
    while let Some(Ok(Packet::Signature(sig))) =
        packets.next_if(|packet| matches!(packet, Ok(Packet::Signature(_))))
    {
        signatures.push(sig);
    }
    signatures
}

fn validate(armor: &str, fingerprint: &str, now: i64) -> Result<Vec<u8>, InvalidKey> {
    let cert = parse_certificate(&decode_armor(armor)?)?;
    let key = &cert.primary_key;
    let created = i64::from(key.created_at().as_secs());
    if created > now
        || !matches!(key.version(), KeyVersion::V4 | KeyVersion::V6)
        || !hex::encode(key.fingerprint().as_bytes()).eq_ignore_ascii_case(fingerprint)
    {
        return Err(InvalidKey);
    }

    let mut direct = None;
    for sig in &cert.details.direct_signatures {
        // A primary revocation (including one claiming a designated revoker)
        // cannot establish a usable certificate.
        if sig.typ() != Some(SignatureType::Key) || sig.verify_key(key).is_err() {
            return Err(InvalidKey);
        }
        prefer_newest(&mut direct, sig, now);
    }
    let mut identity = None;
    for user in &cert.details.users {
        if let Some(sig) = identity_binding(key, &user.signatures, Tag::UserId, &user.id, now)?
            && identity.is_none_or(|prev: &Signature| {
                (prev.is_primary(), prev.created()) <= (sig.is_primary(), sig.created())
            })
        {
            identity = Some(sig);
        }
    }
    for attr in &cert.details.user_attributes {
        if let Some(sig) =
            identity_binding(key, &attr.signatures, Tag::UserAttribute, &attr.attr, now)?
            && identity.is_none_or(|prev| prev.created() <= sig.created() && !prev.is_primary())
        {
            identity = Some(sig);
        }
    }
    let effective = match (key.version(), direct, identity) {
        (KeyVersion::V6, direct, _) => direct,
        (_, Some(direct), Some(identity)) if direct.created() >= identity.created() => Some(direct),
        (_, direct, identity) => identity.or(direct),
    }
    .filter(|sig| signature_is_current(sig, now))
    .ok_or(InvalidKey)?;
    if effective
        .key_expiration_time()
        .and_then(|duration| duration.as_secs())
        .is_some_and(|seconds| now >= created + i64::from(seconds))
    {
        return Err(InvalidKey);
    }
    for subkey in &cert.public_subkeys {
        subkey.verify_bindings(key).map_err(|_| InvalidKey)?;
    }
    let output = cert
        .to_armored_bytes(Default::default())
        .map_err(|_| InvalidKey)?;
    if output.len() > MAX_ARMOR {
        return Err(InvalidKey);
    }
    Ok(output)
}

fn identity_binding<'a>(
    key: &PublicKey,
    signatures: &'a [Signature],
    tag: Tag,
    component: &impl Serialize,
    now: i64,
) -> Result<Option<&'a Signature>, InvalidKey> {
    let mut newest = None;
    let mut revoked = false;
    for sig in signatures {
        if !sig.is_certification() {
            return Err(InvalidKey);
        }
        if sig.verify_certification(key, tag, component).is_err() {
            // Imported keys can contain third-party certifications. They may
            // be carried, but never establish the identity or its validity.
            let fingerprints = sig.issuer_fingerprint();
            let ids = sig.issuer_key_id();
            if (fingerprints.is_empty() && ids.is_empty())
                || fingerprints.contains(&&key.fingerprint())
                || ids.contains(&&key.legacy_key_id())
            {
                return Err(InvalidKey);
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
        Ok(Some(newest.ok_or(InvalidKey)?))
    }
}

fn prefer_newest<'a>(best: &mut Option<&'a Signature>, sig: &'a Signature, now: i64) {
    if sig
        .created()
        .is_some_and(|created| i64::from(created.as_secs()) <= now)
        && best.is_none_or(|prev| prev.created() <= sig.created())
    {
        *best = Some(sig);
    }
}

fn signature_is_current(sig: &Signature, now: i64) -> bool {
    sig.created().is_some_and(|created| {
        sig.signature_expiration_time()
            .and_then(|duration| duration.as_secs())
            .is_none_or(|seconds| now < i64::from(created.as_secs()) + i64::from(seconds))
    })
}

#[cfg(test)]
mod tests {
    use pgp::armor;
    use pgp::crypto::{ed25519, hash::HashAlgorithm, public_key::PublicKeyAlgorithm};
    use pgp::packet::{
        PacketTrait, SecretKey, SecretSubkey, SignatureConfig, Subpacket, SubpacketData, UserId,
    };
    use pgp::types::{
        ExpirationDuration, PacketHeaderVersion, Password, PlainSecretParams, PublicParams,
        SecretParams, Timestamp,
    };

    use super::*;

    const CREATED: u32 = 1_700_000_000;
    const NOW: i64 = CREATED as i64 + 10;
    const ALGORITHM: PublicKeyAlgorithm = PublicKeyAlgorithm::Ed25519;

    fn secret_params() -> (PublicParams, SecretParams) {
        let seed = ed25519::SecretKey::try_from_bytes([17; 32], ed25519::Mode::Ed25519).unwrap();
        (
            PublicParams::Ed25519((&seed).into()),
            SecretParams::Plain(PlainSecretParams::Ed25519(seed)),
        )
    }

    fn config(kind: SignatureType, key: &PublicKey) -> SignatureConfig {
        let mut config = SignatureConfig::v4(kind, ALGORITHM, HashAlgorithm::Sha256);
        config.hashed_subpackets.extend([
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                CREATED,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).unwrap(),
        ]);
        config
    }

    #[expect(
        clippy::disallowed_types,
        reason = "fixed Ed25519 test fixture signs its own public key"
    )]
    fn signed_key(
        expiration: Option<SubpacketData>,
        revoked: bool,
    ) -> (SecretKey, SignedPublicKey) {
        let (public, secret) = secret_params();
        let primary = PublicKey::new(
            KeyVersion::V4,
            ALGORITHM,
            Timestamp::from_secs(CREATED),
            None,
            public,
        )
        .unwrap();
        let secret = SecretKey::new(primary.clone(), secret).unwrap();
        let id = UserId::from_str(PacketHeaderVersion::New, "Dispatcher test key").unwrap();
        let mut certification = config(SignatureType::CertPositive, &primary);
        if let Some(subpacket) = expiration {
            certification
                .hashed_subpackets
                .push(Subpacket::regular(subpacket).unwrap());
        }
        let self_sig = certification
            .sign_certification(&secret, &primary, &Password::empty(), Tag::UserId, &id)
            .unwrap();
        let revocations = if revoked {
            vec![
                config(SignatureType::KeyRevocation, &primary)
                    .sign_key(&secret, &Password::empty(), &primary)
                    .unwrap(),
            ]
        } else {
            Vec::new()
        };
        let details = SignedKeyDetails::new(
            revocations,
            Vec::new(),
            vec![id.into_signed(self_sig)],
            Vec::new(),
        );
        (secret, SignedPublicKey::new(primary, details, Vec::new()))
    }

    fn fingerprint(cert: &SignedPublicKey) -> String {
        hex::encode_upper(cert.fingerprint().as_bytes())
    }

    fn public_armor(bytes: Vec<u8>) -> String {
        struct Raw(Vec<u8>);

        impl Serialize for Raw {
            fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> pgp::errors::Result<()> {
                Ok(writer.write_all(&self.0)?)
            }

            fn write_len(&self) -> usize {
                self.0.len()
            }
        }

        let mut out = Vec::new();
        armor::write(&Raw(bytes), BlockType::PublicKey, &mut out, None, true).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn validates_fingerprint_and_rearmors_at_the_input_size_limit() {
        let (_, cert) = signed_key(None, false);
        let armor = cert.to_armored_string(Default::default()).unwrap();
        let plain = validate(&armor, &fingerprint(&cert), NOW).unwrap();
        let filler = "x".repeat(MAX_ARMOR - armor.len() - "Comment: \n".len());
        let padded = format!("{BEGIN}\nComment: {filler}\n{}", &armor[BEGIN.len() + 1..]);
        assert_eq!(padded.len(), MAX_ARMOR);
        assert_eq!(validate(&padded, &fingerprint(&cert), NOW).unwrap(), plain);

        let oversized = padded.replacen("Comment: ", "Comment: x", 1);
        assert_eq!(oversized.len(), MAX_ARMOR + 1);
        assert!(validate(&oversized, &fingerprint(&cert), NOW).is_err());
        assert!(validate(&armor, &"0".repeat(40), NOW).is_err());
    }

    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "encode a private Ed25519 test packet to check rejection"
    )]
    fn rejects_mixed_and_truncated_packets_and_extra_armor() {
        let (secret, cert) = signed_key(None, false);
        let (_, params) = secret_params();
        let public = pgp::packet::PublicSubkey::new(
            KeyVersion::V4,
            ALGORITHM,
            Timestamp::from_secs(CREATED),
            None,
            cert.public_params().clone(),
        )
        .unwrap();
        let secret_sub = SecretSubkey::new(public, params).unwrap();
        let armor = cert.to_armored_string(Default::default()).unwrap();
        let fingerprint = fingerprint(&cert);
        let good = cert.to_bytes().unwrap();
        let secret_bytes = packet_bytes(&secret);
        let secret_sub_bytes = packet_bytes(&secret_sub);
        for suffix in [
            secret_bytes.as_slice(),
            secret_sub_bytes.as_slice(),
            good.as_slice(),
            &[0xca, 3, b'P', b'G', b'P'], // Marker packet.
            &[0xc2],                      // Truncated signature header.
            &[0xc2, 8, 4],                // Truncated signature body.
        ] {
            let mixed = public_armor([good.as_slice(), suffix].concat());
            assert!(validate(&mixed, &fingerprint, NOW).is_err());
        }
        for text in [
            format!("{armor}{armor}"),
            format!("{armor}trailing data"),
            format!("leading data\n{armor}"),
        ] {
            assert!(validate(&text, &fingerprint, NOW).is_err());
        }
    }

    fn packet_bytes(packet: &impl PacketTrait) -> Vec<u8> {
        let mut bytes = Vec::new();
        packet.to_writer_with_header(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn rejects_revocation_expiration_and_invalid_self_signatures() {
        let ten_seconds = ExpirationDuration::from_secs(10_u32.try_into().unwrap());
        for expiration in [
            SubpacketData::KeyExpirationTime(ten_seconds),
            SubpacketData::SignatureExpirationTime(ten_seconds),
        ] {
            let (_, cert) = signed_key(Some(expiration), false);
            let armor = cert.to_armored_string(Default::default()).unwrap();
            let fingerprint = fingerprint(&cert);
            assert!(validate(&armor, &fingerprint, NOW - 1).is_ok());
            assert!(validate(&armor, &fingerprint, NOW).is_err());
        }
        let (_, revoked) = signed_key(None, true);
        let armor = revoked.to_armored_string(Default::default()).unwrap();
        assert!(validate(&armor, &fingerprint(&revoked), NOW).is_err());

        let (_, mut cert) = signed_key(None, false);
        cert.details.users[0].id =
            UserId::from_str(PacketHeaderVersion::New, "Not the certified identity").unwrap();
        let armor = cert.to_armored_string(Default::default()).unwrap();
        assert!(validate(&armor, &fingerprint(&cert), NOW).is_err());
        cert.details.users.clear();
        let armor = cert.to_armored_string(Default::default()).unwrap();
        assert!(validate(&armor, &fingerprint(&cert), NOW).is_err());
    }

    #[test]
    fn verifies_subkey_bindings() {
        let (secret, mut cert) = signed_key(None, false);
        let seed = ed25519::SecretKey::try_from_bytes([23; 32], ed25519::Mode::Ed25519).unwrap();
        let public = PublicParams::Ed25519((&seed).into());
        let subkey = |created| {
            pgp::packet::PublicSubkey::new(
                KeyVersion::V4,
                ALGORITHM,
                Timestamp::from_secs(created),
                None,
                public.clone(),
            )
            .unwrap()
        };
        let key = subkey(CREATED);
        let signature = config(SignatureType::SubkeyBinding, &cert.primary_key)
            .sign_subkey_binding(&secret, &cert.primary_key, &Password::empty(), &key)
            .unwrap();
        cert.public_subkeys.push(SignedPublicSubKey {
            key,
            signatures: vec![signature],
        });
        let fingerprint = fingerprint(&cert);
        let armor = cert.to_armored_string(Default::default()).unwrap();
        assert!(validate(&armor, &fingerprint, NOW).is_ok());

        cert.public_subkeys[0].key = subkey(CREATED + 1);
        let armor = cert.to_armored_string(Default::default()).unwrap();
        assert!(validate(&armor, &fingerprint, NOW).is_err());
    }
}
