//! OpenPGP v4 RSA signing certificates and their lifecycle metadata.

use std::num::NonZeroU32;

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::signature::RsaKeyPair;
use obsr_db::sign::{NewSigningKey, PublicSigningKey, WrappedSecret};
use obsr_storage_client::sign::openpgp::{direct_certification, user_certification};
use pgp::composed::{Deserializable, SignedKeyDetails, SignedPublicKey};
use pgp::crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm};
use pgp::packet::{
    KeyFlags, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData, UserId,
};
use pgp::types::{
    ExpirationDuration, KeyDetails, KeyVersion, PacketHeaderVersion, Password, PublicParams, Tag,
    Timestamp,
};
use rsa::traits::PublicKeyParts;
use time::{Duration, OffsetDateTime};

use crate::backend::{CryptoError, KeyBackend, UnlockedKey};
use crate::project_cert;
use crate::rsa_key::RsaSigningKey;

/// The OBS signing certificate lifetime and default extension interval.
pub const DEFAULT_EXPIRY_DAYS: u32 = 800;

/// The exclusive upper bound on requested expiration days.
pub const MAX_EXPIRY_DAYS: u32 = 100_000;

const MIN_RSA_BITS: usize = 2048;

/// Public and encrypted private material for a new key registration.
#[derive(Debug)]
pub struct KeyMaterial {
    fingerprint: String,
    key_size: i32,
    user_id: String,
    public_key: String,
    ssl_certificate: String,
    expires_at: Option<OffsetDateTime>,
    /// Encrypted private key, bound to the certificate fingerprint.
    pub secret: WrappedSecret,
}

impl KeyMaterial {
    /// Borrows the public material for a key registration.
    #[must_use]
    pub fn new_key(&self) -> NewSigningKey<'_> {
        NewSigningKey {
            fingerprint: &self.fingerprint,
            algorithm: "RSA",
            key_size: self.key_size,
            user_id: &self.user_id,
            public_key: &self.public_key,
            ssl_certificate: Some(&self.ssl_certificate),
            expires_at: self.expires_at,
        }
    }

    pub(crate) fn seal(
        backend: &dyn KeyBackend,
        pair: &RsaKeyPair,
        cert: &SignedPublicKey,
        user_id: String,
        now: OffsetDateTime,
        expires_at: Option<OffsetDateTime>,
    ) -> Result<Self, CryptoError> {
        let fingerprint = fingerprint(cert);
        let ssl_certificate = project_cert::issue(pair, &user_id, now, expires_at)?;
        let pkcs8: Pkcs8V1Der<'_> = pair.as_der().map_err(|_| CryptoError::Crypto)?;
        let secret = backend.wrap_key(&fingerprint, pkcs8.as_ref())?;
        let key_size = i32::try_from(rsa_bits(cert)?).map_err(|_| CryptoError::OpenPgp)?;
        Ok(Self {
            fingerprint,
            key_size,
            user_id,
            public_key: armor(cert)?,
            ssl_certificate,
            expires_at,
            secret,
        })
    }
}

/// An OpenPGP certificate with a refreshed expiration.
#[derive(Debug)]
pub struct ExtendedKey {
    /// The updated armored certificate.
    pub public_key: String,
    /// The effective expiration, at OpenPGP's seconds precision.
    pub expires_at: OffsetDateTime,
}

/// Metadata taken from the certificate packet, not its database registration time.
#[derive(Debug)]
pub struct PublicIdentity {
    /// Uppercase hexadecimal OpenPGP v4 fingerprint.
    pub fingerprint: String,
    /// The key ID derived from the fingerprint.
    pub v4_key_id: u64,
    /// The primary key's creation time in Unix seconds.
    pub created: u32,
}

/// Reads the primary packet's identity from an armored RSA v4 signing certificate.
///
/// # Errors
/// Fails on malformed armor or non-v4/non-RSA signing keys.
pub fn public_identity(armor: &str) -> Result<PublicIdentity, CryptoError> {
    let cert = parse_public_key(armor)?;
    let key_id: [u8; 8] = cert
        .legacy_key_id()
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::OpenPgp)?;
    Ok(PublicIdentity {
        fingerprint: fingerprint(&cert),
        v4_key_id: u64::from_be_bytes(key_id),
        created: cert.created_at().as_secs(),
    })
}

/// Generates and wraps an RSA-4096 key with OpenPGP v4 and X.509 certificates.
///
/// # Errors
/// Fails on an invalid user ID, unrepresentable timestamp/lifetime, or failure to generate,
/// certify or wrap the key.
pub fn generate(
    backend: &dyn KeyBackend,
    user_id: &str,
    now: OffsetDateTime,
    days: u32,
) -> Result<KeyMaterial, CryptoError> {
    if user_id.trim().is_empty() || user_id.contains('\0') {
        return Err(CryptoError::InvalidInput("invalid OpenPGP user ID"));
    }
    let created = timestamp(now)?;
    let (expires_at, expiration) = expiration_from(created, created, days)?;
    let signer = RsaSigningKey::generate(created)?;
    let user =
        UserId::from_str(PacketHeaderVersion::New, user_id).map_err(|_| CryptoError::OpenPgp)?;

    let mut config = certification_config(
        &signer,
        SignatureType::CertPositive,
        created,
        expiration,
        None,
    )?;
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    config.hashed_subpackets.extend([
        subpacket(SubpacketData::KeyFlags(flags))?,
        subpacket(SubpacketData::IsPrimary(true))?,
    ]);
    let sig = certify(config, &signer, &user)?;
    let details = SignedKeyDetails::new(vec![], vec![], vec![user.into_signed(sig)], vec![]);
    let cert = SignedPublicKey::new(signer.public().clone(), details, vec![]);
    KeyMaterial::seal(
        backend,
        signer.pair(),
        &cert,
        user_id.to_owned(),
        now,
        Some(expires_at),
    )
}

/// Updates a key's expiration without replacing the primary key or its fingerprint.
///
/// # Errors
/// Fails if the issuer, public certificate or requested expiration is invalid, no usable
/// self-certified ID can be renewed, or producing a fresh self-signature fails.
pub fn extend(
    key: &UnlockedKey,
    public: &PublicSigningKey,
    now: OffsetDateTime,
    days: u32,
) -> Result<ExtendedKey, CryptoError> {
    renew(key, &public.public_key, &public.fingerprint, now, days)
}

fn renew(
    key: &UnlockedKey,
    armor_text: &str,
    expected_fingerprint: &str,
    now: OffsetDateTime,
    days: u32,
) -> Result<ExtendedKey, CryptoError> {
    let signer = &key.0;
    let mut cert = parse_public_key(armor_text)?;
    if cert.fingerprint() != signer.fingerprint()
        || !fingerprint(&cert).eq_ignore_ascii_case(expected_fingerprint)
    {
        return Err(CryptoError::KeyMismatch);
    }
    if !cert.details.revocation_signatures.is_empty() {
        return Err(CryptoError::OpenPgp);
    }

    let now = timestamp(now)?;
    let (expires_at, expiration) = expiration_from(signer.created_at(), now, days)?;
    let mut renewed = false;
    for user in &mut cert.details.users {
        let Some(previous) = user_certification(&cert.primary_key, user) else {
            continue;
        };
        let config = certification_config(
            signer,
            SignatureType::CertPositive,
            now,
            expiration,
            Some(previous),
        )?;
        let sig = certify(config, signer, &user.id)?;
        // Keep third-party attestations but replace self-certifications, including when
        // create and extend happen in the same second.
        user.signatures.retain(|previous| {
            !previous.is_certification()
                || previous
                    .verify_certification(&cert.primary_key, Tag::UserId, &user.id)
                    .is_err()
        });
        user.signatures.push(sig);
        renewed = true;
    }
    if !renewed {
        return Err(CryptoError::OpenPgp);
    }

    // Some imports also carry a direct-key signature with an independent lifetime.
    if let Some(previous) = direct_certification(&cert) {
        let config =
            certification_config(signer, SignatureType::Key, now, expiration, Some(previous))?;
        let sig = config
            .sign_key(signer, &Password::empty(), signer.public())
            .map_err(|_| CryptoError::OpenPgp)?;
        cert.details
            .direct_signatures
            .retain(|previous| previous.verify_key(&cert.primary_key).is_err());
        cert.details.direct_signatures.push(sig);
    }

    Ok(ExtendedKey {
        public_key: armor(&cert)?,
        expires_at,
    })
}

pub(crate) fn fingerprint(key: &impl KeyDetails) -> String {
    hex::encode_upper(key.fingerprint().as_bytes())
}

pub(crate) fn rsa_bits(key: &impl KeyDetails) -> Result<usize, CryptoError> {
    let PublicParams::RSA(params) = key.public_params() else {
        return Err(CryptoError::OpenPgp);
    };
    let bits = params.key.n().bit_width_vartime() as usize;
    if key.version() != KeyVersion::V4
        || !matches!(
            key.algorithm(),
            PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSASign
        )
        || bits < MIN_RSA_BITS
    {
        return Err(CryptoError::OpenPgp);
    }
    Ok(bits)
}

pub(crate) fn parse_public_key(armor: &str) -> Result<SignedPublicKey, CryptoError> {
    let (cert, _) =
        SignedPublicKey::from_armor_single(armor.as_bytes()).map_err(|_| CryptoError::OpenPgp)?;
    rsa_bits(&cert)?;
    Ok(cert)
}

pub(crate) fn datetime(seconds: i64) -> Result<OffsetDateTime, CryptoError> {
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| CryptoError::InvalidInput("unrepresentable key timestamp"))
}

fn timestamp(now: OffsetDateTime) -> Result<Timestamp, CryptoError> {
    let seconds = u32::try_from(now.unix_timestamp())
        .map_err(|_| CryptoError::InvalidInput("unrepresentable OpenPGP v4 timestamp"))?;
    Ok(Timestamp::from_secs(seconds))
}

fn expiration_from(
    created: Timestamp,
    now: Timestamp,
    days: u32,
) -> Result<(OffsetDateTime, ExpirationDuration), CryptoError> {
    if !(1..MAX_EXPIRY_DAYS).contains(&days) || now < created {
        return Err(CryptoError::InvalidInput("invalid key expiration interval"));
    }
    let expiry = i64::from(now.as_secs()) + Duration::days(i64::from(days)).whole_seconds();
    let duration = u32::try_from(expiry - i64::from(created.as_secs()))
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or(CryptoError::InvalidInput(
            "unrepresentable OpenPGP key lifetime",
        ))?;
    Ok((datetime(expiry)?, ExpirationDuration::from_secs(duration)))
}

fn armor(cert: &SignedPublicKey) -> Result<String, CryptoError> {
    cert.to_armored_string(Default::default())
        .map_err(|_| CryptoError::OpenPgp)
}

fn subpacket(data: SubpacketData) -> Result<Subpacket, CryptoError> {
    Subpacket::regular(data).map_err(|_| CryptoError::OpenPgp)
}

fn certification_config(
    signer: &RsaSigningKey,
    kind: SignatureType,
    created: Timestamp,
    expiration: ExpirationDuration,
    previous: Option<&Signature>,
) -> Result<SignatureConfig, CryptoError> {
    if previous
        .and_then(Signature::created)
        .is_some_and(|timestamp| timestamp > created)
    {
        return Err(CryptoError::InvalidInput(
            "key self-signature was created in the future",
        ));
    }
    let mut config = SignatureConfig::v4(kind, signer.algorithm(), HashAlgorithm::Sha256);
    if let Some(previous) = previous.and_then(Signature::config) {
        config.hashed_subpackets.extend(
            previous
                .hashed_subpackets
                .iter()
                .filter(|packet| {
                    !matches!(
                        packet.data,
                        SubpacketData::SignatureCreationTime(_)
                            | SubpacketData::SignatureExpirationTime(_)
                            | SubpacketData::IssuerFingerprint(_)
                            | SubpacketData::IssuerKeyId(_)
                            | SubpacketData::KeyExpirationTime(_)
                    )
                })
                .cloned(),
        );
    }
    config.hashed_subpackets.extend([
        subpacket(SubpacketData::SignatureCreationTime(created))?,
        subpacket(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
        subpacket(SubpacketData::KeyExpirationTime(expiration))?,
    ]);
    config
        .unhashed_subpackets
        .push(subpacket(SubpacketData::IssuerKeyId(
            signer.legacy_key_id(),
        ))?);
    Ok(config)
}

fn certify(
    config: SignatureConfig,
    signer: &RsaSigningKey,
    user: &UserId,
) -> Result<Signature, CryptoError> {
    config
        .sign_certification(
            signer,
            signer.public(),
            &Password::empty(),
            Tag::UserId,
            user,
        )
        .map_err(|_| CryptoError::OpenPgp)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest::{self, SHA256};
    use pgp::types::{Mpi, SignatureBytes, VerifyingKey};

    use super::*;
    use crate::envelope::EnvelopeBackend;

    #[test]
    fn generates_signs_and_renews_a_certificate_without_rotating_the_key() {
        let backend = EnvelopeBackend::new(&[10; 32]).expect("initialize KEK");
        let now = datetime(1_700_000_000).expect("fixture time");
        let days = DEFAULT_EXPIRY_DAYS;
        let material = generate(&backend, "Signing Project <test@example.test>", now, days)
            .expect("generate RSA-4096 certificate");
        let public = material.new_key();
        assert_eq!(public.key_size, 4096);
        assert_eq!(
            public.expires_at,
            Some(now + Duration::days(i64::from(days)))
        );
        let key = backend
            .unlock(public.fingerprint, public.public_key, &material.secret)
            .expect("unwrap newly generated key");
        let cert = parse_public_key(public.public_key).expect("read original certificate");
        cert.verify_bindings()
            .expect("verify generated self-signature");

        let digest = digest::digest(&SHA256, b"signer test");
        let bytes = backend
            .sign_digest(&key, digest.as_ref())
            .expect("sign test digest");
        let signature = SignatureBytes::Mpis(vec![Mpi::from_slice(&bytes)]);
        cert.verify(HashAlgorithm::Sha256, digest.as_ref(), &signature)
            .expect("verify RSA signature using OpenPGP public material");
        assert!(backend.sign_digest(&key, &digest.as_ref()[1..]).is_err());

        let extended = renew(&key, public.public_key, public.fingerprint, now, days + 1)
            .expect("extend certificate in the same second");
        let extended_cert =
            parse_public_key(&extended.public_key).expect("read renewed certificate");
        extended_cert
            .verify_bindings()
            .expect("verify updated self-signature");
        let user = &extended_cert.details.users[0];
        let cert_expiration = user_certification(&extended_cert.primary_key, user)
            .and_then(Signature::key_expiration_time)
            .and_then(ExpirationDuration::as_secs);
        assert_eq!(cert_expiration, Some((days + 1) * 86_400));
        assert_eq!(
            extended.expires_at,
            now + Duration::days(i64::from(days + 1))
        );
        assert_eq!(fingerprint(&extended_cert), public.fingerprint);
        extended_cert
            .verify(HashAlgorithm::Sha256, digest.as_ref(), &signature)
            .expect("renewed key still verifies old signatures");
    }

    #[test]
    fn expiration_rejects_intervals_that_do_not_fit_the_packet() {
        let start = Timestamp::from_secs(1_700_000_000);
        assert!(expiration_from(start, start, 0).is_err());
        assert!(expiration_from(start, start, MAX_EXPIRY_DAYS).is_err());
        assert!(expiration_from(start, start, MAX_EXPIRY_DAYS - 1).is_err());
        assert!(expiration_from(start, Timestamp::from_secs(start.as_secs() - 1), 1).is_err());
        let (_, duration) = expiration_from(start, Timestamp::from_secs(start.as_secs() + 7), 1)
            .expect("one day beyond renewal time is representable");
        assert_eq!(duration.as_secs(), Some(86_407));
    }
}
