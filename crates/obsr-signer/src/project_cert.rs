//! Public X.509 certificates for OBS signing keys.

use aws_lc_rs::rand::{self, SystemRandom};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair};
use rcgen::{
    CertificateParams, DnType, IsCa, KeyUsagePurpose, PKCS_RSA_SHA256, PublicKeyData, SerialNumber,
    SignatureAlgorithm, SigningKey,
};
use time::{Duration, OffsetDateTime};

use crate::backend::CryptoError;
use crate::keys::DEFAULT_EXPIRY_DAYS;

const MAX_CERTIFICATE_PEM_BYTES: usize = 16 * 1024;
const MAX_COMMON_NAME_CHARS: usize = 64;

pub(super) fn issue(
    pair: &RsaKeyPair,
    user_id: &str,
    now: OffsetDateTime,
    key_expiry: Option<OffsetDateTime>,
) -> Result<String, CryptoError> {
    let not_after =
        key_expiry.unwrap_or_else(|| now + Duration::days(i64::from(DEFAULT_EXPIRY_DAYS)));
    if not_after <= now {
        return Err(CryptoError::InvalidInput("signing key has expired"));
    }

    let mut serial = [0; 16];
    rand::fill(&mut serial).map_err(|_| CryptoError::Crypto)?;
    // Keep serials positive and nonzero, including for repeated imports of the same key.
    serial[0] |= 0x80;
    let mut params = CertificateParams::new(Vec::new()).map_err(|_| CryptoError::Crypto)?;
    params.not_before = now;
    params.not_after = not_after;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    let user_id = user_id.trim();
    // X.520 common names have a 64-character limit; preserve the full OpenPGP UID separately.
    let common_name = user_id
        .char_indices()
        .nth(MAX_COMMON_NAME_CHARS)
        .map_or(user_id, |(end, _)| &user_id[..end]);
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);

    let pem = params
        .self_signed(&CertificateKey(pair))
        .map_err(|_| CryptoError::Crypto)?
        .pem();
    if pem.len() > MAX_CERTIFICATE_PEM_BYTES {
        return Err(CryptoError::InvalidInput(
            "signing certificate is too large",
        ));
    }
    Ok(pem)
}

// rcgen encodes the certificate and delegates signing to the existing AWS-LC key;
// no private serialization or second key object is needed.
struct CertificateKey<'a>(&'a RsaKeyPair);

impl PublicKeyData for CertificateKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_RSA_SHA256
    }
}

impl SigningKey for CertificateKey<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; self.0.public_modulus_len()];
        self.0
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message,
                &mut signature,
            )
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        Ok(signature)
    }
}
