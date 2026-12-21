use pgp::composed::{Deserializable as _, SignedPublicKey};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::errors::{Error, Result};
use pgp::types::{KeyDetails as _, KeyVersion, PublicParams};
use rsa::traits::PublicKeyParts as _;

use super::openpgp::{direct_certification, user_certification};

/// Display metadata derived from an OpenPGP project or global signing certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct PublicKeyInfo {
    /// Public-key algorithm name.
    pub algo: String,
    /// Key modulus size in bits.
    pub keysize: usize,
    /// OpenPGP v4 key ID in uppercase hexadecimal.
    pub keyid: String,
    /// Uppercase hexadecimal fingerprint separated into four-digit groups.
    pub fingerprint: String,
    /// Primary certified user ID, or the newest certified ID when there is no primary.
    pub userid: String,
    /// Expiration as Unix seconds, or `None` for a non-expiring key.
    pub expires: Option<u64>,
}

impl PublicKeyInfo {
    /// Parses the public metadata of an armored RSA OpenPGP v4 signing certificate.
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported keys or keys without a valid user-ID self-certification.
    pub fn from_armored(public_key: &str) -> Result<Self> {
        let (key, _) = SignedPublicKey::from_armor_single(public_key.as_bytes())?;
        let PublicParams::RSA(params) = key.public_params() else {
            return Err(invalid_key());
        };
        if key.version() != KeyVersion::V4
            || !matches!(
                key.algorithm(),
                PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSASign
            )
            || !key.details.revocation_signatures.is_empty()
        {
            return Err(invalid_key());
        }

        let (userid, certification) = key
            .details
            .users
            .iter()
            .filter_map(|user| {
                Some((
                    user.id.as_str()?,
                    user_certification(&key.primary_key, user)?,
                ))
            })
            .max_by_key(|(_, sig)| (sig.is_primary(), sig.created()))
            .ok_or_else(invalid_key)?;
        let effective = direct_certification(&key)
            .filter(|sig| sig.created() >= certification.created())
            .unwrap_or(certification);
        let expires = effective
            .key_expiration_time()
            .and_then(|duration| duration.as_secs())
            .map(|seconds| u64::from(key.created_at().as_secs()) + u64::from(seconds));
        let fingerprint = key.fingerprint().to_string();
        let mut grouped = String::with_capacity(fingerprint.len() + (fingerprint.len() - 1) / 4);
        for (index, digit) in fingerprint.chars().enumerate() {
            if index != 0 && index.is_multiple_of(4) {
                grouped.push(' ');
            }
            grouped.push(digit.to_ascii_uppercase());
        }

        Ok(Self {
            algo: "RSA".to_owned(),
            keysize: params.key.n().bit_width_vartime() as usize,
            keyid: key.legacy_key_id().to_string().to_ascii_uppercase(),
            fingerprint: grouped,
            userid: userid.to_owned(),
            expires,
        })
    }
}

fn invalid_key() -> Error {
    Error::InvalidInput { backtrace: None }
}
