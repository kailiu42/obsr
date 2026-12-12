//! AES-256-GCM envelopes for signing keys stored in PostgreSQL.

use std::fmt;
use std::mem;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::signature::RsaKeyPair;
use obsr_db::sign::{PublicSigningKey, WrappedSecret};
use zeroize::Zeroizing;

use crate::backend::{CryptoError, KeyBackend, UnlockedKey};
use crate::keys::{fingerprint, parse_public_key};
use crate::rsa_key::RsaSigningKey;

const MAGIC: &[u8; 8] = b"OBSRENV1";
const HEADER_LEN: usize = MAGIC.len() + NONCE_LEN;
const FINGERPRINT_LEN: usize = 40;
const KEK_ID_PREFIX: &str = "sha256:";
const KEK_ID_HEX_LEN: usize = 16;
const AAD_LEN: usize = FINGERPRINT_LEN + KEK_ID_PREFIX.len() + KEK_ID_HEX_LEN;

/// Wraps private RSA keys under a single AES-256-GCM key encryption key.
pub struct EnvelopeBackend {
    key: RandomizedNonceKey,
    kek_id: String,
}

impl fmt::Debug for EnvelopeBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeBackend")
            .field("kek_id", &self.kek_id)
            .finish_non_exhaustive()
    }
}

impl EnvelopeBackend {
    /// Initializes the backend from an already-decoded 256-bit KEK.
    ///
    /// # Errors
    /// Fails if the AES-256-GCM key cannot be initialized.
    pub fn new(kek: &[u8; 32]) -> Result<Self, CryptoError> {
        let key = RandomizedNonceKey::new(&AES_256_GCM, kek).map_err(|_| CryptoError::Crypto)?;
        let hash = digest::digest(&SHA256, kek);
        let mut kek_id = KEK_ID_PREFIX.to_owned();
        kek_id.push_str(&hex::encode(&hash.as_ref()[..KEK_ID_HEX_LEN / 2]));
        Ok(Self { key, kek_id })
    }

    fn aad(&self, fingerprint: &str) -> Result<Aad<[u8; AAD_LEN]>, CryptoError> {
        if fingerprint.len() != FINGERPRINT_LEN
            || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(CryptoError::InvalidInput("invalid OpenPGP v4 fingerprint"));
        }
        let mut bytes = [0; AAD_LEN];
        bytes[..FINGERPRINT_LEN].copy_from_slice(fingerprint.as_bytes());
        bytes[FINGERPRINT_LEN..].copy_from_slice(self.kek_id.as_bytes());
        Ok(Aad::from(bytes))
    }

    fn open(
        &self,
        fingerprint: &str,
        secret: &WrappedSecret,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if secret.kek_id() != self.kek_id {
            return Err(CryptoError::KekMismatch);
        }
        let envelope = secret.envelope();
        if !envelope.starts_with(MAGIC) || envelope.len() <= HEADER_LEN + AES_256_GCM.tag_len() {
            return Err(CryptoError::Envelope);
        }
        let nonce = Nonce::try_assume_unique_for_key(&envelope[MAGIC.len()..HEADER_LEN])
            .map_err(|_| CryptoError::Envelope)?;
        let mut plaintext = Zeroizing::new(envelope[HEADER_LEN..].to_vec());
        let len = self
            .key
            .open_in_place(nonce, self.aad(fingerprint)?, &mut plaintext)
            .map_err(|_| CryptoError::Envelope)?
            .len();
        plaintext.truncate(len);
        Ok(plaintext)
    }

    pub(crate) fn unlock(
        &self,
        expected_fingerprint: &str,
        public_key: &str,
        secret: &WrappedSecret,
    ) -> Result<UnlockedKey, CryptoError> {
        let plaintext = self.open(expected_fingerprint, secret)?;
        let cert = parse_public_key(public_key)?;
        if !fingerprint(&cert).eq_ignore_ascii_case(expected_fingerprint) {
            return Err(CryptoError::KeyMismatch);
        }
        let pair = RsaKeyPair::from_pkcs8(&plaintext).map_err(|_| CryptoError::Envelope)?;
        Ok(UnlockedKey(RsaSigningKey::bind(pair, cert.primary_key)?))
    }
}

impl KeyBackend for EnvelopeBackend {
    fn kek_id(&self) -> &str {
        &self.kek_id
    }

    fn unwrap_key(
        &self,
        public: &PublicSigningKey,
        secret: &WrappedSecret,
    ) -> Result<UnlockedKey, CryptoError> {
        self.unlock(&public.fingerprint, &public.public_key, secret)
    }

    fn wrap_key(&self, fingerprint: &str, pkcs8: &[u8]) -> Result<WrappedSecret, CryptoError> {
        let aad = self.aad(fingerprint)?;
        let capacity = HEADER_LEN + pkcs8.len() + AES_256_GCM.tag_len();
        let mut envelope = Zeroizing::new(Vec::with_capacity(capacity));
        envelope.extend_from_slice(MAGIC);
        envelope.resize(HEADER_LEN, 0);
        envelope.extend_from_slice(pkcs8);
        let (nonce, tag) = self
            .key
            .seal_in_place_separate_tag(aad, &mut envelope[HEADER_LEN..])
            .map_err(|_| CryptoError::Crypto)?;
        envelope[MAGIC.len()..HEADER_LEN].copy_from_slice(nonce.as_ref());
        envelope.extend_from_slice(tag.as_ref());
        Ok(WrappedSecret::new(
            self.kek_id.clone(),
            mem::take(&mut *envelope),
        ))
    }

    fn sign_digest(&self, key: &UnlockedKey, digest: &[u8]) -> Result<Vec<u8>, CryptoError> {
        key.0.sign_sha256(digest)
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::aead::{LessSafeKey, UnboundKey};
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    use aws_lc_rs::rsa::KeySize;
    use proptest::prelude::*;

    use super::*;

    const FINGERPRINT: &str = "ABCDEF012345ABCDEF012345ABCDEF012345ABCD";
    const OTHER_FINGERPRINT: &str = "BBCDEF012345ABCDEF012345ABCDEF012345ABCD";

    #[test]
    fn publishes_an_aes_gcm_envelope_with_an_explicit_nonce() {
        let kek = [42; 32];
        let backend = EnvelopeBackend::new(&kek).expect("initialize KEK");
        let input = b"example key bytes";
        let secret = backend.wrap_key(FINGERPRINT, input).expect("wrap envelope");
        let envelope = secret.envelope();
        let encoded = envelope
            .strip_prefix(b"OBSRENV1")
            .expect("envelope version");
        let (nonce, sealed) = encoded.split_at(12);
        let nonce = Nonce::try_assume_unique_for_key(nonce).expect("explicit nonce");
        let aead =
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &kek).expect("plain AES-GCM key"));
        let aad = Aad::from(format!("{FINGERPRINT}{}", secret.kek_id()));
        let mut sealed = sealed.to_vec();
        let opened = aead
            .open_in_place(nonce, aad, &mut sealed)
            .expect("open envelope");
        assert_eq!(opened, input);
    }

    #[test]
    fn cannot_unlock_a_valid_envelope_with_the_wrong_rsa_key() {
        let backend = EnvelopeBackend::new(&[42; 32]).expect("initialize KEK");
        let now = crate::keys::datetime(1_700_000_000).expect("fixture time");
        let other = crate::keys::generate(&backend, "Other signing key", now, 10)
            .expect("generate target public certificate");
        let wrong_pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("generate wrong RSA key");
        let wrong_pkcs8: Pkcs8V1Der<'_> = wrong_pair.as_der().expect("encode wrong private key");
        let public = other.new_key();
        let incorrect = backend
            .wrap_key(public.fingerprint, wrong_pkcs8.as_ref())
            .expect("wrap wrong RSA key with correct AAD");
        assert!(matches!(
            backend.unlock(public.fingerprint, public.public_key, &incorrect),
            Err(CryptoError::KeyMismatch)
        ));
    }

    proptest! {
        #[test]
        fn authenticates_ciphertext_and_context(
            plaintext in prop::collection::vec(any::<u8>(), 1..512),
            kek in any::<[u8; 32]>(),
            offset in any::<usize>(),
        ) {
            let backend = EnvelopeBackend::new(&kek).expect("initialize KEK");
            let secret = backend.wrap_key(FINGERPRINT, &plaintext).expect("wrap envelope");
            let opened = backend.open(FINGERPRINT, &secret).expect("open envelope");
            prop_assert_eq!(opened.as_slice(), &plaintext);
            prop_assert!(backend.open(OTHER_FINGERPRINT, &secret).is_err());

            let mut wrong_kek = kek;
            wrong_kek[0] ^= 1;
            let other = EnvelopeBackend::new(&wrong_kek).expect("initialize other KEK");
            let mislabeled = WrappedSecret::new(other.kek_id().to_owned(), secret.envelope().to_vec());
            prop_assert!(other.open(FINGERPRINT, &mislabeled).is_err());
            prop_assert!(other.open(FINGERPRINT, &secret).is_err());

            let mut corrupted = secret.envelope().to_vec();
            let index = offset % corrupted.len();
            corrupted[index] ^= 1;
            let corrupted = WrappedSecret::new(backend.kek_id().to_owned(), corrupted);
            prop_assert!(backend.open(FINGERPRINT, &corrupted).is_err());
        }
    }
}
