//! Private signing key operations.

use std::fmt;

use obsr_db::sign::{PublicSigningKey, WrappedSecret};

use crate::rsa_key::RsaSigningKey;

/// A decrypted RSA key suitable for use by the signer.
pub struct UnlockedKey(pub(crate) RsaSigningKey);

impl fmt::Debug for UnlockedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnlockedKey([redacted])")
    }
}

/// Failures in certificate management and private key operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// The requested key parameters cannot be represented.
    #[error("{0}")]
    InvalidInput(&'static str),
    /// The supplied secret key cannot be imported.
    #[error("cannot import OpenPGP secret key: {0}")]
    InvalidImport(&'static str),
    /// Cryptographic processing failed.
    #[error("signing key cryptographic operation failed")]
    Crypto,
    /// The envelope could not be authenticated or decoded.
    #[error("invalid signing key envelope")]
    Envelope,
    /// The envelope was encrypted with a different KEK.
    #[error("unexpected signing key encryption key identifier")]
    KekMismatch,
    /// The public and private material do not describe the same key.
    #[error("signing key identity mismatch")]
    KeyMismatch,
    /// The OpenPGP certificate could not be parsed or processed.
    #[error("invalid OpenPGP certificate")]
    OpenPgp,
}

/// Synchronous private key operations; callers schedule these on bounded blocking workers.
pub trait KeyBackend: Send + Sync {
    /// Identifies the KEK used to open and seal envelopes.
    fn kek_id(&self) -> &str;

    /// Authenticates the envelope and checks that the private key matches the public record.
    ///
    /// # Errors
    /// Fails on envelope authentication, key decoding or key identity mismatch.
    fn unwrap_key(
        &self,
        public: &PublicSigningKey,
        secret: &WrappedSecret,
    ) -> Result<UnlockedKey, CryptoError>;

    /// Seals PKCS#8 bytes in an envelope bound to the given OpenPGP fingerprint.
    ///
    /// # Errors
    /// Fails on an invalid fingerprint or failure to encrypt.
    fn wrap_key(&self, fingerprint: &str, pkcs8: &[u8]) -> Result<WrappedSecret, CryptoError>;

    /// Returns a fixed-width RSA PKCS#1 v1.5 signature over a SHA-256 digest.
    ///
    /// # Errors
    /// Fails on a wrong-length digest or failure to sign.
    fn sign_digest(&self, key: &UnlockedKey, digest: &[u8]) -> Result<Vec<u8>, CryptoError>;
}
