//! OpenPGP adapter for an AWS-LC RSA signing key.

use std::fmt;

use aws_lc_rs::digest::{Digest, SHA256};
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::PublicKey;
use pgp::types::{
    Fingerprint, KeyDetails, KeyId, KeyVersion, Mpi, Password, PublicParams, RsaPublicParams,
    SignatureBytes, Timestamp,
};
use rsa::BoxedUint;
use rsa::traits::PublicKeyParts;

use crate::backend::CryptoError;

pub(crate) struct RsaSigningKey {
    pair: RsaKeyPair,
    public: PublicKey,
}

impl fmt::Debug for RsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RsaSigningKey([redacted])")
    }
}

impl RsaSigningKey {
    pub(crate) fn generate(created: Timestamp) -> Result<Self, CryptoError> {
        let pair = RsaKeyPair::generate(KeySize::Rsa4096).map_err(|_| CryptoError::Crypto)?;
        let public = public_packet(&pair, created)?;
        Ok(Self { pair, public })
    }

    pub(crate) fn bind(pair: RsaKeyPair, public: PublicKey) -> Result<Self, CryptoError> {
        let PublicParams::RSA(params) = public.public_params() else {
            return Err(CryptoError::KeyMismatch);
        };
        let material = pair.public_key();
        if params.key.n().as_ref()
            != &BoxedUint::from_be_slice_vartime(
                material.modulus().big_endian_without_leading_zero(),
            )
            || params.key.e()
                != &BoxedUint::from_be_slice_vartime(
                    material.exponent().big_endian_without_leading_zero(),
                )
        {
            return Err(CryptoError::KeyMismatch);
        }
        Ok(Self { pair, public })
    }

    pub(crate) fn public(&self) -> &PublicKey {
        &self.public
    }

    pub(crate) fn pair(&self) -> &RsaKeyPair {
        &self.pair
    }

    pub(crate) fn sign_sha256(&self, digest: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let digest = Digest::import_less_safe(digest, &SHA256)
            .map_err(|_| CryptoError::InvalidInput("expected a SHA-256 digest"))?;
        let mut signature = vec![0; self.pair.public_modulus_len()];
        self.pair
            .sign_digest(&RSA_PKCS1_SHA256, &digest, &mut signature)
            .map_err(|_| CryptoError::Crypto)?;
        Ok(signature)
    }
}

fn public_packet(pair: &RsaKeyPair, created: Timestamp) -> Result<PublicKey, CryptoError> {
    let public = pair.public_key();
    let rsa = rsa::PublicKey::new(
        BoxedUint::from_be_slice_vartime(public.modulus().big_endian_without_leading_zero()),
        BoxedUint::from_be_slice_vartime(public.exponent().big_endian_without_leading_zero()),
    )
    .map_err(|_| CryptoError::Crypto)?;
    PublicKey::new(
        KeyVersion::V4,
        PublicKeyAlgorithm::RSA,
        created,
        None,
        PublicParams::RSA(RsaPublicParams::from(rsa)),
    )
    .map_err(|_| CryptoError::OpenPgp)
}

impl KeyDetails for RsaSigningKey {
    fn version(&self) -> KeyVersion {
        self.public.version()
    }

    fn legacy_key_id(&self) -> KeyId {
        self.public.legacy_key_id()
    }

    fn fingerprint(&self) -> Fingerprint {
        self.public.fingerprint()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.public.algorithm()
    }

    fn created_at(&self) -> Timestamp {
        self.public.created_at()
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.public.legacy_v3_expiration_days()
    }

    fn public_params(&self) -> &PublicParams {
        self.public.public_params()
    }
}

impl pgp::types::SigningKey for RsaSigningKey {
    fn sign(
        &self,
        _password: &Password,
        hash: HashAlgorithm,
        digest: &[u8],
    ) -> pgp::errors::Result<SignatureBytes> {
        if hash != HashAlgorithm::Sha256 {
            return Err(pgp::errors::Error::InvalidInput { backtrace: None });
        }
        let signature = self
            .sign_sha256(digest)
            .map_err(|error| pgp::errors::Error::Message {
                message: error.to_string(),
                backtrace: None,
            })?;
        Ok(SignatureBytes::Mpis(vec![Mpi::from_slice(&signature)]))
    }

    fn hash_alg(&self) -> HashAlgorithm {
        HashAlgorithm::Sha256
    }
}
