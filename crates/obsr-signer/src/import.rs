//! One-time import of transferable OpenPGP secret keys.

use aws_lc_rs::rsa::KeyPairComponents;
use aws_lc_rs::signature::{RsaKeyPair, RsaPublicKeyComponents};
use obsr_storage_client::sign::openpgp::{direct_certification, user_certification};
use pgp::composed::{Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::packet::SubpacketData;
use pgp::types::{KeyDetails, Password, PlainSecretParams, PublicParams};
use rsa::{BigUint, traits::PublicKeyParts};
use zeroize::Zeroizing;

use crate::backend::{CryptoError, KeyBackend};
use crate::keys::{KeyMaterial, datetime, rsa_bits};

/// Imports one binary or armored RSA v4 secret key, retaining its public certificate.
///
/// The passphrase is used only to unlock the imported OpenPGP packet. The resulting
/// key is immediately wrapped by the configured backend, rather than kept in OpenPGP
/// secret key form.
///
/// # Errors
/// Fails on an unsupported, corrupt, revoked, non-signing or password-locked key,
/// or a failure to wrap the resulting PKCS#8.
pub fn import(
    backend: &dyn KeyBackend,
    secret_key: &[u8],
    passphrase: Option<&str>,
) -> Result<KeyMaterial, CryptoError> {
    let (mut keys, _) = SignedSecretKey::from_reader_many_buf(secret_key)
        .map_err(|_| CryptoError::InvalidImport("invalid key encoding"))?;
    let secret = keys
        .next()
        .ok_or(CryptoError::InvalidImport("no secret key found"))?
        .map_err(|_| CryptoError::InvalidImport("invalid key encoding"))?;
    if keys.next().is_some() {
        return Err(CryptoError::InvalidImport("expected one secret key"));
    }
    rsa_bits(secret.primary_key.public_key()).map_err(|_| {
        CryptoError::InvalidImport("requires a v4 RSA signing key of at least 2048 bits")
    })?;
    if secret.primary_key.secret_params().is_encrypted() && passphrase.is_none() {
        return Err(CryptoError::InvalidImport("passphrase required"));
    }
    let password = passphrase.map_or_else(Password::empty, Password::from);
    let pair = secret
        .primary_key
        .unlock(&password, |public, private| {
            Ok(convert_rsa(public, private))
        })
        .map_err(|_| CryptoError::InvalidImport("could not unlock secret key"))?
        .map_err(|_| CryptoError::InvalidImport("invalid RSA private key"))??;
    let cert = SignedPublicKey::from(secret);
    if !cert.details.revocation_signatures.is_empty() {
        return Err(CryptoError::InvalidImport("primary key is revoked"));
    }

    let (user_id, cert_signature) = cert
        .details
        .users
        .iter()
        .filter_map(|user| {
            let name = user.id.as_str()?;
            if name.trim().is_empty() || name.contains('\0') {
                return None;
            }
            let sig = user_certification(&cert.primary_key, user)?;
            Some((name, sig))
        })
        .max_by_key(|(_, sig)| (sig.is_primary(), sig.created()))
        .ok_or(CryptoError::InvalidImport(
            "missing a valid self-certified user ID",
        ))?;
    let newest = direct_certification(&cert)
        .filter(|sig| sig.created() >= cert_signature.created())
        .unwrap_or(cert_signature);
    if newest.config().is_some_and(|config| {
        config
            .hashed_subpackets
            .iter()
            .any(|packet| matches!(&packet.data, SubpacketData::KeyFlags(flags) if !flags.sign()))
    }) {
        return Err(CryptoError::InvalidImport(
            "primary key is not enabled for signing",
        ));
    }
    let expires_at = newest
        .key_expiration_time()
        .and_then(|duration| duration.as_secs())
        .map(|duration| datetime(i64::from(cert.created_at().as_secs()) + i64::from(duration)))
        .transpose()?;
    KeyMaterial::seal(backend, &pair, &cert, user_id.to_owned(), expires_at)
}

fn convert_rsa(
    public: &PublicParams,
    private: &PlainSecretParams,
) -> Result<RsaKeyPair, CryptoError> {
    let (PublicParams::RSA(public), PlainSecretParams::RSA(private)) = (public, private) else {
        return Err(CryptoError::InvalidImport("not an RSA key"));
    };
    let (d, p, q, u) = private
        .to_bytes()
        .map_err(|_| CryptoError::InvalidImport("invalid RSA secret parameters"))?;
    let (d, p, q, u) = (
        Zeroizing::new(d),
        Zeroizing::new(p),
        Zeroizing::new(q),
        Zeroizing::new(u),
    );

    // OpenPGP stores p^-1 mod q, while PKCS#1 requires q^-1 mod p. Swapping the
    // factors lets us reuse that coefficient. The missing CRT exponents are
    // derived only during offline format conversion; AWS-LC validates every
    // component and performs all subsequent RSA signing.
    let exponent = Zeroizing::new(BigUint::from_bytes_be(&d));
    let dp = crt_exponent(&exponent, &q);
    let dq = crt_exponent(&exponent, &p);
    let n = public.key.n().to_bytes_be();
    let e = public.key.e().to_bytes_be();
    RsaKeyPair::from_components(&KeyPairComponents {
        public_key: RsaPublicKeyComponents { n, e },
        d: d.as_slice(),
        p: q.as_slice(),
        q: p.as_slice(),
        dP: dp.as_slice(),
        dQ: dq.as_slice(),
        qInv: u.as_slice(),
    })
    .map_err(|_| CryptoError::InvalidImport("invalid RSA private key"))
}

fn crt_exponent(exponent: &BigUint, prime: &[u8]) -> Zeroizing<Vec<u8>> {
    // rPGP has already validated the factors when it parsed the RSA key.
    let mut modulus = Zeroizing::new(BigUint::from_bytes_be(prime));
    *modulus -= 1u8;
    let reduced = Zeroizing::new(exponent % &*modulus);
    Zeroizing::new(reduced.to_bytes_be())
}
