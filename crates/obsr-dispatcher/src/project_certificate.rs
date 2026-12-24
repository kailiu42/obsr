//! Serves the effective signing key's public certificate, never its wrapped secret.

use obsr_db::sign::{PgSigningKeys, SigningKeyRepository};
use obsr_model::types::ProjectName;
use obsr_proto::MAX_PROJECT_CERTIFICATE_PEM_BYTES;
use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::types::{KeyDetails, PublicParams};
use rsa::{BoxedUint, traits::PublicKeyParts};
use time::OffsetDateTime;
use tonic::Status;
use x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA;
use x509_parser::public_key::PublicKey;
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};

use crate::{Gateway, unavailable};

pub(crate) async fn get(g: &Gateway, project: &ProjectName) -> Result<Vec<u8>, Status> {
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    let key = PgSigningKeys
        .resolve(&mut conn, project)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| Status::not_found("no effective project signing key"))?;
    drop(conn);

    let now = g.0.clock.now();
    if key.expires_at.is_some_and(|expiry| now >= expiry) {
        return Err(Status::internal(
            "effective project signing key has expired",
        ));
    }
    let pem = key
        .ssl_certificate
        .ok_or_else(|| Status::not_found("effective project signing key has no certificate"))?;
    validate(&pem, &key.public_key, now)?;
    Ok(pem.into_bytes())
}

fn validate(pem: &str, armor: &str, now: OffsetDateTime) -> Result<(), Status> {
    let invalid = || Status::internal("effective project signing certificate is invalid");
    if pem.len() > MAX_PROJECT_CERTIFICATE_PEM_BYTES {
        return Err(invalid());
    }
    // Require the exact envelope and payload before using the PEM decoder,
    // which otherwise scans past preambles and ignores the END label.
    let mut lines = pem.lines();
    if lines.next() != Some("-----BEGIN CERTIFICATE-----")
        || lines.next_back() != Some("-----END CERTIFICATE-----")
        || !lines.all(|line| {
            !line.is_empty()
                && line
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        })
    {
        return Err(invalid());
    }
    let (remaining, pem) = parse_x509_pem(pem.as_bytes()).map_err(|_| invalid())?;
    if !remaining.is_empty() {
        return Err(invalid());
    }

    let (remaining, cert) = parse_x509_certificate(&pem.contents).map_err(|_| invalid())?;
    let ca = cert.basic_constraints().map_err(|_| invalid())?;
    let usage = cert.key_usage().map_err(|_| invalid())?;
    if !remaining.is_empty()
        || cert.issuer() != cert.subject()
        || cert.signature_algorithm.algorithm != OID_PKCS1_SHA256WITHRSA
        || cert.signature_algorithm != cert.tbs_certificate.signature
        || ca.is_some_and(|ca| ca.value.ca)
        || !usage
            .is_some_and(|usage| usage.value.digital_signature() && !usage.value.key_cert_sign())
    {
        return Err(invalid());
    }
    if !(cert.validity().not_before.to_datetime()..=cert.validity().not_after.to_datetime())
        .contains(&now)
    {
        return Err(Status::internal(
            "effective project signing certificate is outside its validity period",
        ));
    }
    cert.verify_signature(None).map_err(|_| invalid())?;

    let (pgp, _) = SignedPublicKey::from_armor_single(armor.as_bytes()).map_err(|_| invalid())?;
    let (PublicParams::RSA(primary), PublicKey::RSA(public)) = (
        pgp.public_params(),
        cert.public_key().parsed().map_err(|_| invalid())?,
    ) else {
        return Err(invalid());
    };
    if primary.key.n().as_ref() != &rsa_integer(public.modulus)
        || primary.key.e() != &rsa_integer(public.exponent)
    {
        return Err(Status::internal(
            "effective project signing certificate does not match the signing key",
        ));
    }
    Ok(())
}

fn rsa_integer(bytes: &[u8]) -> BoxedUint {
    // DER INTEGERs can have a zero sign octet; OpenPGP MPIs are unsigned.
    BoxedUint::from_be_slice_vartime(bytes.strip_prefix(&[0]).unwrap_or(bytes))
}
