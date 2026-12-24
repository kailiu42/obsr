//! Serves the effective signing key's public certificate, never its wrapped secret.

use obsr_db::sign::{
    PesignBinding, PesignBindingError, PgPesignBindings, PgSigningKeys, PublicSigningKey,
    SigningKeyRepository,
};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::MAX_PROJECT_CERTIFICATE_PEM_BYTES;
use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::types::{KeyDetails, PublicParams};
use rsa::{BoxedUint, traits::PublicKeyParts};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use tonic::Status;
use x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA;
use x509_parser::public_key::PublicKey;
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};

use crate::{Gateway, capability::Authorized, pesign, unavailable};

pub(crate) async fn get(g: &Gateway, a: &Authorized) -> Result<Vec<u8>, Status> {
    let project = a.inputs.prpa.project();
    let info: BuildInfo = xml::from_str(&a.inputs.buildinfo)
        .map_err(|_| Status::internal("invalid job buildinfo"))?;
    let followup = pesign::for_attempt(g, a.inputs.job).await?;
    if followup.is_some() {
        pesign::require_policy(g, &a.inputs)?;
    }
    let bound = followup.is_some()
        || (g
            .0
            .settings
            .pesign
            .allows(project.as_str(), a.inputs.package_name.as_str())
            && pesign::original_rpm(&info));

    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    let mut key = if let Some(followup) = &followup {
        PgSigningKeys
            .public_key(&mut conn, followup.binding.key_id)
            .await
            .map_err(unavailable)?
    } else {
        PgSigningKeys
            .resolve(&mut conn, project)
            .await
            .map_err(unavailable)?
    }
    .ok_or_else(|| {
        if bound {
            unusable()
        } else {
            Status::not_found("no effective project signing key")
        }
    })?;
    if bound {
        let own = PgProjects
            .get_by_name(&mut conn, project)
            .await
            .map_err(unavailable)?
            .is_some_and(|owner| Some(owner.id) == key.project_id);
        if !own || key.algorithm != "RSA" || key.retired_at.is_some() {
            return Err(unusable());
        }
    }
    drop(conn);

    let now = g.0.clock.now();
    if key.expires_at.is_some_and(|expiry| now >= expiry) {
        if bound {
            return Err(unusable());
        }
        return Err(Status::internal(
            "effective project signing key has expired",
        ));
    }
    let pem = key.ssl_certificate.take().ok_or_else(|| {
        if bound {
            unusable()
        } else {
            Status::not_found("effective project signing key has no certificate")
        }
    })?;
    let binding = validate(&pem, &key, now, bound)?;
    if let Some(binding) = binding {
        if followup.is_some_and(|value| value.binding != binding) {
            return Err(unusable());
        }
        PgPesignBindings::new(&g.0.db)
            .bind(a.live_lease()?, &binding)
            .await
            .map_err(|error| match error {
                PesignBindingError::Fenced => {
                    Status::failed_precondition("pesign build lease is no longer current")
                }
                PesignBindingError::BindingMismatch | PesignBindingError::KeyUnavailable => {
                    unusable()
                }
                error => unavailable(error),
            })?;
    }
    Ok(pem.into_bytes())
}

fn unusable() -> Status {
    Status::failed_precondition("bound project RSA signing certificate is not usable")
}

fn validate(
    pem: &str,
    key: &PublicSigningKey,
    now: OffsetDateTime,
    bound: bool,
) -> Result<Option<PesignBinding>, Status> {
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

    let (pgp, _) =
        SignedPublicKey::from_armor_single(key.public_key.as_bytes()).map_err(|_| invalid())?;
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
    if !bound {
        return Ok(None);
    }
    if !matches!(
        pgp.algorithm(),
        PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSASign
    ) {
        return Err(unusable());
    }
    let fingerprint = pgp.fingerprint();
    let bytes = fingerprint.as_bytes();
    if bytes.len() * 2 != key.fingerprint.len()
        || !bytes
            .iter()
            .zip(key.fingerprint.as_bytes().as_chunks::<2>().0)
            .all(|(byte, stored)| {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                [HEX[(byte >> 4) as usize], HEX[(byte & 0xf) as usize]] == *stored
            })
    {
        return Err(unusable());
    }
    Ok(Some(PesignBinding {
        key_id: key.id,
        fingerprint: key.fingerprint.clone(),
        cert_der_sha256: Sha256::digest(&pem.contents).into(),
    }))
}

fn rsa_integer(bytes: &[u8]) -> BoxedUint {
    // DER INTEGERs can have a zero sign octet; OpenPGP MPIs are unsigned.
    BoxedUint::from_be_slice_vartime(bytes.strip_prefix(&[0]).unwrap_or(bytes))
}
