//! Validates public signing material for the worker gateway and operator preflight.

use obsr_db::pool::Db;
use obsr_db::sign::{
    PesignBinding, PesignBindingError, PgPesignBindings, PgSigningKeys, PublicSigningKey,
    SigningKeyRepository,
};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_model::types::ProjectName;
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::MAX_PROJECT_CERTIFICATE_PEM_BYTES;
use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::types::{KeyDetails, PublicParams};
use rsa::{BoxedUint, traits::PublicKeyParts};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use tonic::Status;
use x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA;
use x509_parser::public_key::PublicKey;
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};

use crate::{Gateway, capability::Authorized, pesign, unavailable};

/// Public readiness of an existing project's own pesign signing key.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum PesignPreflight {
    /// No active project-owned key; inherited and global keys are not accepted.
    MissingOwnKey,
    /// The active project-owned RSA key is usable but has no certificate yet.
    MissingCertificate {
        /// Uppercase OpenPGP fingerprint.
        fingerprint: String,
    },
    /// The certificate is valid and matches the active project-owned RSA key.
    Ready {
        /// Uppercase OpenPGP fingerprint.
        fingerprint: String,
        /// Lowercase SHA-256 of the certificate's DER bytes.
        certificate_sha256: String,
    },
}

/// Checks public project signing material without enabling pesign or binding a build lease.
///
/// Project existence and key ownership are checked in the same read-only database snapshot.
///
/// # Errors
///
/// Fails if the project does not exist, the database read fails, or the project-owned key or
/// its certificate is unusable.
pub async fn pesign_preflight(db: &Db, project: &ProjectName) -> Result<PesignPreflight, Status> {
    let database_error =
        |_| Status::unavailable("cannot read pesign preflight state from PostgreSQL");
    let mut tx = db
        .pool()
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(database_error)?;
    let owner = PgProjects
        .get_by_name(&mut tx, project)
        .await
        .map_err(|_| Status::unavailable("cannot read pesign preflight project from PostgreSQL"))?
        .ok_or_else(|| Status::not_found("pesign preflight project does not exist"))?;
    let key = PgSigningKeys
        .resolve(&mut tx, project)
        .await
        .map_err(|_| {
            Status::unavailable("cannot read pesign preflight signing key from PostgreSQL")
        })?
        .filter(|key| key.project_id == Some(owner.id));
    tx.commit().await.map_err(database_error)?;

    // Retired keys are not candidates for the effective key and cannot make preflight ready.
    let Some(key) = key else {
        return Ok(PesignPreflight::MissingOwnKey);
    };
    let now = OffsetDateTime::now_utc();
    validate_key_metadata(&key, now, true)?;
    let public_key = parse_public_key(&key.public_key)?;
    validate_pesign_key(&public_key, &key.fingerprint, key.key_size)?;
    let Some(pem) = key.ssl_certificate else {
        return Ok(PesignPreflight::MissingCertificate {
            fingerprint: key.fingerprint,
        });
    };
    let der = validate_certificate(&pem, &public_key, now)?;
    Ok(PesignPreflight::Ready {
        fingerprint: key.fingerprint,
        certificate_sha256: hex::encode(Sha256::digest(der)),
    })
}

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
    let key = if let Some(followup) = &followup {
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
        if !own {
            return Err(unusable());
        }
    }
    drop(conn);

    let now = g.0.clock.now();
    validate_key_metadata(&key, now, bound)?;
    let pem = key.ssl_certificate.ok_or_else(|| {
        if bound {
            unusable()
        } else {
            Status::not_found("effective project signing key has no certificate")
        }
    })?;
    let public_key = parse_public_key(&key.public_key)?;
    if bound {
        validate_pesign_key(&public_key, &key.fingerprint, key.key_size)?;
    }
    let der = validate_certificate(&pem, &public_key, now)?;
    if bound {
        let binding = PesignBinding {
            key_id: key.id,
            fingerprint: key.fingerprint,
            cert_der_sha256: Sha256::digest(der).into(),
        };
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

fn invalid_certificate() -> Status {
    Status::internal("effective project signing certificate is invalid")
}

fn validate_key_metadata(
    key: &PublicSigningKey,
    now: OffsetDateTime,
    bound: bool,
) -> Result<(), Status> {
    if bound && (key.algorithm != "RSA" || key.retired_at.is_some()) {
        return Err(unusable());
    }
    if key.expires_at.is_some_and(|expiry| now >= expiry) {
        return Err(if bound {
            unusable()
        } else {
            Status::internal("effective project signing key has expired")
        });
    }
    Ok(())
}

fn parse_public_key(armor: &str) -> Result<SignedPublicKey, Status> {
    SignedPublicKey::from_armor_single(armor.as_bytes())
        .map(|(key, _)| key)
        .map_err(|_| Status::internal("effective project signing public key is invalid"))
}

fn validate_pesign_key(
    public_key: &SignedPublicKey,
    stored_fingerprint: &str,
    key_size: i32,
) -> Result<(), Status> {
    let PublicParams::RSA(primary) = public_key.public_params() else {
        return Err(unusable());
    };
    let bits = primary.key.n().bit_width_vartime();
    if bits < 2048
        || i32::try_from(bits).ok() != Some(key_size)
        || !matches!(
            public_key.algorithm(),
            PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSASign
        )
    {
        return Err(unusable());
    }
    let fingerprint = public_key.fingerprint();
    let bytes = fingerprint.as_bytes();
    if bytes.len() * 2 != stored_fingerprint.len()
        || !bytes
            .iter()
            .zip(stored_fingerprint.as_bytes().as_chunks::<2>().0)
            .all(|(byte, stored)| {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                [HEX[(byte >> 4) as usize], HEX[(byte & 0xf) as usize]] == *stored
            })
    {
        return Err(unusable());
    }
    Ok(())
}

fn validate_certificate(
    pem: &str,
    public_key: &SignedPublicKey,
    now: OffsetDateTime,
) -> Result<Vec<u8>, Status> {
    let invalid = invalid_certificate;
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

    let (PublicParams::RSA(primary), PublicKey::RSA(public)) = (
        public_key.public_params(),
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
    Ok(pem.contents)
}

fn rsa_integer(bytes: &[u8]) -> BoxedUint {
    // DER INTEGERs can have a zero sign octet; OpenPGP MPIs are unsigned.
    BoxedUint::from_be_slice_vartime(bytes.strip_prefix(&[0]).unwrap_or(bytes))
}
