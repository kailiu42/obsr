//! Validates the public signing certificate before handing it to a build.

use std::{fmt, io, path::Path, str};

use obsr_proto::MAX_PROJECT_CERTIFICATE_PEM_BYTES;
use thiserror::Error;
use tokio::{fs, io::AsyncWriteExt as _};
use x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA;
use x509_parser::public_key::PublicKey;
use x509_parser::time::ASN1Time;
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};

pub(crate) const FILE_NAME: &str = "_projectcert.crt";

pub(crate) fn source_name_conflicts(name: &str) -> bool {
    name == FILE_NAME
        || (name.starts_with("_service:") && name.rsplit(':').next() == Some(FILE_NAME))
}

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// The original PEM bytes of a validated project signing certificate.
pub(crate) struct ProjectCertificate(Vec<u8>);

impl fmt::Debug for ProjectCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectCertificate").finish_non_exhaustive()
    }
}

/// Safe diagnostics for a rejected project signing certificate.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("{}", self.reason())]
pub(crate) enum CertificateError {
    TooLarge,
    Invalid,
    NotYetActive,
    Expired,
}

impl CertificateError {
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::TooLarge => "project signing certificate PEM exceeds the size limit",
            Self::Invalid => "invalid project signing certificate",
            Self::NotYetActive => "project signing certificate is not yet active",
            Self::Expired => "project signing certificate has expired",
        }
    }
}

impl ProjectCertificate {
    /// Validates a single public PEM against the worker's current UTC time.
    pub(crate) fn parse(pem: Vec<u8>) -> Result<Self, CertificateError> {
        Self::parse_at(pem, ASN1Time::now())
    }

    /// Returns the original validated PEM without changing its encoding.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Writes the certificate in a private source directory without replacing any entry.
    pub(crate) async fn write_new(&self, source_dir: &Path) -> io::Result<()> {
        let mut file = fs::File::create_new(source_dir.join(FILE_NAME)).await?;
        file.write_all(self.as_bytes()).await?;
        file.flush().await
    }

    fn parse_at(pem: Vec<u8>, now: ASN1Time) -> Result<Self, CertificateError> {
        use CertificateError::Invalid;

        if pem.len() > MAX_PROJECT_CERTIFICATE_PEM_BYTES {
            return Err(CertificateError::TooLarge);
        }

        let text = str::from_utf8(&pem).map_err(|_| Invalid)?;
        // The decoder skips preambles and doesn't check the END label. Match
        // the dispatcher's envelope rules before passing it any input.
        let mut lines = text.lines();
        if lines.next() != Some(PEM_BEGIN)
            || lines.next_back() != Some(PEM_END)
            || !lines.all(|line| {
                !line.is_empty()
                    && line.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
                    })
            })
        {
            return Err(Invalid);
        }
        let (remaining, decoded) = parse_x509_pem(&pem).map_err(|_| Invalid)?;
        if !remaining.is_empty() {
            return Err(Invalid);
        }

        let (remaining, cert) = parse_x509_certificate(&decoded.contents).map_err(|_| Invalid)?;
        let ca = cert.basic_constraints().map_err(|_| Invalid)?;
        let usage = cert.key_usage().map_err(|_| Invalid)?;
        if !remaining.is_empty()
            || cert.issuer() != cert.subject()
            || cert.signature_algorithm.algorithm != OID_PKCS1_SHA256WITHRSA
            || cert.signature_algorithm != cert.tbs_certificate.signature
            || !matches!(cert.public_key().parsed(), Ok(PublicKey::RSA(_)))
            || ca.is_some_and(|ca| ca.value.ca)
            || !usage.is_some_and(|usage| {
                usage.value.digital_signature() && !usage.value.key_cert_sign()
            })
        {
            return Err(Invalid);
        }
        cert.verify_signature(None).map_err(|_| Invalid)?;

        let not_before = cert.validity().not_before.to_datetime();
        let not_after = cert.validity().not_after.to_datetime();
        let now = now.to_datetime();
        if not_before > not_after {
            return Err(Invalid);
        }
        if now < not_before {
            return Err(CertificateError::NotYetActive);
        }
        if now > not_after {
            return Err(CertificateError::Expired);
        }
        Ok(Self(pem))
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use super::*;

    // Only the public certificate is retained; its RSA private key was discarded
    // at generation time. The fixture is valid from 2020-01-01 to 2099-01-01 UTC.
    const PEM: &str = include_str!("../tests/fixtures/project-certificate.pem");
    const NOT_BEFORE: i64 = 1_577_836_800;
    const NOT_AFTER: i64 = 4_070_908_800;

    fn at(pem: &[u8], timestamp: i64) -> Result<ProjectCertificate, CertificateError> {
        let now = ASN1Time::from_timestamp(timestamp).expect("valid test timestamp");
        ProjectCertificate::parse_at(pem.to_vec(), now)
    }

    #[test]
    fn preserves_original_pem_without_logging_it() {
        let pem = PEM.trim_end().replace('\n', "\r\n");
        let cert = at(pem.as_bytes(), NOT_BEFORE).expect("valid CRLF PEM");
        assert_eq!(cert.as_bytes(), pem.as_bytes());
        assert_eq!(format!("{cert:?}"), "ProjectCertificate { .. }");
    }

    #[tokio::test]
    async fn refuses_directory_and_link_collisions_when_installing_the_pem() -> anyhow::Result<()> {
        let cert = at(PEM.as_bytes(), NOT_BEFORE)?;
        let sources = tempfile::tempdir()?;
        let reserved = sources.path().join(FILE_NAME);
        let target = sources.path().join("tracked-source");
        fs::write(&target, b"keep").await?;
        for entry in ["directory", "hard link", "dangling symlink"] {
            match entry {
                "directory" => fs::create_dir(&reserved).await?,
                "hard link" => fs::hard_link(&target, &reserved).await?,
                _ => fs::symlink("missing", &reserved).await?,
            }
            assert_eq!(
                cert.write_new(sources.path()).await.unwrap_err().kind(),
                io::ErrorKind::AlreadyExists,
                "replaced a {entry}"
            );
            if entry == "directory" {
                fs::remove_dir(&reserved).await?;
            } else {
                fs::remove_file(&reserved).await?;
            }
        }
        assert_eq!(fs::read(target).await?, b"keep");
        assert!(!sources.path().join("missing").exists());
        cert.write_new(sources.path()).await?;
        assert_eq!(fs::read(reserved).await?, PEM.as_bytes());
        Ok(())
    }

    #[test]
    fn rejects_mixed_pem_and_material_outside_the_envelope() {
        let cases = [
            format!("project key\n{PEM}"),
            format!("{PEM}trailer\n"),
            format!("{PEM}\n"),
            format!("{PEM}{PEM}"),
            format!("{PEM}-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n"),
            PEM.replace(PEM_END, "-----END PRIVATE KEY-----"),
        ];
        for pem in cases {
            assert_eq!(
                at(pem.as_bytes(), NOT_BEFORE).expect_err("invalid envelope"),
                CertificateError::Invalid,
            );
        }
    }

    #[test]
    fn rejects_oversize_pem() {
        let pem = format!(
            "{PEM_BEGIN}\n{}\n{PEM_END}\n",
            "A".repeat(MAX_PROJECT_CERTIFICATE_PEM_BYTES)
        );
        assert_eq!(
            at(pem.as_bytes(), NOT_BEFORE).expect_err("oversize PEM"),
            CertificateError::TooLarge,
        );
    }

    #[test]
    fn rejects_extra_der_and_a_bad_self_signature() {
        let (_, decoded) = parse_x509_pem(PEM.as_bytes()).expect("fixture PEM");
        let mut der = decoded.contents;
        let encode = |der: &[u8]| format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", STANDARD.encode(der));

        der.push(0);
        assert_eq!(
            at(encode(&der).as_bytes(), NOT_BEFORE).expect_err("trailing data after certificate"),
            CertificateError::Invalid,
        );
        der.truncate(der.len() - 1);
        *der.last_mut().expect("signature byte") ^= 1;
        assert_eq!(
            at(encode(&der).as_bytes(), NOT_BEFORE).expect_err("invalid self-signature"),
            CertificateError::Invalid,
        );
    }

    #[test]
    fn accepts_both_validity_endpoints_and_distinguishes_date_errors() {
        let pem = PEM.as_bytes();
        assert_eq!(
            at(pem, NOT_BEFORE - 1).expect_err("before the validity period"),
            CertificateError::NotYetActive,
        );
        assert!(at(pem, NOT_BEFORE).is_ok());
        assert!(at(pem, NOT_AFTER).is_ok());
        assert_eq!(
            at(pem, NOT_AFTER + 1).expect_err("after the validity period"),
            CertificateError::Expired,
        );
    }
}
