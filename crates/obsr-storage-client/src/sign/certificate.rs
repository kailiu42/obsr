use obsr_proto::MAX_PROJECT_CERTIFICATE_PEM_BYTES;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use x509_parser::{
    asn1_rs::{Any, FromDer as _, Sequence},
    parse_x509_certificate,
    pem::parse_x509_pem,
};

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Why a bound pesign certificate cannot be used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum BoundCertificateError {
    /// The input is not exactly one X.509 certificate with an ordered validity interval.
    #[error("the bound pesign certificate is invalid")]
    Invalid,
    /// The input is not the certificate recorded in the binding.
    #[error("the bound pesign certificate changed")]
    DigestMismatch,
    /// The certificate's validity interval has not started.
    #[error("the bound pesign certificate is not yet active")]
    NotYetActive,
    /// The certificate's validity interval has ended.
    #[error("the bound pesign certificate has expired")]
    Expired,
}

/// Checks the exact DER identity and actual validity interval of a bound X.509 certificate.
///
/// The expected digest must come from an authorized job binding. This check does not
/// establish certificate trust or replace signing-key lifecycle checks.
///
/// # Errors
///
/// Rejects malformed PEM or DER, mismatched digests, and certificates not valid at `now`.
pub fn validate_bound_certificate(
    pem: &str,
    expected_digest: &[u8; 32],
    now: OffsetDateTime,
) -> Result<(), BoundCertificateError> {
    use BoundCertificateError::{DigestMismatch, Expired, Invalid, NotYetActive};

    if pem.len() > MAX_PROJECT_CERTIFICATE_PEM_BYTES {
        return Err(Invalid);
    }
    // The PEM decoder otherwise skips preambles and accepts mismatched END labels.
    let mut lines = pem.lines();
    if lines.next() != Some(PEM_BEGIN)
        || lines.next_back() != Some(PEM_END)
        || !lines.all(|line| {
            !line.is_empty()
                && line
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        })
    {
        return Err(Invalid);
    }
    let (remaining, decoded) = parse_x509_pem(pem.as_bytes()).map_err(|_| Invalid)?;
    if !remaining.is_empty() {
        return Err(Invalid);
    }
    check_der_envelope(&decoded.contents)?;
    let (_, cert) = parse_x509_certificate(&decoded.contents).map_err(|_| Invalid)?;
    let not_before = cert.validity().not_before.to_datetime();
    let not_after = cert.validity().not_after.to_datetime();
    if not_before > not_after {
        return Err(Invalid);
    }
    let digest: [u8; 32] = Sha256::digest(&decoded.contents).into();
    if digest != *expected_digest {
        return Err(DigestMismatch);
    }
    if now < not_before {
        return Err(NotYetActive);
    }
    if now > not_after {
        return Err(Expired);
    }
    Ok(())
}

fn check_der_envelope(der: &[u8]) -> Result<(), BoundCertificateError> {
    use BoundCertificateError::Invalid;

    // The X.509 parser can ignore unconsumed bytes inside the outer SEQUENCE.
    let (remaining, sequence) = Sequence::from_der(der).map_err(|_| Invalid)?;
    let mut fields = sequence.content.as_ref();
    for _ in 0..3 {
        (fields, _) = Any::from_der(fields).map_err(|_| Invalid)?;
    }
    if !remaining.is_empty() || !fields.is_empty() {
        return Err(Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use rcgen::{Certificate, CertificateParams, KeyPair, date_time_ymd};
    use sha2::{Digest as _, Sha256};
    use time::{Duration, OffsetDateTime};
    use x509_parser::asn1_rs::{FromDer as _, Sequence, ToDer as _};

    use super::{BoundCertificateError, PEM_BEGIN, PEM_END, validate_bound_certificate};

    fn certificate(not_before: OffsetDateTime, not_after: OffsetDateTime) -> Certificate {
        let mut params =
            CertificateParams::new(vec!["fixture.example".into()]).expect("certificate parameters");
        params.not_before = not_before;
        params.not_after = not_after;
        params
            .self_signed(&KeyPair::generate().expect("generate certificate key"))
            .expect("issue fixture certificate")
    }

    #[test]
    fn checks_the_der_digest_and_inclusive_validity_bounds() {
        let from = date_time_ymd(2020, 1, 1);
        let until = date_time_ymd(2021, 1, 1);
        let cert = certificate(from, until);
        let der_digest = Sha256::digest(cert.der()).into();
        let pem = cert.pem();
        assert_eq!(
            validate_bound_certificate(&pem, &der_digest, from - Duration::seconds(1)),
            Err(BoundCertificateError::NotYetActive)
        );
        assert_eq!(validate_bound_certificate(&pem, &der_digest, from), Ok(()));
        assert_eq!(validate_bound_certificate(&pem, &der_digest, until), Ok(()));
        assert_eq!(
            validate_bound_certificate(&pem, &der_digest, until + Duration::seconds(1)),
            Err(BoundCertificateError::Expired)
        );
        let pem_digest = Sha256::digest(pem.as_bytes()).into();
        assert_eq!(
            validate_bound_certificate(&pem, &pem_digest, from),
            Err(BoundCertificateError::DigestMismatch)
        );
    }

    #[test]
    fn rejects_invalid_envelopes_and_der_even_when_the_digest_matches() {
        let now = date_time_ymd(2020, 6, 1);
        let cert = certificate(date_time_ymd(2020, 1, 1), date_time_ymd(2021, 1, 1));
        let der_digest = Sha256::digest(cert.der()).into();
        let pem = cert.pem();
        for invalid in [
            format!("preamble\n{pem}"),
            pem.replace(PEM_END, "-----END PUBLIC KEY-----"),
            format!("{pem}{pem}"),
            format!("{pem}\ngarbage"),
        ] {
            assert_eq!(
                validate_bound_certificate(&invalid, &der_digest, now),
                Err(BoundCertificateError::Invalid)
            );
        }
        let mut appended_der = cert.der().as_ref().to_vec();
        appended_der.push(0);
        let (_, outer) = Sequence::from_der(cert.der()).expect("read fixture DER");
        let mut content = outer.into_content().into_owned();
        content.push(0);
        let inside_sequence = Sequence::new(content.into())
            .to_der_vec()
            .expect("encode fixture with trailing data inside the certificate sequence");
        for invalid in [
            appended_der.as_slice(),
            inside_sequence.as_slice(),
            b"not a certificate",
        ] {
            let digest = Sha256::digest(invalid).into();
            let pem = format!("{PEM_BEGIN}\n{}\n{PEM_END}", STANDARD.encode(invalid));
            assert_eq!(
                validate_bound_certificate(&pem, &digest, now),
                Err(BoundCertificateError::Invalid)
            );
        }
    }
}
