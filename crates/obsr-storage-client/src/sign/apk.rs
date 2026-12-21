//! APK v2 package inspection, signing identities, and RSA256 signature members.

mod inspect;

use std::io::{self, Write};

use flate2::{Compression, GzBuilder};
use pgp::composed::{Deserializable as _, SignedPublicKey};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::types::{KeyDetails as _, KeyVersion, PublicParams};
use rsa::pkcs8::{EncodePublicKey as _, LineEnding};
use rsa::sha2::Sha256;
use rsa::traits::PublicKeyParts as _;
use rsa::{Pkcs1v15Sign, PublicKey as RsaPublicKey};
use tar::{EntryType, Header};
use tonic::Status;

use super::openpgp::user_certification;

pub use inspect::{Apk, inspect, inspect_for_index, read_index_signature, skip_index_signature};

const SIGNATURE_PREFIX: &str = ".SIGN.RSA256.";
const USTAR_NAME_BYTES: usize = 100;
const TAR_BLOCK_BYTES: usize = 512;

/// The APK v2 RSA signing identity derived from a pinned OBS project certificate.
#[derive(Clone, Debug)]
pub struct ApkPublicKey {
    signature_name: String,
    rsa: RsaPublicKey,
}

impl ApkPublicKey {
    /// Derives a key from an OpenPGP v4 RSA certificate with exactly one certified user ID.
    ///
    /// # Errors
    ///
    /// Returns `DataLoss` for an invalid or unsupported certificate, a fingerprint mismatch,
    /// or a user ID that cannot identify an unambiguous, safe APK filename.
    pub fn from_armored(public_key: &str, fingerprint: &str) -> Result<Self, Status> {
        let (cert, _) = SignedPublicKey::from_armor_single(public_key.as_bytes())
            .map_err(|_| Status::data_loss("invalid APK signing certificate"))?;
        if cert.version() != KeyVersion::V4
            || !cert
                .fingerprint()
                .to_string()
                .eq_ignore_ascii_case(fingerprint)
            || !cert.details.revocation_signatures.is_empty()
        {
            return Err(Status::data_loss(
                "invalid APK signing certificate identity",
            ));
        }
        let rsa = rsa_key(&cert)?;
        let mut certified = cert
            .details
            .users
            .iter()
            .filter(|user| user_certification(&cert.primary_key, user).is_some());
        let uid = certified
            .next()
            .and_then(|user| user.id.as_str())
            .filter(|_| certified.next().is_none())
            .ok_or_else(|| Status::data_loss("APK signing requires one certified user ID"))?;
        let signature_name = signature_filename(uid, cert.created_at().as_secs())
            .ok_or_else(|| Status::data_loss("invalid APK signing user ID"))?;
        Ok(Self {
            signature_name,
            rsa: rsa.clone(),
        })
    }

    /// Borrows the filename of the public key as installed in the APK trust directory.
    #[must_use]
    pub fn key_name(&self) -> &str {
        &self.signature_name[SIGNATURE_PREFIX.len()..]
    }

    /// Borrows the filename of this key's signature entry in an APK v2 member.
    #[must_use]
    pub fn signature_name(&self) -> &str {
        &self.signature_name
    }

    /// Exports the RSA key as a SubjectPublicKeyInfo PEM `PUBLIC KEY`.
    ///
    /// # Errors
    ///
    /// Returns `Internal` if the key cannot be encoded.
    pub fn to_pem(&self) -> Result<String, Status> {
        self.rsa
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| Status::internal("could not encode APK RSA public key"))
    }

    /// Verifies the raw, fixed-width RSA signature of a precomputed SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns `DataLoss` if the signature does not match this key and digest.
    pub fn verify(&self, digest: &[u8; 32], signature: &[u8]) -> Result<(), Status> {
        verify_signature(&self.rsa, digest, signature)
    }

    /// Encodes a deterministic gzip member containing one signature entry without tar end blocks.
    ///
    /// # Errors
    ///
    /// Returns `DataLoss` for an incorrect signature width or `Internal` on encoding failure.
    pub fn signature_member(&self, signature: &[u8]) -> Result<Vec<u8>, Status> {
        check_signature_width(&self.rsa, signature)?;
        let mut header = Header::new_ustar();
        header.set_size(signature.len() as u64);
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header
            .set_path(self.signature_name())
            .map_err(member_error)?;
        header.set_cksum();

        let mut gzip = GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), Compression::default());
        gzip.write_all(header.as_bytes()).map_err(member_error)?;
        gzip.write_all(signature).map_err(member_error)?;
        let padding = signature.len().next_multiple_of(TAR_BLOCK_BYTES) - signature.len();
        gzip.write_all(&[0; TAR_BLOCK_BYTES][..padding])
            .map_err(member_error)?;
        // The tar stream continues in a subsequent gzip member, so omit tar EOF blocks.
        gzip.finish().map_err(member_error)
    }
}

pub(super) fn rsa_key(cert: &SignedPublicKey) -> Result<&RsaPublicKey, Status> {
    match cert.public_params() {
        PublicParams::RSA(params)
            if matches!(
                cert.algorithm(),
                PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSASign
            ) =>
        {
            Ok(&params.key)
        }
        _ => Err(Status::data_loss("unsupported APK signing key algorithm")),
    }
}

pub(super) fn verify_signature(
    rsa: &RsaPublicKey,
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), Status> {
    check_signature_width(rsa, signature)?;
    rsa.verify(Pkcs1v15Sign::new::<Sha256>(), digest, signature)
        .map_err(|_| Status::data_loss("APK RSA256 signature did not verify"))
}

fn check_signature_width(rsa: &RsaPublicKey, signature: &[u8]) -> Result<(), Status> {
    if signature.len() != rsa.size() {
        return Err(Status::data_loss("incorrect APK RSA256 signature length"));
    }
    Ok(())
}

fn member_error(_: io::Error) -> Status {
    Status::internal("could not encode APK signature member")
}

fn signature_filename(uid: &str, created: u32) -> Option<String> {
    let email = if let Some((display, mailbox)) = uid.split_once('<') {
        if (!display.is_empty() && !display.ends_with(' '))
            || display.contains(['>', '@'])
            || display.chars().any(char::is_control)
        {
            return None;
        }
        mailbox.strip_suffix('>')?
    } else {
        uid
    };
    let (local, domain) = email.split_once('@')?;
    // OBS-generated mailboxes use `:` for project namespaces. It is safe in this basename,
    // unlike slashes and other path syntax. Keep the certificate's case unchanged.
    if local.len() > 64
        || !local.split(['.', ':']).all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_+-".contains(&byte))
        })
        || !domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    let name = format!("{SIGNATURE_PREFIX}{email}-{created:08x}.rsa.pub");
    (name.len() <= USTAR_NAME_BYTES).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::{USTAR_NAME_BYTES, signature_filename};

    #[test]
    fn signature_filename_fits_a_single_ustar_name_without_truncating() {
        let domain = "example.test";
        let local = "a".repeat(57);
        let email = format!("{local}@{domain}");
        let name = signature_filename(&email, 0x123abc).expect("fits the USTAR name");
        assert_eq!(name.len(), USTAR_NAME_BYTES);
        assert_eq!(name, format!(".SIGN.RSA256.{email}-00123abc.rsa.pub"));
        assert!(signature_filename(&format!("a{email}"), 0x123abc).is_none());
    }

    #[test]
    fn signature_filename_uses_only_a_single_safe_mailbox() {
        assert_eq!(
            signature_filename("OBS Project <Home:Signer+apk@example.test>", 1).as_deref(),
            Some(".SIGN.RSA256.Home:Signer+apk@example.test-00000001.rsa.pub"),
        );
        for uid in [
            "First <a@b> <c@d>",
            "a@b <c@d>",
            "<a@b> extra",
            "Name <a@b\n>",
            "Name\0 <a@b>",
            "a/b@host",
            "a\\b@host",
            "a..b@host",
            "a::b@host",
            "a@-host",
            "a@host..test",
            "a@b@host",
        ] {
            assert!(signature_filename(uid, 1).is_none(), "accepted {uid:?}");
        }
    }
}
