//! OpenPGP signing states: resolve parameters, compute a digest, obtain a verified signature.

use std::borrow::Cow;

use pgp::composed::{
    CleartextSignedMessage, Deserializable as _, DetachedSignature, SignedPublicKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{PublicKey, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::ser::Serialize as _;
use pgp::types::{
    Fingerprint, KeyDetails as _, KeyId, KeyVersion, Mpi, SignedUser, Tag, Timestamp,
    VerifyingKey as _,
};
use tonic::Status;

use super::SignClient;
use super::proto;

const SHA256: HashAlgorithm = HashAlgorithm::Sha256;
type Digest = [u8; 32];

/// A detached signature in one of its three signing phases.
///
/// A prepared signature cannot be serialized before the signer response has been verified:
///
/// ```compile_fail
/// use obsr_storage_client::sign::openpgp::{Detached, SigParams};
///
/// fn serialize_too_early(prepared: Detached<SigParams>) {
///     let _ = prepared.to_binary();
/// }
/// ```
#[derive(Debug)]
#[must_use]
pub struct Detached<State> {
    key: Key,
    state: State,
}

#[derive(Debug)]
struct Key {
    id: i64,
    fingerprint: String,
    created: u32,
    public: SignedPublicKey,
}

/// Validated parameters returned by the signer, ready to digest content.
#[derive(Debug)]
pub struct SigParams(SignatureConfig);

/// Digest of the content and the OpenPGP signature metadata, ready to sign remotely.
#[derive(Debug)]
pub struct DigestReady {
    config: SignatureConfig,
    digest: Digest,
}

/// A signature whose digest has been verified with the prepared public key.
#[derive(Debug)]
pub struct Signed {
    packet: DetachedSignature,
    digest: Digest,
}

impl<S> Detached<S> {
    /// Opaque signer-side identifier of the prepared signing key.
    #[must_use]
    pub fn key_id(&self) -> i64 {
        self.key.id
    }

    /// Ungrouped hexadecimal fingerprint of the signing key.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.key.fingerprint
    }

    /// Authoritative signature creation time in Unix seconds.
    #[must_use]
    pub fn created(&self) -> u32 {
        self.key.created
    }

    /// Public key used to verify this signature.
    #[must_use]
    pub fn public_key(&self) -> &SignedPublicKey {
        &self.key.public
    }
}

impl Detached<SigParams> {
    pub(super) fn from_prepared(
        kind: proto::SignatureType,
        response: proto::PrepareSignatureResponse,
    ) -> Result<Self, Status> {
        let kind = match kind {
            proto::SignatureType::Binary => SignatureType::Binary,
            proto::SignatureType::Text => SignatureType::Text,
            proto::SignatureType::Unspecified => {
                return Err(Status::invalid_argument("specify a signature type"));
            }
        };
        if response.algorithm != i32::from(proto::PublicKeyAlgorithm::Rsa)
            || response.hash != i32::from(proto::HashAlgorithm::Sha256)
        {
            return Err(Status::data_loss("unsupported signer algorithms"));
        }
        let (public, _) = SignedPublicKey::from_armor_single(response.public_key.as_bytes())
            .map_err(|_| Status::data_loss("invalid signer public key"))?;
        let algorithm = public.algorithm();
        if public.version() != KeyVersion::V4
            || !matches!(
                algorithm,
                PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSASign
            )
            || response.created < public.created_at().as_secs()
        {
            return Err(Status::data_loss("invalid signer public key parameters"));
        }
        let fingerprint = public.fingerprint();
        let issuer = public.legacy_key_id();
        if !fingerprint
            .to_string()
            .eq_ignore_ascii_case(&response.fingerprint)
            || issuer != KeyId::new(response.v4_key_id.to_be_bytes())
        {
            return Err(Status::data_loss("signer public key identity mismatch"));
        }
        let config = signature_config(kind, algorithm, response.created, fingerprint, issuer)
            .map_err(|_| Status::internal("could not construct signature parameters"))?;
        Ok(Self {
            key: Key {
                id: response.key_id,
                fingerprint: response.fingerprint,
                created: response.created,
                public,
            },
            state: SigParams(config),
        })
    }

    /// Digests binary data byte for byte, without retaining the original content.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared signature is not binary or hashing fails.
    pub fn digest(self, data: &[u8]) -> Result<Detached<DigestReady>, Status> {
        if self.state.0.typ() != SignatureType::Binary {
            return Err(Status::invalid_argument(
                "binary digest requires a binary signature",
            ));
        }
        self.digest_content(Content::Binary(data))
    }

    /// Digests UTF-8 text with CRLF line endings for an OpenPGP detached text signature.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared signature is not text or hashing fails.
    pub fn digest_text(self, text: &str) -> Result<Detached<DigestReady>, Status> {
        self.digest_content(Content::Text(text))
    }

    /// Digests UTF-8 text for cleartext armor, ignoring spaces and tabs at line ends.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared signature is not text or hashing fails.
    pub fn digest_cleartext(self, text: &str) -> Result<Detached<DigestReady>, Status> {
        self.digest_content(Content::Cleartext(&cleartext_line_endings(text)))
    }

    fn digest_content(self, content: Content<'_>) -> Result<Detached<DigestReady>, Status> {
        let SigParams(config) = self.state;
        if !matches!(content, Content::Binary(_)) && config.typ() != SignatureType::Text {
            return Err(Status::invalid_argument(
                "text digest requires a text signature",
            ));
        }
        let digest = signature_digest(&config, content)
            .map_err(|_| Status::internal("could not hash OpenPGP signature data"))?;
        Ok(Detached {
            key: self.key,
            state: DigestReady { config, digest },
        })
    }
}

impl Detached<DigestReady> {
    /// Signs the digest remotely and verifies the result before any output can be serialized.
    ///
    /// # Errors
    ///
    /// Returns a gRPC error on signing failure or if the result does not verify.
    pub async fn sign(self, client: &SignClient) -> Result<Detached<Signed>, Status> {
        let Self {
            key,
            state: DigestReady { config, digest },
        } = self;
        let raw = client
            .sign_digest(proto::SignDigestRequest {
                key_id: key.id,
                fingerprint: key.fingerprint.clone(),
                hash: proto::HashAlgorithm::Sha256.into(),
                digest: digest.to_vec(),
            })
            .await?;
        let signature = vec![Mpi::from_slice(&raw)].into();
        key.public
            .verify(SHA256, &digest, &signature)
            .map_err(|_| Status::data_loss("signer returned an invalid signature"))?;
        let [first, second, ..] = digest;
        let signature = Signature::from_config(config, [first, second], signature)
            .map_err(|_| Status::internal("could not construct OpenPGP signature packet"))?;
        Ok(Detached {
            key,
            state: Signed {
                packet: DetachedSignature::new(signature),
                digest,
            },
        })
    }
}

impl Detached<Signed> {
    /// Serializes a complete binary `.sig` packet, including its packet header.
    ///
    /// # Errors
    ///
    /// Returns an error if the signature packet cannot be serialized.
    pub fn to_binary(&self) -> Result<Vec<u8>, Status> {
        self.state
            .packet
            .to_bytes()
            .map_err(|_| Status::internal("could not serialize OpenPGP signature"))
    }

    /// Serializes a detached ASCII-armored `.asc` signature.
    ///
    /// # Errors
    ///
    /// Returns an error if the signature packet cannot be serialized.
    pub fn to_armored(&self) -> Result<String, Status> {
        self.state
            .packet
            .to_armored_string(Default::default())
            .map_err(|_| Status::internal("could not armor OpenPGP signature"))
    }

    /// Produces a cleartext-signed message, checking that the armored text matches the digest.
    ///
    /// # Errors
    ///
    /// Returns an error if the signature is not text, the text differs after normalization,
    /// or serialization fails. Use [`Detached::digest_cleartext`] for text with trailing whitespace.
    pub fn cleartext(self, text: &str) -> Result<String, Status> {
        let Signed {
            packet: DetachedSignature { signature },
            digest,
        } = self.state;
        let config = signature
            .config()
            .filter(|config| config.typ() == SignatureType::Text)
            .ok_or_else(|| {
                Status::invalid_argument("cleartext framing requires a text signature")
            })?;
        let text = cleartext_line_endings(text);
        let actual = signature_digest(config, Content::Cleartext(&text))
            .map_err(|_| Status::internal("could not hash OpenPGP cleartext"))?;
        if actual != digest {
            return Err(Status::invalid_argument(
                "cleartext does not match the signed digest",
            ));
        }
        CleartextSignedMessage::new_many(&text, |_| Ok(vec![signature]))
            .and_then(|message| message.to_armored_string(Default::default()))
            .map_err(|_| Status::internal("could not serialize OpenPGP cleartext"))
    }
}

fn cleartext_line_endings(text: &str) -> Cow<'_, str> {
    let mut bare_carriage_returns = text
        .match_indices('\r')
        .map(|(index, _)| index)
        .filter(|&index| text.as_bytes().get(index + 1) != Some(&b'\n'))
        .peekable();
    if bare_carriage_returns.peek().is_none() {
        return Cow::Borrowed(text);
    }

    // rPGP escapes lines at LF boundaries and appends a framing LF, so a terminal
    // bare CR would otherwise become part of the separator instead of the signed text.
    let mut canonical = String::with_capacity(text.len());
    let mut start = 0;
    for index in bare_carriage_returns {
        canonical.push_str(&text[start..index]);
        canonical.push('\n');
        start = index + 1;
    }
    canonical.push_str(&text[start..]);
    Cow::Owned(canonical)
}

/// Returns the newest verified self-certification for an unrevoked user ID.
#[must_use]
pub fn user_certification<'a>(key: &PublicKey, user: &'a SignedUser) -> Option<&'a Signature> {
    let mut newest: Option<&Signature> = None;
    for sig in &user.signatures {
        if !sig.is_certification()
            || sig
                .verify_certification(key, Tag::UserId, &user.id)
                .is_err()
        {
            continue;
        }
        if sig.typ() == Some(SignatureType::CertRevocation) {
            return None;
        }
        if sig.created().is_some() && newest.is_none_or(|old| old.created() <= sig.created()) {
            newest = Some(sig);
        }
    }
    newest
}

/// Returns the newest verified direct-key self-signature.
#[must_use]
pub fn direct_certification(cert: &SignedPublicKey) -> Option<&Signature> {
    cert.details
        .direct_signatures
        .iter()
        .filter(|sig| sig.created().is_some() && sig.verify_key(&cert.primary_key).is_ok())
        .max_by_key(|sig| sig.created())
}

fn signature_config(
    kind: SignatureType,
    algorithm: PublicKeyAlgorithm,
    created: u32,
    fingerprint: Fingerprint,
    issuer: KeyId,
) -> pgp::errors::Result<SignatureConfig> {
    let mut config = SignatureConfig::v4(kind, algorithm, SHA256);
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            created,
        )))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(fingerprint))?,
    ];
    config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(issuer))?];
    Ok(config)
}

enum Content<'a> {
    Binary(&'a [u8]),
    Text(&'a str),
    Cleartext(&'a str),
}

fn signature_digest(config: &SignatureConfig, content: Content<'_>) -> pgp::errors::Result<Digest> {
    let mut hasher = SHA256.new_hasher()?;
    match content {
        Content::Binary(data) => hasher.update(data),
        Content::Text(text) | Content::Cleartext(text) => {
            let trim = matches!(content, Content::Cleartext(_));
            for line in text.split_inclusive('\n') {
                let (line, ending) = match line.strip_suffix('\n') {
                    Some(line) => (line.strip_suffix('\r').unwrap_or(line), &b"\r\n"[..]),
                    None => (line, &b""[..]),
                };
                let line = if trim {
                    line.trim_end_matches([' ', '\t'])
                } else {
                    line
                };
                hasher.update(line.as_bytes());
                hasher.update(ending);
            }
        }
    }
    let len = config.hash_signature_data(&mut hasher)?;
    hasher.update(&config.trailer(len)?);
    let mut digest = Digest::default();
    hasher
        .finalize_into_reset(&mut digest)
        .map_err(|_| pgp::errors::Error::InvalidInput { backtrace: None })?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use pgp::line_writer::LineBreak;
    use pgp::normalize_lines::NormalizedReader;
    use proptest::prelude::*;

    use super::{
        Content, PublicKeyAlgorithm, SHA256, SignatureConfig, SignatureType, signature_digest,
    };

    proptest! {
        #[test]
        fn detached_text_hash_matches_rpgp_normalization(text in "(.|\\r|\\n){0,256}") {
            let config = SignatureConfig::v4(SignatureType::Text, PublicKeyAlgorithm::RSA, SHA256);
            let mut canonical = Vec::new();
            NormalizedReader::new(text.as_bytes(), LineBreak::Crlf)
                .read_to_end(&mut canonical)
                .expect("normalize text in rPGP");
            let actual = signature_digest(&config, Content::Text(&text))
                .expect("hash detached text");
            let expected = signature_digest(&config, Content::Binary(&canonical))
                .expect("hash canonical text bytes");
            prop_assert_eq!(actual, expected);
        }
    }
}
