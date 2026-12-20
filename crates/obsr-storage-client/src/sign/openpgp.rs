//! OpenPGP signing states: resolve parameters, compute a digest, obtain a verified signature.

use std::io::{self, Read, Write};
use std::sync::Arc;

use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::line_writer::LineBreak;
use pgp::normalize_lines::NormalizedReader;
use pgp::packet::{
    Packet, PacketParser, PublicKey, Signature, SignatureConfig, SignatureType, Subpacket,
    SubpacketData,
};
use pgp::ser::Serialize as _;
use pgp::types::{
    Fingerprint, KeyDetails as _, KeyId, KeyVersion, Mpi, SignedUser, Tag, Timestamp,
    VerifyingKey as _,
};
use sha2::{Digest as _, Sha256};
use tonic::Status;

use super::SignClient;
use super::proto;

mod stream;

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
    key: Arc<Key>,
    state: State,
}

#[derive(Debug)]
struct Key {
    id: i64,
    fingerprint: String,
    created: u32,
    public: SignedPublicKey,
    armored: String,
}

/// Validated parameters returned by the signer, ready to digest content.
#[derive(Clone, Debug)]
pub struct SigParams(SignatureConfig);

impl Clone for Detached<SigParams> {
    fn clone(&self) -> Self {
        Self {
            key: Arc::clone(&self.key),
            state: self.state.clone(),
        }
    }
}

/// Digest of the content and the OpenPGP signature metadata, ready to sign remotely.
#[derive(Debug)]
pub struct DigestReady {
    config: SignatureConfig,
    digest: Digest,
    cleartext_source: Option<Digest>,
}

/// A signature whose digest has been verified with the prepared public key.
#[derive(Debug)]
pub struct Signed {
    packet: DetachedSignature,
    digest: Digest,
    cleartext_source: Option<Digest>,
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
    /// Borrows the original ASCII-armored public certificate from the signer.
    #[must_use]
    pub fn armored_public_key(&self) -> &str {
        &self.key.armored
    }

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
            key: Arc::new(Key {
                id: response.key_id,
                fingerprint: response.fingerprint,
                created: response.created,
                public,
                armored: response.public_key,
            }),
            state: SigParams(config),
        })
    }

    /// Digests binary data byte for byte, without retaining the original content.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared signature is not binary or hashing fails.
    pub fn digest(self, data: &[u8]) -> Result<Detached<DigestReady>, Status> {
        self.require_type(SignatureType::Binary)?;
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = stream::finish(hasher, &self.state.0)?;
        Ok(self.with_digest(digest, None))
    }

    /// Streams binary data into the digest. Use on a blocking thread for files.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared signature is not binary or reading or hashing fails.
    pub fn digest_reader(self, data: &mut impl Read) -> Result<Detached<DigestReady>, Status> {
        self.require_type(SignatureType::Binary)?;
        let digest = stream::binary_digest(&self.state.0, data)?;
        Ok(self.with_digest(digest, None))
    }

    /// Digests UTF-8 text with CRLF line endings for an OpenPGP detached text signature.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared signature is not text or hashing fails.
    pub fn digest_text(self, text: &str) -> Result<Detached<DigestReady>, Status> {
        self.require_type(SignatureType::Text)?;
        let mut normalized = NormalizedReader::new(text.as_bytes(), LineBreak::Crlf);
        let digest = stream::binary_digest(&self.state.0, &mut normalized)?;
        Ok(self.with_digest(digest, Some(Sha256::digest(text).into())))
    }

    /// Digests UTF-8 text for cleartext armor, ignoring spaces and tabs at line ends.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared signature is not text or hashing fails.
    pub fn digest_cleartext(self, text: &str) -> Result<Detached<DigestReady>, Status> {
        self.digest_cleartext_reader(&mut text.as_bytes())
    }

    /// Digests a UTF-8 reader for cleartext armor without retaining any lines.
    ///
    /// # Errors
    ///
    /// Returns an error if the prepared signature is not text, the input is not valid UTF-8, or
    /// reading or hashing fails.
    pub fn digest_cleartext_reader(
        self,
        text: &mut impl Read,
    ) -> Result<Detached<DigestReady>, Status> {
        self.require_type(SignatureType::Text)?;
        let (digest, source) = stream::cleartext_digest(&self.state.0, text, &mut io::sink())?;
        Ok(self.with_digest(digest, Some(source)))
    }

    fn require_type(&self, kind: SignatureType) -> Result<(), Status> {
        if self.state.0.typ() != kind {
            return Err(Status::invalid_argument(
                "incompatible OpenPGP signature type",
            ));
        }
        Ok(())
    }

    fn with_digest(
        self,
        digest: Digest,
        cleartext_source: Option<Digest>,
    ) -> Detached<DigestReady> {
        Detached {
            key: self.key,
            state: DigestReady {
                config: self.state.0,
                digest,
                cleartext_source,
            },
        }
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
            state:
                DigestReady {
                    config,
                    digest,
                    cleartext_source,
                },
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
                cleartext_source,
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
    /// Returns an error if the signature is not text, the original text differs,
    /// or serialization fails. Use [`Detached::digest_cleartext`] for text with trailing whitespace.
    pub fn cleartext(self, text: &str) -> Result<String, Status> {
        let mut output = Vec::new();
        self.write_cleartext(&mut text.as_bytes(), &mut output)?;
        String::from_utf8(output)
            .map_err(|_| Status::internal("invalid OpenPGP cleartext encoding"))
    }

    /// Writes cleartext armor while rechecking the exact input and its signed digest.
    ///
    /// The writer should be private until this call succeeds: on error it may contain a header
    /// and partial body. The signature block is only appended after the comparison succeeds.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid UTF-8, a signature type or digest mismatch, or I/O failure.
    pub fn write_cleartext(
        &self,
        text: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), Status> {
        let config = self
            .state
            .packet
            .signature
            .config()
            .filter(|config| config.typ() == SignatureType::Text)
            .ok_or_else(|| {
                Status::invalid_argument("cleartext framing requires a text signature")
            })?;
        stream::write_cleartext(
            output,
            b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n",
        )?;
        let (actual, source) = stream::cleartext_digest(config, text, output)?;
        if actual != self.state.digest || Some(source) != self.state.cleartext_source {
            return Err(Status::invalid_argument(
                "cleartext does not match the signed input",
            ));
        }
        stream::write_cleartext(output, b"\n")?;
        self.state
            .packet
            .to_armored_writer(output, Default::default())
            .map_err(|_| Status::internal("could not serialize OpenPGP cleartext"))
    }
}

/// Independently verifies one binary detached signature against a reader and a pinned key.
///
/// `public_key` contains the ASCII-armored certificate; the expected fingerprint is ungrouped hex.
///
/// # Errors
///
/// Returns an error on malformed input, signature or fingerprint mismatch, or read failure.
pub fn verify_binary_detached(
    source: &mut impl Read,
    signature: &[u8],
    public_key: &str,
    expected_fingerprint: &str,
) -> Result<(), Status> {
    let public = verification_key(public_key, expected_fingerprint)?;
    verify_binary_detached_with_key(source, signature, &public)
}

/// Independently verifies one binary detached signature with an already pinned certificate.
///
/// The caller must select the certificate for the expected signer, not from the signature.
///
/// # Errors
///
/// Returns an error on malformed input, signature mismatch, or read failure.
pub fn verify_binary_detached_with_key(
    source: &mut impl Read,
    signature: &[u8],
    key: &SignedPublicKey,
) -> Result<(), Status> {
    let mut packets = PacketParser::new(signature);
    let Some(Ok(Packet::Signature(packet))) = packets.next() else {
        return Err(Status::data_loss("invalid binary OpenPGP signature"));
    };
    if !packets.into_inner().is_empty() {
        return Err(Status::data_loss("trailing data after OpenPGP signature"));
    }
    verify_detached(source, &packet, key)
}

/// Independently verifies an ASCII-armored detached binary signature against a reader.
///
/// # Errors
///
/// Returns an error on malformed input, signature or fingerprint mismatch, or read failure.
pub fn verify_armored_detached(
    source: &mut impl Read,
    signature: &str,
    public_key: &str,
    expected_fingerprint: &str,
) -> Result<(), Status> {
    let public = verification_key(public_key, expected_fingerprint)?;
    let (packet, _) = DetachedSignature::from_string(signature)
        .map_err(|_| Status::data_loss("invalid armored OpenPGP signature"))?;
    verify_detached(source, &packet.signature, &public)
}

fn verification_key(
    public_key: &str,
    expected_fingerprint: &str,
) -> Result<SignedPublicKey, Status> {
    let (public, _) = SignedPublicKey::from_armor_single(public_key.as_bytes())
        .map_err(|_| Status::data_loss("invalid OpenPGP verification key"))?;
    let fingerprint = public.fingerprint();
    if !fingerprint
        .to_string()
        .eq_ignore_ascii_case(expected_fingerprint)
    {
        return Err(Status::data_loss(
            "OpenPGP verification key fingerprint mismatch",
        ));
    }
    Ok(public)
}

fn verify_detached(
    source: &mut impl Read,
    signature: &Signature,
    public: &SignedPublicKey,
) -> Result<(), Status> {
    if signature.typ() != Some(SignatureType::Binary) || signature.hash_alg() != Some(SHA256) {
        return Err(Status::data_loss(
            "unsupported detached OpenPGP signature parameters",
        ));
    }
    signature
        .verify(public, source)
        .map_err(|error| match error {
            pgp::errors::Error::IO { .. } => {
                Status::internal(format!("reading OpenPGP verification input: {error}"))
            }
            _ => Status::data_loss("detached OpenPGP signature did not verify"),
        })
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
