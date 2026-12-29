//! Signing and verification of version-one job capability tokens.

use std::collections::{HashMap, hash_map::Entry};
use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{
    Signature, Signer as _, SigningKey, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use prost::Message;
use thiserror::Error;

use crate::worker::v1::{BinaryGrant, CapabilityClaims, SourceGrant};

/// gRPC metadata key for the capability token, separate from OIDC authentication.
pub const CAPABILITY_METADATA_KEY: &str = "obsr-capability";

const PREFIX: &str = "obsrcap.v1.";
const MAX_TOKEN_BYTES: usize = 8 * 1024;
const MAX_TTL_SECONDS: u64 = 24 * 60 * 60;
const MAX_GRANTS: usize = 256;
const CLOCK_SKEW_SECONDS: u64 = 30;
const ENCODED_SIGNATURE_LEN: usize = (Signature::BYTE_SIZE * 8).div_ceil(6);
// Excludes the key ID and claims; includes both separators after PREFIX.
const FRAMING_LEN: usize = PREFIX.len() + 2 + ENCODED_SIGNATURE_LEN;

/// An opaque bearer token. Its wire value is deliberately omitted from `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct CapabilityToken(String);

impl CapabilityToken {
    /// Borrows the wire value for transport. Do not log it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Takes the wire value for transport without copying it. Do not log it.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Debug for CapabilityToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CapabilityToken([redacted])")
    }
}

/// A bearer token wire value failed the lexical checks for transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("malformed capability token")]
pub struct MalformedCapability;

impl TryFrom<String> for CapabilityToken {
    type Error = MalformedCapability;

    /// Wraps a received token for transport without parsing or verifying it.
    ///
    /// # Errors
    ///
    /// Returns [`MalformedCapability`] if the wire value does not start with
    /// `obsrcap.`, exceeds 8 KiB, or contains bytes outside `[A-Za-z0-9._-]`.
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        if wire.len() > MAX_TOKEN_BYTES
            || !wire.starts_with("obsrcap.")
            || !wire
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(MalformedCapability);
        }
        Ok(Self(wire))
    }
}

/// A configuration error while loading capability keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The key ID is not representable in the v1 envelope.
    #[error("invalid capability key id")]
    InvalidKeyId,
    /// The PEM input is not an Ed25519 PKCS#8 private key.
    #[error("invalid capability private key")]
    InvalidPrivateKey,
    /// The PEM input is not an acceptable Ed25519 public key.
    #[error("invalid capability public key")]
    InvalidPublicKey,
    /// More than one keyring entry uses the same key ID.
    #[error("duplicate capability key id")]
    DuplicateKeyId,
}

/// Why the supplied claims could not be issued as a v1 capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IssueError {
    /// The claims violate v1 job, lifetime, or grant constraints.
    #[error("invalid capability claims")]
    InvalidClaims,
    /// The resulting wire value would exceed the v1 token size limit.
    #[error("capability token exceeds the size limit")]
    TokenTooLong,
}

/// A dispatcher-only capability issuer backed by one Ed25519 signing key.
pub struct CapabilitySigner {
    kid: String,
    key: SigningKey,
}

impl CapabilitySigner {
    /// Loads an Ed25519 signing key from unencrypted PKCS#8 PEM.
    ///
    /// The key ID must be nonempty ASCII matching `[A-Za-z0-9_-]+` and must
    /// fit in the token envelope.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError`] for an invalid key ID or private key.
    pub fn from_pkcs8_pem(kid: &str, pem: &str) -> Result<Self, KeyError> {
        if !valid_kid(kid) {
            return Err(KeyError::InvalidKeyId);
        }
        let key = SigningKey::from_pkcs8_pem(pem).map_err(|_| KeyError::InvalidPrivateKey)?;
        Ok(Self {
            kid: kid.to_owned(),
            key,
        })
    }

    /// Issues a v1 capability from claims whose timestamps are Unix seconds.
    ///
    /// The caller chooses the validity window; this method does not read a clock.
    ///
    /// # Errors
    ///
    /// Returns [`IssueError`] if the claims violate v1 limits or the token
    /// would be too large.
    pub fn issue(&self, claims: &CapabilityClaims) -> Result<CapabilityToken, IssueError> {
        if !valid_claims(claims) {
            return Err(IssueError::InvalidClaims);
        }

        let overhead = FRAMING_LEN + self.kid.len();
        let claims_len = encoded_claims_len(claims, self.kid.len())?;

        let mut token = String::with_capacity(overhead + claims_len);
        token.push_str(PREFIX);
        token.push_str(&self.kid);
        token.push('.');
        URL_SAFE_NO_PAD.encode_string(claims.encode_to_vec(), &mut token);
        let signature = self.key.sign(token.as_bytes());
        token.push('.');
        URL_SAFE_NO_PAD.encode_string(signature.to_bytes(), &mut token);
        Ok(CapabilityToken(token))
    }
}

impl fmt::Debug for CapabilitySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilitySigner").finish_non_exhaustive()
    }
}

/// The token could not be verified. Map these failures to HTTP 401.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// The wire value exceeds the v1 token size limit.
    #[error("capability token exceeds the size limit")]
    TokenTooLong,
    /// The envelope or its base64url encoding is not valid v1 syntax.
    #[error("malformed capability token")]
    MalformedToken,
    /// The key ID is not configured in the verifier.
    #[error("unknown capability key id")]
    UnknownKeyId,
    /// The token did not verify with the named key.
    #[error("invalid capability signature")]
    InvalidSignature,
    /// The signed payload is not a valid v1 claims message.
    #[error("invalid capability claims")]
    InvalidClaims,
    /// The current time precedes the validity window beyond the allowed skew.
    #[error("capability token is not yet valid")]
    NotYetValid,
    /// The current time exceeds the validity window beyond the allowed skew.
    #[error("capability token has expired")]
    Expired,
}

/// A verifier holding only public keys, including overlapping keys during rotation.
#[derive(Debug, Clone)]
pub struct CapabilityKeyring {
    keys: HashMap<String, VerifyingKey>,
}

impl CapabilityKeyring {
    /// Loads `(kid, pem)` entries containing Ed25519 SubjectPublicKeyInfo PEM.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError`] if entries contain invalid or duplicate key IDs
    /// or a malformed or weak public key.
    pub fn from_pem_entries<K, P>(
        entries: impl IntoIterator<Item = (K, P)>,
    ) -> Result<Self, KeyError>
    where
        K: Into<String>,
        P: AsRef<str>,
    {
        let mut keys = HashMap::new();
        for (kid, pem) in entries {
            let kid = kid.into();
            if !valid_kid(&kid) {
                return Err(KeyError::InvalidKeyId);
            }
            let Entry::Vacant(entry) = keys.entry(kid) else {
                return Err(KeyError::DuplicateKeyId);
            };
            let key = VerifyingKey::from_public_key_pem(pem.as_ref())
                .map_err(|_| KeyError::InvalidPublicKey)?;
            if key.is_weak() {
                return Err(KeyError::InvalidPublicKey);
            }
            entry.insert(key);
        }
        Ok(Self { keys })
    }

    /// Verifies a v1 token for the supplied Unix time in seconds.
    ///
    /// A skew of up to 30 seconds is accepted on either side of the validity
    /// window. Verification does not check live job or lease state.
    ///
    /// # Errors
    ///
    /// Returns [`VerifyError`] for an oversized, malformed, unauthenticated,
    /// or out-of-window token, or for invalid signed claims.
    pub fn verify(&self, token: &str, now: u64) -> Result<VerifiedCapability, VerifyError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(VerifyError::TokenTooLong);
        }
        let (signed, signature) = token.rsplit_once('.').ok_or(VerifyError::MalformedToken)?;
        let (kid, claims) = signed
            .strip_prefix(PREFIX)
            .and_then(|body| body.split_once('.'))
            .ok_or(VerifyError::MalformedToken)?;
        if !valid_kid(kid)
            || claims.is_empty()
            || claims.contains('.')
            || signature.len() != ENCODED_SIGNATURE_LEN
        {
            return Err(VerifyError::MalformedToken);
        }
        let key = self.keys.get(kid).ok_or(VerifyError::UnknownKeyId)?;

        let mut signature_bytes = [0; Signature::BYTE_SIZE];
        URL_SAFE_NO_PAD
            .decode_slice(signature, &mut signature_bytes)
            .map_err(|_| VerifyError::MalformedToken)?;
        let signature = Signature::from_bytes(&signature_bytes);
        key.verify_strict(signed.as_bytes(), &signature)
            .map_err(|_| VerifyError::InvalidSignature)?;

        // Authenticate the original ASCII string before decoding its claims.
        let payload = URL_SAFE_NO_PAD
            .decode(claims)
            .map_err(|_| VerifyError::MalformedToken)?;
        // Unknown protobuf fields are ignored. Only add grants to v1; any new
        // constraint requires a token version that old verifiers will reject.
        let claims =
            CapabilityClaims::decode(payload.as_slice()).map_err(|_| VerifyError::InvalidClaims)?;
        if !valid_claims(&claims) {
            return Err(VerifyError::InvalidClaims);
        }
        if claims.issued_at.saturating_sub(now) > CLOCK_SKEW_SECONDS {
            return Err(VerifyError::NotYetValid);
        }
        let capability = VerifiedCapability { claims };
        if capability.is_expired(now) {
            return Err(VerifyError::Expired);
        }
        Ok(capability)
    }
}

fn valid_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() < MAX_TOKEN_BYTES - FRAMING_LEN
        && kid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn encoded_claims_len(
    claims: &CapabilityClaims,
    kid_len: usize,
) -> Result<usize, IssueError> {
    base64::encoded_len(claims.encoded_len(), false)
        .filter(|&len| len <= MAX_TOKEN_BYTES - (FRAMING_LEN + kid_len))
        .ok_or(IssueError::TokenTooLong)
}

pub(crate) fn valid_claims(claims: &CapabilityClaims) -> bool {
    claims.job_id != 0
        && claims.attempt != 0
        && claims.lease_id != 0
        && claims.sources.len() + claims.binaries.len() + claims.layers.len() + claims.caches.len()
            <= MAX_GRANTS
        && claims
            .layers
            .iter()
            .all(|grant| !grant.project.is_empty() && grant.snapshot_id > 0)
        && claims
            .caches
            .iter()
            .all(|grant| grant.domain > 0 && (grant.read || grant.write))
        && claims
            .not_after
            .checked_sub(claims.issued_at)
            .is_some_and(|ttl| ttl <= MAX_TTL_SECONDS)
}

/// A parsed, authenticated capability, valid at the time supplied to verification.
pub struct VerifiedCapability {
    claims: CapabilityClaims,
}

impl VerifiedCapability {
    /// Returns the signed job, attempt, and lease identifiers.
    #[must_use]
    pub fn lease(&self) -> (u64, u32, u64) {
        (
            self.claims.job_id,
            self.claims.attempt,
            self.claims.lease_id,
        )
    }

    /// Checks expiry at Unix time `now` in seconds, including verifier clock skew.
    #[must_use]
    pub fn is_expired(&self, now: u64) -> bool {
        now.saturating_sub(self.not_after()) > CLOCK_SKEW_SECONDS
    }

    /// Signed expiry in Unix seconds, without verifier clock-skew tolerance.
    #[must_use]
    pub fn not_after(&self) -> u64 {
        self.claims.not_after
    }

    /// Returns the worker ID asserted by the issuer, not a live identity check.
    #[must_use]
    pub fn worker_id(&self) -> &str {
        &self.claims.worker_id
    }

    /// Whether the issuer granted ProjectBoot failure reporting for this lease.
    #[must_use]
    pub fn project_boot_capable(&self) -> bool {
        self.claims.project_boot_capable
    }

    /// Checks that the token covers the requested job and attempt.
    ///
    /// # Errors
    ///
    /// Returns [`AccessDenied`] if either value differs from the signed claims.
    pub fn ensure_job(&self, job_id: u64, attempt: u32) -> Result<(), AccessDenied> {
        if self.claims.job_id != job_id || self.claims.attempt != attempt {
            return Err(AccessDenied);
        }
        Ok(())
    }

    /// Checks that the token covers the job, attempt, and authoritative lease ID.
    ///
    /// The caller supplies the lease generation from current service state.
    ///
    /// # Errors
    ///
    /// Returns [`AccessDenied`] if any value differs from the signed claims.
    pub fn ensure_lease(
        &self,
        job_id: u64,
        attempt: u32,
        lease_id: u64,
    ) -> Result<(), AccessDenied> {
        self.ensure_job(job_id, attempt)?;
        if self.claims.lease_id != lease_id {
            return Err(AccessDenied);
        }
        Ok(())
    }

    /// Checks whether the exact storage access is included in the capability.
    ///
    /// # Errors
    ///
    /// Returns [`AccessDenied`] for access outside the signed grants or incoming
    /// path for this job attempt.
    pub fn authorize(&self, access: &StorageAccess<'_>) -> Result<(), AccessDenied> {
        let allowed = match *access {
            StorageAccess::ReadSource {
                project,
                package,
                srcmd5,
            } => self.claims.sources.iter().any(|grant: &SourceGrant| {
                grant.project == project && grant.package == package && grant.srcmd5 == srcmd5
            }),
            StorageAccess::ReadBinary {
                project,
                repository,
                arch,
            } => self.claims.binaries.iter().any(|grant: &BinaryGrant| {
                grant.project == project && grant.repository == repository && grant.arch == arch
            }),
            StorageAccess::WriteIncoming { job_id, attempt } => {
                return self.ensure_job(job_id, attempt);
            }
            StorageAccess::ReadLayer {
                project,
                snapshot_id,
            } => self
                .claims
                .layers
                .iter()
                .any(|grant| grant.project == project && grant.snapshot_id == snapshot_id),
            StorageAccess::ReadCache { domain } => self
                .claims
                .caches
                .iter()
                .any(|grant| grant.domain == domain && grant.read),
            StorageAccess::WriteCache { domain } => self
                .claims
                .caches
                .iter()
                .any(|grant| grant.domain == domain && grant.write),
        };
        allowed.then_some(()).ok_or(AccessDenied)
    }
}

impl fmt::Debug for VerifiedCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCapability").finish_non_exhaustive()
    }
}

/// A storage operation requiring authorization by a verified capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StorageAccess<'a> {
    /// Reads inputs from one exact source revision.
    ReadSource {
        /// Project name.
        project: &'a str,
        /// Source package name.
        package: &'a str,
        /// Source revision's `srcmd5`.
        srcmd5: &'a str,
    },
    /// Reads inputs from one exact project, repository, and architecture.
    ReadBinary {
        /// Project name.
        project: &'a str,
        /// Repository name.
        repository: &'a str,
        /// Target architecture.
        arch: &'a str,
    },
    /// Writes to the incoming area owned by one job attempt.
    WriteIncoming {
        /// Job ID.
        job_id: u64,
        /// Attempt number.
        attempt: u32,
    },
    /// Reads one immutable snapshot owned by the named Layer project.
    ReadLayer {
        /// Layer project.
        project: &'a str,
        /// Stable snapshot ID, not the current snapshot alias or Git ref.
        snapshot_id: i64,
    },
    /// Reads an object in one exact cache trust domain.
    ReadCache {
        /// Cache trust domain ID.
        domain: i64,
    },
    /// Creates an object in one exact cache trust domain.
    WriteCache {
        /// Cache trust domain ID.
        domain: i64,
    },
}

/// The verified capability does not cover the requested access. Map to HTTP 403.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("capability does not grant this access")]
pub struct AccessDenied;

#[cfg(test)]
mod tests;
