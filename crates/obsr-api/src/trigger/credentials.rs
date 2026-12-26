//! Operation token issuance, encryption, and request authentication.

use anyhow::Context;
use aws_lc_rs::{hmac, rand};
use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use obsr_config::sections::TriggerTokensConfig;
use obsr_db::auth::trigger_tokens::{
    MessageDigest, PgTriggerTokens, SealedToken, TokenDigest, TokenSeal, TokenState, TriggerError,
    TriggerTarget, TriggerToken, TriggerTokenRepository,
};
use obsr_model::types::{TriggerOperation, TriggerTokenId};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::{bad_request, invalid, storage};
use crate::{aead, error::ApiError};

const RANDOM_LEN: usize = 32;
const TOKEN_LEN: usize = 43; // 32 random bytes encoded as unpadded base64url.
const SEALED_LEN: usize = TOKEN_LEN + aead::TAG_LEN;
const DIGEST_LEN: usize = 32;
const AAD_DOMAIN: &[u8] = b"obsr-trigger-token\x01";
const AAD_LEN: usize = AAD_DOMAIN.len() + 8 + 8 + 1 + 1 + 8;

#[derive(Debug)]
struct Entry {
    kid: String,
    cipher: aead::Key,
}

/// Independent encryption keys for operation tokens. Only the active key seals new values.
#[derive(Debug)]
pub(crate) struct Keys {
    entries: Vec<Entry>,
    active: usize,
}

impl Keys {
    /// Initialize the ring from loaded private key files.
    pub(crate) fn new(config: &TriggerTokensConfig) -> anyhow::Result<Self> {
        let mut entries = Vec::with_capacity(config.keys.len());
        for (index, key) in config.keys.iter().enumerate() {
            let bytes = key
                .decode()
                .with_context(|| format!("invalid trigger encryption key at index {index}"))?;
            let cipher = aead::Key::new(&bytes)
                .map_err(|_| anyhow::anyhow!("could not initialize trigger encryption key"))?;
            entries.push(Entry {
                kid: key.kid.clone(),
                cipher,
            });
        }
        let active = entries
            .iter()
            .position(|entry| entry.kid == config.active_kid)
            .context("active trigger encryption key is missing")?;
        Ok(Self { entries, active })
    }

    pub(crate) fn contains(&self, kid: &str) -> bool {
        self.entry(kid).is_some()
    }

    /// Generate the one-time plaintext and its two independently stored representations.
    pub(crate) fn issue(
        &self,
        id: TriggerTokenId,
        owner: i64,
        operation: TriggerOperation,
        binding: Option<TriggerTarget>,
    ) -> Result<(String, TokenDigest, TokenSeal), ApiError> {
        let scope = Scope {
            id,
            owner,
            operation,
            binding,
        };
        let mut bytes = [0; RANDOM_LEN];
        rand::fill(&mut bytes)
            .map_err(|_| ApiError::internal("could not generate trigger token randomness"))?;
        let value = URL_SAFE_NO_PAD.encode(bytes);
        let digest = TokenDigest(Sha256::digest(value.as_bytes()).into());
        let seal = self.seal(scope, value.as_bytes())?;
        Ok((value, digest, seal))
    }

    /// Re-encrypt with the active key without changing the user's existing credential.
    pub(crate) fn reseal(&self, sealed: &SealedToken) -> Result<TokenSeal, ApiError> {
        let scope = Scope::from(&sealed.token);
        let mut buffer = [0; SEALED_LEN];
        let plaintext = self
            .open(scope, &sealed.seal, &mut buffer)
            .ok_or_else(|| storage(TriggerError::Storage))?;
        self.seal(scope, plaintext)
    }

    fn entry(&self, kid: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.kid == kid)
    }

    fn seal(&self, scope: Scope, plaintext: &[u8]) -> Result<TokenSeal, ApiError> {
        let key = &self.entries[self.active];
        let mut ciphertext = Vec::with_capacity(SEALED_LEN);
        ciphertext.extend_from_slice(plaintext);
        let (nonce, tag) = key
            .cipher
            .seal(&scope.aad(), &mut ciphertext)
            .map_err(|_| ApiError::internal("could not seal trigger token"))?;
        ciphertext.extend_from_slice(tag.as_ref());
        Ok(TokenSeal {
            ciphertext,
            nonce,
            key_id: key.kid.clone(),
        })
    }

    fn open<'buf>(
        &self,
        scope: Scope,
        seal: &TokenSeal,
        buffer: &'buf mut [u8; SEALED_LEN],
    ) -> Option<&'buf [u8]> {
        let ciphertext: &[u8; SEALED_LEN] = seal.ciphertext.as_slice().try_into().ok()?;
        let key = self.entry(&seal.key_id)?;
        buffer.copy_from_slice(ciphertext);
        key.cipher.open(&scope.aad(), seal.nonce, buffer).ok()
    }
}

#[derive(Clone, Copy)]
struct Scope {
    id: TriggerTokenId,
    owner: i64,
    operation: TriggerOperation,
    binding: Option<TriggerTarget>,
}

impl From<&TriggerToken> for Scope {
    fn from(token: &TriggerToken) -> Self {
        Self {
            id: token.id,
            owner: token.owner_id,
            operation: token.operation,
            binding: token.binding,
        }
    }
}

impl Scope {
    fn aad(self) -> [u8; AAD_LEN] {
        // Stable binary codes and fixed-width fields are part of the v1 seal format.
        let operation = match self.operation {
            TriggerOperation::Rebuild => 1,
            TriggerOperation::Runservice => 2,
            TriggerOperation::Release => 3,
            TriggerOperation::Scmsync => 4,
        };
        let (binding, target): (_, i64) = match self.binding {
            None => (0, 0),
            Some(TriggerTarget::Package(id)) => (1, id),
            Some(TriggerTarget::Project(id)) => (2, id),
        };
        let fields: [&[u8]; 6] = [
            AAD_DOMAIN,
            &self.id.get().to_be_bytes(),
            &self.owner.to_be_bytes(),
            &[operation],
            &[binding],
            &target.to_be_bytes(),
        ];
        let mut aad = [0; AAD_LEN];
        let mut remaining = aad.as_mut_slice();
        for field in fields {
            let (part, tail) = remaining.split_at_mut(field.len());
            part.copy_from_slice(field);
            remaining = tail;
        }
        aad
    }
}

/// Verify credentials without assigning a login identity or admitting an invocation.
pub(crate) async fn authenticate(
    keys: &Keys,
    pool: &PgPool,
    headers: &HeaderMap,
    id: Option<TriggerTokenId>,
    body: &[u8],
) -> Result<(TriggerToken, Option<MessageDigest>), ApiError> {
    let credential = Credential::parse(headers, id)?;
    let mut conn = pool
        .acquire()
        .await
        .map_err(|_| storage(TriggerError::Storage))?;
    let (token, signed) = match credential {
        Credential::Bearer(digest) => {
            let token = PgTriggerTokens
                .lookup(&mut conn, digest)
                .await
                .map_err(storage)?
                .ok_or_else(invalid)?;
            (token, false)
        }
        Credential::Signed { id, mac } => {
            let sealed = PgTriggerTokens
                .sealed(&mut conn, id)
                .await
                .map_err(storage)?
                .ok_or_else(invalid)?;
            // HMAC may process a large body; don't hold a database connection while hashing.
            drop(conn);
            let mut buffer = [0; SEALED_LEN];
            let secret = keys
                .open(Scope::from(&sealed.token), &sealed.seal, &mut buffer)
                .ok_or_else(invalid)?;
            hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, secret), body, &mac)
                .map_err(|_| invalid())?;
            (sealed.token, true)
        }
    };

    match token.state {
        TokenState::Enabled => Ok((
            token,
            signed.then(|| MessageDigest(Sha256::digest(body).into())),
        )),
        TokenState::Disabled => Err(storage(TriggerError::Disabled)),
        TokenState::Revoked => Err(invalid()),
    }
}

enum Credential {
    Bearer(TokenDigest),
    Signed {
        id: TriggerTokenId,
        mac: [u8; DIGEST_LEN],
    },
}

#[derive(Clone, Copy)]
enum HeaderKind {
    Authorization,
    GitLab,
    Signature,
}

impl Credential {
    fn parse(headers: &HeaderMap, id: Option<TriggerTokenId>) -> Result<Self, ApiError> {
        let mut selected = None;
        for (name, kind) in [
            ("authorization", HeaderKind::Authorization),
            ("x-gitlab-token", HeaderKind::GitLab),
            ("x-obs-signature", HeaderKind::Signature),
            ("x-hub-signature-256", HeaderKind::Signature),
            ("x-pagure-signature-256", HeaderKind::Signature),
        ] {
            let mut values = headers.get_all(name).iter();
            if let Some(value) = values.next() {
                if values.next().is_some() || selected.is_some() {
                    return Err(bad_request());
                }
                selected = Some((kind, value));
            }
        }
        let (kind, value) = selected.ok_or_else(bad_request)?;
        let value = value.to_str().map_err(|_| bad_request())?;
        match (kind, id) {
            (HeaderKind::Authorization, None) => {
                let (scheme, token) = value.split_once(' ').ok_or_else(bad_request)?;
                if !scheme.eq_ignore_ascii_case("Token") {
                    return Err(bad_request());
                }
                Self::bearer(token.trim_start_matches(' '))
            }
            (HeaderKind::GitLab, None) => Self::bearer(value),
            (HeaderKind::Signature, Some(id)) => Ok(Self::Signed {
                id,
                mac: parse_mac(value).ok_or_else(bad_request)?,
            }),
            _ => Err(bad_request()),
        }
    }

    fn bearer(value: &str) -> Result<Self, ApiError> {
        bearer_digest(value).map(Self::Bearer)
    }
}

pub(crate) fn bearer_digest(value: &str) -> Result<TokenDigest, ApiError> {
    if value.is_empty() {
        return Err(bad_request());
    }
    if value.len() != TOKEN_LEN {
        return Err(invalid());
    }
    Ok(TokenDigest(Sha256::digest(value.as_bytes()).into()))
}

fn parse_mac(value: &str) -> Option<[u8; DIGEST_LEN]> {
    let hex = value.strip_prefix("sha256=")?.as_bytes();
    if hex.len() != DIGEST_LEN * 2 {
        return None;
    }
    let mut mac = [0; DIGEST_LEN];
    for (&[high, low], byte) in hex.as_chunks::<2>().0.iter().zip(&mut mac) {
        *byte = hex_digit(high)? << 4 | hex_digit(low)?;
    }
    Some(mac)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderValue, StatusCode};

    use super::*;

    const SIGNATURE: HeaderValue = HeaderValue::from_static(
        "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );

    fn scope() -> Scope {
        Scope {
            id: TriggerTokenId::try_from(13).expect("positive ID"),
            owner: 17,
            operation: TriggerOperation::Rebuild,
            binding: Some(TriggerTarget::Package(19)),
        }
    }

    #[test]
    fn v1_seal_scope_bytes_remain_stable() {
        let package = scope();
        let unbound = Scope {
            operation: TriggerOperation::Runservice,
            binding: None,
            ..package
        };
        let project = Scope {
            operation: TriggerOperation::Scmsync,
            binding: Some(TriggerTarget::Project(19)),
            ..package
        };
        assert_eq!(
            &package.aad(),
            b"obsr-trigger-token\x01\0\0\0\0\0\0\0\x0d\0\0\0\0\0\0\0\x11\x01\x01\0\0\0\0\0\0\0\x13"
        );
        assert_eq!(
            &unbound.aad(),
            b"obsr-trigger-token\x01\0\0\0\0\0\0\0\x0d\0\0\0\0\0\0\0\x11\x02\x00\0\0\0\0\0\0\0\0"
        );
        assert_eq!(
            &Scope {
                operation: TriggerOperation::Release,
                ..package
            }
            .aad(),
            b"obsr-trigger-token\x01\0\0\0\0\0\0\0\x0d\0\0\0\0\0\0\0\x11\x03\x01\0\0\0\0\0\0\0\x13"
        );
        assert_eq!(
            &project.aad(),
            b"obsr-trigger-token\x01\0\0\0\0\0\0\0\x0d\0\0\0\0\0\0\0\x11\x04\x02\0\0\0\0\0\0\0\x13"
        );
    }

    fn keys(active: usize, entries: &[(&str, u8)]) -> Keys {
        Keys {
            active,
            entries: entries
                .iter()
                .map(|&(kid, byte)| Entry {
                    kid: kid.to_owned(),
                    cipher: aead::Key::new(&[byte; 32]).expect("initialize fixture key"),
                })
                .collect(),
        }
    }

    #[test]
    fn seal_authenticates_every_scope_field_and_the_ciphertext() {
        let keys = keys(0, &[("current", 1)]);
        let scope = scope();
        let (value, _, mut seal) = keys
            .issue(scope.id, scope.owner, scope.operation, scope.binding)
            .expect("issue credential");
        let mut buffer = [0; SEALED_LEN];
        assert!(keys.open(scope, &seal, &mut buffer) == Some(value.as_bytes()));
        for moved in [
            Scope {
                id: TriggerTokenId::try_from(14).expect("positive ID"),
                ..scope
            },
            Scope { owner: 20, ..scope },
            Scope {
                operation: TriggerOperation::Release,
                ..scope
            },
            Scope {
                binding: Some(TriggerTarget::Package(20)),
                ..scope
            },
            Scope {
                binding: Some(TriggerTarget::Project(19)),
                ..scope
            },
            Scope {
                binding: None,
                ..scope
            },
        ] {
            assert!(keys.open(moved, &seal, &mut buffer).is_none());
        }
        seal.nonce[0] ^= 1;
        assert!(keys.open(scope, &seal, &mut buffer).is_none());
        seal.nonce[0] ^= 1;
        seal.ciphertext[SEALED_LEN - 1] ^= 1;
        assert!(keys.open(scope, &seal, &mut buffer).is_none());
    }

    #[test]
    fn rotation_requires_the_selected_key_without_changing_the_hmac_secret() {
        let old = keys(0, &[("old", 1)]);
        let new = keys(0, &[("new", 2)]);
        let both = keys(1, &[("old", 1), ("new", 2)]);
        let scope = scope();
        let (secret, _, original) = old
            .issue(scope.id, scope.owner, scope.operation, scope.binding)
            .expect("issue with previous key");
        let mut buffer = [0; SEALED_LEN];
        assert!(new.open(scope, &original, &mut buffer).is_none());
        let opened = both
            .open(scope, &original, &mut buffer)
            .expect("previous key remains readable");
        let resealed = both.seal(scope, opened).expect("seal with active key");
        assert!(old.open(scope, &resealed, &mut buffer).is_none());
        let opened = new
            .open(scope, &resealed, &mut buffer)
            .expect("new key can open the rotated credential");
        let body = b"{\"action\":\"push\"}\n";
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()), body);
        assert!(
            hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, opened),
                body,
                tag.as_ref()
            )
            .is_ok()
        );
    }

    #[test]
    fn accepts_the_hmac_sha256_wire_format_and_verifies_the_exact_bytes() {
        // RFC 4231, test case 2.
        let mut headers = HeaderMap::new();
        for name in [
            "x-obs-signature",
            "x-hub-signature-256",
            "x-pagure-signature-256",
        ] {
            headers.clear();
            headers.insert(name, SIGNATURE);
            let Ok(Credential::Signed { mac, .. }) = Credential::parse(&headers, Some(scope().id))
            else {
                panic!("{name} should accept an HMAC-SHA256 signature");
            };
            let key = hmac::Key::new(hmac::HMAC_SHA256, b"Jefe");
            assert!(hmac::verify(&key, b"what do ya want for nothing?", &mac).is_ok());
            assert!(hmac::verify(&key, b"what do ya want for nothing?\n", &mac).is_err());
        }
    }

    #[test]
    fn bearer_headers_authenticate_the_same_issued_plaintext() {
        let keys = keys(0, &[("current", 1)]);
        let scope = scope();
        let (secret, expected, _) = keys
            .issue(scope.id, scope.owner, scope.operation, scope.binding)
            .expect("issue a credential");
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("authorization", format!("token {secret}")),
            ("x-gitlab-token", secret),
        ] {
            headers.clear();
            headers.insert(name, HeaderValue::from_str(&value).expect("valid header"));
            let Credential::Bearer(digest) =
                Credential::parse(&headers, None).expect("valid raw credential")
            else {
                panic!("raw credentials do not select a token ID");
            };
            assert_eq!(digest, expected);
            assert_bad_request(&headers, Some(scope.id));
        }
    }

    #[test]
    fn rejects_ambiguous_credentials_and_invalid_signature_encoding() {
        let id = scope().id;
        let mut headers = HeaderMap::new();
        assert_bad_request(&headers, None);
        headers.insert("x-obs-signature", HeaderValue::from_static("sha256=00"));
        assert_bad_request(&headers, Some(id));

        headers.insert("x-obs-signature", SIGNATURE);
        assert_bad_request(&headers, None);
        for duplicate in ["x-obs-signature", "x-hub-signature-256"] {
            let mut mixed = headers.clone();
            mixed.append(duplicate, SIGNATURE);
            assert_bad_request(&mixed, Some(id));
        }
    }

    fn assert_bad_request(headers: &HeaderMap, id: Option<TriggerTokenId>) {
        let error = Credential::parse(headers, id)
            .map(|_| ())
            .expect_err("invalid header combination");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }
}
