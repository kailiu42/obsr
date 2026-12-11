use std::iter;

use anyhow::{Context, Result, anyhow, ensure};
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey},
    rand,
};
use base64::{
    Engine,
    engine::general_purpose::{
        STANDARD_PAD_INDIFFERENT, URL_SAFE_NO_PAD, URL_SAFE_PAD_INDIFFERENT,
    },
};
use sha2::{Digest, Sha256};

const TOKEN_LEN: usize = 32;
const ENCODED_TOKEN_LEN: usize = 43;
const MAX_KEYS: usize = 4;
const VERSION: u8 = 1;
const KEY_ID_LEN: usize = 4;
const NONCE_OFFSET: usize = 1 + KEY_ID_LEN;
const HEADER_LEN: usize = NONCE_OFFSET + NONCE_LEN;

pub(super) fn random() -> Result<[u8; TOKEN_LEN]> {
    let mut bytes = [0; TOKEN_LEN];
    rand::fill(&mut bytes).map_err(|_| anyhow!("could not generate session randomness"))?;
    Ok(bytes)
}

pub(super) fn encode(value: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(value)
}

pub(super) fn token_bytes(value: &str) -> Option<[u8; TOKEN_LEN]> {
    if value.len() != ENCODED_TOKEN_LEN {
        return None;
    }
    let mut bytes = [0; TOKEN_LEN];
    let len = URL_SAFE_NO_PAD.decode_slice(value, &mut bytes).ok()?;
    (len == TOKEN_LEN).then_some(bytes)
}

pub(super) fn hash(value: &str) -> [u8; TOKEN_LEN] {
    Sha256::digest(value.as_bytes()).into()
}

#[derive(Debug)]
struct Key {
    id: [u8; KEY_ID_LEN],
    cipher: RandomizedNonceKey,
}

impl Key {
    fn parse(value: &str) -> Result<Self> {
        let mut bytes = [0; TOKEN_LEN];
        let decoded_len = STANDARD_PAD_INDIFFERENT
            .decode_slice(value, &mut bytes)
            .or_else(|_| URL_SAFE_PAD_INDIFFERENT.decode_slice(value, &mut bytes));
        ensure!(
            matches!(decoded_len, Ok(TOKEN_LEN)),
            "session keys must be exactly 32 bytes encoded as base64"
        );

        let mut id = [0; KEY_ID_LEN];
        id.copy_from_slice(&Sha256::digest(bytes)[..KEY_ID_LEN]);
        let cipher = RandomizedNonceKey::new(&AES_256_GCM, &bytes)
            .map_err(|_| anyhow!("could not initialize session encryption key"))?;
        Ok(Self { id, cipher })
    }
}

#[derive(Debug)]
pub(super) struct KeyRing {
    current: Key,
    previous: Vec<Key>,
}

impl KeyRing {
    pub(super) fn parse(value: &str) -> Result<Self> {
        let mut keys = value.split_whitespace();
        let current = Key::parse(
            keys.next()
                .context("no session encryption keys configured")?,
        )?;
        let mut ring = Self {
            current,
            previous: Vec::new(),
        };
        for (index, value) in keys.enumerate() {
            ensure!(
                index < MAX_KEYS - 1,
                "at most four session keys are allowed"
            );
            let key = Key::parse(value)?;
            ensure!(
                ring.keys().all(|other| other.id != key.id),
                "session encryption keys must have distinct key IDs"
            );
            ring.previous.push(key);
        }
        Ok(ring)
    }

    fn keys(&self) -> impl Iterator<Item = &Key> {
        iter::once(&self.current).chain(self.previous.iter())
    }

    pub(super) fn seal(&self, label: &[u8], row: &[u8; TOKEN_LEN], value: &str) -> Result<Vec<u8>> {
        let key = &self.current;
        let mut sealed = Vec::with_capacity(HEADER_LEN + value.len() + AES_256_GCM.tag_len());
        sealed.push(VERSION);
        sealed.extend_from_slice(&key.id);
        sealed.resize(HEADER_LEN, 0);
        sealed.extend_from_slice(value.as_bytes());
        let (nonce, tag) = key
            .cipher
            .seal_in_place_separate_tag(aad(label, row), &mut sealed[HEADER_LEN..])
            .map_err(|_| anyhow!("could not seal session data"))?;
        sealed[NONCE_OFFSET..HEADER_LEN].copy_from_slice(nonce.as_ref());
        sealed.extend_from_slice(tag.as_ref());
        Ok(sealed)
    }

    pub(super) fn open(
        &self,
        label: &[u8],
        row: &[u8; TOKEN_LEN],
        ciphertext: &[u8],
    ) -> Result<String> {
        let (header, payload) = ciphertext
            .split_first_chunk::<NONCE_OFFSET>()
            .context("truncated sealed session data")?;
        ensure!(header[0] == VERSION, "unknown sealed session data version");
        let (nonce, encrypted) = payload
            .split_first_chunk::<NONCE_LEN>()
            .context("truncated sealed session nonce")?;
        ensure!(
            encrypted.len() >= AES_256_GCM.tag_len(),
            "truncated sealed session data"
        );
        let key = self
            .keys()
            .find(|key| key.id == header[1..])
            .context("unknown session encryption key")?;
        let mut plaintext = encrypted.to_vec();
        let opened = key
            .cipher
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                aad(label, row),
                &mut plaintext,
            )
            .map_err(|_| anyhow!("could not authenticate sealed session data"))?;
        let len = opened.len();
        plaintext.truncate(len);
        String::from_utf8(plaintext).map_err(|_| anyhow!("sealed session data is not UTF-8"))
    }
}

fn aad(label: &[u8], row: &[u8; TOKEN_LEN]) -> Aad<Vec<u8>> {
    let mut data = Vec::with_capacity(label.len() + row.len());
    data.extend_from_slice(label);
    data.extend_from_slice(row);
    Aad::from(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};

    #[test]
    fn accepts_only_canonical_unpadded_base64url_tokens() {
        let bytes = [0xff; TOKEN_LEN];
        let token = encode(&bytes);
        assert_eq!(token_bytes(&token), Some(bytes));
        assert_eq!(token_bytes(&STANDARD_NO_PAD.encode(bytes)), None);
        assert_eq!(token_bytes(&URL_SAFE.encode(bytes)), None);
        assert_eq!(token_bytes(&encode(&bytes[..TOKEN_LEN - 1])), None);

        let mut noncanonical = token;
        noncanonical.pop();
        noncanonical.push('9');
        assert_eq!(token_bytes(&noncanonical), None);
    }

    #[test]
    fn accepts_the_documented_key_formats_and_limits() {
        let keys = [
            STANDARD.encode([0xff; TOKEN_LEN]),
            URL_SAFE.encode([0xfe; TOKEN_LEN]),
            STANDARD_NO_PAD.encode([0xfd; TOKEN_LEN]),
            URL_SAFE_NO_PAD.encode([0xfc; TOKEN_LEN]),
        ];
        let config = keys.join(" \n\t");
        let ring = KeyRing::parse(&config).expect("read all four encodings");
        let row = [1; TOKEN_LEN];
        for key in &keys {
            let single = KeyRing::parse(key).expect("read one key");
            let ciphertext = single.seal(b"pkce", &row, "value").expect("seal value");
            assert_eq!(
                ring.open(b"pkce", &row, &ciphertext).expect("open value"),
                "value"
            );
        }
        assert!(KeyRing::parse(" \n").is_err());
        assert!(KeyRing::parse("not-base64!").is_err());
        assert!(KeyRing::parse(&encode(&[0; TOKEN_LEN - 1])).is_err());
        assert!(KeyRing::parse(&encode(&[0; TOKEN_LEN + 1])).is_err());
        assert!(KeyRing::parse(&format!("{} {}", keys[0], keys[0])).is_err());
        assert!(KeyRing::parse(&format!("{config} {}", encode(&[0; TOKEN_LEN]))).is_err());
    }

    #[test]
    fn authenticates_the_ciphertext_purpose_and_row() {
        let ring = KeyRing::parse(&encode(&[1; TOKEN_LEN])).expect("configure key");
        let row = [2; TOKEN_LEN];
        let ciphertext = ring.seal(b"refresh", &row, "token").expect("seal token");
        assert_eq!(&ciphertext[..5], &[1, 0x72, 0xcd, 0x6e, 0x84]);
        assert_eq!(ciphertext.len(), 1 + 4 + 12 + "token".len() + 16);
        assert_eq!(
            ring.open(b"refresh", &row, &ciphertext)
                .expect("open token"),
            "token"
        );
        assert!(ring.open(b"id_token", &row, &ciphertext).is_err());
        assert!(ring.open(b"refresh", &[3; TOKEN_LEN], &ciphertext).is_err());
        assert!(
            ring.open(b"refresh", &row, &ciphertext[..HEADER_LEN])
                .is_err()
        );

        for index in [0, 1, NONCE_OFFSET, HEADER_LEN, ciphertext.len() - 1] {
            let mut tampered = ciphertext.clone();
            tampered[index] ^= 1;
            assert!(ring.open(b"refresh", &row, &tampered).is_err());
        }
    }

    #[test]
    fn rotation_encrypts_with_the_first_key_and_can_read_old_ciphertext() {
        let old = encode(&[1; TOKEN_LEN]);
        let new = encode(&[2; TOKEN_LEN]);
        let old_only = KeyRing::parse(&old).expect("old key");
        let new_only = KeyRing::parse(&new).expect("new key");
        let both = KeyRing::parse(&format!("{new}\n{old}")).expect("rotated keys");
        let row = [3; TOKEN_LEN];
        let old_value = old_only.seal(b"pkce", &row, "old").expect("seal old value");
        let new_value = both.seal(b"pkce", &row, "new").expect("seal new value");

        assert!(new_only.open(b"pkce", &row, &old_value).is_err());
        assert!(old_only.open(b"pkce", &row, &new_value).is_err());
        assert_eq!(
            both.open(b"pkce", &row, &old_value)
                .expect("open old value"),
            "old"
        );
        assert_eq!(
            new_only
                .open(b"pkce", &row, &new_value)
                .expect("open new value"),
            "new"
        );
    }
}
