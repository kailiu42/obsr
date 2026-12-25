//! Shared decoding for API configuration key material.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD_PAD_INDIFFERENT, URL_SAFE_PAD_INDIFFERENT},
};

use crate::{Secret, secret::clear_bytes};

pub(crate) const MAX_KEYS: usize = 4;
pub(crate) const KEY_LEN: usize = 32;

pub(crate) fn decode_key(value: &str) -> Option<DecodedKey> {
    let mut key = DecodedKey([0; KEY_LEN]);
    decode_into(value, &mut key.0).then_some(key)
}

fn decode_into(value: &str, bytes: &mut [u8; KEY_LEN]) -> bool {
    STANDARD_PAD_INDIFFERENT
        .decode_slice(value, bytes)
        .or_else(|_| URL_SAFE_PAD_INDIFFERENT.decode_slice(value, bytes))
        .is_ok_and(|len| len == KEY_LEN)
}

#[derive(PartialEq, Eq)]
pub(crate) struct DecodedKey([u8; KEY_LEN]);

impl DecodedKey {
    pub(crate) fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for DecodedKey {
    fn drop(&mut self) {
        clear_bytes(&mut self.0);
    }
}

pub(crate) struct KeyRing(Vec<[u8; KEY_LEN]>);

impl KeyRing {
    pub(crate) fn all(&self) -> &[[u8; KEY_LEN]] {
        &self.0
    }
}

impl Drop for KeyRing {
    fn drop(&mut self) {
        clear_bytes(self.0.as_flattened_mut());
    }
}

#[derive(Debug)]
pub(crate) enum KeyRingError {
    Count,
    Encoding,
    Duplicate,
}

impl KeyRingError {
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Count => "must contain between one and four keys",
            Self::Encoding => "each key must contain exactly 32 bytes encoded as base64",
            Self::Duplicate => "key material must be unique",
        }
    }
}

pub(crate) fn decode_ring(text: &str) -> Result<KeyRing, KeyRingError> {
    let values = text.split_whitespace();
    let count = values.clone().take(MAX_KEYS + 1).count();
    if !(1..=MAX_KEYS).contains(&count) {
        return Err(KeyRingError::Count);
    }

    let mut keys = KeyRing(Vec::with_capacity(count));
    for (index, value) in values.enumerate() {
        keys.0.push([0; KEY_LEN]);
        let (previous, last) = keys.0.split_at_mut(index);
        if !decode_into(value, &mut last[0]) {
            return Err(KeyRingError::Encoding);
        }
        if previous.contains(&last[0]) {
            return Err(KeyRingError::Duplicate);
        }
    }
    Ok(keys)
}

pub(crate) fn session_key_materials(secret: &Secret) -> impl Iterator<Item = DecodedKey> + '_ {
    // Keep accepting the same session settings; only valid material can overlap.
    secret.expose().split_whitespace().filter_map(decode_key)
}
