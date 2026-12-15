//! API key ring for sealing operation token material.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD_PAD_INDIFFERENT, URL_SAFE_PAD_INDIFFERENT},
};
use schemars::JsonSchema;
use serde::Deserialize;

use super::names;
use crate::{PrivateFileSecret, Secret, SecretFiles, ValidationIssues};

const MAX_KEYS: usize = 4;
const KEY_LEN: usize = 32;

/// Encryption key ring used for operation tokens.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TriggerTokensConfig {
    /// ID of the key used for new writes; it must appear in `keys`.
    #[schemars(pattern(names::KEY_ID_PATTERN))]
    pub active_kid: String,
    /// Current and previous keys, independent of list order.
    #[schemars(length(min = 1, max = MAX_KEYS))]
    pub keys: Vec<TriggerTokenKeyConfig>,
}

/// An operation token encryption key loaded from a private file.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TriggerTokenKeyConfig {
    /// Stable key identifier stored with sealed token material.
    #[schemars(pattern(names::KEY_ID_PATTERN))]
    pub kid: String,
    /// One base64-encoded 32-byte key, never logged or accepted inline.
    #[serde(rename = "key_file", alias = "key")]
    pub key: PrivateFileSecret,
}

impl TriggerTokenKeyConfig {
    /// Decodes the loaded key, or returns `None` if its material is invalid.
    ///
    /// Treat the returned bytes as confidential. Runtime loading validates them.
    #[must_use]
    pub fn decode(&self) -> Option<[u8; KEY_LEN]> {
        decode_key(self.key.expose())
    }
}

impl TriggerTokensConfig {
    pub(crate) fn validate(&self, session_keys: Option<&Secret>, issues: &mut ValidationIssues) {
        if !names::is_key_id(&self.active_kid) {
            issues.add(
                "trigger_tokens.active_kid",
                "must match [A-Za-z0-9_-]{1,64}",
            );
        } else if !self.keys.iter().any(|key| key.kid == self.active_kid) {
            issues.add("trigger_tokens.active_kid", "must appear in keys");
        }

        if !(1..=MAX_KEYS).contains(&self.keys.len()) {
            issues.add(
                "trigger_tokens.keys",
                "must contain between one and four keys",
            );
            return;
        }

        let read_material = issues.secret_files == SecretFiles::Read;
        let mut materials = [None; MAX_KEYS];
        for (index, key) in self.keys.iter().enumerate() {
            if !names::is_key_id(&key.kid) {
                issues.add(
                    format!("trigger_tokens.keys[{index}].kid"),
                    "must match [A-Za-z0-9_-]{1,64}",
                );
            } else if self.keys[..index].iter().any(|other| other.kid == key.kid) {
                issues.add(
                    format!("trigger_tokens.keys[{index}].kid"),
                    "must be unique",
                );
            }

            if !read_material {
                continue;
            }
            let Some(material) = key.decode() else {
                issues.add(
                    format!("trigger_tokens.keys[{index}].key_file"),
                    "must contain exactly 32 bytes encoded as base64",
                );
                continue;
            };
            if materials[..index].contains(&Some(material)) {
                issues.add(
                    format!("trigger_tokens.keys[{index}].key_file"),
                    "key material must be unique",
                );
            } else {
                materials[index] = Some(material);
            }
        }

        if read_material && let Some(session_keys) = session_keys {
            // Check decoded bytes without changing which session settings the loader accepts.
            for session_key in session_keys
                .expose()
                .split_whitespace()
                .filter_map(decode_key)
            {
                if let Some(index) = materials.iter().position(|key| *key == Some(session_key)) {
                    issues.add(
                        format!("trigger_tokens.keys[{index}].key_file"),
                        "key material must not be reused from web session keys",
                    );
                    materials[index] = None;
                }
            }
        }
    }
}

fn decode_key(value: &str) -> Option<[u8; KEY_LEN]> {
    let mut bytes = [0; KEY_LEN];
    let len = STANDARD_PAD_INDIFFERENT
        .decode_slice(value, &mut bytes)
        .or_else(|_| URL_SAFE_PAD_INDIFFERENT.decode_slice(value, &mut bytes))
        .ok()?;
    (len == KEY_LEN).then_some(bytes)
}
