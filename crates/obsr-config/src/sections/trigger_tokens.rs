//! API key ring for sealing operation token material.

use schemars::JsonSchema;
use serde::Deserialize;

use super::{
    key_ring::{DecodedKey, KEY_LEN, MAX_KEYS, decode_key},
    names,
};
use crate::{PrivateFileSecret, SecretFiles, ValidationIssues};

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
        decode_key(self.key.expose()).map(|material| *material.bytes())
    }
}

#[derive(Default)]
pub(crate) struct TriggerTokenMaterials([Option<DecodedKey>; MAX_KEYS]);

impl TriggerTokenMaterials {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    pub(crate) fn contains(&self, material: &[u8; KEY_LEN]) -> bool {
        self.0.iter().flatten().any(|key| key.bytes() == material)
    }

    pub(crate) fn validate_session_key(
        &mut self,
        session_key: &DecodedKey,
        issues: &mut ValidationIssues,
    ) {
        if let Some(index) = self
            .0
            .iter()
            .position(|key| key.as_ref() == Some(session_key))
        {
            issues.add(
                format!("trigger_tokens.keys[{index}].key_file"),
                "key material must not be reused from web session keys",
            );
            self.0[index] = None;
        }
    }
}

impl TriggerTokensConfig {
    pub(crate) fn validate(&self, issues: &mut ValidationIssues) -> TriggerTokenMaterials {
        let mut materials = TriggerTokenMaterials::default();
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
            return materials;
        }

        let read_material = issues.secret_files == SecretFiles::Read;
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
            let Some(material) = decode_key(key.key.expose()) else {
                issues.add(
                    format!("trigger_tokens.keys[{index}].key_file"),
                    "must contain exactly 32 bytes encoded as base64",
                );
                continue;
            };
            if materials.contains(material.bytes()) {
                issues.add(
                    format!("trigger_tokens.keys[{index}].key_file"),
                    "key material must be unique",
                );
            } else {
                materials.0[index] = Some(material);
            }
        }
        materials
    }
}
