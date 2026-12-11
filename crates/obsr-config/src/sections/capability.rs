use std::{collections::HashSet, path::PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::names;
use crate::ValidationIssues;

/// A verification key for worker capability tokens.
#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CapabilityPublicKeyConfig {
    /// Key ID carried in the token.
    #[schemars(pattern(names::KEY_ID_PATTERN))]
    pub kid: String,
    /// Ed25519 SubjectPublicKeyInfo PEM file read by the storage service.
    pub public_key_file: PathBuf,
}

pub(crate) fn validate_capability_keys(
    keys: &[CapabilityPublicKeyConfig],
    base: &str,
    issues: &mut ValidationIssues,
) {
    let mut key_ids = HashSet::new();
    for (index, key) in keys.iter().enumerate() {
        if !names::is_key_id(&key.kid) {
            issues.add(
                format!("{base}[{index}].kid"),
                "must match [A-Za-z0-9_-]{1,64}",
            );
        } else if !key_ids.insert(key.kid.as_str()) {
            issues.add(format!("{base}[{index}].kid"), "must be unique");
        }
        if key.public_key_file.as_os_str().is_empty() {
            issues.add(
                format!("{base}[{index}].public_key_file"),
                "must not be empty",
            );
        }
    }
}
