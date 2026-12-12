use std::{collections::HashSet, path::PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::names;
use crate::{Secret, ValidationIssues};

/// Keys for issuing and verifying worker capability tokens.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CapabilityIssuerConfig {
    /// Key ID attached to newly issued tokens.
    #[schemars(pattern(names::KEY_ID_PATTERN))]
    pub signing_kid: String,
    /// Ed25519 PKCS#8 PEM signing key loaded from a mounted secret.
    #[serde(rename = "signing_key_file", alias = "signing_key")]
    pub signing_key: Secret,
    /// Public keys used to verify tokens, including the current signing key's public key.
    pub verification_keys: Vec<CapabilityPublicKeyConfig>,
}

impl CapabilityIssuerConfig {
    pub(crate) fn validate(&self, base: &str, issues: &mut ValidationIssues) {
        if !names::is_key_id(&self.signing_kid) {
            issues.add(
                format!("{base}.signing_kid"),
                "must match [A-Za-z0-9_-]{1,64}",
            );
        } else if !self
            .verification_keys
            .iter()
            .any(|key| key.kid == self.signing_kid)
        {
            issues.add(
                format!("{base}.signing_kid"),
                "must appear in verification_keys",
            );
        }
        validate_capability_keys(
            &self.verification_keys,
            &format!("{base}.verification_keys"),
            issues,
        );
    }
}

/// A verification key for worker capability tokens.
#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CapabilityPublicKeyConfig {
    /// Key ID carried in the token.
    #[schemars(pattern(names::KEY_ID_PATTERN))]
    pub kid: String,
    /// Ed25519 SubjectPublicKeyInfo PEM file read by the verifier.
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
