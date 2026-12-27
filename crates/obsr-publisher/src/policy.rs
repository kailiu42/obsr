//! Validated scheduler checkpoints and canonical publication-policy digests.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;

use anyhow::{Context, Result, bail, ensure};
use obsr_model::types::{Arch, PackageName, Sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256 as Sha256Hasher};

/// Metadata format, independent of the recipe and dependency formats.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RepoFormat {
    #[default]
    RpmMd,
    Debian,
    Arch,
    Apk,
    Yocto,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FormatTriple {
    binary: String,
    recipe: String,
    repository: RepoFormat,
}

impl FormatTriple {
    fn validate(&self) -> Result<()> {
        let (recipe, binary) = match self.repository {
            RepoFormat::RpmMd => ("spec", "rpm"),
            RepoFormat::Debian => ("dsc", "deb"),
            RepoFormat::Arch => ("arch", "arch"),
            RepoFormat::Apk => ("apk", "apk"),
            RepoFormat::Yocto => bail!("Yocto requires a plan publication checkpoint"),
        };
        ensure!(
            self.recipe == recipe && self.binary == binary,
            "incompatible publication format: Type {}, Binarytype {}, Repotype {:?}",
            self.recipe,
            self.binary,
            self.repository
        );
        Ok(())
    }
}

/// Effective publication settings for a single configured architecture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchitecturePolicy {
    pub(crate) access: bool,
    assetsurl: Vec<Vec<u8>>,
    pub(crate) binarydownload: bool,
    pub(crate) packages: BTreeMap<PackageName, PackageVisibility>,
    patterntype: Vec<Vec<u8>>,
    pub(crate) publish: bool,
    pub(crate) publishfilter: Vec<Vec<u8>>,
    pub(crate) publishflags: Vec<Vec<u8>>,
    registryurl: Vec<Vec<u8>>,
    repotype: Vec<Vec<u8>>,
    repourl: Vec<Vec<u8>>,
    pub(crate) sourceaccess: bool,
}

/// Package visibility that differs from the inherited architecture defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackageVisibility {
    pub(crate) publish: bool,
    pub(crate) sourceaccess: bool,
}

/// Public identity and validity of the effective signing key at the checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyKey {
    pub(crate) created_at_us: i64,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) expires_at_us: Option<i64>,
    pub(crate) fingerprint: String,
    pub(crate) id: i64,
    pub(crate) valid: bool,
}

// These structs declare fields in wire-key order. Hash compact UTF-8 JSON with
// lexicographic object keys, including the maps, and untouched rule order.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyV1 {
    architectures: BTreeMap<Arch, ArchitecturePolicy>,
    format: FormatTriple,
    #[serde(deserialize_with = "Option::deserialize")]
    key: Option<PolicyKey>,
    title: String,
    version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Versioned {
    document: PolicyV1,
    digest: Sha256,
}

/// A verified v1 policy, or an old RPM checkpoint with neither policy field.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PublicationPolicy(Option<Versioned>);

impl PublicationPolicy {
    /// Decodes the two checkpoint fields together and verifies the supplied digest.
    ///
    /// # Errors
    ///
    /// Rejects partial, inconsistent, unknown, or corrupted policy data.
    pub(crate) fn from_lastcheck(lastcheck: Option<&Value>) -> Result<Self> {
        let Some(lastcheck) = lastcheck else {
            return Ok(Self::default());
        };
        let lastcheck = lastcheck
            .as_object()
            .context("invalid publication checkpoint")?;
        let (policy, digest) = match (
            lastcheck.get("publication_policy"),
            lastcheck.get("policy_digest"),
        ) {
            (None, None) => return Ok(Self::default()),
            (Some(policy), Some(digest)) => (policy, digest),
            _ => bail!("incomplete publication policy checkpoint"),
        };
        ensure!(
            policy.get("version").and_then(Value::as_u64) == Some(1),
            "unsupported publication policy version"
        );
        let mut document = PolicyV1::deserialize(policy).context("invalid publication policy")?;
        document.format.validate()?;
        ensure!(
            !document.architectures.is_empty(),
            "missing publication policy architectures"
        );
        if let Some(key) = &document.key {
            ensure!(
                key.id > 0
                    && matches!(key.fingerprint.len(), 40 | 64)
                    && key.fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid publication policy signing key"
            );
        }
        let digest: Sha256 = digest
            .as_str()
            .context("invalid publication policy digest")?
            .parse()?;
        ensure!(
            digest == canonical_digest(&document)?,
            "publication policy digest mismatch"
        );
        if let Some(key) = &mut document.key {
            key.fingerprint.make_ascii_lowercase();
        }
        Ok(Self(Some(Versioned { document, digest })))
    }

    pub(crate) fn format(&self) -> RepoFormat {
        self.0
            .as_ref()
            .map_or(RepoFormat::RpmMd, |v| v.document.format.repository)
    }

    pub(crate) fn digest(&self) -> Option<&Sha256> {
        self.0.as_ref().map(|v| &v.digest)
    }

    pub(crate) fn key(&self) -> Option<&PolicyKey> {
        self.0.as_ref()?.document.key.as_ref()
    }

    pub(crate) fn title(&self) -> Option<&str> {
        Some(&self.0.as_ref()?.document.title)
    }

    pub(crate) fn architecture(&self, arch: &Arch) -> Option<&ArchitecturePolicy> {
        self.0.as_ref()?.document.architectures.get(arch)
    }

    /// Rejects a checkpoint captured against a different architecture set.
    pub(crate) fn validate_architectures(&self, configured: &[Arch]) -> Result<()> {
        if let Some(versioned) = &self.0 {
            let recorded = &versioned.document.architectures;
            ensure!(
                recorded.len() == configured.len()
                    && recorded.keys().all(|arch| configured.contains(arch)),
                "publication policy architecture set is stale"
            );
        }
        Ok(())
    }
}

fn canonical_digest(document: &PolicyV1) -> Result<Sha256> {
    struct HashWriter(Sha256Hasher);

    impl io::Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut writer = HashWriter(Sha256Hasher::new());
    serde_json::to_writer(&mut writer, document)?;
    let mut hex = String::with_capacity(64);
    for byte in writer.0.finalize() {
        write!(hex, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok(hex.try_into()?)
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use serde::Deserialize as _;
    use serde_json::{Value, json};

    use super::{PolicyV1, PublicationPolicy, RepoFormat, canonical_digest};

    const DIGEST: &str = "61c105a140a2e9c906936bf3c7dfc241141d80d19bbbff146a55d7102c2f6b6d";

    fn checkpoint() -> Result<Value> {
        let document = serde_json::from_str::<Value>(include_str!(
            "../tests/data/publication_policy_v1.json"
        ))?;
        Ok(json!({
            "published_generation": 7,
            "publication_policy": document,
            "policy_digest": DIGEST
        }))
    }

    #[test]
    fn checkpoint_matches_scheduler_golden_and_preserves_rule_order() -> Result<()> {
        let mut check = checkpoint()?;
        let policy = PublicationPolicy::from_lastcheck(Some(&check))?;
        assert_eq!(policy.format(), RepoFormat::Debian);
        assert_eq!(policy.title(), Some("Packages"));
        let x86 = "x86_64".parse::<super::Arch>()?;
        let arm = "aarch64".parse()?;
        policy.validate_architectures(&[x86.clone(), arm])?;
        assert!(
            policy
                .validate_architectures(std::slice::from_ref(&x86))
                .is_err()
        );
        let rules = policy.architecture(&x86).expect("golden x86_64 policy");
        assert_eq!(rules.publishfilter, [vec![255]]);
        assert!(!rules.packages[&"private".parse::<super::PackageName>()?].sourceaccess);
        assert_eq!(
            policy.key().and_then(|key| key.expires_at_us),
            Some(2_000_000)
        );

        check["published_generation"] = json!(42);
        assert_eq!(PublicationPolicy::from_lastcheck(Some(&check))?, policy);
        check["publication_policy"]["architectures"]["aarch64"]["publishflags"] =
            json!([[97], [98]]);
        assert!(PublicationPolicy::from_lastcheck(Some(&check)).is_err());
        Ok(())
    }

    #[test]
    fn only_two_absent_fields_are_legacy_rpm() -> Result<()> {
        let mut check = json!({"published_generation": 7});
        let legacy = PublicationPolicy::from_lastcheck(Some(&check))?;
        assert_eq!(legacy.format(), RepoFormat::RpmMd);
        assert!(legacy.digest().is_none());
        check["policy_digest"] = json!(DIGEST);
        assert!(PublicationPolicy::from_lastcheck(Some(&check)).is_err());
        check["publication_policy"] = Value::Null;
        check["policy_digest"] = Value::Null;
        assert!(PublicationPolicy::from_lastcheck(Some(&check)).is_err());
        let mut check = checkpoint()?;
        check
            .as_object_mut()
            .expect("fixture checkpoint")
            .remove("policy_digest");
        assert!(PublicationPolicy::from_lastcheck(Some(&check)).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unsupported_versions_and_incompatible_formats() -> Result<()> {
        let original = PolicyV1::deserialize(&checkpoint()?["publication_policy"])?;
        let mut unknown = original.clone();
        unknown.version = 2;
        let mut incompatible = original;
        incompatible.format.binary = "rpm".into();

        for document in [unknown, incompatible] {
            let check = json!({
                "publication_policy": document,
                "policy_digest": canonical_digest(&document)?,
            });
            assert!(PublicationPolicy::from_lastcheck(Some(&check)).is_err());
        }
        Ok(())
    }
}
