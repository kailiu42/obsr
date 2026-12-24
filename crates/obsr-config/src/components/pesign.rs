use std::collections::HashSet;

use obsr_model::types::{MultibuildName, ProjectName};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};

// Keep these schema patterns in sync with the model's exact identifier parsers.
const PROJECT_PATTERN: &str = r"^[A-Za-z0-9+-][A-Za-z0-9_+.-]*(:[A-Za-z0-9+-][A-Za-z0-9_+.-]*)*$";
const PACKAGE_PATTERN: &str = r"^([A-Za-z0-9][A-Za-z0-9_+.-]*(:[A-Za-z0-9+-][A-Za-z0-9_+.-]*)?|_(project|pattern)|_(product|patchinfo)(:[A-Za-z0-9][A-Za-z0-9_+.-]*)?)$";

/// An opt-in allowlist for the pesign repackage step.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PesignPolicy {
    /// Exact project and full multibuild package pairs. An empty list denies all packages.
    #[serde(default, deserialize_with = "unique_packages")]
    #[schemars(extend("uniqueItems" = true))]
    allowed_packages: Vec<PesignPackage>,
}

impl PesignPolicy {
    /// Returns whether this exact, case-sensitive pair is allowed, including any build flavor.
    #[must_use]
    pub fn allows(&self, project: &str, package: &str) -> bool {
        self.allowed_packages
            .iter()
            .any(|entry| entry.project.as_str() == project && entry.package.as_str() == package)
    }

    /// Returns whether any package is allowed to use pesign.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.allowed_packages.is_empty()
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct PesignPackage {
    /// Exact OBS project name.
    #[schemars(
        with = "String",
        length(max = 200),
        pattern(PROJECT_PATTERN),
        extend("not" = {"const": "0"})
    )]
    project: ProjectName,
    /// Exact OBS package or `package:flavor` name.
    #[schemars(
        with = "String",
        length(max = 200),
        pattern(PACKAGE_PATTERN),
        extend("not" = {"pattern": "^0(:|$)"})
    )]
    package: MultibuildName,
}

fn unique_packages<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<PesignPackage>, D::Error> {
    let packages = Vec::<PesignPackage>::deserialize(deserializer)?;
    let mut seen = HashSet::with_capacity(packages.len());
    for entry in &packages {
        if !seen.insert((&entry.project, &entry.package)) {
            return Err(de::Error::custom("duplicate pesign project/package pair"));
        }
    }
    Ok(packages)
}
