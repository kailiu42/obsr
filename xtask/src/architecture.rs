use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::Path,
};

use anyhow::{Context, Result, bail};
use cargo_metadata::{Dependency, DependencyKind, MetadataCommand};
use serde::{Deserialize, de::DeserializeOwned};

const LICENSE: &str = "GPL-2.0-or-later";
const UNSAFE_EXCEPTION: &str = "obsr-solv-sys";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Architecture {
    crates: BTreeMap<String, CrateRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct CrateRule {
    domain: String,
    allowed_dependencies: BTreeSet<String>,
    #[serde(default)]
    allow_unsafe: bool,
}

#[derive(Deserialize)]
struct Manifest {
    workspace: Option<WorkspaceManifest>,
    #[serde(default)]
    lints: Lints,
}

#[derive(Deserialize)]
struct WorkspaceManifest {
    #[serde(default)]
    lints: Lints,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Lints {
    workspace: bool,
    rust: BTreeMap<String, LintSetting>,
    clippy: BTreeMap<String, LintSetting>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum LintLevel {
    Allow,
    Warn,
    Deny,
    Forbid,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LintSetting {
    Level(LintLevel),
    WithOptions { level: LintLevel },
}

impl LintSetting {
    fn level(&self) -> LintLevel {
        match self {
            Self::Level(level) | Self::WithOptions { level } => *level,
        }
    }
}

struct Workspace {
    forbids_unsafe: bool,
    crates: BTreeMap<String, CrateInfo>,
}

struct CrateInfo {
    license: Option<String>,
    publish_disabled: bool,
    lints: Lints,
    dependencies: Vec<DepEdge>,
}

struct DepEdge {
    package: String,
    alias: Option<String>,
    kind: &'static str,
    optional: bool,
    target: Option<String>,
}

impl From<Dependency> for DepEdge {
    fn from(dep: Dependency) -> Self {
        Self {
            package: dep.name,
            alias: dep.rename,
            kind: match dep.kind {
                DependencyKind::Normal => "normal",
                DependencyKind::Development => "dev",
                DependencyKind::Build => "build",
                DependencyKind::Unknown => "unknown",
            },
            optional: dep.optional,
            target: dep.target.map(|target| target.to_string()),
        }
    }
}

impl fmt::Display for DepEdge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} dependency", self.kind)?;
        if let Some(alias) = &self.alias {
            write!(f, ", renamed to {alias}")?;
        }
        if self.optional {
            f.write_str(", optional")?;
        }
        if let Some(target) = &self.target {
            write!(f, ", target {target}")?;
        }
        Ok(())
    }
}

pub(crate) fn check() -> Result<()> {
    let (architecture, workspace) = load_workspace()?;
    let violations = validate(&architecture, &workspace);
    if !violations.is_empty() {
        bail!(
            "workspace architecture violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn load_workspace() -> Result<(Architecture, Workspace)> {
    let metadata = MetadataCommand::new()
        .no_deps()
        .other_options(vec!["--locked".to_owned()])
        .exec()
        .context("running cargo metadata --no-deps --locked")?;

    let root = metadata.workspace_root.as_std_path();
    let architecture = read_toml(&root.join("architecture.toml"))?;
    let root_manifest: Manifest = read_toml(&root.join("Cargo.toml"))?;
    let forbids_unsafe = root_manifest.workspace.and_then(|workspace| {
        workspace
            .lints
            .rust
            .get("unsafe_code")
            .map(LintSetting::level)
    }) == Some(LintLevel::Forbid);

    let mut crates = BTreeMap::new();
    for package in metadata.packages {
        if !metadata.workspace_members.contains(&package.id) {
            continue;
        }
        let manifest: Manifest = read_toml(package.manifest_path.as_std_path())?;
        crates.insert(
            package.name.into_inner(),
            CrateInfo {
                license: package.license,
                publish_disabled: package
                    .publish
                    .is_some_and(|registries| registries.is_empty()),
                lints: manifest.lints,
                dependencies: package
                    .dependencies
                    .into_iter()
                    .map(DepEdge::from)
                    .collect(),
            },
        );
    }

    Ok((
        architecture,
        Workspace {
            forbids_unsafe,
            crates,
        },
    ))
}

fn read_toml<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn validate(architecture: &Architecture, workspace: &Workspace) -> Vec<String> {
    let mut violations = Vec::new();

    if !workspace.forbids_unsafe {
        violations
            .push(r#"workspace must set [workspace.lints.rust] unsafe_code = "forbid""#.into());
    }

    for (name, rule) in &architecture.crates {
        if !workspace.crates.contains_key(name) {
            violations.push(format!(
                "{name} is listed in architecture.toml but missing from the workspace"
            ));
        }
        if rule.allow_unsafe != (name == UNSAFE_EXCEPTION) {
            violations.push(format!(
                "{name} has invalid allow-unsafe policy: only {UNSAFE_EXCEPTION} must set allow-unsafe = true"
            ));
        }
        for dependency in &rule.allowed_dependencies {
            if !architecture.crates.contains_key(dependency) {
                violations.push(format!(
                    "{name}'s allowlist names unknown crate {dependency}; see RFC-0001 §4"
                ));
            }
        }
    }

    for (name, krate) in &workspace.crates {
        let Some(rule) = architecture.crates.get(name) else {
            violations.push(format!(
                "{name} is a workspace member not listed in architecture.toml"
            ));
            continue;
        };
        if krate.license.as_deref() != Some(LICENSE) {
            violations.push(format!("{name} must have license = \"{LICENSE}\""));
        }
        if !krate.publish_disabled {
            violations.push(format!("{name} must have publish = false"));
        }
        if name == UNSAFE_EXCEPTION {
            validate_unsafe_lints(&krate.lints, &mut violations);
        } else if !krate.lints.workspace {
            violations.push(format!(
                "{name} must inherit workspace lints with [lints] workspace = true"
            ));
        }

        for edge in &krate.dependencies {
            let dependency = &edge.package;
            if workspace.crates.contains_key(dependency)
                && !rule.allowed_dependencies.contains(dependency)
            {
                violations.push(format!(
                    "{name} -> {dependency} is not allowed ({}, {edge}); see RFC-0001 §4",
                    rule.domain
                ));
            }
        }
    }
    violations
}

fn validate_unsafe_lints(lints: &Lints, violations: &mut Vec<String>) {
    if lints.workspace || lints.rust.contains_key("unsafe_code") {
        violations.push(format!(
            "{UNSAFE_EXCEPTION} must use local lints without setting unsafe_code"
        ));
    }
    let required = [
        (
            "rust",
            &lints.rust,
            "rust_2018_idioms",
            LintLevel::Warn,
            "warn",
        ),
        (
            "clippy",
            &lints.clippy,
            "dbg_macro",
            LintLevel::Warn,
            "warn",
        ),
        ("clippy", &lints.clippy, "todo", LintLevel::Warn, "warn"),
        (
            "clippy",
            &lints.clippy,
            "unwrap_used",
            LintLevel::Warn,
            "warn",
        ),
        (
            "clippy",
            &lints.clippy,
            "undocumented_unsafe_blocks",
            LintLevel::Deny,
            "deny",
        ),
    ];
    for (tool, settings, lint, level, label) in required {
        if settings.get(lint).map(LintSetting::level) != Some(level) {
            violations.push(format!(
                "{UNSAFE_EXCEPTION} must set [lints.{tool}] {lint} = \"{label}\""
            ));
        }
    }
}

#[cfg(test)]
mod tests;
