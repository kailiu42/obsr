use std::{
    collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry},
    fmt, fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use cargo_metadata::{Dependency, DependencyKind, MetadataCommand};
use serde::{Deserialize, de::DeserializeOwned};

use crate::verify_plan::Plan;
use verification::{UnsafeLints, Verification};

mod changes;
mod reexports;
mod rust_scan;
mod verification;

const LICENSE: &str = "GPL-2.0-or-later";
const UNSAFE_EXCEPTION: &str = "obsr-solv-sys";
/// Crates whose distribution license differs from the workspace default.
const LICENSE_EXCEPTIONS: &[(&str, &str)] = &[
    ("obsr-mcp", "GPL-3.0-or-later"),
    ("obsr-solv-sys", "GPL-2.0-or-later AND BSD-3-Clause"),
];

fn expected_license(name: &str) -> &'static str {
    LICENSE_EXCEPTIONS
        .iter()
        .find(|(krate, _)| *krate == name)
        .map_or(LICENSE, |(_, license)| license)
}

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
    allowed_closure: Option<BTreeSet<String>>,
    allowed_reexports: Option<BTreeSet<String>>,
    #[serde(default)]
    allow_unsafe: bool,
    unsafe_lints: Option<UnsafeLints>,
    verification: Option<Verification>,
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

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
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
    root: PathBuf,
    forbids_unsafe: bool,
    crates: BTreeMap<String, CrateInfo>,
}

struct CrateInfo {
    dir: PathBuf,
    kani_roots: Vec<PathBuf>,
    property_roots: Vec<PathBuf>,
    license: Option<String>,
    publish_disabled: bool,
    lints: Lints,
    dependencies: Vec<DepEdge>,
    lib_name: Option<String>,
    sources: BTreeMap<PathBuf, String>,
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

pub(crate) fn verification_plan() -> Result<Plan> {
    let (architecture, workspace) = load_workspace()?;
    validated_plan(&architecture, &workspace)
}

pub(crate) fn change_plan(input: &str) -> Result<crate::ci_changes::ChangePlan<'_>> {
    let (architecture, workspace) = load_workspace()?;
    let plan = validated_plan(&architecture, &workspace)?;
    changes::select(&workspace, &plan, input)
}

fn validated_plan(architecture: &Architecture, workspace: &Workspace) -> Result<Plan> {
    let mut violations = Vec::new();
    let plan = verification::validate(architecture, workspace, &mut violations);
    if !violations.is_empty() {
        bail!(
            "workspace verification violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(plan)
}

fn load_workspace() -> Result<(Architecture, Workspace)> {
    let metadata = MetadataCommand::new()
        .no_deps()
        .other_options(vec!["--locked".to_owned()])
        .exec()
        .context("running cargo metadata --no-deps --locked")?;

    let root = metadata.workspace_root.as_std_path();
    let architecture: Architecture = read_toml(&root.join("architecture.toml"))?;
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
        let name = package.name.into_inner();
        let lib = package.targets.iter().find(|target| {
            target.is_lib() || target.is_rlib() || target.is_dylib() || target.is_proc_macro()
        });
        let mut sources = BTreeMap::new();
        if architecture
            .crates
            .get(&name)
            .is_some_and(|rule| rule.allowed_reexports.is_some())
        {
            let source_dir = lib
                .and_then(|target| target.src_path.as_std_path().parent())
                .with_context(|| format!("{name} declares allowed-reexports but has no library"))?;
            read_sources(root, source_dir, &mut sources)?;
        }
        crates.insert(
            name,
            CrateInfo {
                dir: package
                    .manifest_path
                    .as_std_path()
                    .parent()
                    .context("package manifest has no parent directory")?
                    .to_path_buf(),
                kani_roots: lib
                    .into_iter()
                    .chain(package.targets.iter().filter(|target| target.is_bin()))
                    .map(|target| target.src_path.as_std_path().to_path_buf())
                    .collect(),
                property_roots: lib
                    .into_iter()
                    .chain(
                        package
                            .targets
                            .iter()
                            .filter(|target| target.is_test() || target.is_bin()),
                    )
                    .filter(|target| target.test)
                    .map(|target| target.src_path.as_std_path().to_path_buf())
                    .collect(),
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
                lib_name: lib.map(|target| target.name.clone()),
                sources,
            },
        );
    }

    Ok((
        architecture,
        Workspace {
            root: root.to_path_buf(),
            forbids_unsafe,
            crates,
        },
    ))
}

fn read_sources(root: &Path, dir: &Path, sources: &mut BTreeMap<PathBuf, String>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("listing {}", dir.display()))? {
        let entry = entry.with_context(|| format!("reading entry in {}", dir.display()))?;
        let path = entry.path();
        if entry
            .file_type()
            .with_context(|| format!("checking file type of {}", path.display()))?
            .is_dir()
        {
            read_sources(root, &path, sources)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source =
                fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            sources.insert(
                path.strip_prefix(root).unwrap_or(&path).to_path_buf(),
                source,
            );
        }
    }
    Ok(())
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
        if let Some(allowed) = &rule.allowed_closure {
            validate_closure(architecture, name, rule, allowed, &mut violations);
        }
        if let Some(allowed) = &rule.allowed_reexports {
            validate_reexports_policy(architecture, name, rule, allowed, &mut violations);
        }
    }

    for (name, krate) in &workspace.crates {
        let Some(rule) = architecture.crates.get(name) else {
            violations.push(format!(
                "{name} is a workspace member not listed in architecture.toml"
            ));
            continue;
        };
        let license = expected_license(name);
        if krate.license.as_deref() != Some(license) {
            violations.push(format!("{name} must have license = \"{license}\""));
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
        if let Some(allowed) = &rule.allowed_reexports {
            let mut forbidden = BTreeSet::new();
            for (package, info) in &workspace.crates {
                if package != name
                    && !allowed.contains(package)
                    && let Some(lib_name) = &info.lib_name
                {
                    forbidden.insert(lib_name.replace('-', "_"));
                }
            }
            for edge in &krate.dependencies {
                if !allowed.contains(&edge.package)
                    && workspace.crates.contains_key(&edge.package)
                    && let Some(alias) = &edge.alias
                {
                    forbidden.insert(alias.replace('-', "_"));
                }
            }
            for (path, source) in &krate.sources {
                reexports::validate_source(path, source, &forbidden, &mut violations);
            }
        }
    }
    verification::validate(architecture, workspace, &mut violations);
    violations
}

fn validate_closure(
    architecture: &Architecture,
    name: &str,
    rule: &CrateRule,
    allowed: &BTreeSet<String>,
    violations: &mut Vec<String>,
) {
    for dependency in allowed {
        if !architecture.crates.contains_key(dependency) {
            violations.push(format!(
                "{name}'s allowed-closure names unknown crate {dependency}; see RFC-0001 §4"
            ));
        }
    }
    for dependency in rule.allowed_dependencies.difference(allowed) {
        violations.push(format!(
            "{name}'s allowed-closure omits direct dependency {dependency}; see RFC-0001 §4"
        ));
    }

    // The first predecessor found by BFS gives a shortest policy path.
    let mut parents = BTreeMap::from([(name, name)]);
    let mut queue = VecDeque::from([name]);
    while let Some(from) = queue.pop_front() {
        let Some(from_rule) = architecture.crates.get(from) else {
            continue; // The direct policy check already reports unknown crates.
        };
        for dependency in &from_rule.allowed_dependencies {
            let to = dependency.as_str();
            if let Entry::Vacant(entry) = parents.entry(to) {
                entry.insert(from);
                queue.push_back(to);
                if from != name && !allowed.contains(to) {
                    let mut path = vec![to];
                    let mut step = from;
                    while step != name {
                        path.push(step);
                        step = parents[step];
                    }
                    path.push(name);
                    path.reverse();
                    violations.push(format!(
                        "{name}'s dependency closure reaches {to} via {}; not in allowed-closure; see RFC-0001 §4",
                        path.join(" -> ")
                    ));
                }
            }
        }
    }
}

fn validate_reexports_policy(
    architecture: &Architecture,
    name: &str,
    rule: &CrateRule,
    allowed: &BTreeSet<String>,
    violations: &mut Vec<String>,
) {
    for dependency in allowed.difference(&rule.allowed_dependencies) {
        violations.push(format!(
            "{name}'s allowed-reexports includes {dependency}, which is not an allowed dependency of {name}; see RFC-0001 §4"
        ));
    }
    for (consumer, consumer_rule) in &architecture.crates {
        if consumer_rule.allowed_dependencies.contains(name) {
            for dependency in allowed.difference(&consumer_rule.allowed_dependencies) {
                violations.push(format!(
                    "{name}'s allowed-reexports includes {dependency}, which is not an allowed dependency of {consumer}; see RFC-0001 §4"
                ));
            }
        }
    }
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
