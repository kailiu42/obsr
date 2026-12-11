use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::Deserialize;

use super::rust_scan::{self, Environment};
use super::{Architecture, CrateInfo, CrateRule, LintLevel, Workspace, read_toml};
use crate::verify_plan::{FuzzTarget, Plan};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct Verification {
    level: Level,
    #[serde(default)]
    modules: BTreeSet<String>,
    #[serde(default)]
    fuzz_targets: BTreeSet<String>,
    fuzz_runner: Option<FuzzRunner>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum FuzzRunner {
    Dedicated,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Level {
    Required,
    Advisory,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum UnsafeLints {
    Strict,
}

#[derive(Deserialize)]
struct FuzzManifest {
    #[serde(default)]
    bin: Vec<FuzzBin>,
}

#[derive(Deserialize)]
struct FuzzBin {
    name: String,
    path: PathBuf,
}

pub(super) fn validate(
    architecture: &Architecture,
    workspace: &Workspace,
    violations: &mut Vec<String>,
) -> Plan {
    let mut plan = Plan::default();
    for (name, rule) in &architecture.crates {
        if (rule.verification.is_some() || rule.unsafe_lints.is_some())
            && !workspace.crates.contains_key(name)
        {
            violations.push(format!(
                "{name} has verification policy but is not a workspace member"
            ));
        }
    }

    for (name, krate) in &workspace.crates {
        let rule = architecture.crates.get(name);
        let policy = rule.and_then(|rule| rule.verification.as_ref());
        if let Some(rule) = rule
            && rule.unsafe_lints.is_some()
        {
            validate_strict_lints(name, krate, rule, violations);
        }
        if let Some(policy) = policy
            && !policy.modules.is_empty()
        {
            validate_modules(name, krate, policy, violations);
            plan.kani.nightly.push(name.clone());
            if policy.level == Level::Required {
                plan.kani.pr.push(name.clone());
            }
        }
        if let Err(error) = validate_fuzz(
            name,
            &workspace.root,
            &krate.dir,
            policy,
            &mut plan,
            violations,
        ) {
            violations.push(format!("{name}: {error:#}"));
        }
        if validate_loom(name, krate, violations) {
            plan.loom.push(name.clone());
        }
    }
    plan
}

fn valid_module_path(path: &str) -> bool {
    path.strip_prefix("src/").is_some_and(|tail| {
        tail.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    })
}

fn validate_modules(
    name: &str,
    krate: &CrateInfo,
    policy: &Verification,
    violations: &mut Vec<String>,
) {
    let mut modules = Vec::new();
    for module in &policy.modules {
        if !valid_module_path(module) {
            violations.push(format!("{name}: invalid verification module path {module:?}; use src/<module> without a suffix or glob"));
            continue;
        }
        let path = krate.dir.join(module);
        let files = [path.with_extension("rs"), path.join("mod.rs")];
        if !files.iter().any(|path| path.is_file()) {
            violations.push(format!(
                "{name}: verification module {module} does not exist"
            ));
        } else {
            modules.push((module, files));
        }
    }
    if !modules.is_empty() {
        match rust_scan::scan(&krate.kani_roots, Environment::Kani) {
            Ok(scan) => {
                for (module, files) in modules {
                    match scan.proofs_in(&files) {
                        None => violations.push(format!("{name}: verification module {module} is not reachable under the PR Kani cfg")),
                        Some(false) if policy.level == Level::Required => violations.push(format!("{name}: verification module {module} needs a PR-visible #[kani::proof]")),
                        Some(_) => {}
                    }
                }
            }
            Err(error) => violations.push(format!("{name}: scanning Kani modules: {error:#}")),
        }
    }

    if policy.level == Level::Required {
        match rust_scan::scan(&krate.property_roots, Environment::Proptest) {
            Ok(scan) if scan.has_property() => {}
            Ok(_) => violations.push(format!(
                "{name}: required verification needs at least one proptest property"
            )),
            Err(error) => violations.push(format!("{name}: scanning properties: {error:#}")),
        }
    }
}

fn validate_fuzz(
    name: &str,
    root: &Path,
    crate_dir: &Path,
    policy: Option<&Verification>,
    plan: &mut Plan,
    violations: &mut Vec<String>,
) -> Result<()> {
    let dir = crate_dir.join("fuzz");
    let present = dir
        .try_exists()
        .with_context(|| format!("checking {}", dir.display()))?;
    let Some(policy) = policy else {
        if present {
            violations.push(format!(
                "{name}: fuzz directory needs a verification policy"
            ));
        }
        return Ok(());
    };
    let manifest_path = dir.join("Cargo.toml");
    if let Some(FuzzRunner::Dedicated) = policy.fuzz_runner {
        if !policy.fuzz_targets.is_empty() {
            violations.push(format!(
                "{name}: fuzz-runner = \"dedicated\" cannot also list fuzz-targets"
            ));
        }
        if !manifest_path.is_file() {
            violations.push(format!(
                "{name}: fuzz-runner = \"dedicated\" requires fuzz/Cargo.toml"
            ));
        }
        return Ok(());
    }
    if !present && policy.fuzz_targets.is_empty() {
        return Ok(());
    }
    if !present {
        for target in &policy.fuzz_targets {
            violations.push(format!(
                "{name}: fuzz target {target} has no [[bin]] in fuzz/Cargo.toml"
            ));
        }
        return Ok(());
    }
    let relative_dir = dir
        .strip_prefix(root)
        .context("fuzz directory is outside the workspace")?;
    let manifest: FuzzManifest = read_toml(&manifest_path)?;
    let mut bins = BTreeMap::new();
    for bin in &manifest.bin {
        if bins.insert(&bin.name, &bin.path).is_some() {
            violations.push(format!("{name}: duplicate fuzz target {}", bin.name));
        }
        if !policy.fuzz_targets.contains(&bin.name) {
            violations.push(format!(
                "{name}: fuzz target {} is not listed in verification.fuzz-targets",
                bin.name
            ));
        }
    }
    for target in &policy.fuzz_targets {
        if !target
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            || !target
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            violations.push(format!("{name}: invalid fuzz target name {target:?}"));
            continue;
        }
        let Some(path) = bins.get(target) else {
            violations.push(format!(
                "{name}: fuzz target {target} has no [[bin]] in fuzz/Cargo.toml"
            ));
            continue;
        };
        if !path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
            || !dir.join(path).is_file()
        {
            violations.push(format!(
                "{name}: fuzz target {target} has a missing or invalid bin path {}",
                path.display()
            ));
        }
        let regressions = dir.join("regressions").join(target);
        if !has_regression(&regressions)? {
            violations.push(format!(
                "{name}: fuzz target {target} needs a nonempty fuzz/regressions/{target}/ directory"
            ));
        }
        plan.fuzz.push(FuzzTarget {
            package: name.to_owned(),
            dir: relative_dir.to_path_buf(),
            target: target.clone(),
        });
    }
    Ok(())
}

fn has_regression(dir: &Path) -> Result<bool> {
    if !dir.is_dir() {
        return Ok(false);
    }
    for entry in fs::read_dir(dir).with_context(|| format!("listing {}", dir.display()))? {
        let entry = entry.with_context(|| format!("reading entry in {}", dir.display()))?;
        if entry.file_type()?.is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_strict_lints(
    name: &str,
    krate: &CrateInfo,
    rule: &CrateRule,
    violations: &mut Vec<String>,
) {
    if !rule.allow_unsafe {
        violations.push(format!(
            "{name}: unsafe-lints = \"strict\" requires allow-unsafe = true"
        ));
    }
    for (tool, lints, lint) in [
        ("rust", &krate.lints.rust, "unsafe_op_in_unsafe_fn"),
        (
            "clippy",
            &krate.lints.clippy,
            "multiple_unsafe_ops_per_block",
        ),
    ] {
        if !lints
            .get(lint)
            .is_some_and(|setting| setting.level() >= LintLevel::Deny)
        {
            violations.push(format!(
                "{name}: unsafe-lints = \"strict\" requires [lints.{tool}] {lint} at deny or forbid"
            ));
        }
    }
}

fn validate_loom(name: &str, krate: &CrateInfo, violations: &mut Vec<String>) -> bool {
    let mut enabled = false;
    for edge in krate
        .dependencies
        .iter()
        .filter(|edge| edge.package == "loom")
    {
        if matches!(edge.kind, "normal" | "dev") && edge.target.as_deref() == Some("cfg(loom)") {
            enabled = true;
        } else {
            violations.push(format!(
                "{name}: loom must be a normal or dev dependency scoped to cfg(loom) ({edge})"
            ));
        }
    }
    enabled
}

#[cfg(test)]
mod tests;
