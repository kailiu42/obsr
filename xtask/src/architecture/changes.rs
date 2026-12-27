use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};

use super::{Plan, Workspace};
use crate::ci_changes::ChangePlan;

const IMAGE_TARGETS: [(&str, &str); 9] = [
    ("admin", "obsr-admin"),
    ("backend", "obsr-backend-server"),
    ("publisher", "obsr-backend-server"),
    ("api", "obsr-api"),
    ("mcp", "obsr-mcp"),
    ("webui", "obsr-webui"),
    ("service-runner", "obsr-service-runner"),
    ("source-services", "obsr-service-runner"),
    ("planner", "obsr-planner"),
];
const RELEASE_PACKAGES: [&str; 3] = ["obsr-worker", "obsr-osc", "obsr-guest-agent"];

// Include optional and target-specific edges conservatively. Dev dependencies
// are inputs only for a root tested directly, never for its dependencies.
fn closure<'a, 'r>(
    workspace: &'a Workspace,
    roots: impl IntoIterator<Item = &'r str>,
    root_dev: bool,
) -> Result<BTreeSet<&'a str>> {
    let mut seen = BTreeSet::new();
    let mut pending = Vec::new();
    for root in roots {
        let (name, _) = workspace
            .crates
            .get_key_value(root)
            .with_context(|| format!("unknown CI package {root}"))?;
        if seen.insert(name.as_str()) {
            pending.push((name.as_str(), root_dev));
        }
    }
    while let Some((name, dev)) = pending.pop() {
        for edge in &workspace.crates[name].dependencies {
            let dep = edge.package.as_str();
            if (dev || edge.kind != "dev") && workspace.crates.contains_key(dep) && seen.insert(dep)
            {
                pending.push((dep, false));
            }
        }
    }
    Ok(seen)
}

pub(super) fn select<'a>(
    workspace: &Workspace,
    plan: &Plan,
    input: &'a str,
) -> Result<ChangePlan<'a>> {
    ensure!(!input.is_empty(), "empty change list");
    let mut members = BTreeMap::new();
    for (name, info) in &workspace.crates {
        members.insert(info.dir.strip_prefix(&workspace.root)?, name.as_str());
    }
    let mut image_deps = BTreeMap::new();
    for (_, package) in IMAGE_TARGETS {
        if let std::collections::btree_map::Entry::Vacant(entry) = image_deps.entry(package) {
            entry.insert(closure(workspace, [package], false)?);
        }
    }
    let kani = closure(workspace, plan.kani.pr.iter().map(String::as_str), true)?;
    let fuzz = closure(
        workspace,
        plan.fuzz.iter().map(|f| f.package.as_str()),
        false,
    )?;
    let release = closure(workspace, RELEASE_PACKAGES, false)?;
    let mut reasons = BTreeMap::new();
    for path in input.split_terminator('\0') {
        ensure!(
            path.split('/').all(|part| !matches!(part, "" | "." | "..")),
            "invalid repository path: {path:?}"
        );
        if !(path.starts_with("webui/")
            || matches!(path, "README.md" | "CONTRIBUTING.md")
            || (path.starts_with("docs/") && path.ends_with(".md")))
        {
            reasons.entry("rust_tests").or_insert(path);
        }
        let file = Path::new(path);
        let member = file.ancestors().find_map(|dir| members.get(dir));
        let affected =
            |packages: &BTreeSet<&str>| member.is_some_and(|name| packages.contains(name));
        let planning =
            path.starts_with("xtask/") || path.starts_with(".github/actions/ci-changes/");
        let all = planning
            || matches!(path, "Cargo.toml" | "Cargo.lock" | "rust-toolchain.toml")
            || path.starts_with(".cargo/")
            || (path.starts_with("crates/") && member.is_none());
        let source_services = path.starts_with("deploy/container/source-services/");
        let all_images = planning
            || matches!(
                path,
                ".dockerignore" | "LICENSE" | ".github/workflows/images.yml"
            )
            || path.starts_with("build/")
            || (!source_services && path.starts_with("deploy/container/"))
            || path.starts_with(".github/actions/build-image/");
        let member_manifest = file.ends_with("Cargo.toml")
            && file.parent().is_some_and(|dir| members.contains_key(dir));
        let rust_images = all || member_manifest || path.starts_with(".sqlx/");
        for (target, package) in IMAGE_TARGETS {
            if all_images
                || rust_images
                || affected(&image_deps[package])
                || (target == "source-services" && source_services)
                || (target == "webui" && path.starts_with("webui/"))
            {
                reasons.entry(target).or_insert(path);
            }
        }
        let ci = all || path == ".github/workflows/ci.yml";
        let verify = ci
            || matches!(
                path,
                "architecture.toml" | ".github/verify-tools.env" | ".github/scripts/verify-plan.jq"
            );
        if ci
            || affected(&image_deps["obsr-admin"])
            || path.starts_with("deploy/helm/")
            || path.starts_with("deploy/kind/")
            || path.starts_with("deploy/staging/")
            || path
                .strip_prefix("deploy/container/")
                .is_some_and(|file| !file.contains('/') && file.ends_with(".sh"))
        {
            reasons.entry("helm").or_insert(path);
        }
        if ci || path.starts_with("crates/obsr-proto/") {
            reasons.entry("proto").or_insert(path);
        }
        if verify || affected(&kani) || path.starts_with(".github/actions/setup-kani/") {
            reasons.entry("kani").or_insert(path);
        }
        if verify || affected(&fuzz) {
            reasons.entry("fuzz").or_insert(path);
        }
        // The release also uses the shared Cargo license report and build script,
        // and packages the systemd units and sample config outside the workspace.
        if all
            || affected(&release)
            || member_manifest
            || path.starts_with("deploy/release/")
            || path.starts_with("deploy/container/licenses/")
            || path
                .strip_prefix("deploy/container/")
                .is_some_and(|file| file.starts_with("about.") && !file.contains('/'))
            || matches!(
                path,
                ".dockerignore"
                    | ".github/workflows/release.yml"
                    | "LICENSE"
                    | "build/component.rs"
                    | "crates/obsr-solv-sys/vendor/libsolv/LICENSE.BSD"
                    | "deploy/container/Containerfile"
                    | "deploy/worker/obsr-worker.service"
                    | "deploy/worker/obsr-worker@.service"
                    | "deploy/worker/worker.example.yaml"
            )
        {
            reasons.entry("release").or_insert(path);
        }
    }

    Ok(ChangePlan {
        schema: 1,
        images: IMAGE_TARGETS
            .into_iter()
            .filter_map(|(target, _)| reasons.contains_key(target).then_some(target))
            .collect(),
        helm: reasons.contains_key("helm"),
        proto: reasons.contains_key("proto"),
        kani: reasons.contains_key("kani"),
        fuzz: reasons.contains_key("fuzz"),
        release: reasons.contains_key("release"),
        rust_tests: reasons.contains_key("rust_tests"),
        reasons,
    })
}

#[cfg(test)]
mod tests;
