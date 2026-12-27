use super::*;
use crate::architecture::{CrateInfo, DepEdge};
use crate::verify_plan::FuzzTarget;

fn fixture() -> (Workspace, Plan) {
    let mut workspace = Workspace {
        root: "/repo".into(),
        forbids_unsafe: true,
        crates: BTreeMap::new(),
    };
    for (name, edges) in [
        ("obsr-admin", &[("config", "normal")][..]),
        ("obsr-api", &[("config", "build")]),
        ("obsr-backend-server", &[("obsr-proto", "normal")]),
        ("obsr-mcp", &[("model", "normal")]),
        ("obsr-webui", &[]),
        ("obsr-service-runner", &[("helper", "normal")]),
        ("obsr-planner", &[("model", "normal")]),
        ("obsr-worker", &[("helper", "build"), ("unrelated", "dev")]),
        ("obsr-osc", &[]),
        ("obsr-guest-agent", &[]),
        ("obsr-proto", &[]),
        ("config", &[("model", "normal"), ("unrelated", "dev")]),
        ("recipe", &[("model", "normal"), ("helper", "dev")]),
        ("helper", &[("config", "normal")]),
        ("model", &[]),
        ("unrelated", &[]),
    ] {
        workspace.crates.insert(
            name.into(),
            CrateInfo {
                dir: workspace.root.join("crates").join(name),
                dependencies: edges
                    .iter()
                    .map(|&(package, kind)| DepEdge {
                        package: package.into(),
                        kind,
                        alias: None,
                        optional: false,
                        target: None,
                    })
                    .collect(),
                kani_roots: Vec::new(),
                property_roots: Vec::new(),
                license: None,
                publish_disabled: true,
                lints: Default::default(),
                lib_name: None,
                sources: BTreeMap::new(),
            },
        );
    }
    let mut plan = Plan::default();
    plan.kani.pr.push("recipe".into());
    plan.fuzz.push(FuzzTarget {
        package: "recipe".into(),
        dir: "crates/recipe/fuzz".into(),
        target: "parse".into(),
    });
    (workspace, plan)
}

#[test]
fn selects_only_affected_jobs() -> Result<()> {
    let (workspace, plan) = fixture();
    let all = "admin backend publisher api mcp webui service-runner source-services planner";
    let rust = all;
    for (path, images, jobs) in [
        ("README.md", "", ""),
        ("crates/unrelated/lib.rs", "", ""),
        ("crates/obsr-api/src/lib.rs", "api", ""),
        ("crates/obsr-mcp/src/main.rs", "mcp", ""),
        (
            "crates/model/src/lib.rs",
            "admin api mcp service-runner source-services planner",
            "helm kani fuzz",
        ),
        (
            "crates/helper/src/lib.rs",
            "service-runner source-services",
            "kani",
        ),
        (
            "crates/obsr-service-runner/src/main.rs",
            "service-runner source-services",
            "",
        ),
        ("crates/recipe/fuzz/Cargo.toml", "", "kani fuzz"),
        ("crates/obsr-planner/src/main.rs", "planner", ""),
        ("crates/obsr-proto/x.proto", "backend publisher", "proto"),
        ("crates/unrelated/Cargo.toml", rust, ""),
        ("build/component.rs", all, ""),
        ("deploy/container/Containerfile", all, ""),
        ("deploy/container/check.sh", all, "helm"),
        (
            "deploy/container/source-services/rpms.tsv",
            "source-services",
            "",
        ),
        (
            "deploy/container/source-services/smoke.sh",
            "source-services",
            "",
        ),
        ("deploy/kind/run.sh", "", "helm"),
        ("deploy/helm/chart.yaml", "", "helm"),
        ("deploy/staging/postgresql.yaml", "", "helm"),
        ("deploy/staging/valkey.yaml", "", "helm"),
        ("webui/security-headers.json", "webui", ""),
        ("architecture.toml", "", "kani fuzz"),
        (".github/actions/setup-kani/action.yml", "", "kani"),
        (".github/workflows/ci.yml", "", "helm proto kani fuzz"),
        (".github/workflows/images.yml", all, ""),
        ("Cargo.lock", rust, "helm proto kani fuzz"),
        ("crates/model-old/src/lib.rs", rust, "helm proto kani fuzz"),
        ("xtask/src/main.rs", all, "helm proto kani fuzz"),
    ] {
        let result = select(&workspace, &plan, path)?;
        assert_eq!(result.images.join(" "), images, "{path}");
        let selected = [
            ("helm", result.helm),
            ("proto", result.proto),
            ("kani", result.kani),
            ("fuzz", result.fuzz),
        ]
        .into_iter()
        .filter_map(|(name, run)| run.then_some(name))
        .collect::<Vec<_>>();
        assert_eq!(selected.join(" "), jobs, "{path}");
    }
    Ok(())
}

#[test]
fn release_gate_follows_package_inputs() -> Result<()> {
    let (workspace, plan) = fixture();
    for (path, release) in [
        ("crates/obsr-worker/src/main.rs", true),
        ("crates/obsr-osc/src/main.rs", true),
        ("crates/obsr-guest-agent/bundle/build.sh", true),
        ("crates/helper/src/lib.rs", true),
        ("crates/model/src/lib.rs", true),
        ("crates/unrelated/src/lib.rs", false),
        ("crates/unrelated/Cargo.toml", true),
        ("crates/obsr-webui/src/main.rs", false),
        ("crates/unknown/src/main.rs", true),
        ("Cargo.lock", true),
        (".cargo/config.toml", true),
        ("xtask/src/main.rs", true),
        (".dockerignore", true),
        ("build/component.rs", true),
        ("deploy/container/Containerfile", true),
        ("deploy/container/about.toml", true),
        ("deploy/container/about.hbs", true),
        ("deploy/container/licenses/GPL-3.0.txt", true),
        ("deploy/worker/worker.example.yaml", true),
        ("deploy/worker/obsr-worker.service", true),
        ("deploy/worker/obsr-worker@.service", true),
        ("deploy/worker/README.md", false),
        ("deploy/release/verify.py", true),
        ("deploy/release-old/verify.py", false),
        ("LICENSE", true),
        (".github/workflows/release.yml", true),
        (".github/workflows/ci.yml", false),
        ("README.md", false),
    ] {
        let result = select(&workspace, &plan, path)?;
        assert_eq!(result.release, release, "{path}");
        assert_eq!(
            result.reasons.get("release"),
            release.then_some(&path),
            "{path}"
        );
    }
    Ok(())
}

#[test]
fn preserves_first_reason_across_nul_delimited_paths() -> Result<()> {
    let (workspace, plan) = fixture();
    let result = select(
        &workspace,
        &plan,
        "webui/a\nb\0crates/obsr-api/x\0webui/c\0",
    )?;
    assert_eq!(result.images, ["api", "webui"]);
    assert_eq!(result.reasons["webui"], "webui/a\nb");
    assert_eq!(result.reasons["api"], "crates/obsr-api/x");
    Ok(())
}

#[test]
fn rust_tests_skip_only_known_frontend_and_documentation_paths() -> Result<()> {
    let (workspace, plan) = fixture();
    for (input, reason) in [
        ("webui/src/app.ts\0webui/package-lock.json\0", None),
        (
            "README.md\0CONTRIBUTING.md\0docs/overview.md\0docs/guide/setup.md\0",
            None,
        ),
        (
            "webui/openapi/ui-api-v1.json\0webui/security-headers.json\0",
            None,
        ),
        ("webui/src/app.ts\0docs/overview.md\0", None),
        (
            "docs/overview.md\0webui/src/app.ts\0Cargo.lock\0crates/obsr-api/src/lib.rs\0",
            Some("Cargo.lock"),
        ),
        ("docs/diagram.svg\0", Some("docs/diagram.svg")),
        ("README.md.bak\0", Some("README.md.bak")),
        ("webui-old/src/app.ts\0", Some("webui-old/src/app.ts")),
        ("other/README.md\0", Some("other/README.md")),
    ] {
        let result = select(&workspace, &plan, input)?;
        assert_eq!(result.rust_tests, reason.is_some(), "{input:?}");
        assert_eq!(
            result.reasons.get("rust_tests").copied(),
            reason,
            "{input:?}"
        );
    }
    Ok(())
}

#[test]
fn rust_tests_run_for_cross_directory_renames_in_no_renames_diff() -> Result<()> {
    let (workspace, plan) = fixture();
    // With --no-renames both the old and new paths are present.
    for input in [
        "crates/obsr-api/README.md\0webui/README.md\0",
        "webui/README.md\0crates/obsr-api/README.md\0",
    ] {
        let result = select(&workspace, &plan, input)?;
        assert!(result.rust_tests, "{input:?}");
        assert_eq!(result.reasons["rust_tests"], "crates/obsr-api/README.md");
    }
    Ok(())
}

#[test]
fn rejects_invalid_paths_even_after_a_full_run_trigger() {
    let (workspace, plan) = fixture();
    for input in [
        "",
        "\0",
        "/abs",
        "Cargo.lock\0\0",
        "webui/src/app.ts\0docs/../outside.md\0",
        "a/../b",
        "../x",
    ] {
        assert!(select(&workspace, &plan, input).is_err(), "{input:?}");
    }
}

#[test]
fn image_targets_match_container_stages() {
    let stages = include_str!("../../../../deploy/container/Containerfile")
        .lines()
        .filter_map(|line| line.strip_prefix("FROM runtime AS "))
        .collect::<BTreeSet<_>>();
    assert_eq!(stages, IMAGE_TARGETS.map(|(target, _)| target).into());
}

#[test]
fn smoke_fallback_builds_every_target() -> Result<()> {
    let workflow = include_str!("../../../../.github/workflows/images.yml");
    let fallback = serde_json::to_string(&IMAGE_TARGETS.map(|(target, _)| target))?;
    assert!(workflow.contains(&format!("|| '{fallback}'")));
    Ok(())
}
