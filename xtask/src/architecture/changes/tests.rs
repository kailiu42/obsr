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
        ("obsr-api", &[]),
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
    for (path, jobs) in [
        ("README.md", ""),
        ("crates/unrelated/lib.rs", ""),
        ("crates/obsr-api/src/lib.rs", ""),
        ("crates/model/src/lib.rs", "helm kani fuzz"),
        ("crates/helper/src/lib.rs", "kani"),
        ("crates/recipe/fuzz/Cargo.toml", "kani fuzz"),
        ("crates/obsr-proto/x.proto", "proto"),
        ("crates/unrelated/Cargo.toml", ""),
        ("build/component.rs", ""),
        ("deploy/container/Containerfile", ""),
        ("deploy/container/check.sh", "helm"),
        ("deploy/container/source-services/rpms.tsv", ""),
        ("deploy/container/source-services/smoke.sh", ""),
        ("deploy/kind/run.sh", "helm"),
        ("deploy/helm/chart.yaml", "helm"),
        ("deploy/staging/postgresql.yaml", "helm"),
        ("deploy/staging/valkey.yaml", "helm"),
        ("webui/security-headers.json", ""),
        ("architecture.toml", "kani fuzz"),
        (".github/actions/setup-kani/action.yml", "kani"),
        (".github/workflows/ci.yml", "helm proto kani fuzz"),
        (".github/workflows/images.yml", ""),
        ("Cargo.lock", "helm proto kani fuzz"),
        ("crates/model-old/src/lib.rs", "helm proto kani fuzz"),
        ("xtask/src/main.rs", "helm proto kani fuzz"),
    ] {
        let result = select(&workspace, &plan, path)?;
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
fn preserves_first_reason_across_nul_delimited_paths() -> Result<()> {
    let (workspace, plan) = fixture();
    let result = select(
        &workspace,
        &plan,
        "deploy/helm/a\nb\0crates/obsr-proto/x.proto\0deploy/helm/c\0",
    )?;
    assert_eq!(result.reasons["helm"], "deploy/helm/a\nb");
    assert_eq!(result.reasons["proto"], "crates/obsr-proto/x.proto");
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
fn image_matrices_cover_all_container_stages() -> Result<()> {
    let workflow = include_str!("../../../../.github/workflows/images.yml");
    let (_, jobs) = workflow
        .split_once("\n  smoke:\n")
        .context("missing smoke job")?;
    let (smoke, jobs) = jobs
        .split_once("\n  publish-worker-candidate:\n")
        .context("missing worker candidate job")?;
    let targets = smoke
        .lines()
        .find_map(|line| line.trim().strip_prefix("target: &image-targets ["))
        .and_then(|targets| targets.strip_suffix(']'))
        .context("missing static smoke matrix")?;
    let mut targets = targets.split(',').map(str::trim).collect::<Vec<_>>();
    targets.sort_unstable();
    let mut stages = include_str!("../../../../deploy/container/Containerfile")
        .lines()
        .filter_map(|line| line.strip_prefix("FROM runtime AS "))
        .collect::<Vec<_>>();
    stages.sort_unstable();
    assert_eq!(targets, stages);
    let (_, jobs) = jobs
        .split_once("\n  publish:\n")
        .context("missing publish job")?;
    let (publish, _) = jobs
        .split_once("\n  merge:\n")
        .context("missing merge job")?;
    assert!(
        publish
            .lines()
            .any(|line| line.trim() == "target: *image-targets")
    );
    Ok(())
}
