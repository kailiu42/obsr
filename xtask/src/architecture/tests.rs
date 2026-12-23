use super::*;

const SOLV_SYS_MANIFEST: &str = include_str!("../../../crates/obsr-solv-sys/Cargo.toml");

fn fixture() -> Result<(Architecture, Workspace)> {
    let architecture: Architecture = toml::from_str(include_str!("../../../architecture.toml"))?;
    let mut crates = BTreeMap::new();
    for name in architecture.crates.keys() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../crates")
            .join(name);
        let (kani_roots, property_roots) = scan_roots(&dir)?;
        let lints = if name == UNSAFE_EXCEPTION {
            toml::from_str::<Manifest>(SOLV_SYS_MANIFEST)?.lints
        } else {
            Lints {
                workspace: true,
                ..Lints::default()
            }
        };
        crates.insert(
            name.clone(),
            CrateInfo {
                license: Some(expected_license(name).into()),
                publish_disabled: true,
                lints,
                dependencies: Vec::new(),
                lib_name: Some(name.replace('-', "_")),
                sources: BTreeMap::new(),
                dir,
                kani_roots,
                property_roots,
            },
        );
    }
    Ok((
        architecture,
        Workspace {
            root: Path::new(env!("CARGO_MANIFEST_DIR")).join(".."),
            forbids_unsafe: true,
            crates,
        },
    ))
}

/// Approximates the loader's scan roots from the crate's real sources, so
/// declared verification modules stay reachable in the fixture.
fn scan_roots(dir: &Path) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let lib = Some(dir.join("src/lib.rs")).filter(|path| path.is_file());
    let mut tests = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir.join("tests")) {
        for entry in entries {
            let path = entry?.path();
            let main = path.join("main.rs");
            if path.extension().is_some_and(|ext| ext == "rs") {
                tests.push(path);
            } else if main.is_file() {
                tests.push(main);
            }
        }
    }
    tests.sort();
    let kani_roots = lib.iter().cloned().collect();
    let property_roots = lib.into_iter().chain(tests).collect();
    Ok((kani_roots, property_roots))
}

fn krate<'a>(workspace: &'a mut Workspace, name: &str) -> Result<&'a mut CrateInfo> {
    workspace
        .crates
        .get_mut(name)
        .with_context(|| format!("missing test fixture crate {name}"))
}

fn normal_dependency(name: &str) -> DepEdge {
    DepEdge {
        package: name.into(),
        alias: None,
        kind: "normal",
        optional: false,
        target: None,
    }
}

fn assert_diagnostic(violations: &[String], expected: &str) {
    assert!(
        violations.iter().any(|message| message.contains(expected)),
        "missing {expected:?} in {violations:#?}"
    );
}

#[test]
fn forbidden_normal_edges() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    let forbidden = [
        ("obsr-worker", "obsr-db"),
        ("obsr-api", "obsr-scheduler"),
        ("obsr-backend", "obsr-scheduler"),
        ("obsr-api", "obsr-backend-server"),
        ("obsr-storage-client", "obsr-config"),
        ("obsr-compat-qa", "obsr-model"),
    ];
    for (from, to) in forbidden {
        krate(&mut workspace, from)?
            .dependencies
            .push(normal_dependency(to));
    }
    let violations = validate(&architecture, &workspace);
    for (from, to) in forbidden {
        assert_diagnostic(&violations, &format!("{from} -> {to} is not allowed"));
    }
    assert!(
        violations
            .iter()
            .all(|message| message.contains("RFC-0001 §4"))
    );
    Ok(())
}

#[test]
fn renamed_dev_edge_uses_package_name() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    let dependency: Dependency = toml::from_str(
        r#"
        name = "obsr-db"
        rename = "obsr-model"
        req = "*"
        kind = "dev"
        optional = false
        uses_default_features = true
        features = []
        "#,
    )?;
    krate(&mut workspace, "obsr-worker")?
        .dependencies
        .push(dependency.into());

    let violations = validate(&architecture, &workspace);
    assert_diagnostic(&violations, "obsr-worker -> obsr-db is not allowed");
    assert_diagnostic(&violations, "dev dependency, renamed to obsr-model");
    Ok(())
}

#[test]
fn target_specific_optional_build_edge_is_checked() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    let dependency: Dependency = toml::from_str(
        r#"
        name = "obsr-db"
        req = "*"
        kind = "build"
        optional = true
        uses_default_features = true
        target = "cfg(windows)"
        features = []
        "#,
    )?;
    krate(&mut workspace, "obsr-worker")?
        .dependencies
        .push(dependency.into());

    let violations = validate(&architecture, &workspace);
    assert_diagnostic(&violations, "obsr-worker -> obsr-db is not allowed");
    assert_diagnostic(
        &violations,
        "build dependency, optional, target cfg(windows)",
    );
    Ok(())
}

#[test]
fn workspace_and_policy_membership_must_match() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    let model = workspace
        .crates
        .remove("obsr-model")
        .context("missing test fixture crate obsr-model")?;
    workspace.crates.insert("obsr-unreviewed".into(), model);

    let violations = validate(&architecture, &workspace);
    assert_diagnostic(
        &violations,
        "obsr-model is listed in architecture.toml but missing from the workspace",
    );
    assert_diagnostic(
        &violations,
        "obsr-unreviewed is a workspace member not listed in architecture.toml",
    );
    Ok(())
}

#[test]
fn missing_lint_inheritance_is_rejected() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    krate(&mut workspace, "obsr-model")?.lints = Lints::default();

    assert_diagnostic(
        &validate(&architecture, &workspace),
        "obsr-model must inherit workspace lints with [lints] workspace = true",
    );
    Ok(())
}

#[test]
fn unsafe_exception_requires_local_guard() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    krate(&mut workspace, UNSAFE_EXCEPTION)?
        .lints
        .clippy
        .remove("undocumented_unsafe_blocks");

    assert_diagnostic(
        &validate(&architecture, &workspace),
        r#"obsr-solv-sys must set [lints.clippy] undocumented_unsafe_blocks = "deny""#,
    );
    Ok(())
}

#[test]
fn wrong_license_and_enabled_publish_are_rejected() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    let model = krate(&mut workspace, "obsr-model")?;
    model.license = Some("MIT".into());
    model.publish_disabled = false;

    let violations = validate(&architecture, &workspace);
    assert_diagnostic(
        &violations,
        r#"obsr-model must have license = "GPL-2.0-or-later""#,
    );
    assert_diagnostic(&violations, "obsr-model must have publish = false");
    Ok(())
}

#[test]
fn license_exception_matches_exactly() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    let violations = validate(&architecture, &workspace);
    assert!(
        !violations.iter().any(|message| message.contains("license")),
        "{violations:#?}"
    );

    krate(&mut workspace, "obsr-solv-sys")?.license = Some(LICENSE.into());
    krate(&mut workspace, "obsr-model")?.license = Some("GPL-2.0-or-later AND BSD-3-Clause".into());
    let violations = validate(&architecture, &workspace);
    assert_diagnostic(
        &violations,
        r#"obsr-solv-sys must have license = "GPL-2.0-or-later AND BSD-3-Clause""#,
    );
    assert_diagnostic(
        &violations,
        r#"obsr-model must have license = "GPL-2.0-or-later""#,
    );

    for variant in [
        "BSD-3-Clause AND GPL-2.0-or-later",
        "gpl-2.0-or-later and bsd-3-clause",
        "GPL-2.0-or-later OR BSD-3-Clause",
    ] {
        krate(&mut workspace, "obsr-solv-sys")?.license = Some(variant.into());
        assert_diagnostic(
            &validate(&architecture, &workspace),
            r#"obsr-solv-sys must have license = "GPL-2.0-or-later AND BSD-3-Clause""#,
        );
    }
    Ok(())
}

#[test]
fn legal_edges_and_external_dependencies_are_allowed() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    for (from, to) in [
        ("obsr-api", "obsr-backend"),
        ("obsr-backend", "obsr-storage-client"),
        ("obsr-backend-server", "obsr-scheduler"),
        ("obsr-storage-client", "obsr-proto"),
        ("obsr-service-runner", "obsr-db"),
        ("obsr-worker", "obsr-storage-client"),
        ("xtask", "cargo_metadata"),
    ] {
        krate(&mut workspace, from)?
            .dependencies
            .push(normal_dependency(to));
    }

    let violations = validate(&architecture, &workspace);
    assert!(violations.is_empty(), "{violations:#?}");
    Ok(())
}

#[test]
fn real_workspace_passes_policy() -> Result<()> {
    check()
}

fn rule<'a>(architecture: &'a mut Architecture, name: &str) -> Result<&'a mut CrateRule> {
    architecture
        .crates
        .get_mut(name)
        .with_context(|| format!("missing test policy for {name}"))
}

#[test]
fn closure_detects_policy_only_transitive_dependencies() -> Result<()> {
    let (mut architecture, workspace) = fixture()?;
    rule(&mut architecture, "obsr-proto")?
        .allowed_dependencies
        .insert("obsr-config".into());
    rule(&mut architecture, "obsr-storage-client")?
        .allowed_dependencies
        .insert("obsr-db".into());

    let violations = validate(&architecture, &workspace);
    assert_diagnostic(
        &violations,
        "obsr-worker's dependency closure reaches obsr-config via obsr-worker -> obsr-proto -> obsr-config",
    );
    assert_diagnostic(
        &violations,
        "obsr-worker's dependency closure reaches obsr-db via obsr-worker -> obsr-storage-client -> obsr-db",
    );
    Ok(())
}

#[test]
fn closure_policy_requires_known_crates_and_all_direct_dependencies() -> Result<()> {
    let (mut architecture, workspace) = fixture()?;
    let closure = rule(&mut architecture, "obsr-worker")?
        .allowed_closure
        .as_mut()
        .context("worker fixture has no allowed-closure")?;
    closure.remove("obsr-telemetry");
    closure.insert("obsr-typo".into());

    let violations = validate(&architecture, &workspace);
    assert_diagnostic(
        &violations,
        "obsr-worker's allowed-closure omits direct dependency obsr-telemetry",
    );
    assert_diagnostic(
        &violations,
        "obsr-worker's allowed-closure names unknown crate obsr-typo",
    );
    Ok(())
}

#[test]
fn closure_handles_cycles_in_the_policy_graph() -> Result<()> {
    let (mut architecture, workspace) = fixture()?;
    rule(&mut architecture, "obsr-proto")?
        .allowed_dependencies
        .insert("obsr-storage-client".into());
    // Allow the artificial edge in every closure that reaches the cycle.
    // The production guest policy still excludes the storage client.
    rule(&mut architecture, "obsr-guest-agent")?
        .allowed_closure
        .as_mut()
        .context("guest fixture has no allowed-closure")?
        .insert("obsr-storage-client".into());

    let violations = validate(&architecture, &workspace);
    assert!(violations.is_empty(), "{violations:#?}");
    Ok(())
}

#[test]
fn facade_allowlist_cannot_expand_dependency_access() -> Result<()> {
    let (mut architecture, workspace) = fixture()?;
    rule(&mut architecture, "obsr-backend")?
        .allowed_reexports
        .as_mut()
        .context("backend fixture has no allowed-reexports")?
        .extend(["obsr-source".into(), "obsr-solv".into()]);

    let violations = validate(&architecture, &workspace);
    assert_diagnostic(
        &violations,
        "obsr-backend's allowed-reexports includes obsr-source, which is not an allowed dependency of obsr-api",
    );
    assert_diagnostic(
        &violations,
        "obsr-backend's allowed-reexports includes obsr-solv, which is not an allowed dependency of obsr-backend",
    );
    Ok(())
}

#[test]
fn facade_checks_library_target_names_and_cargo_aliases() -> Result<()> {
    let (architecture, mut workspace) = fixture()?;
    krate(&mut workspace, "obsr-source")?.lib_name = Some("source_lib".into());
    let facade = krate(&mut workspace, "obsr-backend")?;
    let mut source = normal_dependency("obsr-source");
    source.alias = Some("source-renamed".into());
    facade.dependencies.push(source);
    facade.sources.insert(
        "crates/obsr-backend/src/lib.rs".into(),
        "pub use source_lib::Item; pub use source_renamed::Other; pub use obsr_model::Allowed;"
            .into(),
    );

    let violations = validate(&architecture, &workspace);
    assert_eq!(violations.len(), 2, "{violations:#?}");
    assert_diagnostic(&violations, "source_lib");
    assert_diagnostic(&violations, "source_renamed");
    Ok(())
}
