use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Output;

use anyhow::{Context as _, Result};
use serde_json::Value;

use super::{cli, local_bundle, local_scope, write_run};

const POOL: &str = "local-pool";
const PROFILE_HASH: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OSC_HASH: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn qualify(bundle: &Path, group: &Path, scope: &Path, out: &Path) -> Result<Output> {
    cli(&[
        "local-qualify".as_ref(),
        "--bundle".as_ref(),
        bundle.as_os_str(),
        "--group-key".as_ref(),
        group.as_os_str(),
        "--scope".as_ref(),
        scope.as_os_str(),
        "--ttl".as_ref(),
        "3600".as_ref(),
        "--out".as_ref(),
        out.as_os_str(),
    ])
}

fn matrix(config: &Path, bundles: &[&Path], out: &Path) -> Result<(Output, Value)> {
    let mut args: Vec<&OsStr> = vec![
        "matrix".as_ref(),
        "--matrix".as_ref(),
        config.as_os_str(),
        "--out".as_ref(),
        out.as_os_str(),
    ];
    for bundle in bundles {
        args.extend(["--bundle".as_ref(), bundle.as_os_str()]);
    }
    let output = cli(&args)?;
    let report = read_json(out).with_context(|| diagnostics(&output))?;
    Ok((output, report))
}

fn diagnostics(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

#[test]
fn projects_verified_pairs_into_the_exact_osc_record() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let profile = format!("podman:{PROFILE_HASH}");
    let (bundle, group) = local_bundle(temp.path(), 30, &profile, POOL, OSC_HASH)?;
    let scope = temp.path().join("scope.json");
    let requested = local_scope();
    fs::write(&scope, serde_json::to_vec(&requested)?)?;
    let out = temp.path().join("activation.json");
    let output = qualify(&bundle, &group, &scope, &out)?;
    assert!(output.status.success(), "{}", diagnostics(&output));
    let evidence = read_json(&out)?;
    assert_eq!(evidence["version"], 2);
    let combinations = evidence["combinations"]
        .as_array()
        .context("combinations")?;
    assert_eq!(combinations.len(), 1);
    let combination = &combinations[0];
    for field in ["api", "project", "repository", "package"] {
        assert_eq!(combination[field], requested[field], "{field}");
    }
    assert_eq!(combination["architecture"], "x86_64");
    assert_eq!(combination["format"], "rpm");
    assert_eq!(combination["backend"], "podman");
    assert_eq!(combination["profile"], profile);
    assert_eq!(combination["candidate"], OSC_HASH);
    assert_eq!(combination["baseline"], read_json(&group)?["baseline"]);
    assert!(combination["expires_unix_seconds"].as_u64().is_some());
    let pairs = combination["pairs"].as_array().context("pairs")?;
    let sample = &pairs[0];
    assert_eq!(sample["scenario"], "sample");
    assert_eq!(sample["installed"], true);
    assert_eq!(sample["fresh_root"], true);
    let candidate = read_json(&bundle.join("pair-0/native/run.json"))?;
    assert_eq!(sample["replay"], candidate["evidence"]["provenance.json"]);
    let interrupt = pairs
        .iter()
        .find(|pair| pair["scenario"] == "interrupt")
        .context("missing interruption replay")?;
    assert_eq!(interrupt["installed"], false);
    assert_eq!(interrupt["outcome_matches"], true);
    assert!(
        pairs.iter().any(|pair| {
            pair["scenario"] == "dynamic_dependencies" && pair["installed"] == true
        })
    );
    Ok(())
}

#[test]
fn refuses_scope_widening_and_underqualified_groups_without_publishing() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let profile = format!("kvm:{PROFILE_HASH}");
    let (bundle, group) = local_bundle(temp.path(), 1, &profile, POOL, OSC_HASH)?;
    let scope = temp.path().join("scope.json");
    let out = temp.path().join("activation.json");
    let mut requested = local_scope();
    requested["package"] = Value::Null;
    fs::write(&scope, serde_json::to_vec(&requested)?)?;
    let output = qualify(&bundle, &group, &scope, &out)?;
    assert!(!output.status.success());
    assert!(diagnostics(&output).contains("decode"));
    assert!(!out.exists());

    fs::write(&scope, serde_json::to_vec(&local_scope())?)?;
    let output = qualify(&bundle, &group, &scope, &out)?;
    assert!(!output.status.success());
    assert!(diagnostics(&output).contains("fewer than 30 valid pairs"));
    assert!(!out.exists());
    Ok(())
}

#[test]
fn rejects_relabeling_a_qualifying_scope_or_mixing_executables() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let profile = format!("kvm:{PROFILE_HASH}");
    let (bundle, group) = local_bundle(temp.path(), 30, &profile, POOL, OSC_HASH)?;
    let scope = temp.path().join("scope.json");
    let out = temp.path().join("activation.json");
    let mut requested = local_scope();
    requested["package"] = "not-the-replayed-package".into();
    fs::write(&scope, serde_json::to_vec(&requested)?)?;
    let output = qualify(&bundle, &group, &scope, &out)?;
    assert!(!output.status.success());
    assert!(diagnostics(&output).contains("differs from sealed replay scope"));
    assert!(!out.exists());

    // Both sides still have matching inputs within each M0 pair, but the group
    // no longer describes comparisons made by one executable.
    for engine in ["legacy", "native"] {
        let dir = bundle.join("pair-0").join(engine);
        let mut run = read_json(&dir.join("run.json"))?;
        run.as_object_mut()
            .context("run object")?
            .remove("evidence");
        run["input"]["osc_sha256"] = "3".repeat(64).into();
        write_run(&dir, run)?;
    }
    fs::write(&scope, serde_json::to_vec(&local_scope())?)?;
    let output = qualify(&bundle, &group, &scope, &out)?;
    assert!(!output.status.success());
    assert!(diagnostics(&output).contains("mixed osc_sha256 executable bindings"));
    assert!(!out.exists());
    Ok(())
}

fn write_matrix(path: &Path, pool: &str, profile: &str) -> Result<()> {
    fs::write(
        path,
        format!(
            r#"schema_version = 1
[[targets]]
arch = "x86_64"
backend = "local-kvm"
formats = ["rpm"]
pool = "{pool}"
profile = "{profile}"

[[targets]]
arch = "aarch64"
backend = "pod-kata"
formats = ["apk"]
unavailable = "OBSR-515"
"#
        ),
    )?;
    Ok(())
}

#[test]
fn matrix_ignores_other_sources_and_rejects_insufficient_duplicate_or_malformed_evidence()
-> Result<()> {
    let temp = tempfile::tempdir()?;
    let profile = format!("kvm:{PROFILE_HASH}");
    let other_profile = format!("kvm:{}", "3".repeat(64));
    let (bundle, _) = local_bundle(temp.path(), 1, &profile, POOL, OSC_HASH)?;
    let config = temp.path().join("matrix.toml");
    let out = temp.path().join("matrix.json");
    for (pool, profile) in [
        (POOL, other_profile.as_str()),
        ("other-pool", profile.as_str()),
    ] {
        write_matrix(&config, pool, profile)?;
        let (output, report) = matrix(&config, &[&bundle], &out)?;
        assert!(output.status.success(), "{}", diagnostics(&output));
        assert_eq!(report["combinations"][0]["status"], "not_covered");
        assert_eq!(report["combinations"][1]["status"], "not_covered");
        assert_eq!(report["combinations"][1]["reason"], "NOT RUN: OBSR-515");
        assert!(String::from_utf8_lossy(&output.stdout).contains("rpm/x86_64/local-kvm: NOT RUN"));
    }

    write_matrix(&config, POOL, &profile)?;
    let (output, report) = matrix(&config, &[&bundle], &out)?;
    assert!(!output.status.success());
    assert_eq!(report["combinations"][0]["status"], "rejected");
    assert!(
        report["combinations"][0]["reason"]
            .as_str()
            .context("missing rejection reason")?
            .contains("fewer than 30 valid pairs")
    );

    let (output, report) = matrix(&config, &[&bundle, &bundle], &out)?;
    assert!(!output.status.success());
    assert_eq!(report["combinations"][0]["status"], "rejected");
    assert_eq!(
        report["combinations"][0]["reason"],
        "multiple M0 reports for the same matrix combination"
    );

    fs::write(bundle.join("bundle.json"), b"{")?;
    let (output, report) = matrix(&config, &[&bundle], &out)?;
    assert!(!output.status.success());
    assert_eq!(report["invalid_bundles"][0]["status"], "rejected");
    assert_eq!(
        report["invalid_bundles"][0]["bundle"],
        bundle.to_str().context("fixture path is not UTF-8")?
    );
    assert!(
        report["invalid_bundles"][0]["errors"][0]
            .as_str()
            .context("malformed evidence has no diagnostic")?
            .contains("invalid JSON")
    );
    Ok(())
}

#[test]
fn matrix_retains_exact_qualified_version_bindings() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let profile = format!("kvm:{PROFILE_HASH}");
    let (bundle, group) = local_bundle(temp.path(), 30, &profile, POOL, OSC_HASH)?;
    let config = temp.path().join("matrix.toml");
    write_matrix(&config, POOL, &profile)?;
    let (output, report) = matrix(&config, &[&bundle], &temp.path().join("matrix.json"))?;
    assert!(output.status.success(), "{}", diagnostics(&output));
    let row = &report["combinations"][0];
    assert_eq!(row["status"], "qualified");
    assert_eq!(row["reports"][0]["group"]["key"], read_json(&group)?);
    assert_eq!(row["local"]["osc_sha256"], OSC_HASH);
    assert_eq!(row["local"]["scope"], local_scope());
    Ok(())
}

#[test]
fn shipped_matrix_covers_both_architectures_without_qualifying_unpinned_lanes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let config = Path::new(env!("CARGO_MANIFEST_DIR")).join("builder-matrix.toml");
    let (output, report) = matrix(&config, &[], &temp.path().join("matrix.json"))?;
    assert!(output.status.success(), "{}", diagnostics(&output));
    let rows = report["combinations"]
        .as_array()
        .context("missing matrix rows")?;
    for arch in ["x86_64", "aarch64"] {
        for backend in [
            "server-kvm",
            "pod-userns",
            "pod-kata",
            "local-podman",
            "local-kvm",
        ] {
            for format in ["rpm", "deb", "arch", "apk"] {
                assert!(
                    rows.iter().any(|row| {
                        row["arch"] == arch
                            && row["backend"] == backend
                            && row["format"] == format
                            && row["status"] == "not_covered"
                    }),
                    "missing unqualified row for {arch}/{backend}/{format}"
                );
            }
        }
    }
    Ok(())
}
