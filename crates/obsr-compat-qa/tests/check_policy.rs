//! CLI regression tests for the RFC-0009 evidence gate. These do not qualify a lab.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::Result;
use serde_json::{Value, json};

fn cli(action: &str, args: &[&Path]) -> Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"));
    command.args(["e2e", "check", action]);
    for (option, path) in ["--out", "--lab"].into_iter().zip(args) {
        command.arg(if action == "replay" {
            "--input"
        } else {
            option
        });
        command.arg(path);
    }
    Ok(command.output()?)
}

fn matrix() -> Value {
    let mut builds = Vec::new();
    for format in ["rpm", "debian", "arch", "alpine"] {
        for mode in ["local", "server"] {
            builds.push(json!({
                "format": format, "version": "fixture", "arch": "x86_64", "backend": "kvm",
                "mode": mode, "wave": "none", "cache": "none"
            }));
        }
    }
    for release in ["kirkstone", "scarthgap"] {
        for wave in ["precise", "batch"] {
            for cache in ["cold", "warm"] {
                builds.push(json!({
                    "format": "yocto", "version": release, "arch": "x86_64", "backend": "kvm",
                    "mode": "server", "wave": wave, "cache": cache
                }));
            }
        }
    }
    json!({
        "schema_version": 1,
        "obsr_revision": "1111111111111111111111111111111111111111",
        "upgraded_from": "2222222222222222222222222222222222222222",
        "builds": builds,
    })
}

fn save(dir: &Path, matrix: &Value) -> Result<()> {
    fs::write(dir.join("matrix.json"), serde_json::to_vec(matrix)?)?;
    Ok(())
}

#[test]
fn mixed_trigger_assembles_policy_and_input_events_separately() -> Result<()> {
    let driver_tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("e2e/check/test_schedule_run.py");
    let result = Command::new("python3")
        .arg("-B")
        .arg(driver_tests)
        .output()?;
    assert!(
        result.status.success(),
        "schedule assembly regression failed:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[test]
fn replay_cannot_pass_without_evidence_for_a_complete_matrix() -> Result<()> {
    let archive = tempfile::tempdir()?;
    save(archive.path(), &matrix())?;
    let result = cli("replay", &[archive.path()])?;
    assert!(!result.status.success());
    let stderr = String::from_utf8(result.stderr)?;
    for slice in ["contract", "schedule", "builds"] {
        assert!(
            stderr.contains(&format!("{slice}: NOT ACCEPTED")),
            "{stderr}"
        );
    }
    assert!(String::from_utf8(result.stdout)?.contains("no live qualification performed"));
    Ok(())
}

#[test]
fn replay_names_a_missing_warm_cell() -> Result<()> {
    let archive = tempfile::tempdir()?;
    let mut incomplete = matrix();
    incomplete["builds"]
        .as_array_mut()
        .expect("matrix array")
        .pop();
    save(archive.path(), &incomplete)?;
    let result = cli("replay", &[archive.path()])?;
    assert!(!result.status.success());
    assert!(
        String::from_utf8(result.stderr)?
            .contains("UNVERIFIED: Yocto scarthgap/x86_64/kvm/batch/warm")
    );
    Ok(())
}

#[test]
fn duplicate_cells_cannot_replace_missing_cells() -> Result<()> {
    let archive = tempfile::tempdir()?;
    let mut duplicate = matrix();
    let builds = duplicate["builds"].as_array_mut().expect("matrix array");
    let first = builds.first().expect("matrix cell").clone();
    *builds.last_mut().expect("matrix cell") = first;
    save(archive.path(), &duplicate)?;
    let result = cli("replay", &[archive.path()])?;
    assert!(!result.status.success());
    assert!(String::from_utf8(result.stderr)?.contains("duplicate cell rpm"));
    Ok(())
}

#[test]
fn live_refuses_to_claim_evidence_without_lab_inputs() -> Result<()> {
    let lab = tempfile::tempdir()?;
    let output = lab.path().join("output");
    save(lab.path(), &matrix())?;
    fs::write(lab.path().join("collector"), "#!/bin/sh\nexit 0\n")?;
    let result = cli("live", &[&output, lab.path()])?;
    assert!(!result.status.success());
    let stderr = String::from_utf8(result.stderr)?;
    assert!(stderr.contains("UNVERIFIED: missing lab input"));
    assert!(stderr.contains("browser-config.json"));
    assert!(!output.exists(), "preflight must not create an archive");
    Ok(())
}

#[cfg(unix)]
#[test]
fn live_does_not_start_if_a_lab_adapter_cannot_execute() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let lab = tempfile::tempdir()?;
    let output = lab.path().join("output");
    save(lab.path(), &matrix())?;
    fs::write(lab.path().join("browser-config.json"), "{}")?;
    let adapter = lab.path().join("schedule-lab");
    fs::write(&adapter, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o600))?;
    let result = cli("live", &[&output, lab.path()])?;
    assert!(!result.status.success());
    let stderr = String::from_utf8(result.stderr)?;
    assert!(stderr.contains("lab adapter is not executable"));
    assert!(stderr.contains("schedule-lab"));
    assert!(!output.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn replay_rejects_linked_evidence_files() -> Result<()> {
    let archive = tempfile::tempdir()?;
    let unrelated = tempfile::tempdir()?;
    save(unrelated.path(), &matrix())?;
    std::os::unix::fs::symlink(
        unrelated.path().join("matrix.json"),
        archive.path().join("matrix.json"),
    )?;
    let result = cli("replay", &[archive.path()])?;
    assert!(!result.status.success());
    assert!(String::from_utf8(result.stderr)?.contains("without symlinks: matrix.json"));
    Ok(())
}
