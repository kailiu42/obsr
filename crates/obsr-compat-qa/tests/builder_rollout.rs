//! Black-box CLI tests of rollout evidence; these are not live qualifications.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::Result;
use serde_json::{Value, json};

#[path = "support/builder_fixture.rs"]
mod fixture;
#[path = "builder_rollout/local.rs"]
mod local;
#[path = "builder_rollout/server.rs"]
mod server;

use fixture::{pair_reference, run, write_json, write_run};

fn cli(args: &[&OsStr]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
        .arg("builder")
        .args(args)
        .output()?)
}

fn local_scope() -> Value {
    json!({
        "api": "https://obs.example.test/",
        "project": "obsr-e2e:local",
        "repository": "testing",
        "package": "patch",
    })
}

fn local_bundle(
    root: &Path,
    pair_count: usize,
    profile: &str,
    pool: &str,
    osc_digest: &str,
) -> Result<(PathBuf, PathBuf)> {
    const BASELINE: &str = "1a4b78d9b9b2d33688bb0ca4610129613894718ef471ef28249fadd86ff5a6cc";
    const IMAGE: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    fs::create_dir_all(root)?;
    let scope = local_scope();
    let mut pairs = Vec::new();
    for id in 0..pair_count {
        let pair = format!("pair-{id}");
        for engine in ["legacy", "native"] {
            let mut value = run(id, engine, 1_000);
            if value["scenario"] == "dynamic_dependencies" {
                value["observation"] = run((id + pair_count) * 6, engine, 1_000)
                    .as_object_mut()
                    .and_then(|run| run.remove("observation"))
                    .expect("successful fixture records an observation");
            }
            if value["scenario"] == "baseline" {
                value["input"]["source"] = json!(BASELINE);
            }
            value["baseline"] = json!(BASELINE);
            value["pool"] = json!(pool);
            value["profile"] = json!(profile);
            value["observation"]["security"]["isolation"] = json!(profile);
            for field in ["api", "project", "repository", "package"] {
                value["input"][field] = scope[field].clone();
            }
            value["input"]["osc_sha256"] = json!(osc_digest);
            write_run(&root.join(&pair).join(engine), value)?;
        }
        pairs.push(pair_reference(&pair));
    }
    write_json(
        &root.join("bundle.json"),
        &json!({"schema_version": 1, "pairs": pairs}),
    )?;
    let group_key = root.join("group.json");
    write_json(
        &group_key,
        &json!({
            "pool": pool,
            "format": "rpm",
            "arch": "x86_64",
            "profile": profile,
            "configuration": "test-configuration",
            "baseline": BASELINE,
            "legacy_version": "obs-build-1",
            "legacy_worker_image": IMAGE,
            "candidate_version": "builder-1",
            "candidate_engine": "native",
            "candidate_worker_image": IMAGE,
            "quota": "quota",
        }),
    )?;
    Ok((root.to_path_buf(), group_key))
}

#[test]
fn seal_run_preserves_evidence_and_rejects_an_incomplete_measurement() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let raw = temp.path().join("raw");
    write_run(&raw, run(0, "native", 1_000))?;
    fs::remove_file(raw.join("run.json"))?;
    let sealed = temp.path().join("sealed");
    let seal = |out: &Path| {
        cli(&[
            "seal-run".as_ref(),
            "--run".as_ref(),
            raw.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
        ])
    };
    let nested = raw.join("sealed");
    let result = seal(&nested)?;
    assert!(String::from_utf8_lossy(&result.stderr).contains("inside the input evidence tree"));
    assert!(!nested.exists());
    let result = seal(&sealed)?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::read(sealed.join("buildenv.xml"))?,
        fs::read(raw.join("buildenv.xml"))?
    );
    let manifest: Value = serde_json::from_slice(&fs::read(sealed.join("run.json"))?)?;
    assert_eq!(manifest["observation"]["resources"]["total_ms"], 1_000);
    let mut observation = manifest["observation"].clone();
    observation["resources"]
        .as_object_mut()
        .unwrap()
        .remove("host_bytes");
    write_json(&raw.join("observation.json"), &observation)?;
    fs::remove_dir_all(&sealed)?;
    let result = seal(&sealed)?;
    assert!(!result.status.success(), "accepted a partial measurement");
    assert!(!sealed.exists(), "published an incomplete run");
    Ok(())
}
