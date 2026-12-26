//! Synthetic observations for offline builder CLI tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use serde_json::{Value, json};

pub(super) const MAIN: &str = "patch-1-1.x86_64.rpm";
const EXTRA: &str = "patch-doc-1-1.x86_64.rpm";
pub(super) const FILE: &str = "/usr/bin/example";
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const RECEIPT_PATH: &str = "input.sha256";
pub(super) const RECEIPT: &str = "\
1c8083134485b4a3969dec0864872e7ee01d3cdadfcd1ce261894c2b0f2204f8  build.conf\n\
90366430d51ae8baba4c9cb0a8f8b7ded599bb428409e458adffdb70fc05231d  packages/tool-1-1.x86_64.rpm\n\
4a7c9eddbdf756a7fad4ea0435c1dc150eb6dbcad597ded01d98c5b7673ba99c  recipe\n\
54df91ee04473699ff31ddba9784313efd028709d165a9cab1561757844688bd  rpmlist\n\
1a4b78d9b9b2d33688bb0ca4610129613894718ef471ef28249fadd86ff5a6cc  source/patch.spec\n";
const SCENARIOS: [&str; 6] = [
    "baseline",
    "multi_subpackage",
    "failure",
    "dynamic_dependencies",
    "resource_limit",
    "interruption",
];

pub(super) fn pair_reference(pair: &str) -> Value {
    json!({
        "legacy": format!("{pair}/legacy/run.json"),
        "candidate": format!("{pair}/native/run.json"),
    })
}

pub(super) fn package(kind: &str, arch: &str) -> Value {
    json!({
        "kind": kind,
        "version": "1-1",
        "arch": arch,
        "dependencies": [],
        "scripts": {},
        "files": {
            (FILE): {
                "kind": "file",
                "mode": 0o755,
                "owner": "root",
                "group": "root",
                "sha256": SHA256_EMPTY,
                "xattrs": {},
                "capabilities": [],
            },
        },
        "reproducible": false,
        "metadata": {"build_timestamp": 100},
    })
}

pub(super) fn run(id: usize, engine: &str, total_ms: u64) -> Value {
    let scenario = SCENARIOS[id % SCENARIOS.len()];
    let (status, legacy_code, package_error, tool_exit, tool_signal, attribution) = match scenario {
        "failure" => (
            "failed",
            Some(3),
            true,
            Some(1),
            None,
            Some("package command failed"),
        ),
        "resource_limit" => ("failed", Some(4), true, None, Some(9), Some("memory limit")),
        "interruption" => (
            "cancelled",
            None,
            false,
            None,
            Some(15),
            Some("interrupted"),
        ),
        "dynamic_dependencies" => (
            "unchanged",
            Some(2),
            false,
            Some(0),
            None,
            Some("dynamic dependencies unchanged"),
        ),
        _ => ("succeeded", Some(0), false, Some(0), None, None),
    };
    let succeeded = status == "succeeded";
    let mut packages = BTreeMap::new();
    if succeeded {
        packages.insert(MAIN, package("main", "x86_64"));
    }
    if scenario == "multi_subpackage" {
        packages.insert(EXTRA, package("subpackage", "x86_64"));
    }
    let artifacts: Vec<_> = packages.keys().copied().collect();
    let mut run = json!({
        "schema_version": 1,
        "engine": engine,
        "engine_version": if engine == "legacy" { "obs-build-1" } else { "builder-1" },
        "baseline": "recorded-test-baseline",
        "pool": "test-pool",
        "format": "rpm",
        "arch": "x86_64",
        "profile": "kata",
        "configuration": "test-configuration",
        "machine": "test-machine",
        "cache": "cold",
        "input": {
            "source": format!("source-{id}"),
            "config": "config",
            "dependencies": "dependencies",
            "macros": "macros",
            "clock": "2026-01-01T00:00:00Z",
            "grant": "grant",
            "toolchain": "toolchain",
            "quota": "quota",
            "worker_image": format!("sha256:{SHA256_EMPTY}"),
            "receipt": RECEIPT_PATH,
        },
        "run_id": format!("{engine}-run-{id}"),
        "root_id": format!("{engine}-root-{id}"),
        "scenario": scenario,
        "observation": {
            "packages": packages,
            "install": {
                "status": if succeeded { "passed" } else { "not_applicable" },
                "exit": succeeded.then_some(0),
                "fresh_root": succeeded,
                "offline": succeeded,
                "checks": if succeeded { vec!["package and executable installed"] } else { vec![] },
                "evidence": "install.log",
            },
            "security": {"isolation": "kata", "violations": [], "evidence": "security.log"},
            "submission": {
                "status": if succeeded { "ready" } else { "not_applicable" },
                "artifacts": artifacts,
                "evidence": "submission.log",
            },
            "result": {
                "status": status,
                "package_error": package_error,
                "tool_exit": tool_exit,
                "tool_signal": tool_signal,
            },
            "log": {"phases": ["setup", "main", "post"], "diagnostics": [], "evidence": "build.log"},
            "resources": {
                "setup_ms": 100,
                "main_ms": total_ms - 200,
                "post_ms": 100,
                "total_ms": total_ms,
                "peak_memory_bytes": 100_000,
                "root_bytes": 200_000,
                "staging_bytes": 300_000,
                "host_bytes": 500_000,
                "jobs": 2,
            },
        },
    });
    if let Some(attribution) = attribution {
        run["observation"]["result"]["attribution"] = json!(attribution);
    }
    if engine == "legacy"
        && let Some(code) = legacy_code
    {
        run["observation"]["result"]["legacy_code"] = json!(code);
    }
    if succeeded {
        run["observation"]["buildenv"] = json!(format!(
            r#"<buildinfo package="example" arch="x86_64"><srcmd5>{id:032x}</srcmd5><bdep name="tool" version="1" arch="x86_64"/></buildinfo>"#
        ));
    }
    if matches!(status, "succeeded" | "unchanged") {
        run["observation"]["statistics"] =
            json!({"build": {"unit": "ms", "value": total_ms, "missing": false}});
    }
    run
}

pub(super) fn write_json(path: &Path, value: &Value) -> Result<()> {
    fs::write(path, serde_json::to_vec(value)?)?;
    Ok(())
}

pub(super) fn write_run(dir: &Path, run: Value) -> Result<()> {
    write_run_with_receipt(dir, run, RECEIPT)
}

pub(super) fn write_run_with_receipt(dir: &Path, mut run: Value, receipt: &str) -> Result<()> {
    fs::create_dir_all(dir)?;
    let observation = run
        .as_object_mut()
        .and_then(|run| run.remove("observation"))
        .context("synthetic run must contain an observation")?;
    let mut paths = vec!["observation.json", "provenance.json"];
    fs::write(dir.join(RECEIPT_PATH), receipt)?;
    let receipt_sum = checksums(dir, &[RECEIPT_PATH])?;
    let receipt_digest = checksum(&receipt_sum)?;
    run["input"]["receipt_sha256"] = json!(receipt_digest);
    write_json(&dir.join("observation.json"), &observation)?;
    write_json(&dir.join("provenance.json"), &run)?;
    let buildenv_path = dir.join("buildenv.xml");
    if let Some(buildenv) = observation["buildenv"].as_str() {
        fs::write(&buildenv_path, buildenv)?;
        paths.push("buildenv.xml");
    } else if buildenv_path.try_exists()? {
        fs::remove_file(buildenv_path)?;
    }
    for section in ["install", "security", "submission", "log"] {
        let path = observation[section]["evidence"]
            .as_str()
            .context("synthetic log path")?;
        let contents = if section == "log" {
            // Distinguish independent test cases even when their outcome has no buildenv.
            format!(
                "source {}: {}\n",
                run["input"]["source"], observation[section]
            )
        } else {
            format!("{section}: {}\n", observation[section])
        };
        fs::write(dir.join(path), contents)?;
        paths.push(path);
    }
    for artifact in observation["packages"]
        .as_object()
        .context("synthetic package manifest")?
        .keys()
    {
        fs::write(
            dir.join(artifact),
            format!("synthetic artifact {artifact}\n"),
        )?;
        paths.push(artifact);
    }
    let sums = checksums(dir, &paths)?;
    let evidence: BTreeMap<_, _> = paths
        .into_iter()
        .zip(sums.lines())
        .map(|(path, line)| Ok((path, checksum(line)?)))
        .chain(std::iter::once(Ok((RECEIPT_PATH, receipt_digest))))
        .collect::<Result<_>>()?;
    run["evidence"] = json!(evidence);
    run["observation"] = observation;
    write_json(&dir.join("run.json"), &run)
}

fn checksums(dir: &Path, paths: &[&str]) -> Result<String> {
    let sums = Command::new("sha256sum")
        .current_dir(dir)
        .args(paths)
        .output()?;
    ensure!(
        sums.status.success(),
        "hash synthetic evidence: {}",
        String::from_utf8_lossy(&sums.stderr)
    );
    Ok(String::from_utf8(sums.stdout)?)
}

fn checksum(line: &str) -> Result<&str> {
    line.split_ascii_whitespace()
        .next()
        .context("missing checksum")
}
