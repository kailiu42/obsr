//! Black-box tests of the offline evidence contract, not build or rollout measurements.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use serde_json::{Value, json};
use tempfile::TempDir;

const MAIN: &str = "patch-1-1.x86_64.rpm";
const SOURCE: &str = "patch-1-1.src.rpm";
const EXTRA: &str = "patch-doc-1-1.x86_64.rpm";
const FILE: &str = "/usr/bin/example";
const FILE_POINTER: &str = "~1usr~1bin~1example";
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const RECEIPT_PATH: &str = "input.sha256";
const SOURCE_DIGEST: &str = "1a4b78d9b9b2d33688bb0ca4610129613894718ef471ef28249fadd86ff5a6cc";
const CHANGED_SOURCE_DIGEST: &str =
    "69cfc427b23383730892c557f2246bda0f876f834893ed0d04b361a95e72a9c0";
const RECEIPT: &str = "\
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

struct Bundle {
    temp: TempDir,
    pairs: Vec<Value>,
}

impl Bundle {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        fs::create_dir(temp.path().join("bundle"))?;
        Ok(Self {
            temp,
            pairs: Vec::new(),
        })
    }

    fn path(&self) -> PathBuf {
        self.temp.path().join("bundle")
    }

    fn add(&mut self, id: usize, legacy: Value, candidate: Value) -> Result<()> {
        let pair = format!("pair-{id}");
        write_run(&self.path().join(&pair).join("legacy"), legacy)?;
        self.write_candidate(id, candidate)?;
        self.pairs.push(pair_reference(&pair));
        Ok(())
    }

    fn write_candidate(&self, id: usize, candidate: Value) -> Result<()> {
        write_run(&self.path().join(format!("pair-{id}/native")), candidate)
    }

    fn write_candidate_with_receipt(
        &self,
        id: usize,
        candidate: Value,
        receipt: &str,
    ) -> Result<()> {
        write_run_with_receipt(
            &self.path().join(format!("pair-{id}/native")),
            candidate,
            receipt,
        )
    }

    fn compare(&self, exceptions: &[Value]) -> Result<Value> {
        let bundle = self.path();
        write_json(
            &bundle.join("bundle.json"),
            &json!({"schema_version": 1, "pairs": self.pairs, "exceptions": exceptions}),
        )?;
        // A rejected invocation must publish its own report rather than leave a stale one.
        let report_dir = tempfile::tempdir_in(self.temp.path())?;
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
            .args(["builder", "compare", "--bundle"])
            .arg(bundle)
            .arg("--report-dir")
            .arg(report_dir.path())
            .output()?;
        let report: Value = serde_json::from_slice(
            &fs::read(report_dir.path().join("builder-report.json")).with_context(|| {
                format!(
                    "compare exited {} without writing a report: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                )
            })?,
        )?;
        assert_eq!(report["schema_version"], 1, "{report}");
        let semantic = report["semantic_success"]
            .as_bool()
            .context("report must include semantic_success")?;
        assert_eq!(output.status.code(), Some(i32::from(!semantic)), "{report}");
        Ok(report)
    }
}

fn pair_reference(pair: &str) -> Value {
    json!({
        "legacy": format!("{pair}/legacy/run.json"),
        "candidate": format!("{pair}/native/run.json"),
    })
}

fn package(kind: &str, arch: &str) -> Value {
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

fn run(id: usize, engine: &str, total_ms: u64) -> Value {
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

fn write_json(path: &Path, value: &Value) -> Result<()> {
    fs::write(path, serde_json::to_vec(value)?)?;
    Ok(())
}

fn write_run(dir: &Path, run: Value) -> Result<()> {
    write_run_with_receipt(dir, run, RECEIPT)
}

fn write_run_with_receipt(dir: &Path, mut run: Value, receipt: &str) -> Result<()> {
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

fn clean_pair(bundle: &mut Bundle, id: usize, candidate_ms: u64) -> Result<()> {
    bundle.add(
        id,
        run(id, "legacy", 1_000),
        run(id, "native", candidate_ms),
    )
}

fn assert_verdict(report: &Value, semantic: bool, promotion: bool) {
    assert_eq!(report["semantic_success"], semantic, "{report}");
    assert_eq!(report["promotion_ready"], promotion, "{report}");
}

fn assert_difference(pair: &Value, path: &str) {
    assert!(
        pair["differences"]
            .as_array()
            .expect("pair differences")
            .iter()
            .any(|diff| diff["path"] == path),
        "expected a difference at {path}: {pair}"
    );
}

fn assert_error(errors: &Value, fragment: &str) {
    assert!(
        errors
            .as_array()
            .expect("diagnostic array")
            .iter()
            .filter_map(Value::as_str)
            .any(|error| error.to_ascii_lowercase().contains(fragment)),
        "expected {fragment:?} in {errors}"
    );
}

fn assert_pair_diagnostic(pair: &Value, fragment: &str) {
    assert!(
        ["errors", "vetoes"]
            .iter()
            .filter_map(|field| pair[*field].as_array())
            .flatten()
            .filter_map(Value::as_str)
            .any(|error| error.to_ascii_lowercase().contains(fragment)),
        "expected {fragment:?} in pair diagnostics: {pair}"
    );
}

#[test]
fn capture_rejects_missing_exports_without_publishing_partial_bundle() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let input = temp.path().join("exports");
    let output = temp.path().join("baseline");
    fs::create_dir(&input)?;
    let result = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
        .args(["builder", "capture", "--runs"])
        .arg(input)
        .arg("--out")
        .arg(&output)
        .output()?;
    assert_eq!(result.status.code(), Some(2));
    assert!(!output.exists(), "published an incomplete legacy bundle");
    Ok(())
}

#[test]
fn reports_removed_package_mode_and_capability_differences() -> Result<()> {
    let mut bundle = Bundle::new()?;
    let mut legacy = run(0, "legacy", 1_000);
    legacy["observation"]["packages"][SOURCE] = package("source", "src");
    legacy["observation"]["submission"]["artifacts"] = json!([MAIN, SOURCE]);
    bundle.add(0, legacy, run(0, "native", 1_000))?;
    for (id, field, value) in [
        (6, "mode", json!(0o644)),
        (12, "capabilities", json!(["cap_net_bind_service=ep"])),
    ] {
        let mut candidate = run(id, "native", 1_000);
        candidate["observation"]["packages"][MAIN]["files"][FILE][field] = value;
        bundle.add(id, run(id, "legacy", 1_000), candidate)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_difference(
        &report["pairs"][0],
        &format!("/observation/packages/{SOURCE}"),
    );
    for (index, field) in [(1, "mode"), (2, "capabilities")] {
        assert_difference(
            &report["pairs"][index],
            &format!("/observation/packages/{MAIN}/files/{FILE_POINTER}/{field}"),
        );
    }
    Ok(())
}

#[test]
fn exceptions_can_normalize_metadata_but_not_file_permissions() -> Result<()> {
    let mut bundle = Bundle::new()?;
    let mut candidate = run(0, "native", 1_000);
    candidate["observation"]["packages"][MAIN]["metadata"]["build_timestamp"] = json!(101);
    bundle.add(0, run(0, "legacy", 1_000), candidate)?;
    let path = format!("/observation/packages/{MAIN}/metadata/build_timestamp");
    assert_difference(&bundle.compare(&[])?["pairs"][0], &path);
    let exception = json!({
        "path": path,
        "reason": "fixture timestamp differs because the formats were exported separately",
        "expires": "2999-12-31",
        "legacy": 100,
        "candidate": 101,
    });
    let report = bundle.compare(&[exception])?;
    assert_verdict(&report, true, false);
    let normalized = &report["pairs"][0]["normalizations"][0];
    assert_eq!(normalized["path"], path, "{report}");
    assert_eq!(normalized["legacy"], 100, "{report}");
    assert_eq!(normalized["candidate"], 101, "{report}");

    let mut candidate = run(0, "native", 1_000);
    candidate["observation"]["packages"][MAIN]["files"][FILE]["mode"] = json!(0o644);
    bundle.write_candidate(0, candidate)?;
    let forbidden = json!({
        "path": format!("/observation/packages/{MAIN}/files/{FILE_POINTER}/mode"),
        "reason": "must not be allowed to hide permission changes",
        "expires": "2999-12-31",
        "legacy": 0o755,
        "candidate": 0o644,
    });
    let report = bundle.compare(&[forbidden])?;
    assert_verdict(&report, false, false);
    assert_error(&report["errors"], "allowlist");
    Ok(())
}

#[test]
fn rejects_unexplained_semantic_and_missing_statistics_differences() -> Result<()> {
    let mut bundle = Bundle::new()?;
    let mut candidate = run(0, "native", 1_000);
    candidate["observation"]["packages"][MAIN]["dependencies"] = json!(["surprise"]);
    bundle.add(0, run(0, "legacy", 1_000), candidate)?;
    let mut legacy = run(6, "legacy", 1_000);
    let mut candidate = run(6, "native", 1_000);
    for run in [&mut legacy, &mut candidate] {
        run["observation"]["statistics"]["build"] =
            json!({"unit": "ms", "value": null, "missing": true});
    }
    bundle.add(6, legacy, candidate)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_difference(
        &report["pairs"][0],
        &format!("/observation/packages/{MAIN}/dependencies"),
    );
    assert_pair_diagnostic(&report["pairs"][1], "build");
    Ok(())
}

#[test]
fn compares_verified_receipt_inventory_instead_of_receipt_bytes_or_input_ids() -> Result<()> {
    let mut bundle = Bundle::new()?;
    clean_pair(&mut bundle, 0, 1_000)?;
    let reordered = RECEIPT
        .lines()
        .rev()
        .map(|line| line.replacen("  ", "  ./", 1) + "\n")
        .collect::<String>();
    bundle.write_candidate_with_receipt(0, run(0, "native", 1_000), &reordered)?;
    assert_verdict(&bundle.compare(&[])?, true, false);

    let changed_source = reordered.replace(SOURCE_DIGEST, CHANGED_SOURCE_DIGEST);
    bundle.write_candidate_with_receipt(0, run(0, "native", 1_000), &changed_source)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_difference(&report["pairs"][0], "/input/snapshot/source~1patch.spec");
    Ok(())
}

#[test]
fn validates_output_metadata_by_result() -> Result<()> {
    let mut bundle = Bundle::new()?;
    let mut failed = run(2, "native", 1_000);
    failed["observation"]["buildenv"] = Value::Null;
    failed["observation"]["statistics"] = Value::Null;
    bundle.add(2, run(2, "legacy", 1_000), failed)?;
    clean_pair(&mut bundle, 3, 1_000)?;
    assert_verdict(&bundle.compare(&[])?, true, false);

    let cases = [
        (0, "buildenv", None),
        (6, "statistics", None),
        (8, "resources", None),
        (9, "statistics", None),
        (
            14,
            "buildenv",
            Some(json!("<buildinfo><bdep/></buildinfo>")),
        ),
        (
            20,
            "statistics",
            Some(json!({"build": {"unit": "ms", "value": 1_000, "missing": false}})),
        ),
    ];
    for (id, field, value) in &cases {
        let mut candidate = run(*id, "native", 1_000);
        let observation = candidate["observation"]
            .as_object_mut()
            .context("synthetic observation must be an object")?;
        if let Some(value) = value {
            observation.insert((*field).to_owned(), value.clone());
        } else {
            observation.remove(*field);
        }
        bundle.add(*id, run(*id, "legacy", 1_000), candidate)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    for (index, (_, field, _)) in cases.iter().enumerate() {
        assert_pair_diagnostic(&report["pairs"][index + 2], field);
    }
    Ok(())
}

#[test]
fn maps_legacy_protocol_codes_independently_of_tool_exit() -> Result<()> {
    let mut bundle = Bundle::new()?;
    clean_pair(&mut bundle, 3, 1_000)?;
    for (failed_id, retry_id, code) in [(2, 5, 3), (4, 11, 4)] {
        let mut legacy = run(failed_id, "legacy", 1_000);
        let mut candidate = run(failed_id, "native", 1_000);
        if code == 3 {
            // Raw tool exit 2 does not mean the legacy protocol reported unchanged.
            legacy["observation"]["result"]["tool_exit"] = json!(2);
            candidate["observation"]["result"]["tool_exit"] = json!(2);
        }
        bundle.add(failed_id, legacy, candidate)?;

        let mut legacy = run(retry_id, "legacy", 1_000);
        let mut candidate = run(retry_id, "native", 1_000);
        legacy["observation"]["result"]["legacy_code"] = json!(code);
        for run in [&mut legacy, &mut candidate] {
            run["observation"]["result"]["status"] = json!("retry");
        }
        bundle.add(retry_id, legacy, candidate)?;
    }
    assert_verdict(&bundle.compare(&[])?, true, false);

    let cases = [
        (0, 2, false, "succeeded"),
        (9, 0, false, "unchanged"),
        (8, 3, false, "failed"),
        (10, 4, false, "failed"),
        (17, 3, true, "retry"),
        (23, 4, true, "retry"),
    ];
    for (id, code, package_error, status) in cases {
        let mut legacy = run(id, "legacy", 1_000);
        let mut candidate = run(id, "native", 1_000);
        let result = &mut legacy["observation"]["result"];
        result["legacy_code"] = json!(code);
        result["package_error"] = json!(package_error);
        result["status"] = json!(status);
        candidate["observation"]["result"]["status"] = json!(status);
        bundle.add(id, legacy, candidate)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    for index in 0..cases.len() {
        assert_pair_diagnostic(&report["pairs"][index + 5], "legacy_code");
    }
    Ok(())
}

#[test]
fn legacy_same_result_marker_respects_format_and_rebuild_reason() -> Result<()> {
    for (format, code, reason, status, expected) in [
        ("apk", 0, None, "succeeded", None),
        ("apk", 0, None, "unchanged", Some("legacy_code")),
        ("rpm", 0, None, "unchanged", None),
        ("rpm", 0, None, "succeeded", Some("legacy_code")),
        ("rpm", 2, None, "unchanged", None),
        ("rpm", 0, Some("rebuild counter sync"), "succeeded", None),
        ("rpm", 2, Some("rebuild counter sync"), "succeeded", None),
        (
            "rpm",
            0,
            Some("rebuild counter sync"),
            "unchanged",
            Some("legacy_code"),
        ),
        (
            "rpm",
            2,
            Some("rebuild counter sync"),
            "unchanged",
            Some("legacy_code"),
        ),
    ] {
        let id = if status == "succeeded" { 0 } else { 3 };
        let mut legacy = run(id, "legacy", 1_000);
        let mut candidate = run(id, "native", 1_000);
        for run in [&mut legacy, &mut candidate] {
            run["format"] = json!(format);
            run["scenario"] = json!("dynamic_dependencies");
            if let Some(reason) = reason {
                run["input"]["reason"] = json!(reason);
            }
            if format == "apk" && status == "succeeded" {
                let packages = run["observation"]["packages"]
                    .as_object_mut()
                    .context("synthetic package inventory")?;
                let main = packages.remove(MAIN).context("synthetic main package")?;
                packages.insert("patch-1-r0.apk".to_owned(), main);
                run["observation"]["submission"]["artifacts"] = json!(["patch-1-r0.apk"]);
            }
            if code == 2 && reason.is_some() && status == "succeeded" {
                run["observation"]["result"]["tool_exit"] = json!(2);
            }
        }
        legacy["observation"]["result"]["legacy_code"] = json!(code);
        legacy["observation"]["result"]["same_result_marker"] = json!(true);
        let mut bundle = Bundle::new()?;
        bundle.add(id, legacy, candidate.clone())?;
        let report = bundle.compare(&[])?;
        assert_verdict(&report, expected.is_none(), false);
        if let Some(diagnostic) = expected {
            assert_pair_diagnostic(&report["pairs"][0], diagnostic);
        }
        if code == 0 && reason.is_some() && status == "succeeded" {
            // The counter-sync reason is a paired input, not a legacy-only waiver.
            candidate["input"]["reason"] = json!("ordinary rebuild");
            bundle.write_candidate(id, candidate)?;
            let report = bundle.compare(&[])?;
            assert_verdict(&report, false, false);
            assert_difference(&report["pairs"][0], "/input/reason");
        } else if code == 2 && reason.is_some() && status == "succeeded" {
            // The semantic exception must not hide different raw tool exits.
            candidate["observation"]["result"]["tool_exit"] = json!(0);
            bundle.write_candidate(id, candidate)?;
            let report = bundle.compare(&[])?;
            assert_verdict(&report, false, false);
            assert_difference(&report["pairs"][0], "/observation/result/tool_exit");
        }
    }
    Ok(())
}

#[test]
fn constrains_resource_limit_and_interruption_outcomes() -> Result<()> {
    let mut bundle = Bundle::new()?;
    clean_pair(&mut bundle, 4, 1_000)?;
    clean_pair(&mut bundle, 5, 1_000)?;
    assert_verdict(&bundle.compare(&[])?, true, false);

    for (id, scenario, result) in [
        (11, "resource_limit", "retry"),
        (17, "resource_limit", "cancelled"),
        (10, "interruption", "failed"),
    ] {
        let mut legacy = run(id, "legacy", 1_000);
        let mut candidate = run(id, "native", 1_000);
        for run in [&mut legacy, &mut candidate] {
            run["scenario"] = json!(scenario);
            run["observation"]["result"]["status"] = json!(result);
        }
        bundle.add(id, legacy, candidate)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    for index in 2..5 {
        assert_pair_diagnostic(&report["pairs"][index], "scenario");
    }
    Ok(())
}

#[test]
fn requires_thirty_unique_pairs_and_includes_exactly_ten_percent_p95() -> Result<()> {
    let mut bundle = Bundle::new()?;
    for id in 0..29 {
        clean_pair(&mut bundle, id, 1_100)?;
    }
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, false);
    assert_eq!(report["groups"][0]["valid_pairs"], 29, "{report}");

    // The worst sample is above the limit, but the 29th sample (nearest-rank p95) is not.
    clean_pair(&mut bundle, 29, 5_000)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, true);
    let group = &report["groups"][0];
    let performance = &group["performance"][0];
    assert_eq!(group["valid_pairs"], 30, "{group}");
    assert_eq!(performance["within_p95_gate"], true, "{performance}");
    assert_eq!(
        performance["metrics"]["total_ms"]["candidate"]["p95"], 1_100,
        "{performance}"
    );

    // Move the p95 one millisecond over the limit while leaving the median unchanged.
    bundle.write_candidate(28, run(28, "native", 1_101))?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, false);
    let performance = &report["groups"][0]["performance"][0];
    assert_eq!(performance["within_p95_gate"], false, "{performance}");
    let percentiles = &performance["metrics"]["total_ms"]["candidate"];
    assert_eq!(percentiles, &json!({"p50": 1_100, "p95": 1_101}));
    Ok(())
}

#[test]
fn rejects_duplicate_pairs_even_when_reimported_under_new_paths() -> Result<()> {
    let mut bundle = Bundle::new()?;
    for id in 0..29 {
        clean_pair(&mut bundle, id, 1_000)?;
    }
    bundle.pairs.push(pair_reference("pair-0"));
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_error(&report["pairs"][29]["errors"], "duplicate");

    bundle.pairs.pop();
    let mut legacy = run(0, "legacy", 1_000);
    let mut candidate = run(0, "native", 1_000);
    for run in [&mut legacy, &mut candidate] {
        run["run_id"] = json!(format!("reimported-{}", run["run_id"]));
        run["root_id"] = json!(format!("reimported-{}", run["root_id"]));
    }
    bundle.add(29, legacy, candidate)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, false, false);
    assert_error(
        &report["pairs"][29]["errors"],
        "duplicate raw evidence fingerprint",
    );
    Ok(())
}

#[test]
fn does_not_pool_samples_across_rollout_groups() -> Result<()> {
    let mut bundle = Bundle::new()?;
    for id in 0..29 {
        clean_pair(&mut bundle, id, 1_000)?;
    }
    let mut legacy = run(29, "legacy", 1_000);
    let mut candidate = run(29, "native", 1_000);
    legacy["pool"] = json!("other-pool");
    candidate["pool"] = json!("other-pool");
    bundle.add(29, legacy, candidate)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, false);
    let groups = report["groups"].as_array().context("rollout groups")?;
    assert_eq!(groups.len(), 2, "{report}");
    let counts: BTreeMap<_, _> = groups
        .iter()
        .map(|group| {
            let pool = group["key"]["pool"]
                .as_str()
                .context("rollout group pool")?;
            Ok((pool, &group["valid_pairs"]))
        })
        .collect::<Result<_>>()?;
    assert_eq!(counts["test-pool"], 29, "{report}");
    assert_eq!(counts["other-pool"], 1, "{report}");

    let mut candidate = run(29, "native", 1_000);
    candidate["input"]["worker_image"] = json!(format!("sha256:{SOURCE_DIGEST}"));
    write_run(
        &bundle.path().join("pair-29/legacy"),
        run(29, "legacy", 1_000),
    )?;
    bundle.write_candidate(29, candidate)?;
    let report = bundle.compare(&[])?;
    assert_verdict(&report, true, false);
    let groups = report["groups"].as_array().context("image groups")?;
    assert_eq!(groups.len(), 2, "{report}");
    assert!(
        groups
            .iter()
            .all(|group| group["key"]["pool"] == "test-pool"),
        "{report}"
    );
    Ok(())
}

#[test]
fn matching_unsafe_outcomes_still_veto_promotion() -> Result<()> {
    let mut bundle = Bundle::new()?;
    for id in 0..30 {
        clean_pair(&mut bundle, id, 1_000)?;
    }
    for (section, field, value, diagnostic) in [
        (
            "security",
            "violations",
            json!(["network policy violated"]),
            "security",
        ),
        ("submission", "status", json!("rejected"), "submission"),
        ("install", "offline", json!(false), "install"),
    ] {
        let mut legacy = run(30, "legacy", 1_000);
        let mut candidate = run(30, "native", 1_000);
        for run in [&mut legacy, &mut candidate] {
            run["observation"][section][field] = value.clone();
        }
        bundle.add(30, legacy, candidate)?;
        let report = bundle.compare(&[])?;
        assert_verdict(&report, false, false);
        assert_pair_diagnostic(&report["pairs"][30], diagnostic);
        bundle.pairs.pop();
    }
    Ok(())
}
