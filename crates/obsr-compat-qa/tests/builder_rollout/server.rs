use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, ensure};
use serde_json::{Value, json};

use super::fixture::MAIN;
use super::{cli, pair_reference, run, write_json, write_run};

const CAPTURED: &str = "generation-one";
const NEXT: &str = "generation-two";
const COMPOSITION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SPEC: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CONFIG: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const QUOTA: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const SOURCE: &str = "1a4b78d9b9b2d33688bb0ca4610129613894718ef471ef28249fadd86ff5a6cc";
const IMAGE: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SAMPLE: &str = "worker-sample.json";
const LEDGER: &str = "resource-ledger.json";

fn os(value: &str) -> &OsStr {
    OsStr::new(value)
}

fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn digest(path: &Path) -> Result<String> {
    let output = Command::new("sha256sum").arg("--").arg(path).output()?;
    ensure!(output.status.success(), "sha256sum failed");
    Ok(std::str::from_utf8(&output.stdout)?
        .split_ascii_whitespace()
        .next()
        .context("missing SHA-256")?
        .to_owned())
}

fn write_key(path: &Path, pool: &str) -> Result<String> {
    // Worker rollout computes the ID from its compact struct serialization
    // even if the collector extracts the key with a different field order.
    let canonical = format!(
        concat!(
            r#"{{"pool":"{}","format":"rpm","arch":"x86_64","profile":"kvm:{}","#,
            r#""configuration":"{}","baseline":"{}","legacy_version":"obs-build-1","#,
            r#""legacy_worker_image":"{}","candidate_engine":"native","candidate_version":"builder-1","#,
            r#""candidate_worker_image":"{}","quota":"{}"}}"#
        ),
        pool, COMPOSITION, CONFIG, SOURCE, IMAGE, IMAGE, QUOTA,
    );
    fs::write(path, &canonical)?;
    let group = digest(path)?;
    write_json(path, &serde_json::from_str(&canonical)?)?;
    Ok(group)
}

fn server_run(id: usize, engine: &str) -> Value {
    let mut value = run(id, engine, 1_000);
    let profile = format!("kvm:{COMPOSITION}");
    value["baseline"] = json!(SOURCE);
    value["configuration"] = json!(CONFIG);
    value["profile"] = json!(profile);
    value["observation"]["security"]["isolation"] = json!(profile);
    value["input"]["quota"] = json!(QUOTA);
    if value["scenario"] == "baseline" {
        value["input"]["source"] = json!(SOURCE);
    }
    if engine == "native" {
        value["run_id"] = json!(format!("{}.1.7.shadow", id + 1));
    }
    value
}

fn worker_records(id: usize, group: &str, observation: &Value, time: u64) -> (Value, Value) {
    let resources = &observation["resources"];
    let (outcome, manifest) = match observation["result"]["status"].as_str() {
        Some("succeeded") => ("OUTCOME_SUCCESS", json!("0a00")),
        Some("unchanged") => ("OUTCOME_UNCHANGED", Value::Null),
        Some("failed") => ("OUTCOME_RECIPE_FAILURE", Value::Null),
        _ => ("OUTCOME_CANCELED", Value::Null),
    };
    let sample = json!({
        "schema_version": 1,
        "group": group,
        "generation": CAPTURED,
        "job_id": id + 1,
        "attempt": 1,
        "completed_at": time,
        "outcome": outcome,
        "log_truncated": false,
        "spec_sha256": SPEC,
        "composition_sha256": COMPOSITION,
        "jobs": resources["jobs"],
        "run": {"run_id": format!("{}.1.7.shadow", id + 1), "reaped_ms": 100, "collected_ms": 110},
        "manifest_protobuf": manifest,
    });
    let ledger = json!({
        "job_id": id + 1,
        "attempt": 1,
        "group": group,
        "generation": CAPTURED,
        "spec_sha256": SPEC,
        "composition_sha256": COMPOSITION,
        "resources": resources,
    });
    (sample, ledger)
}

fn stats(id: usize) -> String {
    format!(
        "<buildstatistics><times><total><time unit=\"s\">999</time></total></times>\
         <info><jobid>{}</jobid></info></buildstatistics>",
        id + 1
    )
}

fn install_receipt(path: &Path, package: &Path) -> Result<()> {
    fs::write(
        path,
        format!(
            "image=synthetic network=none filename={MAIN}\n{}  /packages/{MAIN}\n",
            digest(package)?
        ),
    )?;
    Ok(())
}

fn assert_failure(output: Output, diagnostic: &str) {
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(diagnostic), "{stderr}");
}

fn assert_success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn shadow_export(sample: &Path, prepared: &Path, out: &Path) -> Result<Output> {
    cli(&[
        os("shadow-export"),
        os("--sample"),
        sample.as_os_str(),
        os("--run"),
        prepared.as_os_str(),
        os("--out"),
        out.as_os_str(),
    ])
}

#[test]
fn shadow_export_seals_original_worker_bytes_and_requires_independent_bindings() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let prepared = root.join("prepared");
    let sample = root.join("moved-sample");
    let out = root.join("sealed");
    let group = write_key(&root.join("key.json"), "test-pool")?;
    let candidate = server_run(0, "native");
    write_run(&prepared, candidate.clone())?;
    let (original, ledger) = worker_records(0, &group, &candidate["observation"], 1);
    fs::create_dir_all(sample.join("artifacts"))?;
    fs::rename(prepared.join(MAIN), sample.join("artifacts").join(MAIN))?;
    fs::rename(prepared.join("build.log"), sample.join("logfile"))?;
    fs::rename(prepared.join("buildenv.xml"), sample.join("_buildenv"))?;
    fs::write(sample.join("_statistics"), stats(0))?;
    fs::remove_file(prepared.join("run.json"))?;
    install_receipt(
        &prepared.join("install.log"),
        &sample.join("artifacts").join(MAIN),
    )?;
    let raw_bytes = format!("{}\n", serde_json::to_string_pretty(&original)?);
    fs::write(sample.join("observation.json"), &raw_bytes)?;

    for (pointer, value, diagnostic) in [
        ("/job_id", json!(2), "job/attempt"),
        ("/attempt", json!(2), "job/attempt"),
        ("/group", json!(CONFIG), "group/generation"),
        ("/spec_sha256", json!(CONFIG), "spec/composition"),
        ("/composition_sha256", json!(CONFIG), "spec/composition"),
        ("/resources/host_bytes", Value::Null, "resource ledger"),
    ] {
        let mut altered = ledger.clone();
        *altered
            .pointer_mut(pointer)
            .context("fixture ledger field")? = value;
        write_json(&prepared.join(LEDGER), &altered)?;
        assert_failure(shadow_export(&sample, &prepared, &out)?, diagnostic);
        assert!(!out.exists());
    }
    write_json(&prepared.join(LEDGER), &ledger)?;
    let writing = root.join(".writing");
    fs::rename(&sample, &writing)?;
    assert_failure(shadow_export(&writing, &prepared, &out)?, "not complete");
    assert!(!out.exists());
    fs::rename(&writing, &sample)?;
    fs::remove_file(sample.join("_statistics"))?;
    assert_failure(shadow_export(&sample, &prepared, &out)?, "_statistics");
    assert!(!out.exists());
    fs::write(sample.join("_statistics"), stats(0))?;

    assert_success(shadow_export(&sample, &prepared, &out)?);
    let manifest = read_json(&out.join("run.json"))?;
    assert_eq!(fs::read(out.join(SAMPLE))?, raw_bytes.as_bytes());
    assert_eq!(manifest["evidence"][SAMPLE], digest(&out.join(SAMPLE))?);
    assert_eq!(
        manifest["observation"]["resources"],
        candidate["observation"]["resources"]
    );
    assert_eq!(
        fs::read(out.join(MAIN))?,
        fs::read(sample.join("artifacts").join(MAIN))?
    );
    Ok(())
}

fn set_evidence(path: &Path, name: &str, value: &Value) -> Result<()> {
    write_json(&path.join(name), value)?;
    refresh_evidence(path, name)
}

fn refresh_evidence(path: &Path, name: &str) -> Result<()> {
    let manifest = path.join("run.json");
    let mut run = read_json(&manifest)?;
    run["evidence"][name] = json!(digest(&path.join(name))?);
    write_json(&manifest, &run)
}

struct Fixture {
    root: PathBuf,
    key: PathBuf,
    group: String,
    time: u64,
}

impl Fixture {
    fn new(root: &Path, count: usize) -> Result<Self> {
        let key = root.join("key.json");
        let group = write_key(&key, "test-pool")?;
        let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() - 5;
        let mut pairs = Vec::new();
        for id in 0..count {
            let name = format!("pair-{id}");
            let pair = root.join(&name);
            write_run(&pair.join("legacy"), server_run(id, "legacy"))?;
            let native = pair.join("native");
            let value = server_run(id, "native");
            write_run(&native, value.clone())?;
            let (sample, ledger) = worker_records(id, &group, &value["observation"], time);
            set_evidence(&native, SAMPLE, &sample)?;
            set_evidence(&native, LEDGER, &ledger)?;
            if value["observation"]["result"]["status"] == "succeeded" {
                fs::write(native.join("_statistics"), stats(id))?;
                refresh_evidence(&native, "_statistics")?;
                install_receipt(&native.join("install.log"), &native.join(MAIN))?;
                refresh_evidence(&native, "install.log")?;
            }
            pairs.push(pair_reference(&name));
        }
        write_json(
            &root.join("bundle.json"),
            &json!({"schema_version": 1, "pairs": pairs}),
        )?;
        Ok(Self {
            root: root.to_path_buf(),
            key,
            group,
            time,
        })
    }

    fn attest(&self, generation: &str, ttl: &str, out: &Path) -> Result<Output> {
        self.attest_for(&self.key, &self.group, generation, ttl, out)
    }

    fn attest_for(
        &self,
        key: &Path,
        group: &str,
        generation: &str,
        ttl: &str,
        out: &Path,
    ) -> Result<Output> {
        cli(&[
            os("attest"),
            os("--bundle"),
            self.root.as_os_str(),
            os("--group"),
            os(group),
            os("--group-key"),
            key.as_os_str(),
            os("--generation"),
            os(generation),
            os("--ttl"),
            os(ttl),
            os("--out"),
            out.as_os_str(),
        ])
    }
}

#[test]
fn attest_rejects_a_group_that_did_not_qualify() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let fixture = Fixture::new(temp.path(), 1)?;
    let out = temp.path().join("not-published");
    assert_failure(
        fixture.attest(CAPTURED, "600", &out)?,
        "not promotion_ready",
    );
    assert!(!out.exists());
    Ok(())
}

#[test]
fn attest_replays_current_samples_and_publishes_report_before_attestation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let fixture = Fixture::new(temp.path(), 30)?;
    let out = temp.path().join("not-published");
    let absent_key = temp.path().join("absent-key.json");
    let absent_group = write_key(&absent_key, "different-pool")?;
    assert_failure(
        fixture.attest_for(&absent_key, &absent_group, CAPTURED, "600", &out)?,
        "group is missing",
    );
    assert_failure(
        fixture.attest(NEXT, "600", &out)?,
        "does not match the requested attestation",
    );
    assert_failure(fixture.attest(CAPTURED, "1", &out)?, "evidence is expired");
    assert!(!out.exists());

    let compare = temp.path().join("compare");
    assert_success(cli(&[
        os("compare"),
        os("--bundle"),
        temp.path().as_os_str(),
        os("--report-dir"),
        compare.as_os_str(),
    ])?);
    let report_bytes = fs::read(compare.join("builder-report.json"))?;
    let report_path = out.join(format!("{}.builder-report.json", fixture.group));
    let attestation_path = out.join(format!("{}.attestation.json", fixture.group));
    fs::create_dir_all(&attestation_path)?;
    assert_failure(fixture.attest(CAPTURED, "600", &out)?, "publish");
    assert!(attestation_path.is_dir());
    assert_eq!(fs::read(&report_path)?, report_bytes);
    fs::remove_dir(&attestation_path)?;

    assert_success(fixture.attest(CAPTURED, "600", &out)?);
    assert_eq!(fs::read(&report_path)?, report_bytes);
    let attestation = read_json(&attestation_path)?;
    assert_eq!(
        attestation,
        json!({
            "schema_version": 1,
            "generation": CAPTURED,
            "report_sha256": digest(&report_path)?,
            "collected_at": fixture.time,
            "expires_at": fixture.time + 600,
        })
    );

    // Updating a controller ledger and resealing its digest does not change
    // the generation recorded in the original worker sample bytes.
    let native = fixture.root.join("pair-0/native");
    let mut ledger = read_json(&native.join(LEDGER))?;
    ledger["generation"] = json!(NEXT);
    set_evidence(&native, LEDGER, &ledger)?;
    assert_failure(fixture.attest(NEXT, "600", &out)?, "independent ledger");
    assert_eq!(read_json(&attestation_path)?, attestation);
    assert_eq!(fs::read(report_path)?, report_bytes);
    Ok(())
}
