use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};

use rustix::fs::{CWD, FileType, mknodat};
use serde_json::{Value, json};

use super::*;

struct Slot {
    _temp: TempDir,
    root: PathBuf,
    work: PathBuf,
}

impl Slot {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("slot");
        let work = temp.path().join("sandbox-work");
        fs::create_dir(&root)?;
        fs::create_dir_all(work.join("artifacts"))?;
        fs::create_dir(work.join("logs"))?;
        fs::write(root.join(".build.log"), b"runner\n")?;
        Ok(Self {
            _temp: temp,
            root,
            work,
        })
    }

    async fn collect(&self, task: &YoctoTask, report: &Value, cap: u64) -> Result<Collected> {
        let stdout = serde_json::to_vec(report)?;
        collect(task, &self.work, &self.root, &stdout, 4, 13, cap).await
    }

    fn meta(&self) -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(
            self.root.join(".build.meta"),
        )?)?)
    }
}

fn task(units: &[&str]) -> YoctoTask {
    YoctoTask {
        schema_version: 1,
        units: units.iter().map(|unit| (*unit).to_owned()).collect(),
        ..YoctoTask::default()
    }
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn success(unit: &str) -> Value {
    json!({"unit":unit,"status":{"code":"succeeded","actual_signature":sha(b"signature")}})
}

fn claim(unit: &str, path: &str, body: &[u8]) -> Value {
    json!({"unit":unit,"path":path,"size":body.len(),"sha256":sha(body)})
}

#[tokio::test]
async fn partial_results_keep_successful_artifacts_and_index_raw_log_bytes() -> Result<()> {
    let slot = Slot::new()?;
    let name = "images/nested/image.wic.zst";
    let artifact = slot.work.join("artifacts").join(name);
    fs::create_dir_all(slot.work.join("artifacts/images/nested"))?;
    fs::write(&artifact, b"image")?;
    let live = File::open(slot.root.join(".build.log"))?;
    fs::write(slot.work.join("logs/image:debug.log"), "é12345")?;
    fs::write(slot.work.join("logs/library.log"), b"\xff23456")?;
    fs::write(slot.work.join("logs/sdk.log"), b"")?;
    let task = task(&["image:debug", "library", "sdk"]);
    let report = json!({
        "schema_version":1,
        "units":[
            success("image:debug"),
            {"unit":"library","status":{"code":"failed","details":"compile failed"}},
            {"unit":"sdk","status":{"code":"blocked","dependency":"library"}}
        ],
        "artifacts":[claim("image:debug",name,b"image")]
    });

    let collected = slot.collect(&task, &report, 5).await?;
    assert_eq!(collected.outcome, JobOutcome::Failed);
    assert!(matches!(
        &collected.output.units[1].status,
        Some(yocto_unit_result::Status::Failed(failed))
            if failed.actual_signature.is_none() && failed.details.as_deref() == Some("compile failed")
    ));
    assert!(matches!(
        &collected.output.units[2].status,
        Some(yocto_unit_result::Status::Blocked(blocked)) if blocked.dependency == "library"
    ));
    assert_eq!(collected.output.artifacts[0].path, name);
    assert_eq!(collected.output.artifacts[0].sha256, sha(b"image"));
    let staged = &collected.files[name];
    assert!(staged.starts_with(&slot.root));
    fs::write(&artifact, b"other")?;
    assert_eq!(fs::read(staged)?, b"image");
    assert_eq!(
        live.metadata()?.ino(),
        fs::metadata(slot.root.join(".build.log"))?.ino()
    );
    assert_eq!(
        fs::read(slot.root.join(".build.log"))?,
        b"runner\n\xc3\xa912\xff2"
    );
    assert_eq!(
        slot.meta()?,
        json!({"version":1,"logs":[
            {"unit":"image:debug","offset":7,"size":4},
            {"unit":"library","offset":11,"size":2}
        ]})
    );
    Ok(())
}

#[tokio::test]
async fn validates_schema_and_exact_typed_membership() -> Result<()> {
    let slot = Slot::new()?;
    let task = task(&["image", "sdk"]);
    let invalid = [
        json!({"schema_version":2,"units":[success("image"),success("sdk")]}),
        json!({"schema_version":1,"units":[success("image")]}),
        json!({"schema_version":1,"units":[success("image"),success("image")]}),
        json!({"schema_version":1,"units":[success("image"),success("other")]}),
        json!({"schema_version":1,"units":[success("image"),{"unit":"sdk"}]}),
        json!({"schema_version":1,"units":[success("image"),
            {"unit":"sdk","status":{"code":"succeeded","actual_signature":"f".repeat(63)}}]}),
        json!({"schema_version":1,"units":[success("image"),
            {"unit":"sdk","status":{"code":"succeeded","actual_signature":"F".repeat(64)}}]}),
        json!({"schema_version":1,"units":[success("image"),
            {"unit":"sdk","status":{"code":"failed","details":"bad\0details"}}]}),
        json!({"schema_version":1,"units":[success("image"),
            {"unit":"sdk","status":{"code":"blocked","dependency":"../invalid"}}]}),
        json!({"schema_version":1,"units":[success("image"),
            {"unit":"sdk","status":{"code":"blocked","dependency":"sdk"}}]}),
        json!({"schema_version":1,"units":[success("image"),
            {"unit":"sdk","status":{"code":"blocked","dependency":"image"}}]}),
    ];
    for report in invalid {
        assert!(slot.collect(&task, &report, 0).await.is_err(), "{report}");
    }
    let report = json!({"schema_version":1,"units":[success("image"),
        {"unit":"sdk","status":{"code":"blocked","dependency":"external-recipe"}}]});
    assert_eq!(
        slot.collect(&task, &report, 0).await?.outcome,
        JobOutcome::Failed
    );

    let mut oversized = serde_json::to_vec(&report)?;
    oversized.resize(MAX_REPORT_BYTES + 1, b' ');
    let error = collect(&task, &slot.work, &slot.root, &oversized, 0, 13, 0)
        .await
        .expect_err("valid JSON padded beyond the report limit");
    assert!(error.to_string().contains("report size limit"));
    let mut trailing = serde_json::to_vec(&report)?;
    trailing.extend_from_slice(b"{}");
    assert!(
        collect(&task, &slot.work, &slot.root, &trailing, 0, 13, 0)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn accepts_v1_result_with_artifact_from_v2_check_policy_task() -> Result<()> {
    let slot = Slot::new()?;
    let mut task = task(&["image"]);
    task.schema_version = 2;
    task.check_disabled_units.push("image".into());
    let body = b"deploy payload\n";
    fs::write(slot.work.join("artifacts/image.wic.zst"), body)?;
    let report = json!({
        "schema_version":1,
        "units":[success("image")],
        "artifacts":[claim("image","image.wic.zst",body)]
    });

    let collected = slot.collect(&task, &report, 30).await?;
    assert_eq!(collected.outcome, JobOutcome::Succeeded);
    assert_eq!(collected.output.schema_version, 1);
    assert_eq!(fs::read(&collected.files["image.wic.zst"])?, body);
    Ok(())
}

#[tokio::test]
async fn validates_artifact_claims_before_staging() -> Result<()> {
    let slot = Slot::new()?;
    let task = task(&["demo", "library"]);
    let units = json!([success("demo"), {"unit":"library","status":{"code":"failed"}}]);
    for path in [
        "meta/child",
        "logfile",
        ".job/child",
        ".success-job",
        ".success-transfer",
        "a/image.WiC",
        "../parent",
        "a//b",
        "/absolute",
        "bad filename",
    ] {
        let report = json!({
            "schema_version":1,"units":units,"artifacts":[claim("demo",path,b"")]
        });
        // A validation failure, not simply a missing file.
        let error = slot.collect(&task, &report, 0).await.expect_err(path);
        let message = error.to_string();
        assert!(
            message.contains("path") || message == "invalid Yocto report JSON",
            "{error:#}"
        );
    }

    for claims in [
        vec![claim("library", "x", b"")],
        vec![claim("other", "x", b"")],
        vec![claim("demo", "x", b""), claim("demo", "x", b"")],
        vec![claim("demo", "x", b""), claim("demo", "x/y", b"")],
    ] {
        let report = json!({"schema_version":1,"units":units,"artifacts":claims});
        let error = slot
            .collect(&task, &report, 0)
            .await
            .expect_err("invalid claims");
        assert!(!error.to_string().contains("opening"), "{error:#}");
    }

    let report = json!({"schema_version":1,"units":units,
        "artifacts":[claim("demo","x",b"abc"), claim("demo","y",b"def")]});
    let error = slot
        .collect(&task, &report, 5)
        .await
        .expect_err("aggregate artifact limit");
    assert!(error.to_string().contains("attempt size limit"));
    assert_eq!(fs::read_dir(&slot.root)?.count(), 1);
    Ok(())
}

#[tokio::test]
async fn rejects_symlinks_fifos_and_artifact_byte_mismatches() -> Result<()> {
    let slot = Slot::new()?;
    let task = task(&["demo"]);
    let outside = slot.root.join("external");
    fs::create_dir(&outside)?;
    fs::write(outside.join("real"), b"good")?;
    let artifacts = slot.work.join("artifacts");
    symlink(outside.join("real"), artifacts.join("link"))?;
    symlink(&outside, artifacts.join("branch"))?;
    mknodat(
        CWD,
        artifacts.join("pipe"),
        FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )?;
    fs::write(artifacts.join("empty"), b"")?;
    fs::write(artifacts.join("wrong"), b"bad!")?;
    let report =
        |artifact| json!({"schema_version":1,"units":[success("demo")],"artifacts":[artifact]});
    for name in ["link", "branch/real", "pipe", "empty", "wrong"] {
        let error = slot
            .collect(&task, &report(claim("demo", name, b"good")), 4)
            .await
            .expect_err(name);
        let expected = match name {
            "wrong" => "SHA-256",
            "empty" => "size",
            _ => "opening reported Yocto artifact",
        };
        assert!(error.to_string().contains(expected), "{error:#}");
        assert_eq!(
            fs::read_dir(&slot.root)?.count(),
            2,
            "unverified file retained"
        );
    }
    let empty = slot
        .collect(&task, &report(claim("demo", "empty", b"")), 0)
        .await?;
    assert_eq!(empty.outcome, JobOutcome::Succeeded);
    assert!(fs::read(&empty.files["empty"])?.is_empty());
    Ok(())
}

#[tokio::test]
async fn reportless_diagnostics_omit_missing_and_empty_parts() -> Result<()> {
    let slot = Slot::new()?;
    let task = task(&["not-run", "empty", "failed"]);
    fs::write(slot.work.join("logs/empty.log"), b"")?;
    fs::write(slot.work.join("logs/failed.log"), b"diagnostic")?;
    logs(&task, &slot.work, &slot.root, 4, 30).await?;
    assert_eq!(fs::read(slot.root.join(".build.log"))?, b"runner\ndiag");
    assert_eq!(
        slot.meta()?,
        json!({"version":1,"logs":[{"unit":"failed","offset":7,"size":4}]})
    );
    Ok(())
}

#[tokio::test]
async fn unsafe_unit_log_rolls_back_appended_parts() -> Result<()> {
    let slot = Slot::new()?;
    let task = task(&["first", "second"]);
    fs::write(slot.work.join("logs/first.log"), b"first")?;
    let outside = slot.root.join("other.log");
    fs::write(&outside, b"untrusted link target")?;
    symlink(&outside, slot.work.join("logs/second.log"))?;
    assert!(logs(&task, &slot.work, &slot.root, 8, 30).await.is_err());
    assert_eq!(fs::read(slot.root.join(".build.log"))?, b"runner\n");
    assert!(!slot.root.join(".build.meta").exists());
    Ok(())
}
