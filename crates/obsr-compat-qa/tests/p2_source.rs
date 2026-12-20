//! Mutate real upstream observations, including the manifest's integrity fields.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use serde_json::{Value, json};

#[path = "../src/checksum.rs"]
mod checksum;

const SUITE: &str = "p2-source/source-copy-branch";

fn check(root: &Path, suite: &str, diagnostic: Option<&str>) -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
        .current_dir(root)
        .env_remove("GITHUB_STEP_SUMMARY")
        .args(["check-recordings", "--recordings", ".", "--suite", suite])
        .output()?;
    let report = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    ensure!(
        output.status.success() == diagnostic.is_none()
            && diagnostic.is_none_or(|text| report.contains(text) || stderr.contains(text)),
        "expected {diagnostic:?}: {report}\n{stderr}"
    );
    Ok(())
}

fn copy_recording(suite: &str) -> Result<tempfile::TempDir> {
    let original = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings/upstream")
        .join(suite);
    let temp = tempfile::tempdir()?;
    let copy = temp.path().join(suite);
    fs::create_dir_all(&copy)?;
    for file in original.read_dir()? {
        let file = file?;
        fs::copy(file.path(), copy.join(file.file_name()))?;
    }
    check(temp.path(), suite, None)?;
    Ok(temp)
}

#[test]
fn worker_status_requires_both_source_service_heartbeats() -> Result<()> {
    let suite = "p1/breaking";
    let temp = copy_recording(suite)?;
    let copy = temp.path().join(suite);
    let path = copy.join("manifest.json");
    let pristine = fs::read(&path)?;
    let file = copy.join("011-workers.body.xml");
    let body = fs::read_to_string(&file)?;
    let document = roxmltree::Document::parse(&body)?;
    for daemon in ["service", "servicedispatch"] {
        let mut updated = body.clone();
        let node = document
            .descendants()
            .find(|node| node.has_tag_name("daemon") && node.attribute("type") == Some(daemon))
            .with_context(|| format!("missing fixture heartbeat {daemon}"))?;
        updated.replace_range(node.range(), "");
        let mut manifest: Value = serde_json::from_slice(&pristine)?;
        let step = &mut manifest["steps"][10];
        step["size"] = json!(updated.len());
        step["md5"] = json!(checksum::lowercase_hex(&Md5::digest(updated.as_bytes())));
        fs::write(&file, updated)?;
        fs::write(&path, serde_json::to_vec(&manifest)?)?;
        check(temp.path(), suite, Some("recording does not satisfy until"))?;
    }
    Ok(())
}

#[test]
fn release_rejects_changed_srcmd5_even_with_a_matching_body_digest() -> Result<()> {
    let suite = "p2-source/token-release";
    let temp = copy_recording(suite)?;
    let copy = temp.path().join(suite);
    let path = copy.join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let (index, step) = manifest["steps"]
        .as_array_mut()
        .context("missing steps")?
        .iter_mut()
        .enumerate()
        .find(|(_, step)| step["name"] == "advance-source")
        .context("missing release revision")?;
    let file = copy.join(format!("{:03}-advance-source.body.xml", index + 1));
    let mut body = fs::read(&file)?;
    let pos = std::str::from_utf8(&body)?
        .find("<srcmd5>")
        .context("missing srcmd5")?
        + "<srcmd5>".len();
    body[pos] = if body[pos] == b'0' { b'1' } else { b'0' };
    step["md5"] = json!(checksum::lowercase_hex(&Md5::digest(&body)));
    fs::write(file, body)?;
    fs::write(path, serde_json::to_vec(&manifest)?)?;
    check(temp.path(), suite, Some("saved canonical XML differs"))
}

#[test]
fn independent_wire_contract_survives_rehashed_recordings() -> Result<()> {
    let temp = copy_recording(SUITE)?;
    let copy = temp.path().join(SUITE);
    let path = copy.join("manifest.json");
    let baseline = fs::read(&path)?;
    for (change, diagnostic) in [
        ("schema", "schema validation"),
        ("status", "expected HTTP"),
        ("code", "unexpected XML error code"),
        ("header", "unexpected X-Opensuse-Errorcode"),
        ("media", "unexpected response media type"),
        ("byte", "response bytes differ from fixture"),
    ] {
        let mut manifest: Value = serde_json::from_slice(&baseline)?;
        let (name, ext) = if change == "byte" {
            ("read-copied-revision", "bin")
        } else {
            ("branch-conflict", "xml")
        };
        let (index, step) = manifest["steps"]
            .as_array_mut()
            .context("missing steps")?
            .iter_mut()
            .enumerate()
            .find(|(_, step)| step["name"] == name)
            .context("missing observation")?;
        let file = copy.join(format!("{:03}-{name}.body.{ext}", index + 1));
        let saved = fs::read(&file)?;
        match change {
            "status" => step["status"] = json!(201),
            "header" => step["headers"]["x-opensuse-errorcode"] = json!(["other"]),
            "media" => step["media_type"] = json!("text/plain"),
            _ => {
                let mut body = saved.clone();
                if change == "byte" {
                    body[0] ^= 1;
                } else {
                    let text = std::str::from_utf8(&body)?;
                    body = if change == "schema" {
                        text.replacen("<status ", "<status unsupported=\"true\" ", 1)
                    } else {
                        let code = step["headers"]["x-opensuse-errorcode"][0]
                            .as_str()
                            .context("missing error header")?;
                        text.replacen(code, "other", 1)
                    }
                    .into_bytes();
                }
                step["md5"] = json!(checksum::lowercase_hex(&Md5::digest(&body)));
                step["size"] = json!(body.len());
                fs::write(&file, body)?;
            }
        }
        fs::write(&path, serde_json::to_vec(&manifest)?)?;
        check(temp.path(), SUITE, Some(diagnostic))?;
        fs::write(&file, saved)?;
    }
    Ok(())
}
