#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tokio::process::Command;

const RPM: &[u8] = include_bytes!(
    "../../obsr-compat-qa/scenarios/p2/data/osc-build/fixtures/compat-alt-b-1-1.noarch.rpm"
);
const BUILDINFO: &str = r#"<buildinfo>
  <arch>x86_64</arch>
  <bdep name="compat-alt-b" version="1" release="1" arch="noarch" hdrmd5="4e1fc057a7b658cf5ba7cd2bcb640a2f" project="Base" repository="standard"/>
</buildinfo>"#;
const SPEC: &[u8] = b"Name: example\nVersion: 1\nRelease: 1\nSummary: Example\nLicense: MIT\n";

fn executable(path: &Path, script: &str) {
    fs::write(path, script).expect("write test executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("make script executable");
}

#[tokio::test]
async fn digest_only_rpm_check_cannot_start_a_verified_build() {
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/build/P/standard/_buildconfig", 200, "Type: spec\n"),
        ScriptedStep::new(
            "POST",
            "/build/P/standard/x86_64/_repository/_buildinfo",
            200,
            BUILDINFO,
        )
        .with_body(SPEC, false),
        ScriptedStep::new(
            "GET",
            "/build/Base/standard/x86_64/_repository/compat-alt-b",
            200,
            RPM,
        ),
    ])
    .await;
    let dir = tempfile::tempdir().expect("create test directory");
    let src = dir.path().join("src");
    let bin = dir.path().join("bin");
    fs::create_dir(&src).expect("create recipe directory");
    fs::create_dir(&bin).expect("create executable directory");
    fs::write(src.join("example.spec"), SPEC).expect("write spec");
    executable(
        &bin.join("rpm"),
        "#!/bin/sh\nprintf '    Header SHA256 digest: OK\\n    Payload SHA256 digest: OK\\n'\n",
    );
    executable(
        &bin.join("build"),
        "#!/bin/sh\n: > \"$HOME/build-was-called\"\n",
    );
    let config = dir.path().join("oscrc");
    let uri = server.uri();
    fs::write(
        &config,
        format!(
            "[general]\napiurl={uri}\nbuild-cmd={}\npackagecachedir={}\n[{uri}]\nallow_http=1\noidc_token_store=file\n",
            bin.join("build").display(),
            dir.path().join("cache").display(),
        ),
    )
    .expect("write oscrc");

    let output = Command::new(env!("CARGO_BIN_EXE_osc"))
        .env_clear()
        .env("HOME", dir.path())
        .env("OSC_CONFIG", config)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("PATH", bin)
        .current_dir(src)
        .args([
            "build",
            "--alternative-project",
            "P",
            "--vm-type",
            "podman",
            "--root",
        ])
        .arg(dir.path().join("root"))
        .args(["standard", "x86_64", "example.spec"])
        .kill_on_drop(true)
        .output()
        .await
        .expect("run osc");
    server.verify().expect("exact API request sequence");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("local RPM keyring"), "{stderr}");
    assert!(!dir.path().join("build-was-called").exists());
}
