//! Exercise the Arch gate before any disposable-project mutation is possible.

use std::fs;
use std::process::Command;

use anyhow::Result;

fn arch() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"));
    cmd.args([
        "e2e",
        "run",
        "--scenario",
        "arch",
        "--api",
        "https://localhost",
        "--download-url",
        "https://localhost/repositories",
        "--secret-file",
        "not-read",
    ]);
    cmd
}

#[test]
fn arch_cannot_use_rpm_waivers_or_insecure_bootstrap() -> Result<()> {
    for (args, expected) in [
        (
            &[
                "--token-url",
                "https://localhost",
                "--pending",
                "waivers.toml",
            ][..],
            "--pending is forbidden",
        ),
        (&["--token-url", "https://localhost"][..], "requires --ca"),
        (
            &["--token-url", "http://127.0.0.1", "--ca", "not-read"][..],
            "requires HTTPS",
        ),
    ] {
        let output = arch().args(args).output()?;
        let error = String::from_utf8(output.stderr)?;
        assert_eq!(output.status.code(), Some(2), "{error}");
        assert!(error.contains(expected), "{error}");
    }
    Ok(())
}

#[test]
fn arch_auth_failure_is_fatal_even_with_default_pending_file() -> Result<()> {
    let root = tempfile::tempdir()?;
    fs::create_dir(root.path().join("e2e"))?;
    fs::write(
        root.path().join("e2e/pending.toml"),
        "'auth.token' = 'OBSR-231'",
    )?;
    let secret = "disposable-e2e-secret";
    fs::write(root.path().join("secret"), secret)?;
    fs::write(root.path().join("empty-bundle"), "")?;
    // A loopback peer closes during TLS negotiation, before any HTTP exchange.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let endpoint = format!("https://{}", listener.local_addr()?);
    let peer = std::thread::spawn(move || drop(listener.accept()));
    let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
        .current_dir(root.path())
        .args([
            "--root",
            ".",
            "--report-dir",
            "report",
            "e2e",
            "run",
            "--scenario",
            "arch",
            "--api",
            &endpoint,
            "--download-url",
            &endpoint,
            "--token-url",
            &endpoint,
            "--ca",
            "empty-bundle",
            "--secret-file",
            "secret",
        ])
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    peer.join().expect("loopback peer");
    let report = fs::read_to_string(root.path().join("report/report.json"))?;
    assert!(!report.contains(secret));
    let json: serde_json::Value = serde_json::from_str(&report)?;
    let steps = json["steps"].as_array().expect("reported steps");
    assert_eq!(steps[0]["status"], "fail");
    assert!(steps.iter().skip(1).all(|s| s["status"] == "skipped"));
    assert!(steps.iter().any(|s| s["id"] == "arch.withdraw"));
    Ok(())
}
