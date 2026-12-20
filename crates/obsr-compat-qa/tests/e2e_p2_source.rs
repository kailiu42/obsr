//! Check P2 acceptance preconditions without touching a deployment.

use std::path::Path;
use std::process::Command;

use anyhow::Result;

#[test]
fn source_acceptance_fails_before_authentication_on_unsafe_configuration() -> Result<()> {
    for (args, expected) in [
        (&["--scenario", "arch"][..], "is an RPM acceptance scenario"),
        (&["--pending", "absent.toml"], "--pending is forbidden"),
        (&[], "requires --ca"),
        (
            &[
                "--ca",
                "missing",
                "--p2-source-url",
                "http://localhost/input.tar",
            ],
            "requires a plain HTTPS URL",
        ),
        (
            &[
                "--ca",
                "missing",
                "--p2-source-url",
                "https://example.test/input.tar?x=1",
            ],
            "unexpected query in endpoint",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-compat-qa"))
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")))
            .args([
                "e2e",
                "run",
                "--p2-source",
                "--api",
                "https://api.example.test",
                "--download-url",
                "https://download.example.test/repositories",
                "--token-url",
                "https://id.example.test/token",
                "--secret-file",
                "missing",
            ])
            .args(args)
            .output()?;
        let error = String::from_utf8(output.stderr)?;
        assert_eq!(output.status.code(), Some(2), "{args:?}: {error}");
        assert!(error.contains(expected), "{args:?}: {error}");
    }
    Ok(())
}
