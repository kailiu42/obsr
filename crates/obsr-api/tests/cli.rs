use std::process::Command;

#[test]
fn api_roles_parse_and_fail_closed() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing.yaml");
    for (role, expected) in [
        ("serve", "load API configuration"),
        ("tasks", "obsr-api tasks: not implemented yet"),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-api"));
        command.arg(role);
        if role == "serve" {
            command.arg("--config").arg(&missing);
        }
        let output = command.output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{role}: {stderr}");
        assert!(stderr.contains(expected), "{stderr}");
    }
    Ok(())
}
