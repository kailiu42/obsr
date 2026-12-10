use std::process::Command;

#[test]
fn admin_commands_parse_and_fail_closed() -> std::io::Result<()> {
    for command in ["config", "migrate", "fsck"] {
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-admin"))
            .arg(command)
            .env_remove("RUST_LOG")
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{command}: {stderr}");
        assert!(
            stderr.contains(&format!("obsr-admin {command}: not implemented yet")),
            "{stderr}"
        );
    }
    Ok(())
}
