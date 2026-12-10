use std::process::Command;

#[test]
fn api_roles_parse_and_fail_closed() -> std::io::Result<()> {
    for role in ["serve", "tasks"] {
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-api"))
            .arg(role)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{role}: {stderr}");
        assert!(
            stderr.contains(&format!("obsr-api {role}: not implemented yet")),
            "{stderr}"
        );
    }
    Ok(())
}
