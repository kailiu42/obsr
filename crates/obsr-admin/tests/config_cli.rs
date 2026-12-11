use std::fs;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::tempdir;

const API_SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../obsr-config/samples/api.yaml"
);

fn config_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-admin"));
    command.env_clear().arg("config");
    command
}

fn assert_status(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn schema_to_stdout_is_one_json_document_even_with_repeated_component() -> anyhow::Result<()> {
    let mut command = config_command();
    command.args(["schema", "--component", "api"]);
    let single = command.output()?;
    assert_status(&single, 0);
    assert!(single.stderr.is_empty());
    let schema: Value = serde_json::from_slice(&single.stdout)?;
    assert_eq!(schema["type"], "object");
    assert!(schema["properties"]["api"].is_object());

    let repeated = command.args(["--component", "api"]).output()?;
    assert_status(&repeated, 0);
    assert!(repeated.stderr.is_empty());
    assert_eq!(repeated.stdout, single.stdout);
    Ok(())
}

#[test]
fn schema_to_directory_defaults_to_all_components() -> anyhow::Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().join("generated").join("schemas");
    let output = config_command()
        .args(["schema", "--out-dir"])
        .arg(&dir)
        .output()?;
    assert_status(&output, 0);
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let expected = [
        "admin",
        "api",
        "dispatcher",
        "publisher",
        "repostore",
        "scheduler",
        "signer",
        "srcstore",
    ];
    for component in expected {
        let path = dir.join(format!("{component}.schema.json"));
        let schema: Value = serde_json::from_slice(&fs::read(path)?)?;
        assert_eq!(schema["type"], "object", "{component}");
    }
    assert_eq!(fs::read_dir(dir)?.count(), expected.len());
    Ok(())
}

#[test]
fn schema_to_directory_writes_only_the_selected_components() -> anyhow::Result<()> {
    let temp = tempdir()?;
    let dir = temp.path();
    let output = config_command()
        .args([
            "schema",
            "--component",
            "admin",
            "--component",
            "api",
            "--component",
            "admin",
            "--out-dir",
        ])
        .arg(dir)
        .output()?;
    assert_status(&output, 0);
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());

    let admin: Value = serde_json::from_slice(&fs::read(dir.join("admin.schema.json"))?)?;
    let api: Value = serde_json::from_slice(&fs::read(dir.join("api.schema.json"))?)?;
    assert!(admin["properties"]["database"].is_object());
    assert!(admin["properties"]["api"].is_null());
    assert!(api["properties"]["api"].is_object());
    assert_eq!(fs::read_dir(dir)?.count(), 2);
    Ok(())
}

#[test]
fn invalid_command_usage_exits_with_status_two() -> anyhow::Result<()> {
    let cases: &[(&[&str], &str)] = &[
        (&["schema"], "--out-dir"),
        (
            &["schema", "--component", "api", "--component", "admin"],
            "--out-dir",
        ),
        (
            &["schema", "--component", "no-such-component"],
            "no-such-component",
        ),
        (&["validate"], "--component"),
    ];
    for (args, diagnostic) in cases {
        let output = config_command().args(*args).output()?;
        assert_status(&output, 2);
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(diagnostic), "{args:?}: {stderr}");
    }
    Ok(())
}

#[test]
fn schema_reports_unwritable_destination() -> anyhow::Result<()> {
    let temp = tempdir()?;
    fs::create_dir(temp.path().join("api.schema.json"))?;
    let output = config_command()
        .args(["schema", "--component", "api", "--out-dir"])
        .arg(temp.path())
        .output()?;

    assert_status(&output, 1);
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("api.schema.json"), "{stderr}");
    Ok(())
}

#[test]
fn validate_reports_each_environment_issue_and_can_ignore_overrides() -> anyhow::Result<()> {
    let marker = "http://invalid-issuer.example.invalid";
    let mut command = config_command();
    command
        .args([
            "validate",
            "--component",
            "api",
            "--skip-secret-files",
            "--file",
        ])
        .arg(API_SAMPLE)
        .env("OBSR__OIDC__ISSUER", marker)
        .env("OBSR__OIDC__AUDIENCES", "[]");

    let output = command.output()?;
    assert_status(&output, 1);
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    for (path, variable) in [
        ("oidc.issuer", "OBSR__OIDC__ISSUER"),
        ("oidc.audiences", "OBSR__OIDC__AUDIENCES"),
    ] {
        assert!(
            stderr
                .lines()
                .any(|line| line.contains(path) && line.contains(variable)),
            "{stderr}"
        );
    }
    assert_eq!(
        stderr.lines().filter(|line| line.contains("oidc.")).count(),
        2,
        "{stderr}"
    );
    assert!(!stderr.contains(marker), "{stderr}");

    let output = command.arg("--no-env").output()?;
    assert_status(&output, 0);
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
fn validate_rejects_malformed_database_section_even_with_environment() -> anyhow::Result<()> {
    let marker = "sensitive-database-section";
    let temp = tempdir()?;
    let file = temp.path().join("malformed.yaml");
    fs::write(&file, format!("database: {marker}\n"))?;

    let output = config_command()
        .args(["validate", "--component", "admin", "--file"])
        .arg(&file)
        .env("OBSR__DATABASE__URL", "postgres://obsr@localhost/obsr")
        .env("OBSR__DATABASE__MAX_CONNECTIONS", "12")
        .env("OBSR__DATABASE__MIN_CONNECTIONS", "2")
        .env("OBSR__DATABASE__ACQUIRE_TIMEOUT", "5s")
        .output()?;

    assert_status(&output, 1);
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.lines().any(|line| {
            line.contains("database (")
                && line.contains("malformed.yaml")
                && line.contains("expected a mapping")
        }),
        "{stderr}"
    );
    assert!(!stderr.contains(marker), "{stderr}");
    Ok(())
}

#[test]
fn validate_reads_secret_files_unless_explicitly_skipped() -> anyhow::Result<()> {
    let temp = tempdir()?;
    let file = temp.path().join("custom.yaml");
    fs::write(
        &file,
        "database:\n  url: postgresql://obsr@db.example.invalid/obsr\n  \
         password_file: db-password\n  max_connections: 5\n  min_connections: 0\n  \
         acquire_timeout: 30s\n",
    )?;
    let mut command = config_command();
    command
        .current_dir(temp.path())
        .args(["validate", "--component", "admin", "--file"])
        .arg(file);

    let output = command.output()?;
    assert_status(&output, 1);
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("database.password_file"), "{stderr}");

    let output = command.arg("--skip-secret-files").output()?;
    assert_status(&output, 0);
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    Ok(())
}
