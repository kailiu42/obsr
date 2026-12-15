mod common;

use std::borrow::Cow;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::Context;
use obsr_db::testing::TestDb;
use tempfile::tempdir;

use common::{DatabaseYaml, admin};

fn migrate(config: &Path) -> Command {
    let mut command = admin();
    command.args(["migrate", "--config"]).arg(config);
    command
}

fn write_example_config(dir: &Path) -> std::io::Result<PathBuf> {
    let path = dir.join("admin.yaml");
    fs::write(
        &path,
        "database:\n  url: postgresql://obsr@db.example.invalid/obsr\n  \
         max_connections: 4\n  min_connections: 1\n  acquire_timeout: 3s\n",
    )?;
    Ok(path)
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("migration output is UTF-8")
}

fn stderr(output: &Output) -> Cow<'_, str> {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(output.stdout.is_empty(), "{output:?}");
    stderr
}

#[test]
fn rejects_url_credentials_without_echoing_them() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let config = write_example_config(dir.path())?;
    let output = migrate(&config)
        .env(
            "OBSR__DATABASE__URL",
            "postgresql://obsr:must-not-echo@db.example.invalid/obsr",
        )
        .args(["--status", "--wait", "1s"])
        .output()?;
    let error = stderr(&output);
    assert!(
        error.contains("database.url") && error.contains("password_file"),
        "{error}"
    );
    assert!(!error.contains("must-not-echo"), "{error}");
    Ok(())
}

#[test]
fn rejects_legacy_url_file_environment_override() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let config = write_example_config(dir.path())?;
    let output = migrate(&config)
        .env("OBSR__DATABASE__URL_FILE", "removed-url-file-marker")
        .args(["--status", "--wait", "1s"])
        .output()?;
    let error = stderr(&output);
    assert!(
        error.contains("database.url_file") && error.contains("unknown field"),
        "{error}"
    );
    assert!(!error.contains("removed-url-file-marker"), "{error}");
    Ok(())
}

#[tokio::test]
async fn migrates_empty_database_and_can_repeat() -> anyhow::Result<()> {
    let db = TestDb::empty().await;
    let dir = tempdir()?;
    let config = DatabaseYaml::from_fixture(&db)?.write(dir.path())?;
    let call = |args: &[&str]| migrate(&config).args(args).output().map(stdout);
    let before = call(&["--status", "--wait", "3s"])?;
    assert!(
        before.starts_with("Applied: []\n") && !before.contains("Pending: []"),
        "{before}"
    );

    let first = call(&[])?;
    assert!(
        first.starts_with("Previously applied: []\n") && !first.contains("Newly applied: []"),
        "{first}"
    );
    let second = call(&[])?;
    assert!(
        !second.contains("Previously applied: []") && second.ends_with("Newly applied: []\n"),
        "{second}"
    );
    let status = call(&["--status"])?;
    assert!(
        !status.contains("Applied: []") && status.ends_with("Pending: []\n"),
        "{status}"
    );
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn password_authentication_fails_without_password_file() -> anyhow::Result<()> {
    if env::var_os("OBSR_TEST_DATABASE_URL").is_some() {
        eprintln!("skipping password authentication test: external PostgreSQL may allow trust");
        return Ok(());
    }

    let db = TestDb::empty().await;
    let dir = tempdir()?;
    let config = DatabaseYaml {
        password: None,
        ..DatabaseYaml::from_fixture(&db)?
    }
    .write(dir.path())?;
    let output = migrate(&config)
        .env_remove("PGPASSWORD")
        .env_remove("PGPASSFILE")
        .env("HOME", dir.path())
        .env("APPDATA", dir.path())
        .args(["--status", "--wait", "3s"])
        .output()?;
    let error = stderr(&output);
    assert!(error.contains("password authentication failed"), "{error}");
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn migrates_with_verified_tls() -> anyhow::Result<()> {
    if env::var_os("OBSR_TEST_DATABASE_URL").is_some() {
        eprintln!("skipping verified TLS migration test: external PostgreSQL mode");
        return Ok(());
    }

    let db = TestDb::empty_tls()
        .await
        .context("Docker mode must provide a TLS PostgreSQL fixture")?;
    let dir = tempdir()?;
    let config = DatabaseYaml {
        ssl_mode: String::from("verify-full"),
        ssl_root_cert_file: Some(
            db.ca_cert_path()
                .context("TLS PostgreSQL fixture must provide its CA certificate")?
                .to_owned(),
        ),
        ..DatabaseYaml::from_fixture(&db)?
    }
    .write(dir.path())?;
    let output = stdout(migrate(&config).args(["--wait", "3s"]).output()?);
    assert!(
        output.starts_with("Previously applied: []\n") && !output.contains("Newly applied: []"),
        "{output}"
    );
    db.close().await;
    Ok(())
}
