use std::borrow::Cow;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::Context;
use obsr_db::testing::TestDb;
use percent_encoding::percent_decode_str;
use tempfile::{NamedTempFile, tempdir};
use url::{Url, form_urlencoded};

fn migrate(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-admin"));
    command.args(["migrate", "--config"]).arg(config);
    for (name, _) in env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"OBSR__") {
            command.env_remove(name);
        }
    }
    command
}

struct DatabaseYaml {
    url: Url,
    password: Option<String>,
    ssl_mode: String,
    ssl_root_cert_file: Option<PathBuf>,
}

impl DatabaseYaml {
    fn from_fixture(db: &TestDb) -> anyhow::Result<Self> {
        let mut url = Url::parse(db.url()).context("parse the PostgreSQL fixture URL")?;
        let mut password = url
            .password()
            .map(|value| percent_decode_str(value).decode_utf8().map(Cow::into_owned))
            .transpose()
            .context("decode the PostgreSQL fixture password")?;
        url.set_password(None)
            .map_err(|()| anyhow::anyhow!("cannot remove password from PostgreSQL fixture URL"))?;

        let mut ssl_mode = String::from("verify-full");
        let mut ssl_root_cert_file = None;
        let mut query = form_urlencoded::Serializer::new(String::new());
        for (name, value) in url.query_pairs() {
            match name.as_ref() {
                "password" => password = Some(value.into_owned()),
                "sslmode" | "ssl-mode" => ssl_mode = value.to_ascii_lowercase(),
                "sslrootcert" | "ssl-root-cert" | "ssl-ca" => {
                    ssl_root_cert_file = Some(PathBuf::from(value.as_ref()));
                }
                _ => {
                    // Preserve parameters such as the isolated external database's dbname.
                    query.append_pair(&name, &value);
                }
            }
        }
        let query = query.finish();
        url.set_query((!query.is_empty()).then_some(query.as_str()));
        if ssl_mode == "prefer" {
            ssl_mode = String::from("verify-full");
        }
        Ok(Self {
            url,
            password,
            ssl_mode,
            ssl_root_cert_file,
        })
    }

    fn write(&self, dir: &Path) -> anyhow::Result<PathBuf> {
        let mut yaml = format!(
            "database:\n  url: {}\n  ssl_mode: {}\n  max_connections: 4\n  \
             min_connections: 1\n  acquire_timeout: 3s\n",
            serde_json::to_string(self.url.as_str())?,
            self.ssl_mode,
        );
        if let Some(password) = &self.password {
            let path = dir.join("database-password");
            let mut secret = NamedTempFile::new_in(dir)?;
            writeln!(secret, "{password}\r")?;
            secret.persist(&path)?;
            writeln!(yaml, "  password_file: {}", serde_json::to_string(&path)?)?;
        }
        if let Some(path) = &self.ssl_root_cert_file {
            writeln!(
                yaml,
                "  ssl_root_cert_file: {}",
                serde_json::to_string(path)?
            )?;
        }
        let path = dir.join("admin.yaml");
        fs::write(&path, yaml)?;
        Ok(path)
    }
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
