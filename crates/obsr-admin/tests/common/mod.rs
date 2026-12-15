use std::borrow::Cow;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;
use obsr_db::testing::TestDb;
use percent_encoding::percent_decode_str;
use tempfile::NamedTempFile;
use url::{Url, form_urlencoded};

pub fn admin() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-admin"));
    for (name, _) in env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"OBSR__") {
            command.env_remove(name);
        }
    }
    command
}

pub struct DatabaseYaml {
    pub url: Url,
    pub password: Option<String>,
    pub ssl_mode: String,
    pub ssl_root_cert_file: Option<PathBuf>,
}

impl DatabaseYaml {
    pub fn from_fixture(db: &TestDb) -> anyhow::Result<Self> {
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

    pub fn write(&self, dir: &Path) -> anyhow::Result<PathBuf> {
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
