use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use sqlx::ConnectOptions as _;
use sqlx::postgres::{PgConnectOptions, PgSslMode};

pub fn private_file(path: &Path, data: &[u8]) -> Result<()> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?
        .write_all(data)?;
    Ok(())
}

pub fn database(dir: &Path, options: &PgConnectOptions) -> Result<Value> {
    let mut url = options.to_url_lossy();
    let ssl_mode = match options.get_ssl_mode() {
        PgSslMode::Disable | PgSslMode::Allow => "disable",
        PgSslMode::Require => "require",
        PgSslMode::VerifyCa => "verify-ca",
        _ => "verify-full",
    };
    let mut database = json!({ "ssl_mode": ssl_mode });
    if let Some(password) = url.password() {
        let path = dir.join("postgres-password");
        private_file(&path, &decode_password(password)?)?;
        url.set_password(None)
            .map_err(|()| anyhow::anyhow!("remove password from fixture database URL"))?;
        database["password_file"] = json!(path);
    }
    if let Some((_, ca)) = url.query_pairs().find(|(key, _)| key == "sslrootcert") {
        database["ssl_root_cert_file"] = json!(ca);
    }
    url.set_query(None);
    database["url"] = json!(url.as_str());
    Ok(database)
}

// SQLx serializes the fixture password as percent-encoded URL user info.
fn decode_password(encoded: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(encoded.len());
    let mut parts = encoded.split('%');
    bytes.extend(parts.next().unwrap_or_default().bytes());
    for part in parts {
        let (hex, rest) = part
            .split_at_checked(2)
            .context("invalid password escape")?;
        bytes.push(u8::from_str_radix(hex, 16).context("invalid password escape")?);
        bytes.extend(rest.bytes());
    }
    Ok(bytes)
}
