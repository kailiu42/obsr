use std::borrow::Cow;
use std::env;
use std::fmt;
use std::io::{self, Write};

use anyhow::Result;
use obsr_model::types::ProjectName;
use obsr_model::xml::keyinfo::{PublicKey, SslCertificate};
use obsr_osc_core::api::ApiError;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::source::{LegacyKey, SigningKeyChange};
use obsr_osc_core::store::Store;
use reqwest::StatusCode;
use time::OffsetDateTime;

use super::results::normalize_project;
use crate::context::Context;
use crate::errors::wrong_args;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Project (defaults to the current working copy's project).
    project: Option<String>,
    /// Generate a new signing key; the old key cannot be restored.
    #[arg(long, conflicts_with_all = ["extend", "delete"])]
    create: bool,
    /// Extend the expiration date of the signing key.
    #[arg(long, conflicts_with = "delete")]
    extend: bool,
    /// Delete the project signing key; it cannot be restored.
    #[arg(long)]
    delete: bool,
    /// Do not search parent projects on servers using the legacy endpoints.
    #[arg(long)]
    notraverse: bool,
    /// Show the SSL certificate instead of the GPG public key.
    #[arg(long)]
    sslcert: bool,
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    let cwd = env::current_dir()?;
    let uses_store = matches!(args.project.as_deref(), None | Some("."));
    let project = match args.project.as_deref() {
        None | Some(".") => Cow::Owned(
            Store::open_unchecked(&cwd)?
                .project()?
                .ok_or_else(|| wrong_args("Please specify just the project"))?,
        ),
        Some(project) => Cow::Borrowed(project),
    };
    let project = normalize_project(context, &project)
        .parse::<ProjectName>()
        .map_err(|error| wrong_args(error.to_string()))?;
    let host = if uses_store {
        context.for_working_copy(&cwd)?
    } else {
        context.for_remote(&cwd)?
    };
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let change = if args.create {
        Some(SigningKeyChange::Create)
    } else if args.extend {
        Some(SigningKeyChange::Extend)
    } else if args.delete {
        Some(SigningKeyChange::Delete)
    } else {
        None
    };
    if let Some(change) = change {
        let receipt = remote.change_signing_key(&project, change).await?;
        io::stdout().lock().write_all(&receipt)?;
        return Ok(());
    }

    match remote.signing_keys(&project).await {
        Ok(keys) => {
            let mut out = io::stdout().lock();
            if args.sslcert {
                for certificate in &keys.certificates {
                    write_certificate(&mut out, certificate)?;
                }
            } else {
                for key in &keys.public_keys {
                    write_public_key(&mut out, key)?;
                }
            }
        }
        Err(ApiError::Http {
            code: StatusCode::NOT_FOUND,
            ..
        }) => {
            let kind = if args.sslcert {
                LegacyKey::Certificate
            } else {
                LegacyKey::PublicKey
            };
            if let Some(key) = remote
                .legacy_signing_key(&project, kind, !args.notraverse)
                .await?
            {
                writeln!(io::stdout().lock(), "{}", str::from_utf8(&key)?)?;
            }
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn write_public_key(out: &mut impl Write, key: &PublicKey) -> Result<()> {
    let expires = timestamp(key.expires)?;
    row(out, "Type", Some("GPG public key"))?;
    row(out, "User ID", key.user_id.as_deref())?;
    row(out, "Algorithm", key.algorithm.as_deref())?;
    row(out, "Key size", key.key_size)?;
    row(out, "Expires", expires)?;
    row(out, "Fingerprint", key.fingerprint.as_deref())?;
    writeln!(out, "{}\n", key.content.as_deref().unwrap_or_default())?;
    Ok(())
}

fn write_certificate(out: &mut impl Write, cert: &SslCertificate) -> Result<()> {
    let begins = timestamp(cert.begins)?;
    let expires = timestamp(cert.expires)?;
    row(out, "Type", Some("SSL certificate"))?;
    row(out, "Subject", cert.subject.as_deref())?;
    row(out, "Key ID", cert.key_id.as_deref())?;
    row(out, "Serial", cert.serial.as_deref())?;
    row(out, "Issuer", cert.issuer.as_deref())?;
    row(out, "Algorithm", cert.algorithm.as_deref())?;
    row(out, "Key size", cert.key_size)?;
    row(out, "Begins", begins)?;
    row(out, "Expires", expires)?;
    row(out, "Fingerprint", cert.fingerprint.as_deref())?;
    writeln!(out, "{}\n", cert.content.as_deref().unwrap_or_default())?;
    Ok(())
}

fn row(out: &mut impl Write, label: &str, value: Option<impl fmt::Display>) -> io::Result<()> {
    write!(out, "{label:11} : ")?;
    if let Some(value) = value {
        write!(out, "{value}")?;
    }
    writeln!(out)
}

struct Timestamp(OffsetDateTime);

impl fmt::Display for Timestamp {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stamp = self.0;
        write!(
            out,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            stamp.year(),
            u8::from(stamp.month()),
            stamp.day(),
            stamp.hour(),
            stamp.minute(),
            stamp.second()
        )
    }
}

fn timestamp(seconds: Option<i64>) -> Result<Option<Timestamp>> {
    Ok(seconds
        .map(OffsetDateTime::from_unix_timestamp)
        .transpose()?
        .map(Timestamp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_out_of_range_certificate_timestamp_does_not_emit_partial_output() {
        let cert = SslCertificate {
            expires: Some(i64::MAX),
            content: Some("certificate".into()),
            ..Default::default()
        };
        let mut stdout = Vec::new();
        assert!(write_certificate(&mut stdout, &cert).is_err());
        assert!(stdout.is_empty());
    }
}
