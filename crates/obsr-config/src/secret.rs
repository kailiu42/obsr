use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use schemars::JsonSchema;
use serde::de::Visitor;
use serde::{Deserialize, Deserializer};

use crate::loader::SecretFiles;

pub(crate) const NEWTYPE_NAME: &str = "obsr-config::Secret";

/// Sensitive text whose debug and display representations never reveal its value.
#[derive(JsonSchema)]
#[schemars(transparent)]
pub struct Secret(String);

impl Secret {
    /// Returns the secret text. Treat the result as confidential.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SecretVisitor;

        impl<'de> Visitor<'de> for SecretVisitor {
            type Value = Secret;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("secret text")
            }

            fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                String::deserialize(deserializer).map(Secret)
            }
        }

        deserializer.deserialize_newtype_struct(NEWTYPE_NAME, SecretVisitor)
    }
}

pub(crate) fn read_file(path: &str, mode: SecretFiles) -> Result<String, &'static str> {
    if path.is_empty() || path.contains('\0') {
        return Err("expected a nonempty secret file path without NUL bytes");
    }
    if mode == SecretFiles::PathOnly {
        // Only the validation entry point can reach this branch; it drops the config.
        return Ok(String::new());
    }

    let path = Path::new(path);
    if !fs::metadata(path).map_err(read_error)?.is_file() {
        return Err("secret file is not a regular file");
    }
    let mut value = fs::read_to_string(path).map_err(read_error)?;
    if let Some(line) = value.strip_suffix('\n') {
        value.truncate(line.strip_suffix('\r').unwrap_or(line).len());
    }
    if value.is_empty() {
        return Err("secret file is empty");
    }
    Ok(value)
}

fn read_error(error: std::io::Error) -> &'static str {
    match error.kind() {
        ErrorKind::NotFound => "secret file not found",
        ErrorKind::InvalidData => "secret file must contain UTF-8 text",
        _ => "could not read secret file",
    }
}
