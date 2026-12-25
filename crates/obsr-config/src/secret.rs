use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use schemars::JsonSchema;
use serde::de::Visitor;
use serde::{Deserialize, Deserializer};

use crate::loader::SecretFiles;

pub(crate) const NEWTYPE_NAME: &str = "obsr-config::Secret";
pub(crate) const PRIVATE_FILE_NEWTYPE_NAME: &str = "obsr-config::PrivateFileSecret";
pub(crate) const OWNER_ONLY_FILE_NEWTYPE_NAME: &str = "obsr-config::OwnerOnlyFileSecret";

pub(crate) fn clear_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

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

impl Drop for Secret {
    fn drop(&mut self) {
        clear_bytes(&mut std::mem::take(&mut self.0).into_bytes());
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_newtype_struct(NEWTYPE_NAME, SecretVisitor(Secret))
    }
}

/// Sensitive text loaded from a file that grants no permissions to other users.
///
/// [`crate::load`] enforces the file requirement and permissions. Debug and
/// display representations never reveal the value.
#[derive(JsonSchema)]
#[schemars(transparent)]
pub struct PrivateFileSecret(#[schemars(with = "String")] Secret);

impl PrivateFileSecret {
    /// Returns the secret text. Treat the result as confidential.
    pub fn expose(&self) -> &str {
        self.0.expose()
    }

    pub(crate) fn deserialize_owner_only<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        deserialize_private_file(deserializer, OWNER_ONLY_FILE_NEWTYPE_NAME)
    }
}

impl fmt::Debug for PrivateFileSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for PrivateFileSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl<'de> Deserialize<'de> for PrivateFileSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_private_file(deserializer, PRIVATE_FILE_NEWTYPE_NAME)
    }
}

fn deserialize_private_file<'de, D: Deserializer<'de>>(
    deserializer: D,
    name: &'static str,
) -> Result<PrivateFileSecret, D::Error> {
    deserializer.deserialize_newtype_struct(
        name,
        SecretVisitor(|value| PrivateFileSecret(Secret(value))),
    )
}

struct SecretVisitor<T>(fn(String) -> T);

impl<'de, T> Visitor<'de> for SecretVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secret text")
    }

    fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(self.0)
    }
}

pub(crate) fn read_file(
    path: &str,
    mode: SecretFiles,
) -> Result<(String, Option<u32>), &'static str> {
    if path.is_empty() || path.contains('\0') {
        return Err("expected a nonempty secret file path without NUL bytes");
    }
    if mode == SecretFiles::PathOnly {
        // Only the validation entry point can reach this branch; it drops the config.
        return Ok((String::new(), None));
    }

    // Follow projected-secret symlinks once. A nonblocking open lets us reject
    // a FIFO without waiting for a writer.
    let fd = rustix::fs::open(
        Path::new(path),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|error| read_error(error.into()))?;
    let mut file = File::from(fd);
    let metadata = file.metadata().map_err(read_error)?;
    if !metadata.is_file() {
        return Err("secret file is not a regular file");
    }
    let mut value = String::new();
    file.read_to_string(&mut value).map_err(read_error)?;
    if let Some(line) = value.strip_suffix('\n') {
        value.truncate(line.strip_suffix('\r').unwrap_or(line).len());
    }
    if value.is_empty() {
        return Err("secret file is empty");
    }
    Ok((value, Some(metadata.mode())))
}

fn read_error(error: std::io::Error) -> &'static str {
    match error.kind() {
        ErrorKind::NotFound => "secret file not found",
        ErrorKind::InvalidData => "secret file must contain UTF-8 text",
        _ => "could not read secret file",
    }
}
