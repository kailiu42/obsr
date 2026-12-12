use std::{fmt, str::FromStr};

use crate::StoreError;

pub(crate) const STAGING: &str = ".tmp";
pub(crate) const LOCK: &str = ".lock";
pub(crate) const IDENTITY: &str = ".obsr-volume";
pub(crate) const PUBLISHED: &str = "published";

const MAX_COMPONENT_BYTES: usize = 255;
const MD5_PREFIX_BYTES: usize = 33;
const HEX: &[u8; 16] = b"0123456789abcdef";

/// A nonempty relative path using normal names inside a volume.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VolumePath(String);

impl VolumePath {
    /// Returns the validated slash-separated path.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Appends a single component.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if `name` is not a normal component.
    pub fn join(&self, name: &str) -> Result<Self, StoreError> {
        if !valid_component(name) {
            return Err(StoreError::InvalidPath);
        }
        Ok(Self(format!("{}/{name}", self.0)))
    }

    /// Appends the canonical `<md5>-<name>` component for a source object.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] for an invalid or overly long basename.
    pub fn content_addressed(&self, md5: [u8; 16], name: &str) -> Result<Self, StoreError> {
        Self::validate_content_addressed_name(name)?;
        let mut path = String::with_capacity(self.0.len() + 1 + MD5_PREFIX_BYTES + name.len());
        path.push_str(&self.0);
        path.push('/');
        for byte in md5 {
            path.push(char::from(HEX[usize::from(byte >> 4)]));
            path.push(char::from(HEX[usize::from(byte & 0xf)]));
        }
        path.push('-');
        path.push_str(name);
        Ok(Self(path))
    }

    /// Checks whether a basename fits in a canonical content address.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] for an invalid or overly long basename.
    pub fn validate_content_addressed_name(name: &str) -> Result<(), StoreError> {
        if name.len() > MAX_COMPONENT_BYTES - MD5_PREFIX_BYTES || !valid_component(name) {
            return Err(StoreError::InvalidPath);
        }
        Ok(())
    }

    pub(crate) fn split_parent(&self) -> (Option<&str>, &str) {
        self.0
            .rsplit_once('/')
            .map_or((None, self.as_str()), |(parent, name)| (Some(parent), name))
    }

    pub(crate) fn from_owned(path: String) -> Result<Self, StoreError> {
        validate_path(&path)?;
        Ok(Self(path))
    }
}

impl FromStr for VolumePath {
    type Err = StoreError;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        validate_path(path)?;
        Ok(Self(path.to_owned()))
    }
}

impl fmt::Display for VolumePath {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

fn validate_path(path: &str) -> Result<(), StoreError> {
    let mut components = path.split('/');
    if components.next().is_none_or(|first| {
        !valid_component(first) || matches!(first, STAGING | LOCK | IDENTITY | PUBLISHED)
    }) || !components.all(valid_component)
    {
        return Err(StoreError::InvalidPath);
    }
    Ok(())
}

pub(crate) fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_COMPONENT_BYTES
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\0'])
}
