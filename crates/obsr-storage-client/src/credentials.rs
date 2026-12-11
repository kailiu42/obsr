use std::io;
use std::path::PathBuf;

use reqwest::header::HeaderValue;
use thiserror::Error;
use tokio::fs::File;
use tokio::io::AsyncReadExt as _;

const DEFAULT_TOKEN_PATH: &str = "/var/run/secrets/obsr/storage/token";
const MAX_TOKEN_BYTES: u64 = 16 * 1024;

/// The projected token could not be loaded for a storage request.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ServiceTokenError {
    /// The projection could not be opened or read.
    #[error("could not read projected storage token")]
    Read(#[source] io::Error),
    /// The projection is empty, oversized, or is not a valid bearer token.
    #[error("invalid projected storage token")]
    Invalid,
}

/// Reads a Kubernetes projected storage service token without retaining secret contents.
#[derive(Clone)]
pub struct ServiceToken {
    path: PathBuf,
}

impl std::fmt::Debug for ServiceToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceToken").finish_non_exhaustive()
    }
}

impl Default for ServiceToken {
    fn default() -> Self {
        Self::new(DEFAULT_TOKEN_PATH)
    }
}

impl ServiceToken {
    /// Uses the specified projected token file. The file is opened at request time.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Builds a sensitive `Authorization` header using the current token projection.
    ///
    /// Resolves the path anew on each request so atomic Kubernetes rotations take effect
    /// even when an open descriptor would still refer to an old projection.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceTokenError`] if the projection is unreadable or malformed.
    pub async fn authorization(&self) -> Result<HeaderValue, ServiceTokenError> {
        let mut file = File::open(&self.path)
            .await
            .map_err(ServiceTokenError::Read)?
            .take(MAX_TOKEN_BYTES + 1);
        const PREFIX: &str = "Bearer ";
        let mut value = String::from(PREFIX);
        if file
            .read_to_string(&mut value)
            .await
            .map_err(ServiceTokenError::Read)? as u64
            > MAX_TOKEN_BYTES
        {
            return Err(ServiceTokenError::Invalid);
        }
        let token = value[PREFIX.len()..].trim_ascii_end();
        let unpadded = token.trim_end_matches('=');
        if unpadded.is_empty()
            || !unpadded.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
            })
        {
            return Err(ServiceTokenError::Invalid);
        }
        let trimmed_len = PREFIX.len() + token.len();
        value.truncate(trimmed_len);
        let mut header = HeaderValue::try_from(value).map_err(|_| ServiceTokenError::Invalid)?;
        header.set_sensitive(true);
        Ok(header)
    }
}
