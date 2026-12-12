use std::{io, time::Duration};

use reqwest::{Response, StatusCode, header::RETRY_AFTER};
use thiserror::Error;

use super::decimal;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    Fenced,
    AlreadyCommitted,
    Unknown,
}

/// Errors deliberately exclude job URLs, server messages and credentials.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DataPlaneError {
    #[error("invalid worker HTTP client configuration")]
    Configuration,
    #[error("untrusted storage URL")]
    UntrustedUrl,
    #[error("invalid result name")]
    InvalidName,
    #[error("upload expired")]
    UploadExpired,
    #[error("capability rejected")]
    Unauthorized,
    #[error("resource outside capability grant")]
    Forbidden,
    #[error("storage object not found")]
    NotFound,
    #[error("upload conflict: {0:?}")]
    Conflict(ConflictKind),
    #[error("storage limit exceeded")]
    TooLarge,
    #[error("storage returned {status}")]
    Status {
        status: StatusCode,
        retry_after: Option<Duration>,
    },
    #[error("storage transport failure")]
    Transport,
    #[error("storage request timed out")]
    Timeout,
    #[error("transfer could not stabilize")]
    Unstable,
    #[error("SHA-256 differs from the job manifest")]
    DigestMismatch,
    #[error("invalid storage protocol data")]
    Protocol,
    #[error("local file I/O failed: {0}")]
    Io(#[from] io::Error),
}

impl From<reqwest::Error> for DataPlaneError {
    fn from(error: reqwest::Error) -> Self {
        let error = error.without_url();
        if error.is_timeout() {
            Self::Timeout
        } else if error.is_builder() {
            Self::Configuration
        } else {
            Self::Transport
        }
    }
}

impl DataPlaneError {
    /// Whether the worker may retry this operation after internal retries end.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Timeout | Self::Transport | Self::Unstable => true,
            Self::Status { status, .. } => {
                matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504 | 507)
            }
            _ => false,
        }
    }

    pub(super) async fn response(response: Response) -> Self {
        match response.status() {
            StatusCode::UNAUTHORIZED => Self::Unauthorized,
            StatusCode::FORBIDDEN => Self::Forbidden,
            StatusCode::NOT_FOUND => Self::NotFound,
            StatusCode::CONFLICT => Self::Conflict(conflict(response).await),
            StatusCode::PAYLOAD_TOO_LARGE => Self::TooLarge,
            status => {
                let retry_after = match status {
                    StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => response
                        .headers()
                        .get(RETRY_AFTER)
                        .and_then(decimal)
                        .map(Duration::from_secs),
                    _ => None,
                };
                Self::Status {
                    status,
                    retry_after,
                }
            }
        }
    }
}

async fn conflict(mut response: Response) -> ConflictKind {
    #[derive(serde::Deserialize)]
    struct Code<'a> {
        error: &'a str,
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= 8192 - body.len() => body.extend_from_slice(&chunk),
            Ok(None) => break,
            _ => return ConflictKind::Unknown,
        }
    }
    match serde_json::from_slice::<Code<'_>>(&body) {
        Ok(Code { error: "fenced" }) => ConflictKind::Fenced,
        Ok(Code {
            error: "already_committed",
        }) => ConflictKind::AlreadyCommitted,
        _ => ConflictKind::Unknown,
    }
}
