use std::fmt;
use std::io;
use std::str::FromStr;
use std::time::SystemTime;

use bytes::Bytes;
use futures_util::stream::{BoxStream, StreamExt, TryStreamExt};
use obsr_model::types::FileName;
use obsr_storage_client::v1::{
    ByteRange as StorageRange, ContentRange as StorageContentRange, OBSR_BINARY_NAME,
    decode_binary_name,
};
use reqwest::header::{self, HeaderName};
use reqwest::{Response, StatusCode};
use thiserror::Error;

use crate::BackendError;

/// A single byte interval requested from a binary or log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// Include both endpoints.
    Inclusive {
        /// Index of the first byte.
        start: u64,
        /// Index of the last byte.
        end: u64,
    },
    /// Read from the given index to the end of the representation.
    From(u64),
    /// Read at most the given number of bytes from the end.
    Suffix(u64),
}

impl ByteRange {
    pub(crate) fn into_storage(self) -> StorageRange {
        match self {
            Self::Inclusive { start, end } => StorageRange::Inclusive { start, end },
            Self::From(start) => StorageRange::From(start),
            Self::Suffix(len) => StorageRange::Suffix(len),
        }
    }
}

/// The value was not a valid single `bytes` range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid single byte range")]
pub struct ParseRangeError;

impl FromStr for ByteRange {
    type Err = ParseRangeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let range = value.parse::<StorageRange>().map_err(|_| ParseRangeError)?;
        match range {
            StorageRange::Inclusive { start, end } => Ok(Self::Inclusive { start, end }),
            StorageRange::From(start) => Ok(Self::From(start)),
            StorageRange::Suffix(len) => Ok(Self::Suffix(len)),
        }
    }
}

impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.into_storage(), f)
    }
}

/// An inclusive byte interval and the size of the representation from which it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRange {
    /// Index of the first returned byte.
    pub start: u64,
    /// Index of the last returned byte.
    pub end: u64,
    /// Length of the full representation, not just the returned interval.
    pub complete_length: u64,
}

impl fmt::Display for ContentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            start,
            end,
            complete_length,
        } = *self;
        write!(f, "bytes {start}-{end}/{complete_length}")
    }
}

/// An owned stream of byte chunks; interrupted bodies are not retried.
pub type DownloadBody = BoxStream<'static, io::Result<Bytes>>;

/// Metadata and an owned body stream for a binary or log download.
pub struct Download {
    /// Number of bytes in this body, not necessarily the full representation length.
    pub len: u64,
    /// The returned interval when storage responded with a partial body.
    pub content_range: Option<ContentRange>,
    /// The storage validator, including HTTP ETag quoting.
    pub etag: Option<String>,
    /// When the representation was last modified, if reported.
    pub last_modified: Option<SystemTime>,
    /// Byte chunks that can be consumed after the backend handle is dropped.
    pub body: DownloadBody,
}

impl fmt::Debug for Download {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Download")
            .field("len", &self.len)
            .field("content_range", &self.content_range)
            .field("etag", &self.etag)
            .field("last_modified", &self.last_modified)
            .finish_non_exhaustive()
    }
}

impl Download {
    pub(crate) fn from_response(response: Response) -> Result<Self, BackendError> {
        let len = content_length(&response)?;
        let content_range = if response.status() == StatusCode::PARTIAL_CONTENT {
            let selected =
                header_str(&response, header::CONTENT_RANGE)?.and_then(|value| value.parse().ok());
            match selected {
                Some(StorageContentRange::Satisfied {
                    start,
                    end,
                    complete_length,
                }) if end - start + 1 == len => Some(ContentRange {
                    start,
                    end,
                    complete_length,
                }),
                _ => return Err(BackendError::invalid_header(header::CONTENT_RANGE)),
            }
        } else {
            None
        };
        Ok(Self {
            len,
            content_range,
            etag: header_str(&response, header::ETAG)?.map(str::to_owned),
            last_modified: last_modified(&response)?,
            body: response_body(response),
        })
    }
}

/// A downloaded `_repository` file and the name it resolved to.
#[derive(Debug)]
pub struct RepositoryFile {
    /// The resolved filename, or the requested name if an older shard did not report it.
    pub name: FileName,
    /// The file's content and download metadata.
    pub download: Download,
}

impl RepositoryFile {
    pub(crate) fn from_response(
        response: Response,
        requested: &FileName,
    ) -> Result<Self, BackendError> {
        const NAME_HEADER: HeaderName = HeaderName::from_static(OBSR_BINARY_NAME);
        let name = match header_str(&response, NAME_HEADER)? {
            Some(value) => decode_binary_name(value)
                .ok_or_else(|| BackendError::invalid_header(NAME_HEADER))?,
            None => requested.clone(),
        };
        let download = Download::from_response(response)?;
        Ok(Self { name, download })
    }
}

pub(crate) fn response_body(response: Response) -> DownloadBody {
    response
        .bytes_stream()
        .map_err(|error| io::Error::other(error.without_url()))
        .boxed()
}

pub(crate) fn content_length(response: &Response) -> Result<u64, BackendError> {
    // For HEAD, the header describes the representation, not the empty response body.
    header_str(response, header::CONTENT_LENGTH)?
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| BackendError::invalid_header(header::CONTENT_LENGTH))
}

pub(crate) fn last_modified(response: &Response) -> Result<Option<SystemTime>, BackendError> {
    header_str(response, header::LAST_MODIFIED)?
        .map(|value| {
            httpdate::parse_http_date(value)
                .map_err(|_| BackendError::invalid_header(header::LAST_MODIFIED))
        })
        .transpose()
}

fn header_str(response: &Response, name: HeaderName) -> Result<Option<&str>, BackendError> {
    response
        .headers()
        .get(&name)
        .map(|value| {
            value
                .to_str()
                .map_err(|_| BackendError::invalid_header(name))
        })
        .transpose()
}
