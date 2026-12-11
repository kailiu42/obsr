//! Wire types and representation headers shared by v1 storage peers.

use std::fmt;
use std::ops::RangeInclusive;
use std::str::FromStr;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_model::types::{BuildOutcome, LeaseId, Md5, Sha256};
use obsr_proto::dataplane::MAX_RESULT_NAME_BYTES;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Maximum number of request-body bytes in one result upload PATCH.
pub const MAX_UPLOAD_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of files in a staged attempt or a commit manifest.
pub const MAX_RESULT_FILES: usize = 4096;

// A mismatch can contain the union of two disjoint sets: missing manifest
// entries and unlisted staged files. Valid names need no JSON escapes.
pub(crate) const MAX_COMMIT_RESPONSE_BYTES: usize = br#"{"status":"mismatch","mismatched":[]}"#
    .len()
    + 2 * MAX_RESULT_FILES * (MAX_RESULT_NAME_BYTES + 3); // two quotes and a comma

/// Current `:full` index generation on a solver cache response.
pub const OBSR_FULL_GENERATION: &str = "obsr-full-generation";

/// Selects an archived package logfile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogSelect {
    /// The latest imported package logfile.
    #[default]
    #[serde(rename = "last")]
    Last,
    /// The most recent successful build's archived logfile.
    #[serde(rename = "succeeded")]
    LastSucceeded,
}

/// A result file that the service must verify against the staging volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitFile {
    /// Relative result path, including any nested directories.
    pub name: String,
    /// Exact size in bytes.
    pub size: u64,
    /// Expected full-file SHA-256.
    pub sha256: Sha256,
    /// Expected full-file MD5.
    pub md5: Md5,
}

/// A dispatcher request to settle the attempt identified by the commit URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitRequest {
    /// The lease generation authorized to settle the attempt.
    pub lease_id: LeaseId,
    /// The worker-reported outcome.
    pub outcome: BuildOutcome,
    /// Complete manifest of staged results, including the uploaded log.
    pub files: Vec<CommitFile>,
}

/// The result of checking and accepting a commit. Fencing and conflicts are HTTP errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[non_exhaustive]
pub enum CommitResponse {
    /// The service accepted the result for this attempt.
    Accepted,
    /// The same result was previously accepted.
    AlreadyCommitted,
    /// No result was accepted because some staged files did not match the manifest.
    Mismatch {
        /// Relative paths whose file size or digest did not match, or that were missing.
        mismatched: Vec<String>,
    },
}

/// The service that owns a registered shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShardKind {
    /// Source storage.
    #[serde(rename = "src")]
    Source,
    /// Binary repository storage.
    #[serde(rename = "repo")]
    Repository,
}

impl fmt::Display for ShardKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Source => "src",
            Self::Repository => "repo",
        })
    }
}

/// Stable catalog identifier for a storage shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ShardId(pub i64);

impl fmt::Display for ShardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An endpoint registered in the shard catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardEndpoint {
    /// Service that owns the shard.
    pub kind: ShardKind,
    /// Stable shard identifier.
    pub id: ShardId,
    /// Shard name.
    pub name: String,
    /// Service base URL used by internal callers.
    pub internal_url: Url,
    /// Gateway base URL used by workers, potentially with a path prefix.
    pub external_url: Url,
}

/// Identity reported by `GET /v1/shard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardDescription {
    /// Service that owns the shard.
    pub kind: ShardKind,
    /// Stable shard identifier.
    pub id: ShardId,
    /// Shard name.
    pub name: String,
}

/// Full representation metadata returned by a successful blob upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobInfo {
    /// Content-addressing checksum.
    pub md5: Md5,
    /// Integrity checksum.
    pub sha256: Sha256,
    /// Size in bytes.
    pub size: u64,
}

/// JSON envelope returned by a storage endpoint on error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Machine-readable error code.
    pub error: String,
    /// Human-readable description without private data.
    pub message: String,
}

/// One byte range from a `Range` request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// An inclusive first and last byte.
    Inclusive {
        /// Index of the first byte.
        start: u64,
        /// Index of the last byte.
        end: u64,
    },
    /// All bytes from the given index through the end.
    From(u64),
    /// The given number of bytes at the end.
    Suffix(u64),
}

impl ByteRange {
    /// Resolves this range against the representation length.
    ///
    /// # Errors
    ///
    /// Returns [`UnsatisfiableRange`] if there are no bytes in the requested range.
    pub fn resolve(self, complete_length: u64) -> Result<RangeInclusive<u64>, UnsatisfiableRange> {
        let last = complete_length.checked_sub(1).ok_or(UnsatisfiableRange)?;
        let (start, end) = match self {
            Self::Inclusive { start, end } if start <= end => (start, end.min(last)),
            Self::From(start) => (start, last),
            Self::Suffix(length) if length > 0 => (complete_length.saturating_sub(length), last),
            _ => return Err(UnsatisfiableRange),
        };
        if start > end {
            return Err(UnsatisfiableRange);
        }
        Ok(start..=end)
    }
}

/// The supplied `Range` header is outside the v1 single-byte-range subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ParseRangeError {
    /// The range unit is not `bytes`.
    #[error("unsupported range unit")]
    UnsupportedUnit,
    /// A multipart response would be required, so the v1 server ignores this header.
    #[error("multiple byte ranges are not supported")]
    MultipleRanges,
    /// No valid byte range was supplied.
    #[error("invalid byte range")]
    InvalidRange,
}

/// A syntactically valid byte range selects no bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("byte range is not satisfiable")]
pub struct UnsatisfiableRange;

impl FromStr for ByteRange {
    type Err = ParseRangeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (unit, spec) = value
            .trim_ascii()
            .split_once('=')
            .ok_or(ParseRangeError::InvalidRange)?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return Err(ParseRangeError::UnsupportedUnit);
        }
        if spec.contains(',') {
            return Err(ParseRangeError::MultipleRanges);
        }
        let (start, end) = spec.split_once('-').ok_or(ParseRangeError::InvalidRange)?;
        match (start, end) {
            ("", end) => Ok(Self::Suffix(range_decimal(end)?)),
            (start, "") => Ok(Self::From(range_decimal(start)?)),
            (start, end) => {
                let start = range_decimal(start)?;
                let end = range_decimal(end)?;
                if start > end {
                    return Err(ParseRangeError::InvalidRange);
                }
                Ok(Self::Inclusive { start, end })
            }
        }
    }
}

impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inclusive { start, end } => write!(f, "bytes={start}-{end}"),
            Self::From(start) => write!(f, "bytes={start}-"),
            Self::Suffix(length) => write!(f, "bytes=-{length}"),
        }
    }
}

fn range_decimal(value: &str) -> Result<u64, ParseRangeError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ParseRangeError::InvalidRange);
    }
    // Any larger start is out of bounds; any larger end/suffix covers the longest possible blob.
    Ok(value.parse().unwrap_or(u64::MAX))
}

/// The `Content-Range` header of a v1 `206` or `416` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentRange {
    /// The inclusive range within a representation of known length.
    Satisfied {
        /// Index of the first returned byte.
        start: u64,
        /// Index of the last returned byte.
        end: u64,
        /// Length of the entire representation.
        complete_length: u64,
    },
    /// No range was satisfiable for a representation of this length.
    Unsatisfied {
        /// Length of the entire representation.
        complete_length: u64,
    },
}

/// The supplied `Content-Range` did not describe a v1 response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid content range")]
pub struct ParseContentRangeError;

impl FromStr for ContentRange {
    type Err = ParseContentRangeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (unit, spec) = value
            .trim_ascii()
            .split_once(' ')
            .ok_or(ParseContentRangeError)?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return Err(ParseContentRangeError);
        }
        let (positions, complete_length) = spec.split_once('/').ok_or(ParseContentRangeError)?;
        let complete_length = content_decimal(complete_length)?;
        if positions == "*" {
            return Ok(Self::Unsatisfied { complete_length });
        }
        let (start, end) = positions.split_once('-').ok_or(ParseContentRangeError)?;
        let start = content_decimal(start)?;
        let end = content_decimal(end)?;
        if start > end || end >= complete_length {
            return Err(ParseContentRangeError);
        }
        Ok(Self::Satisfied {
            start,
            end,
            complete_length,
        })
    }
}

impl fmt::Display for ContentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Satisfied {
                start,
                end,
                complete_length,
            } => {
                write!(f, "bytes {start}-{end}/{complete_length}")
            }
            Self::Unsatisfied { complete_length } => write!(f, "bytes */{complete_length}"),
        }
    }
}

fn content_decimal(value: &str) -> Result<u64, ParseContentRangeError> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ParseContentRangeError);
    }
    value.parse().map_err(|_| ParseContentRangeError)
}

/// The digest header was not a v1 SHA-256 byte sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid sha-256 representation digest")]
pub struct ReprDigestError;

/// Encodes the raw SHA-256 of a full representation for `Repr-Digest`.
#[must_use]
pub fn encode_repr_digest(digest: &[u8; 32]) -> String {
    let mut encoded = [0; 44];
    let len = STANDARD
        .encode_slice(digest, &mut encoded)
        .expect("32 bytes fit in 44 base64 bytes");
    let encoded = std::str::from_utf8(&encoded[..len]).expect("base64 is ASCII");
    format!("sha-256=:{encoded}:")
}

/// Extracts the raw SHA-256 from the v1 single-digest header.
///
/// # Errors
///
/// Returns [`ReprDigestError`] for other algorithms, invalid base64 or the wrong digest length.
pub fn decode_repr_digest(value: &str) -> Result<[u8; 32], ReprDigestError> {
    let encoded = value
        .trim_ascii()
        .strip_prefix("sha-256=:")
        .and_then(|value| value.strip_suffix(':'))
        .ok_or(ReprDigestError)?;
    let mut digest = [0; 32];
    let len = STANDARD
        .decode_slice(encoded, &mut digest)
        .map_err(|_| ReprDigestError)?;
    if len != digest.len() {
        return Err(ReprDigestError);
    }
    Ok(digest)
}

pub(crate) fn repr_digest_header(sha256: &Sha256) -> String {
    let mut digest = [0; 32];
    let (pairs, _) = sha256.as_str().as_bytes().as_chunks::<2>();
    for (output, pair) in digest.iter_mut().zip(pairs) {
        *output = hex_digit(pair[0]) << 4 | hex_digit(pair[1]);
    }
    encode_repr_digest(&digest)
}

fn hex_digit(byte: u8) -> u8 {
    if byte <= b'9' {
        byte - b'0'
    } else {
        byte - b'a' + 10
    }
}
