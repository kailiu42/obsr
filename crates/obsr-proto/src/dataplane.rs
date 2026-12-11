//! Shared HTTP fields and result-name validation for the worker storage data plane.

use std::fmt;

/// Request header carrying the bearer capability.
pub const AUTHORIZATION: &str = "authorization";
/// Error response header carrying the bearer challenge.
pub const WWW_AUTHENTICATE: &str = "www-authenticate";
/// Challenge for a missing or invalid bearer capability.
pub const INVALID_TOKEN_CHALLENGE: &str = r#"Bearer error="invalid_token""#;
/// Request header selecting a byte range of an input file.
pub const RANGE: &str = "range";
/// Response header describing the returned range of an input file.
pub const CONTENT_RANGE: &str = "content-range";
/// Response header carrying the strong validator for an input file.
pub const ETAG: &str = "etag";
/// Response header carrying the SHA-256 digest of the full input representation.
pub const REPR_DIGEST: &str = "repr-digest";
/// Request and response header carrying the offset of the next upload byte.
pub const UPLOAD_OFFSET: &str = "upload-offset";
/// Request header identifying the PATCH body format.
pub const CONTENT_TYPE: &str = "content-type";
/// Media type of a PATCH body carrying an upload chunk.
pub const UPLOAD_CONTENT_TYPE: &str = "application/offset+octet-stream";

const MAX_SEGMENT_BYTES: usize = 255;
/// Maximum byte length of a result path, including its `/` separators.
pub const MAX_RESULT_NAME_BYTES: usize = 1024;

/// A result name is not a valid relative path in the v1 storage protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidResultName {
    /// The name exceeds 1024 bytes, including separators.
    NameTooLong,
    /// The name or one of its slash-delimited segments is empty.
    EmptySegment,
    /// A segment is `.` or `..`.
    DotSegment,
    /// A segment exceeds 255 bytes.
    SegmentTooLong,
    /// A segment contains a byte outside `[A-Za-z0-9._+~@:-]`.
    InvalidCharacter,
}

impl fmt::Display for InvalidResultName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NameTooLong => "result name exceeds 1024 bytes",
            Self::EmptySegment => "result name has an empty segment",
            Self::DotSegment => "result name has a dot segment",
            Self::SegmentTooLong => "result name segment exceeds 255 bytes",
            Self::InvalidCharacter => "result name contains an invalid character",
        })
    }
}

impl std::error::Error for InvalidResultName {}

/// Checks the logical result name before appending it to an upload URL or using it in a manifest.
///
/// This is lexical validation only. A storage service must still confine file access
/// to the authorized attempt's staging directory.
///
/// # Errors
///
/// Returns [`InvalidResultName`] if the name exceeds 1024 bytes or contains an
/// empty, dot, dot-dot, oversized, or disallowed-character path segment.
pub fn validate_result_name(name: &str) -> Result<(), InvalidResultName> {
    if name.len() > MAX_RESULT_NAME_BYTES {
        return Err(InvalidResultName::NameTooLong);
    }
    for segment in name.split('/') {
        match segment {
            "" => return Err(InvalidResultName::EmptySegment),
            "." | ".." => return Err(InvalidResultName::DotSegment),
            _ => {}
        }
        if segment.len() > MAX_SEGMENT_BYTES {
            return Err(InvalidResultName::SegmentTooLong);
        }
        if !segment.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'+' | b'~' | b'@' | b':' | b'-')
        }) {
            return Err(InvalidResultName::InvalidCharacter);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
