//! Private builder stream framing and v1 wire compatibility checks.
//!
//! The host/runner owns authentication, stream sequencing, object verification
//! and the lifecycle of the run. The codec does not authorize a build or commit.

use prost::Message;
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use thiserror::Error;

use self::v1::{BuildSpec, Envelope, Outcome, Start, envelope::Body};

#[allow(clippy::all, clippy::pedantic, clippy::unwrap_used)]
pub mod v1 {
    //! Generated messages for the private `obsr.builder.v1` wire contract.

    tonic::include_proto!("obsr.builder.v1");
}

/// Major version supported by this codec.
pub const PROTOCOL_MAJOR: u32 = 1;
/// Highest minor version implemented locally.
pub const PROTOCOL_MINOR: u32 = 0;
/// Maximum protobuf payload length, excluding the four-byte prefix.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Maximum number of data bytes in one log or file chunk.
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;

const PREFIX_BYTES: usize = size_of::<u32>();
const SHA256_BYTES: usize = 32;

/// A structurally invalid frame or a wire requirement this receiver cannot meet.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CodecError {
    /// Fewer than four prefix bytes were supplied.
    #[error("truncated builder frame prefix")]
    TruncatedPrefix,
    /// Fewer body bytes were supplied than the prefix declares.
    #[error("truncated builder frame body")]
    TruncatedBody,
    /// The declared or encoded body length exceeds the wire limit.
    #[error("builder frame exceeds the body limit")]
    FrameTooLarge,
    /// The log or file chunk exceeds the wire limit.
    #[error("builder data chunk exceeds the chunk limit")]
    ChunkTooLarge,
    /// The end of a chunk, window, or object lies outside the u64 address space.
    #[error("builder byte range overflows")]
    OffsetOverflow,
    /// The wire major does not match this implementation.
    #[error("unsupported builder protocol major {0}")]
    UnsupportedMajor(u32),
    /// No recognized body was present, including an unknown future oneof branch.
    #[error("missing or unrecognized builder frame body")]
    MissingBody,
    /// No run ID was present, or the spec identified a different run.
    #[error("missing or mismatched builder run ID")]
    InvalidRunId,
    /// The raw spec digest was not 32 bytes.
    #[error("invalid builder spec digest length")]
    InvalidSpecDigest,
    /// A finished message omitted the report or had no recognized outcome.
    #[error("missing builder report or unrecognized outcome")]
    InvalidFinished,
    /// The spec requires a feature the receiver did not advertise.
    #[error("unsupported required builder feature")]
    UnknownRequiredFeature(String),
    /// The protobuf payload could not be decoded.
    #[error("invalid builder protobuf: {0}")]
    Decode(#[from] prost::DecodeError),
    /// The protobuf payload could not be encoded into the output buffer.
    #[error("cannot encode builder protobuf: {0}")]
    Encode(#[from] prost::EncodeError),
}

/// Read and bound the body size before an I/O layer allocates or reads it.
///
/// # Errors
/// Returns [`CodecError::TruncatedPrefix`] for a short prefix or
/// [`CodecError::FrameTooLarge`] for an oversized declaration.
pub fn frame_body_len(input: &[u8]) -> Result<usize, CodecError> {
    let prefix = input.first_chunk().ok_or(CodecError::TruncatedPrefix)?;
    let len = u32::from_be_bytes(*prefix) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge);
    }
    Ok(len)
}

/// Decode one frame and return the bytes following it.
///
/// Same-major messages may carry a newer minor and unknown optional fields.
/// For `Start`, call [`Start::decode_spec`] before acting on the spec.
///
/// # Errors
/// Rejects invalid framing, protobuf, or envelope fields and oversized chunks.
pub fn decode_frame(input: &[u8]) -> Result<(Envelope, &[u8]), CodecError> {
    let len = frame_body_len(input)?;
    let (body, rest) = input[PREFIX_BYTES..]
        .split_at_checked(len)
        .ok_or(CodecError::TruncatedBody)?;
    check_wire_chunk_lengths(body)?;
    let envelope = Envelope::decode(body)?;
    validate_envelope(&envelope)?;
    Ok((envelope, rest))
}

// Inspect every Log/File occurrence, including ones a later oneof field would
// replace. Prost would still allocate their bytes while decoding the envelope.
fn check_wire_chunk_lengths(mut envelope: &[u8]) -> Result<(), CodecError> {
    while !envelope.is_empty() {
        let (tag, wire_type) = decode_key(&mut envelope)?;
        let field = envelope;
        skip_field(wire_type, tag, &mut envelope, DecodeContext::default())?;
        let data_tag = match (tag, wire_type) {
            (16, WireType::LengthDelimited) => 2, // Envelope.log / Log.data
            (20, WireType::LengthDelimited) => 3, // Envelope.file / File.data
            _ => continue,
        };

        // Bound the scan to this submessage, not adjacent envelope fields.
        let mut chunk = &field[..field.len() - envelope.len()];
        decode_varint(&mut chunk)?;
        while !chunk.is_empty() {
            let (tag, wire_type) = decode_key(&mut chunk)?;
            if tag == data_tag && wire_type == WireType::LengthDelimited {
                let mut length_prefix = chunk;
                let declared_len = decode_varint(&mut length_prefix)?;
                if declared_len > MAX_CHUNK_BYTES as u64 {
                    return Err(CodecError::ChunkTooLarge);
                }
            }
            skip_field(wire_type, tag, &mut chunk, DecodeContext::default())?;
        }
    }
    Ok(())
}

/// Append an envelope with its big-endian u32 length prefix.
///
/// # Errors
/// Rejects invalid envelope fields and frames or chunks exceeding the wire limits.
pub fn encode_frame(envelope: &Envelope, output: &mut Vec<u8>) -> Result<(), CodecError> {
    validate_envelope(envelope)?;
    let len = envelope.encoded_len();
    if len > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge);
    }
    output.reserve(PREFIX_BYTES + len);
    output.extend_from_slice(&(len as u32).to_be_bytes());
    envelope.encode(output)?;
    Ok(())
}

impl Start {
    /// Decode and check the spec against the run and the receiver's supported features.
    ///
    /// This is a wire check, not a validation of inputs for execution. The
    /// receiver must separately verify `spec_sha256` against `spec` as received,
    /// never against re-encoded bytes.
    ///
    /// # Errors
    /// Rejects malformed protobuf, a missing or mismatched run ID, an invalid
    /// digest length, an unsupported required feature, or overflowing blob ranges.
    pub fn decode_spec(
        &self,
        run_id: &str,
        supported_features: &[&str],
    ) -> Result<BuildSpec, CodecError> {
        validate_spec_digest(self)?;
        let spec = BuildSpec::decode(self.spec.as_slice())?;
        if run_id.is_empty() || spec.run_id != run_id {
            return Err(CodecError::InvalidRunId);
        }
        if let Some(feature) = spec
            .required_features
            .iter()
            .find(|feature| !supported_features.contains(&feature.as_str()))
        {
            return Err(CodecError::UnknownRequiredFeature(feature.clone()));
        }
        if let Some(inputs) = &spec.inputs {
            for blob in &inputs.objects {
                validate_range(blob.disk_offset, blob.size_bytes)?;
            }
        }
        Ok(spec)
    }
}

fn validate_envelope(envelope: &Envelope) -> Result<(), CodecError> {
    if envelope.major != PROTOCOL_MAJOR {
        return Err(CodecError::UnsupportedMajor(envelope.major));
    }
    if envelope.run_id.is_empty() {
        return Err(CodecError::InvalidRunId);
    }
    match envelope.body.as_ref().ok_or(CodecError::MissingBody)? {
        Body::Start(start) => validate_spec_digest(start),
        Body::Log(log) => validate_chunk(log.offset, log.data.len()),
        Body::File(file) => validate_chunk(file.offset, file.data.len()),
        Body::WindowAck(ack) => validate_range(ack.next_offset, ack.window_bytes),
        Body::Finished(finished)
            if !finished.report.as_ref().is_some_and(|report| {
                Outcome::try_from(report.outcome)
                    .is_ok_and(|outcome| outcome != Outcome::Unspecified)
            }) =>
        {
            Err(CodecError::InvalidFinished)
        }
        _ => Ok(()),
    }
}

fn validate_spec_digest(start: &Start) -> Result<(), CodecError> {
    if start.spec_sha256.len() != SHA256_BYTES {
        return Err(CodecError::InvalidSpecDigest);
    }
    Ok(())
}

fn validate_chunk(offset: u64, len: usize) -> Result<(), CodecError> {
    if len > MAX_CHUNK_BYTES {
        return Err(CodecError::ChunkTooLarge);
    }
    validate_range(offset, len as u64)
}

fn validate_range(offset: u64, len: u64) -> Result<(), CodecError> {
    offset.checked_add(len).ok_or(CodecError::OffsetOverflow)?;
    Ok(())
}
