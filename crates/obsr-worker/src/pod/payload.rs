use std::fs::File;
use std::io::{Read, Write};

use anyhow::{Context, Result, ensure};
use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};
use obsr_proto::worker::v1::ResourceGrant;
use prost::Message as _;
use serde::{Deserialize, Serialize};

pub(super) const WORK: &str = "/work";
pub(super) const INPUT: &str = "/input";
pub(super) const OUTPUT: &str = "/output";
pub(super) const ENGINE: &str = "OBSR_POD_ENGINE";
const JOB: &str = "/job/input.gz";

// Leave room for the Kubernetes object and its other fields.
const MAX_COMPRESSED_BYTES: usize = 768 * 1024;
const MAX_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;

/// Controller-provided configuration and input manifest, without credentials.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    /// Original OBS buildinfo XML.
    pub buildinfo: Vec<u8>,
    /// Prost-encoded `ResolveInputsResponse`.
    pub inputs: Vec<u8>,
    /// Allowed storage origins, set by the controller.
    pub trusted_origins: Vec<String>,
    /// Optional PEM bundle replacing system TLS roots.
    pub storage_ca: Option<String>,
    /// Maximum number of build jobs.
    pub jobs: u32,
    /// Dispatcher job identifier for OBS metadata.
    pub job_id: u64,
    /// Dispatcher worker identity for OBS metadata.
    pub worker_id: String,
    /// Dedicated scratch resource limits for a native attempt.
    pub native: NativeInput,
}

/// Controller-selected budget for a native Pod, without lease credentials.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInput {
    /// Dispatcher attempt number.
    pub attempt: u32,
    /// Prost-encoded scheduler `ResourceGrant`.
    pub grant: Vec<u8>,
    /// Maximum elapsed build time.
    pub wall_timeout_ms: u64,
    /// Maximum retained build log size.
    pub max_log_bytes: u64,
    /// Dedicated input filesystem size.
    pub input_bytes: u64,
    /// Dedicated artifact filesystem size.
    pub output_bytes: u64,
}

pub(super) fn require_native_engine() -> Result<()> {
    ensure!(
        std::env::var(ENGINE).is_ok_and(|value| value == crate::kube::NATIVE_CAPABILITY),
        "missing native Pod build engine"
    );
    Ok(())
}

pub(super) fn is_kata() -> Result<bool> {
    match std::env::var("OBSR_POD_ISOLATION") {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "kata" => Ok(true),
        _ => anyhow::bail!("invalid Pod isolation mode"),
    }
}

impl Payload {
    /// Encodes this payload as bounded gzip JSON for the Job ConfigMap.
    ///
    /// # Errors
    /// Returns an error for oversized or invalid configuration.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = compress(self)?;
        ensure!(
            bytes.len() <= MAX_COMPRESSED_BYTES,
            "job payload is too large"
        );
        Ok(bytes)
    }

    pub(super) fn read() -> Result<Self> {
        require_native_engine()?;
        let bytes = bounded(File::open(JOB)?, MAX_COMPRESSED_BYTES)?;
        Self::decode(bytes.as_slice())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_COMPRESSED_BYTES,
            "job payload is too large"
        );
        let payload: Self = decompress(bytes)?;
        payload.validate()?;
        Ok(payload)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.jobs != 0
                && self.job_id != 0
                && !self.worker_id.is_empty()
                && self.native.attempt != 0
                && self.native.wall_timeout_ms != 0
                && self.native.max_log_bytes != 0
                && self.native.input_bytes != 0
                && self.native.output_bytes != 0,
            "missing native Pod limits or identity"
        );
        let grant = ResourceGrant::decode(self.native.grant.as_slice())?;
        ensure!(
            grant.jobs == self.jobs
                && grant.charged.is_some_and(|charge| {
                    charge.cpu_millis != 0
                        && charge.cpu_millis <= grant.cpu_limit_millis
                        && charge.memory_bytes != 0
                        && charge.disk_bytes != 0
                }),
            "invalid native Pod resource grant"
        );
        Ok(())
    }
}

pub(super) fn bounded(read: impl Read, maximum: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= maximum, "worker input exceeds byte limit");
    Ok(bytes)
}

fn compress(value: &impl Serialize) -> Result<Vec<u8>> {
    struct Limit<W> {
        inner: W,
        left: usize,
    }
    impl<W: Write> Write for Limit<W> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.left {
                return Err(std::io::Error::other("worker payload exceeds byte limit"));
            }
            let written = self.inner.write(bytes)?;
            self.left -= written;
            Ok(written)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }
    let mut writer = Limit {
        inner: GzEncoder::new(Vec::new(), Compression::default()),
        left: MAX_PAYLOAD_BYTES,
    };
    serde_json::to_writer(&mut writer, value)?;
    Ok(writer.inner.finish()?)
}

fn decompress<T: serde::de::DeserializeOwned>(reader: impl Read) -> Result<T> {
    let bytes = bounded(MultiGzDecoder::new(reader), MAX_PAYLOAD_BYTES)?;
    serde_json::from_slice(&bytes).context("invalid worker payload")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn rejects_expansion_over_the_uncompressed_limit() {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        io::copy(
            &mut io::repeat(b' ').take(MAX_PAYLOAD_BYTES as u64 + 1),
            &mut gzip,
        )
        .unwrap();
        let bytes = gzip.finish().unwrap();
        let error = decompress::<Payload>(bytes.as_slice()).unwrap_err();
        assert_eq!(error.to_string(), "worker input exceeds byte limit");
    }
}
