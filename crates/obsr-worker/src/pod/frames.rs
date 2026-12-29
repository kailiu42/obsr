use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, display::Base64Display, engine::general_purpose::STANDARD};
use obsr_proto::{
    MAX_EVIDENCE_BYTES,
    dataplane::validate_result_name,
    worker::v1::{JobOutcome, ResourceTelemetry, ResultFile},
};
use obsr_storage_client::v1::MAX_RESULT_FILES;
use prost::Message;

const RESULT_PREFIX: &str = "OBSR_WORKER_RESULT_V1 ";
const LOG_PREFIX: &str = "OBSR_WORKER_LOG_V1 ";
const SAMPLE_PREFIX: &str = "OBSR_WORKER_SAMPLE_V1 ";
pub(super) const LOG_CHUNK_BYTES: usize = 8 * 1024;

/// Upper bound on a complete Pod protocol line, including its framing prefix.
pub const MAX_FRAME_BYTES: usize = MAX_RESULT_FILES * 600 + 16 * 1024;

/// An offset-addressed slice of the builder's log. Consumers can discard replay.
#[derive(Debug, PartialEq, Eq)]
pub struct BuildLog {
    /// Starting offset of these bytes in the archived log.
    pub offset: u64,
    /// Unmodified log bytes.
    pub bytes: Vec<u8>,
}

impl BuildLog {
    /// Decodes one Pod log line; ignores unrelated lines.
    ///
    /// # Errors
    /// Returns an error for malformed or oversized build log frames.
    pub fn decode(line: &str) -> Result<Option<Self>> {
        let Some(frame) = line.strip_prefix(LOG_PREFIX) else {
            return Ok(None);
        };
        let (offset, data) = frame.split_once(' ').context("missing log frame offset")?;
        ensure!(
            data.len() <= LOG_CHUNK_BYTES.div_ceil(3) * 4,
            "oversized log frame"
        );
        let offset = offset.parse::<u64>().context("invalid log frame offset")?;
        let bytes = STANDARD.decode(data).context("invalid log frame body")?;
        ensure!(
            !bytes.is_empty()
                && bytes.len() <= LOG_CHUNK_BYTES
                && offset.checked_add(bytes.len() as u64).is_some(),
            "invalid log frame length"
        );
        Ok(Some(Self { offset, bytes }))
    }

    pub(super) fn emit(offset: u64, bytes: &[u8]) {
        println!(
            "{LOG_PREFIX}{offset} {}",
            Base64Display::new(bytes, &STANDARD)
        );
    }
}

/// A cumulative resource sample addressed by its monotonic sequence number.
#[derive(Debug, PartialEq)]
pub struct BuildSample {
    /// Zero-based sequence number; repeated Kubernetes log reads may replay it.
    pub offset: u64,
    /// Cumulative resource measurements and bounded diagnostic evidence.
    pub telemetry: ResourceTelemetry,
}

impl BuildSample {
    /// Decodes one Pod log line; ignores unrelated lines.
    ///
    /// # Errors
    /// Returns an error for malformed or oversized sample frames.
    pub fn decode(line: &str) -> Result<Option<Self>> {
        let Some(frame) = line.strip_prefix(SAMPLE_PREFIX) else {
            return Ok(None);
        };
        ensure!(line.len() <= 8 * 1024, "oversized telemetry frame");
        let (offset, data) = frame.split_once(' ').context("missing sample sequence")?;
        let offset = offset.parse::<u64>().context("invalid sample sequence")?;
        let data = STANDARD.decode(data).context("invalid telemetry frame")?;
        let telemetry = ResourceTelemetry::decode(data.as_slice())?;
        validate_telemetry(Some(&telemetry))?;
        Ok(Some(Self { offset, telemetry }))
    }

    pub(super) fn emit(offset: u64, telemetry: &ResourceTelemetry) {
        let bytes = telemetry.encode_to_vec();
        println!(
            "{SAMPLE_PREFIX}{offset} {}",
            Base64Display::new(&bytes, &STANDARD)
        );
    }
}

/// Staged worker results for the lease holder to commit, never a publication request.
#[derive(Debug, PartialEq)]
pub struct Manifest {
    /// OBS outcome determined by the build phase.
    pub outcome: JobOutcome,
    /// Files staged to storage, each with its resulting size and digests.
    pub files: Vec<ResultFile>,
    /// Bounded resource measurements and diagnostic evidence.
    pub telemetry: Option<ResourceTelemetry>,
}

#[derive(Clone, PartialEq, Message)]
struct WireManifest {
    #[prost(enumeration = "JobOutcome", tag = "1")]
    outcome: i32,
    #[prost(message, repeated, tag = "2")]
    files: Vec<ResultFile>,
    #[prost(message, optional, tag = "3")]
    telemetry: Option<ResourceTelemetry>,
}

impl Manifest {
    /// Decodes one Pod log line; ignores unrelated lines.
    ///
    /// # Errors
    /// Returns an error for invalid, oversized or incomplete manifest frames.
    pub fn decode(line: &str) -> Result<Option<Self>> {
        let Some(frame) = line.strip_prefix(RESULT_PREFIX) else {
            return Ok(None);
        };
        ensure!(line.len() <= MAX_FRAME_BYTES, "oversized result frame");
        let bytes = STANDARD
            .decode(frame)
            .context("invalid result frame body")?;
        let wire = WireManifest::decode(bytes.as_slice()).context("invalid result manifest")?;
        let manifest = Self {
            outcome: JobOutcome::try_from(wire.outcome).context("invalid result outcome")?,
            files: wire.files,
            telemetry: wire.telemetry,
        };
        manifest.validate()?;
        Ok(Some(manifest))
    }

    pub(super) fn emit(self) -> Result<()> {
        self.validate()?;
        let wire = WireManifest {
            outcome: self.outcome as i32,
            files: self.files,
            telemetry: self.telemetry,
        };
        let bytes = wire.encode_to_vec();
        ensure!(
            RESULT_PREFIX.len() + bytes.len().div_ceil(3) * 4 < MAX_FRAME_BYTES,
            "oversized result frame"
        );
        println!("{RESULT_PREFIX}{}", Base64Display::new(&bytes, &STANDARD));
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        validate_names(
            self.outcome,
            self.files.iter().map(|file| file.name.as_str()),
            self.files.len(),
        )?;
        validate_telemetry(self.telemetry.as_ref())?;
        for file in &self.files {
            ensure!(
                digest(&file.sha256, 64) && digest(&file.md5, 32),
                "invalid result digest"
            );
        }
        Ok(())
    }
}

pub(super) fn validate_telemetry(sample: Option<&ResourceTelemetry>) -> Result<()> {
    ensure!(
        sample.is_none_or(|sample| {
            sample.evidence.len() <= MAX_EVIDENCE_BYTES && !sample.evidence.contains('\0')
        }),
        "invalid telemetry evidence"
    );
    Ok(())
}

pub(super) fn validate_names<'a>(
    outcome: JobOutcome,
    files: impl Iterator<Item = &'a str>,
    count: usize,
) -> Result<()> {
    ensure!(count <= MAX_RESULT_FILES - 4, "too many result files");
    match outcome {
        JobOutcome::Succeeded => ensure!(count != 0, "successful result has no packages"),
        JobOutcome::Genbuildreqs => ensure!(count == 1, "invalid generated build requirements"),
        JobOutcome::Unchanged | JobOutcome::Failed | JobOutcome::Badhost => {
            ensure!(count == 0, "unexpected artifacts for result outcome");
        }
        JobOutcome::Unspecified => anyhow::bail!("invalid result outcome"),
    }
    let mut names = BTreeSet::new();
    for name in files {
        validate_result_name(name)?;
        ensure!(
            !name.contains('/')
                && !matches!(name, "logfile" | "meta" | "_buildenv" | "_statistics"),
            "invalid artifact filename"
        );
        ensure!(
            outcome != JobOutcome::Genbuildreqs || name == "_generated_buildreqs",
            "invalid generated build requirements"
        );
        ensure!(names.insert(name), "duplicate result filename");
    }
    Ok(())
}

fn digest(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_frame_preserves_binary_bytes_and_offset() {
        let frame = format!("{LOG_PREFIX}57 {}", STANDARD.encode(b"\0\xff\n"));
        let decoded = BuildLog::decode(&frame).unwrap().unwrap();
        assert_eq!(decoded.offset, 57);
        assert_eq!(decoded.bytes, b"\0\xff\n");
        assert!(BuildLog::decode(&format!("{LOG_PREFIX}{} eA==", u64::MAX)).is_err());
    }

    #[test]
    fn malformed_protocol_lines_are_not_ignored() {
        assert!(Manifest::decode("regular diagnostic").unwrap().is_none());
        let body = STANDARD.encode(
            WireManifest {
                outcome: JobOutcome::Succeeded as i32,
                files: Vec::new(),
                telemetry: None,
            }
            .encode_to_vec(),
        );
        assert!(Manifest::decode(&format!("{RESULT_PREFIX}{body}")).is_err());
    }

    #[test]
    fn manifests_cannot_supply_controller_metadata() {
        let mut file = ResultFile {
            name: "demo.rpm".into(),
            size: 20,
            sha256: "a".repeat(64),
            md5: "b".repeat(32),
        };
        let frame = |file: &ResultFile| {
            format!(
                "{RESULT_PREFIX}{}",
                STANDARD.encode(
                    WireManifest {
                        outcome: JobOutcome::Succeeded as i32,
                        files: vec![file.clone()],
                        telemetry: None,
                    }
                    .encode_to_vec()
                )
            )
        };
        let manifest = Manifest::decode(&frame(&file)).unwrap().unwrap();
        assert_eq!(manifest.files[0], file);
        for name in [
            "logfile",
            "meta",
            "_buildenv",
            "_statistics",
            "subdir/demo.rpm",
        ] {
            file.name = name.into();
            assert!(Manifest::decode(&frame(&file)).is_err(), "accepted {name}");
        }
    }

    #[test]
    fn sample_preserves_high_water_and_rejects_invalid_evidence() {
        let mut telemetry = ResourceTelemetry {
            memory_peak_bytes: Some(96 * 1024 * 1024),
            oom_kills: Some(2),
            main_cpu_ms: Some(1300),
            disk_peak_bytes: Some(80 * 1024 * 1024),
            ..ResourceTelemetry::default()
        };
        let frame = |sample: &ResourceTelemetry| {
            format!(
                "{SAMPLE_PREFIX}12 {}",
                STANDARD.encode(sample.encode_to_vec())
            )
        };
        let decoded = BuildSample::decode(&frame(&telemetry)).unwrap().unwrap();
        assert_eq!(decoded.offset, 12);
        assert_eq!(decoded.telemetry, telemetry);
        telemetry.evidence = "invalid\0evidence".into();
        assert!(BuildSample::decode(&frame(&telemetry)).is_err());
    }
}
