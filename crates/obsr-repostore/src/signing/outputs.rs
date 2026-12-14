//! Verified package files written outside the Worker manifest.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Take};

use obsr_db::lease::Claim;
use obsr_db::sign::{
    PgSignTaskQueue, SignCompletion, SignOutcome, SignTask, SignTaskError, SignedFile,
    SignedFormat, SignedOutputs,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectWriter, Volume, VolumePath};
use obsr_proto::dataplane::validate_result_name;
use obsr_storage_client::sign::openpgp::{Detached, SigParams, verify_binary_detached_with_key};
use obsr_storage_client::sign::{SignClient, proto::SignatureType};
use obsr_storage_client::v1::CommitFile;
use sha2::{Digest as _, Sha256};
use tonic::Status;

use crate::Repostore;
use crate::headers::lower_hex;

use super::select::{self, Artifact};
use super::steps::{StepError, sealed_error, sealed_inputs, unsupported};

/// A complete, verified set durably written by one signing attempt.
#[derive(Debug)]
pub struct WrittenOutputs {
    task_id: i64,
    task: SignTask,
    fingerprint: String,
    manifest: SignedOutputs,
}

impl WrittenOutputs {
    /// Returns the signed artifact mapping without changing the Worker manifest.
    #[must_use]
    pub fn manifest(&self) -> &SignedOutputs {
        &self.manifest
    }

    /// Returns the pinned key's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// Makes a durable output set importable only by completing its still-live claim.
///
/// # Errors
///
/// Returns a lease or queue error if the claim is stale, or if the written
/// set is not for the claimed submission.
pub async fn complete_with_outputs(
    queue: &PgSignTaskQueue,
    claimed: &Claim<SignTask>,
    written: &WrittenOutputs,
) -> Result<SignCompletion, SignTaskError> {
    if written.task_id != claimed.id || written.task != claimed.item {
        return Err(SignTaskError::InvalidOutputs(
            "output set belongs to another task",
        ));
    }
    queue
        .complete(
            claimed,
            SignOutcome::SucceededWithOutputs {
                key_fingerprint: written.fingerprint(),
                outputs: written.manifest(),
            },
        )
        .await
}

/// Creates a private detached signature for each Arch package in a sealed submission.
///
/// This explicit operation does not enable Arch in the general signing dispatcher.
/// The caller holds and renews the signing claim. A completed write is not
/// importable until [`complete_with_outputs`] succeeds. `None` means the job no
/// longer needs signing.
///
/// # Errors
///
/// Rejects invalid submissions or source contents and propagates signer and volume
/// errors. A partial output set remains private until the job attempt is cleaned up.
pub async fn write_arch_outputs(
    store: &Repostore,
    claimed: &Claim<SignTask>,
    client: &SignClient,
) -> Result<Option<WrittenOutputs>, StepError> {
    let job = claimed.item;
    let state = &store.state;
    // The importer and attempt sweep take the same lock exclusively before removing the seal.
    let attempt = state.attempt_lock(job.job_id, job.job_attempt);
    let _attempt = attempt.read().await;
    let Some(inputs) = sealed_inputs(store, claimed).await? else {
        return Ok(None);
    };
    let count = arch_package_count(&inputs.files)?;
    let requested = inputs
        .build_time
        .map(u32::try_from)
        .transpose()
        .map_err(|_| StepError::permanent("invalid Arch signing timestamp"))?;
    let project = inputs.project.as_str();
    let key = client
        .prepare(project, SignatureType::Binary, requested)
        .await?;
    let mut outputs = OutputSet {
        claimed,
        volume: &state.volume,
        format: SignedFormat::Arch,
        files: Vec::with_capacity(count),
    };
    for source in inputs.files {
        if select::classify(&source.name) == Artifact::Arch {
            write_arch_file(&mut outputs, source, key.clone(), client).await?;
        }
    }
    let active = client
        .prepare(project, SignatureType::Binary, Some(key.created()))
        .await?;
    if active.key_id() != key.key_id() || active.fingerprint() != key.fingerprint() {
        return Err(StepError::retry(anyhow::anyhow!(
            "signing key changed during the task"
        )));
    }
    Ok(Some(outputs.finish(key.fingerprint().to_owned())))
}

fn arch_package_count(files: &[CommitFile]) -> Result<usize, StepError> {
    let mut names = HashSet::with_capacity(files.len());
    let mut count = 0;
    for file in files {
        let name = file
            .name
            .rsplit_once('/')
            .map_or(file.name.as_str(), |(_, name)| name);
        if !names.insert(name) {
            return Err(StepError::permanent(
                "duplicate basename in the sealed manifest",
            ));
        }
        match select::classify(name) {
            Artifact::Arch => {
                validate_result_name(&output_name(SignedFormat::Arch, &file.name)).map_err(
                    |_| StepError::permanent("Arch signature name exceeds result limits"),
                )?;
                count += 1;
            }
            Artifact::Unsigned => {
                if name
                    .strip_suffix(".sig")
                    .is_some_and(|name| select::classify(name) == Artifact::Arch)
                {
                    return Err(StepError::permanent(
                        "worker result contains an Arch package signature",
                    ));
                }
            }
            Artifact::Rpm | Artifact::Unsupported => return Err(unsupported(name)),
        }
    }
    if count == 0 {
        return Err(StepError::permanent(
            "sealed result has no Arch packages to sign",
        ));
    }
    Ok(count)
}

struct OutputSet<'task> {
    claimed: &'task Claim<SignTask>,
    volume: &'task Volume,
    format: SignedFormat,
    files: Vec<SignedFile>,
}

impl OutputSet<'_> {
    async fn write(
        &mut self,
        source: CommitFile,
        staged: ObjectWriter,
        verify: impl FnOnce(&mut File) -> Result<(), StepError> + Send + 'static,
    ) -> Result<(), StepError> {
        let task = self.claimed.item;
        let name = output_name(self.format, &source.name);
        let destination = RepoLayout::signed_file(
            task.job_id,
            task.job_attempt,
            self.claimed.attempt.number(),
            &name,
        )?;
        let info = staged.commit_new_verified(&destination, verify).await?;
        self.files.push(SignedFile {
            source_name: source.name,
            source_sha256: source.sha256,
            name,
            size: info.size,
            sha256: lower_hex(&info.sha256)
                .try_into()
                .expect("encoded SHA-256 is valid"),
        });
        Ok(())
    }

    fn finish(self, fingerprint: String) -> WrittenOutputs {
        WrittenOutputs {
            task_id: self.claimed.id,
            task: self.claimed.item,
            fingerprint,
            manifest: SignedOutputs {
                version: 1,
                format: self.format,
                sign_attempt: self.claimed.attempt.number(),
                files: self.files,
            },
        }
    }
}

fn output_name(format: SignedFormat, source: &str) -> String {
    match format {
        SignedFormat::Arch => format!("{source}.sig"),
        SignedFormat::Apk => source.to_owned(),
    }
}

async fn write_arch_file(
    outputs: &mut OutputSet<'_>,
    source: CommitFile,
    key: Detached<SigParams>,
    client: &SignClient,
) -> Result<(), StepError> {
    let job = outputs.claimed.item;
    let source_path = RepoLayout::job_file(job.job_id, job.job_attempt, &source.name)
        .map_err(|error| sealed_error(error, &source.name))?;
    let input = Source {
        path: source_path,
        size: source.size,
        // The commit manifest uses a validated, fixed-width hexadecimal checksum.
        sha256: source
            .sha256
            .as_str()
            .as_bytes()
            .try_into()
            .expect("validated SHA-256 width"),
    };
    let reader = input.open(outputs.volume).await?;
    let (input, ready) = tokio::task::spawn_blocking(move || {
        let ready = input.check(reader, |reader| key.digest_reader(reader))?;
        Ok::<_, StepError>((input, ready))
    })
    .await
    .map_err(StepError::retry)??;

    let signed = ready.sign(client).await?;
    let packet = signed.to_binary()?;
    let size = packet.len();
    let mut writer = outputs.volume.writer().await?;
    writer.write_bytes(packet.into()).await?;
    let reader = input.open(outputs.volume).await?;
    outputs
        .write(source, writer, move |staged| {
            let mut packet = vec![0; size];
            staged.read_exact(&mut packet).map_err(StepError::retry)?;
            input.check(reader, |source| {
                verify_binary_detached_with_key(source, &packet, signed.public_key())
            })
        })
        .await
}

struct Source {
    path: VolumePath,
    size: u64,
    sha256: [u8; 64],
}

impl Source {
    async fn open(&self, volume: &Volume) -> Result<File, StepError> {
        let reader = volume
            .open_object(&self.path)
            .await
            .map_err(|error| sealed_error(error, self.path.as_str()))?;
        if reader.len() != self.size {
            return Err(self.mismatch());
        }
        Ok(reader.into_file())
    }

    fn check<T>(
        &self,
        file: File,
        consume: impl FnOnce(&mut HashingReader) -> Result<T, Status>,
    ) -> Result<T, StepError> {
        let mut reader = HashingReader {
            file: file.take(self.size),
            sha256: Sha256::new(),
        };
        let value = consume(&mut reader)?;
        if reader.file.limit() != 0
            || !checksum_matches(&reader.sha256.finalize().into(), &self.sha256)
            || reader
                .file
                .get_ref()
                .metadata()
                .map_err(StepError::retry)?
                .len()
                != self.size
        {
            return Err(self.mismatch());
        }
        Ok(value)
    }

    fn mismatch(&self) -> StepError {
        StepError::permanent(format!(
            "sealed result {} does not match its submission",
            self.path
        ))
    }
}

struct HashingReader {
    file: Take<File>,
    sha256: Sha256,
}

impl Read for HashingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read(buffer)?;
        self.sha256.update(&buffer[..count]);
        Ok(count)
    }
}

fn checksum_matches(digest: &[u8; 32], expected: &[u8; 64]) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    expected
        .as_chunks::<2>()
        .0
        .iter()
        .zip(digest)
        .all(|(pair, &byte)| *pair == [HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]])
}
