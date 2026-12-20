//! Verified package files written outside the Worker manifest.

use std::fs::File;
use std::io::{self, Read, SeekFrom, Take};

use futures_util::TryStreamExt as _;
use obsr_db::lease::Claim;
use obsr_db::sign::{
    PgSignTaskQueue, SignCompletion, SignOutcome, SignTask, SignTaskError, SignedFile,
    SignedFormat, SignedOutputs,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectInfo, Volume, VolumePath};
use obsr_model::types::Sha256 as ContentHash;
use obsr_storage_client::sign::apk::ApkPublicKey;
use obsr_storage_client::sign::openpgp::{Detached, SigParams, verify_binary_detached_with_key};
use obsr_storage_client::sign::{
    SignClient,
    proto::{ApkV2Purpose, SignatureType},
};
use obsr_storage_client::v1::CommitFile;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
use tokio_util::io::ReaderStream;
use tonic::Status;

use crate::Repostore;
use crate::headers::lower_hex;

use super::apk;
use super::breaker::Observation;
use super::select::{self, ARCH_SIGNATURE_SUFFIX, Artifact, Batch};
use super::steps::{
    COPY_CHUNK_BYTES, SealedInputs, StepError, prepare_observed, sealed_error, sealed_inputs,
};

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
    write_private_outputs(store, claimed, client, SignedFormat::Arch).await
}

/// Writes same-name APK replacements under the model run's signing attempt.
///
/// # Errors
///
/// Returns an error if the claim, scheduled format, or sealed inputs are invalid,
/// or if signing or verification fails.
#[cfg(any(test, feature = "mbt"))]
pub async fn write_apk_outputs(
    store: &Repostore,
    claimed: &Claim<SignTask>,
    client: &SignClient,
) -> Result<Option<WrittenOutputs>, StepError> {
    write_private_outputs(store, claimed, client, SignedFormat::Apk).await
}

async fn write_private_outputs(
    store: &Repostore,
    claimed: &Claim<SignTask>,
    client: &SignClient,
    expected: SignedFormat,
) -> Result<Option<WrittenOutputs>, StepError> {
    let job = claimed.item;
    let state = &store.state;
    // The importer and attempt sweep take the same lock exclusively before removing the seal.
    let attempt = state.attempt_lock(job.job_id, job.job_attempt);
    let _attempt = attempt.read().await;
    let Some(inputs) = sealed_inputs(store, claimed).await? else {
        return Ok(None);
    };
    let Batch::Private { format, count } = inputs.batch else {
        return Err(StepError::permanent(
            "sealed result has no private signing outputs",
        ));
    };
    if format != expected {
        return Err(StepError::permanent(
            "unexpected package format for private signing",
        ));
    }
    write_loaded_outputs(
        &state.volume,
        claimed,
        client,
        inputs,
        (format, count),
        &mut Observation::Inconclusive,
        || false,
    )
    .await
}

// Runs with the attempt read lock held so cleanup cannot remove or race a private write.
pub(super) async fn write_loaded_outputs(
    volume: &Volume,
    claimed: &Claim<SignTask>,
    client: &SignClient,
    inputs: SealedInputs,
    (format, count): (SignedFormat, usize),
    observation: &mut Observation,
    stopped: impl Fn() -> bool,
) -> Result<Option<WrittenOutputs>, StepError> {
    if stopped() {
        return Ok(None);
    }
    let requested = match format {
        SignedFormat::Arch => inputs
            .build_time
            .map(u32::try_from)
            .transpose()
            .map_err(|_| StepError::permanent("invalid Arch signing timestamp"))?,
        SignedFormat::Apk => None,
    };
    let key = prepare_observed(client, &inputs.project, requested, observation).await?;
    let apk_key = match format {
        SignedFormat::Apk => Some(
            ApkPublicKey::from_armored(key.armored_public_key(), key.fingerprint())
                .map_err(|_| StepError::permanent("project key is not valid for APK v2 signing"))?,
        ),
        SignedFormat::Arch => None,
    };
    let artifact = if apk_key.is_some() {
        Artifact::Apk
    } else {
        Artifact::Arch
    };
    let mut outputs = OutputSet {
        claimed,
        volume,
        files: Vec::with_capacity(count),
    };
    for source in inputs
        .files
        .into_iter()
        .filter(|file| select::classify(&file.name) == artifact)
    {
        // A partial private set is never eligible for import.
        if stopped() {
            return Ok(None);
        }
        let started = std::time::Instant::now();
        let result = outputs
            .write_file(source, &inputs.project, &key, apk_key.as_ref(), client)
            .await;
        metrics::histogram!("obsr_repostore_sign_file_seconds")
            .record(started.elapsed().as_secs_f64());
        result?;
    }
    let active = client
        .prepare(
            inputs.project.as_str(),
            SignatureType::Binary,
            Some(key.created()),
        )
        .await?;
    if active.key_id() != key.key_id() || active.fingerprint() != key.fingerprint() {
        return Err(StepError::retry(anyhow::anyhow!(
            "signing key changed during the task"
        )));
    }
    Ok(Some(outputs.finish(format, key.fingerprint().to_owned())))
}

struct OutputSet<'task> {
    claimed: &'task Claim<SignTask>,
    volume: &'task Volume,
    files: Vec<SignedFile>,
}

impl OutputSet<'_> {
    fn finish(self, format: SignedFormat, fingerprint: String) -> WrittenOutputs {
        WrittenOutputs {
            task_id: self.claimed.id,
            task: self.claimed.item,
            fingerprint,
            manifest: SignedOutputs {
                version: 1,
                format,
                sign_attempt: self.claimed.attempt.number(),
                files: self.files,
            },
        }
    }

    async fn write_file(
        &mut self,
        source: CommitFile,
        project: &obsr_model::types::ProjectName,
        key: &Detached<SigParams>,
        apk_key: Option<&ApkPublicKey>,
        client: &SignClient,
    ) -> Result<(), StepError> {
        let job = self.claimed.item;
        let source_path = RepoLayout::job_file(job.job_id, job.job_attempt, &source.name)
            .map_err(|error| sealed_error(error, &source.name))?;
        let input = Source::new(source_path, source.size, &source.sha256);
        let name = if apk_key.is_some() {
            source.name.clone()
        } else {
            format!("{}{ARCH_SIGNATURE_SUFFIX}", source.name)
        };
        let destination = RepoLayout::signed_file(
            job.job_id,
            job.job_attempt,
            self.claimed.attempt.number(),
            &name,
        )?;
        let info = if let Some(apk_key) = apk_key {
            write_apk(
                self.volume,
                &destination,
                input,
                project,
                key,
                apk_key,
                client,
            )
            .await?
        } else {
            write_arch_signature(self.volume, &destination, input, key.clone(), client).await?
        };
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
}

async fn write_apk(
    volume: &Volume,
    destination: &VolumePath,
    input: Source,
    project: &obsr_model::types::ProjectName,
    key: &Detached<SigParams>,
    apk_key: &ApkPublicKey,
    client: &SignClient,
) -> Result<ObjectInfo, StepError> {
    let mut file = input.open(volume).await?;
    let (source, file) = tokio::task::spawn_blocking(move || {
        let apk = apk::inspect(&mut file).map_err(|error| match error.kind() {
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
                StepError::permanent(format!("invalid APK v2: {error}"))
            }
            _ => StepError::retry(error),
        })?;
        if apk.size != input.size || !checksum_matches(&apk.sha256, &input.sha256) {
            return Err(input.mismatch());
        }
        Ok((apk, file))
    })
    .await
    .map_err(StepError::retry)??;

    let signature = client
        .sign_apk_v2_digest(
            project.as_str(),
            key,
            ApkV2Purpose::Package,
            source.control_sha256,
        )
        .await?;
    let member = apk_key.signature_member(&signature)?;
    let mut file = tokio::fs::File::from_std(file);
    file.seek(SeekFrom::Start(source.control_offset))
        .await
        .map_err(StepError::retry)?;
    let payload = file.take(source.size - source.control_offset);
    let mut stream = ReaderStream::with_capacity(payload, COPY_CHUNK_BYTES);
    let mut writer = volume.writer().await?;
    writer.write_bytes(member.into()).await?;
    while let Some(chunk) = stream.try_next().await.map_err(StepError::retry)? {
        writer.write_bytes(chunk).await?;
    }
    let apk_key = apk_key.clone();
    let sha256 = writer.info().sha256;
    writer
        .commit_new_verified(destination, move |staged| {
            let signed = apk::inspect(staged).map_err(StepError::retry)?;
            if signed.sha256 != sha256 || !signed.same_payload(&source) {
                return Err(StepError::retry(anyhow::anyhow!(
                    "APK changed during signing"
                )));
            }
            signed.verify(&apk_key).map_err(StepError::from)
        })
        .await
}

pub(super) async fn write_arch_signature(
    volume: &Volume,
    destination: &VolumePath,
    input: Source,
    key: Detached<SigParams>,
    client: &SignClient,
) -> Result<ObjectInfo, StepError> {
    let reader = input.open(volume).await?;
    let (input, ready) = tokio::task::spawn_blocking(move || {
        let ready = input.check(reader, |reader| key.digest_reader(reader))?;
        Ok::<_, StepError>((input, ready))
    })
    .await
    .map_err(StepError::retry)??;

    let signed = ready.sign(client).await?;
    let packet = signed.to_binary()?;
    let size = packet.len();
    let mut writer = volume.writer().await?;
    writer.write_bytes(packet.into()).await?;
    let reader = input.open(volume).await?;
    writer
        .commit_new_verified(destination, move |staged| {
            let mut packet = vec![0; size];
            staged.read_exact(&mut packet).map_err(StepError::retry)?;
            input.check(reader, |source| {
                verify_binary_detached_with_key(source, &packet, signed.public_key())
            })
        })
        .await
}

pub(super) struct Source {
    path: VolumePath,
    size: u64,
    sha256: [u8; 64],
}

impl Source {
    pub(super) fn new(path: VolumePath, size: u64, sha256: &ContentHash) -> Self {
        Self {
            path,
            size,
            sha256: sha256
                .as_str()
                .as_bytes()
                .try_into()
                .expect("validated SHA-256 width"),
        }
    }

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
