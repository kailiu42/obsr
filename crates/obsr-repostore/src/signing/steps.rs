//! Individually callable signing actions for the executor and model-based tests.

use std::fs::File;
#[cfg(any(test, feature = "testing"))]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use futures_util::TryStreamExt as _;
use obsr_buildrecipe::prjconf;
use obsr_db::build::jobs::{BuildJobRepository as _, BuildJobState, PgBuildJobs};
use obsr_db::dispatch::DispatchQueue as _;
use obsr_db::lease::Claim;
use obsr_db::sign::{
    PesignBinding, PgSignTaskQueue, SignCompletion, SignDeferral, SignDeferred, SignOutcome,
    SignTask, SignTaskError, SignedFormat,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectInfo, ObjectWriter, StoreError, Volume, VolumePath};
#[cfg(any(test, feature = "testing"))]
use obsr_filestore::{VolumeIdentity, VolumeOptions};
use obsr_model::types::{MultibuildName, ProjectName};
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::dataplane::validate_result_name;
use obsr_storage_client::sign::openpgp::{Detached, SigParams, Signed};
use obsr_storage_client::sign::rpm;
use obsr_storage_client::sign::{SignClient, proto::SignatureType};
use obsr_storage_client::v1::CommitFile;
use pgp::types::KeyDetails as _;
use time::OffsetDateTime;
use tokio::sync::RwLock;
use tokio_util::io::ReaderStream;
use tonic::{Code, Status};

use crate::upload::{self, ManifestError};
use crate::{Repostore, RepostoreHandle};

use super::breaker::Observation;
pub use super::outputs::{WrittenOutputs, complete_with_outputs, write_arch_outputs};
use super::rpm::RpmFile;
use super::select::{self, Artifact, Batch};

#[cfg(any(test, feature = "mbt"))]
pub use super::outputs::write_apk_outputs;
const LEASE: Duration = Duration::from_secs(60);
const REAP_LIMIT: u32 = 100;
const FUTURE_TOLERANCE: u32 = 5 * 60;
// Batch the payload transfer so a large RPM doesn't require two blocking tasks per 4 KiB.
pub(super) const COPY_CHUNK_BYTES: usize = 256 * 1024;

/// How a signing failure affects the claim and its retry budget.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StepError {
    /// The request or sealed artifacts cannot be signed.
    #[error("{0}")]
    Permanent(String),
    /// The signer cannot serve the request; release the claim without spending its budget.
    #[error("signer unavailable ({code}): {}", .error.message())]
    Unavailable {
        /// Stable, low-cardinality label for the status code.
        code: &'static str,
        /// Original gRPC status.
        #[source]
        error: Status,
    },
    /// Another claim may retry after the lease expires.
    #[error(transparent)]
    Retry(anyhow::Error),
}

impl StepError {
    pub(super) fn permanent(message: impl Into<String>) -> Self {
        Self::Permanent(message.into())
    }

    pub(super) fn retry(error: impl Into<anyhow::Error>) -> Self {
        Self::Retry(error.into())
    }
}

impl From<Status> for StepError {
    fn from(error: Status) -> Self {
        let code = match error.code() {
            Code::NotFound => {
                return Self::permanent("no signing key is available for the project");
            }
            Code::InvalidArgument | Code::OutOfRange => {
                return Self::permanent(format!(
                    "signer rejected the signing request: {:?}",
                    error.code()
                ));
            }
            Code::Unavailable => "unavailable",
            Code::Cancelled => "cancelled",
            Code::DeadlineExceeded => "deadline_exceeded",
            Code::ResourceExhausted => "resource_exhausted",
            Code::Unauthenticated => "unauthenticated",
            Code::PermissionDenied => "permission_denied",
            Code::Ok
            | Code::Unknown
            | Code::AlreadyExists
            | Code::FailedPrecondition
            | Code::Aborted
            | Code::Unimplemented
            | Code::Internal
            | Code::DataLoss => return Self::retry(error),
        };
        Self::Unavailable { code, error }
    }
}

impl From<StoreError> for StepError {
    fn from(error: StoreError) -> Self {
        Self::retry(error)
    }
}

/// Claim up to `limit` sign tasks for one repository shard.
///
/// # Errors
///
/// Returns a queue or lease owner error.
pub async fn claim(
    queue: &PgSignTaskQueue,
    shard: i64,
    limit: u32,
    owner: &str,
) -> Result<Vec<Claim<SignTask>>, SignTaskError> {
    queue.claim(&shard, limit, LEASE, owner).await
}

/// Extend the claim's lease before processing another file.
///
/// # Errors
///
/// Returns `LeaseLost` if this attempt no longer owns a live lease, or a queue error.
pub async fn renew(
    queue: &PgSignTaskQueue,
    claimed: &Claim<SignTask>,
) -> Result<OffsetDateTime, SignTaskError> {
    queue.renew(claimed, LEASE).await
}

/// Settle the claim after every file is durable.
///
/// # Errors
///
/// Returns `LeaseLost` for stale or expired claims, or a queue error.
pub async fn complete(
    queue: &PgSignTaskQueue,
    claimed: &Claim<SignTask>,
    fingerprint: &str,
) -> Result<SignCompletion, SignTaskError> {
    queue
        .complete(
            claimed,
            SignOutcome::Succeeded {
                key_fingerprint: fingerprint,
            },
        )
        .await
}

/// Settle a live claim with a permanent failure diagnostic.
///
/// # Errors
///
/// Returns `LeaseLost` for stale or expired claims, or a queue error.
pub async fn fail(
    queue: &PgSignTaskQueue,
    claimed: &Claim<SignTask>,
    diagnostic: &str,
) -> Result<SignCompletion, SignTaskError> {
    queue
        .complete(claimed, SignOutcome::Failed { error: diagnostic })
        .await
}

/// Release a live claim without charging its retry budget.
///
/// # Errors
///
/// Returns `LeaseLost` for a stale or expired claim, `InvalidDiagnostic` for
/// a diagnostic containing a NUL byte, or a database error.
pub async fn defer(
    queue: &PgSignTaskQueue,
    claimed: &Claim<SignTask>,
    reason: SignDeferral<'_>,
) -> Result<SignDeferred, SignTaskError> {
    queue.defer(claimed, reason).await
}

/// Recover a bounded batch of expired claims without fencing other replicas.
///
/// # Errors
///
/// Returns a queue error if the recovery transaction fails.
pub async fn reap(queue: &PgSignTaskQueue) -> Result<u64, SignTaskError> {
    queue.requeue_expired(&(), REAP_LIMIT).await
}

/// Process exactly one available import without running the background drain loop.
///
/// # Errors
///
/// Returns an error if claiming, settling or installing the result fails.
#[cfg(feature = "mbt")]
pub async fn import_one(store: &Repostore) -> anyhow::Result<bool> {
    crate::importer::import_package(&store.state).await
}

/// Reopen a crashed executor's volume, cleaning unpublished staging files without touching PG.
///
/// # Errors
///
/// Returns an error if the volume cannot be opened or recovered.
#[cfg(any(test, feature = "testing"))]
pub async fn recover(
    root: &Path,
    identity: VolumeIdentity,
    options: VolumeOptions,
) -> Result<Volume, StoreError> {
    Volume::open(root, identity, options).await
}

/// A claimed signing attempt's sealed manifest and selected project key.
#[derive(Debug)]
pub struct Task {
    store: RepostoreHandle,
    job: SignTask,
    claim_number: i32,
    lock: Arc<RwLock<i32>>,
    project: ProjectName,
    build_time: Option<u64>,
    key: Detached<SigParams>,
    bound_key: Option<i64>,
    files: Vec<CommitFile>,
}

impl Task {
    /// The manifest's logical result paths, in signing order.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.files.iter().map(|file| file.name.as_str())
    }

    /// The one public key fingerprint selected for this task.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        self.key.fingerprint()
    }
}

/// Read the current build attempt and resolve one key for embedded RPM signing.
///
/// Absence means the job no longer needs this claim; settlement will report cancellation
/// or fence the stale lease.
///
/// # Errors
///
/// Returns a permanent error for bad inputs or no key, an unavailable error
/// when the signer cannot serve the request, or a retryable error otherwise.
#[cfg(any(test, feature = "testing"))]
pub async fn load(
    store: &Repostore,
    claimed: &Claim<SignTask>,
    client: &SignClient,
) -> Result<Option<Task>, StepError> {
    let job = claimed.item;
    let lock = store.state.attempt_lock(job.job_id, job.job_attempt);
    let inputs = {
        let _attempt = lock.read().await;
        sealed_inputs(store, claimed).await?
    };
    let Some(inputs) = inputs else {
        return Ok(None);
    };
    if !matches!(inputs.batch, Batch::Embedded) {
        return Err(StepError::permanent(
            "non-RPM packages require private signing outputs",
        ));
    }
    load_rpm(
        store,
        claimed,
        client,
        inputs,
        lock,
        &mut Observation::Inconclusive,
        None,
    )
    .await
    .map(Some)
}

pub(super) async fn load_rpm(
    store: &Repostore,
    claimed: &Claim<SignTask>,
    client: &SignClient,
    inputs: SealedInputs,
    lock: Arc<RwLock<i32>>,
    observation: &mut Observation,
    binding: Option<&PesignBinding>,
) -> Result<Task, StepError> {
    let SealedInputs {
        project,
        build_time,
        files,
        ..
    } = inputs;
    let key = prepare_observed(client, &project, None, observation).await?;
    if binding.is_some_and(|binding| {
        key.key_id() != binding.key_id || key.fingerprint() != binding.fingerprint
    }) {
        return Err(StepError::permanent(
            "RPM signer resolved a different pesign key",
        ));
    }
    Ok(Task {
        store: store.state.clone(),
        job: claimed.item,
        claim_number: claimed.attempt.number(),
        lock,
        project,
        build_time,
        key,
        bound_key: binding.map(|binding| binding.key_id),
        files,
    })
}

pub(super) async fn prepare_observed(
    client: &SignClient,
    project: &ProjectName,
    requested: Option<u32>,
    observation: &mut Observation,
) -> Result<Detached<SigParams>, StepError> {
    let key = client
        .prepare(project.as_str(), SignatureType::Binary, requested)
        .await
        .map_err(StepError::from);
    if !matches!(key, Err(StepError::Unavailable { .. })) {
        *observation = Observation::Responded;
    }
    key
}

pub(super) struct SealedInputs {
    pub(super) project: ProjectName,
    pub(super) package: MultibuildName,
    pub(super) build_time: Option<u64>,
    pub(super) files: Vec<CommitFile>,
    pub(super) batch: Batch,
}

// The caller holds the attempt's read lock while observing the job and its seal.
pub(super) async fn sealed_inputs(
    store: &Repostore,
    claimed: &Claim<SignTask>,
) -> Result<Option<SealedInputs>, StepError> {
    let job = claimed.item;
    let state = &store.state;
    if job.repo_shard_id != state.shard.id.0 {
        return Ok(None);
    }
    let inputs = {
        let mut connection = state.db.pool().acquire().await.map_err(StepError::retry)?;
        PgBuildJobs
            .dispatch_inputs(&mut connection, job.job_id)
            .await
            .map_err(StepError::retry)?
    };
    let Some(inputs) = inputs.filter(|inputs| {
        inputs.job.attempt == job.job_attempt
            && inputs.state == BuildJobState::Signing
            && inputs.repo_shard_id == job.repo_shard_id
    }) else {
        return Ok(None);
    };
    let build_info: BuildInfo = xml::from_str(&inputs.buildinfo)
        .map_err(|_| StepError::permanent("invalid signing job buildinfo XML"))?;
    let manifest =
        RepoLayout::job_manifest(job.job_id, job.job_attempt).map_err(StepError::retry)?;
    let manifest = upload::read_manifest(&state.volume, &manifest)
        .await
        .map_err(|error| match error {
            ManifestError::Storage(error) => sealed_error(error, "manifest.json"),
            error => StepError::permanent(error.to_string()),
        })?;
    if manifest
        .files
        .iter()
        .any(|file| validate_result_name(&file.name).is_err())
    {
        return Err(StepError::permanent(
            "invalid filename in the sealed manifest",
        ));
    }
    let batch = select::batch(&manifest.files)?;
    // The Worker controls the result names, not the scheduler's pinned build
    // config. A repository publication checkpoint can lag the first build.
    let apk_batch = matches!(
        batch,
        Batch::Private {
            format: SignedFormat::Apk,
            ..
        }
    );
    let config = build_info
        .config
        .as_ref()
        .map(|text| prjconf::read_config(inputs.target.arch.as_str().as_bytes(), text.as_bytes()));
    let explicit_apk = config.as_ref().is_some_and(|config| {
        config.parse_error.is_none()
            && config.recipe_type.as_slice() == b"apk"
            && config.binarytype.as_slice() == b"apk"
            && matches!(config.repotype.as_slice(), [value] if value.as_slice() == b"apk")
    });
    match (apk_batch, explicit_apk) {
        (true, false) => {
            return Err(StepError::permanent(
                "APK signing requires explicit Repotype: apk in the scheduled build config",
            ));
        }
        (false, true) => return Err(StepError::permanent("an APK job must submit APK packages")),
        _ => {}
    }
    Ok(Some(SealedInputs {
        project: inputs.prpa.project().clone(),
        package: inputs.package_name,
        build_time: build_info.buildtime,
        files: manifest.files,
        batch,
    }))
}

/// Result of reading and checking one sealed artifact.
#[derive(Debug)]
#[non_exhaustive]
#[expect(
    clippy::large_enum_variant,
    reason = "keeping one prepared RPM inline avoids another allocation for each signed file"
)]
pub enum Preparation {
    /// A file not requiring a signature.
    Unsigned,
    /// A file already carrying the expected valid signature.
    AlreadySigned,
    /// A file ready for signing with the task key.
    Prepared(Prepared),
}

/// Parsed RPM and pinned file descriptor for writing the signed replacement.
#[derive(Debug)]
pub struct Prepared {
    path: VolumePath,
    rpm: RpmFile,
    requested: u32,
    already_signed: bool,
}

impl Prepared {
    /// Original RPM header bytes, excluding lead, signature header, and payload.
    #[must_use]
    pub fn header(&self) -> &[u8] {
        &self.rpm.headers.header
    }

    /// Fetch authoritative parameters for this header and matched task key.
    ///
    /// # Errors
    ///
    /// Returns a permanent error for a rejected request or no key, an
    /// unavailable error when the signer cannot serve the request, or a
    /// retryable error for other failures or a changed key.
    pub async fn params(
        &self,
        task: &Task,
        client: &SignClient,
    ) -> Result<Detached<SigParams>, StepError> {
        self.params_for(&task.project, task.fingerprint(), task.bound_key, client)
            .await
    }

    async fn params_for(
        &self,
        project: &ProjectName,
        fingerprint: &str,
        bound_key: Option<i64>,
        client: &SignClient,
    ) -> Result<Detached<SigParams>, StepError> {
        let params = client
            .prepare(
                project.as_str(),
                SignatureType::Binary,
                Some(self.requested),
            )
            .await?;
        if bound_key.is_some_and(|id| params.key_id() != id || params.fingerprint() != fingerprint)
        {
            return Err(StepError::permanent(
                "RPM signer resolved a different pesign key",
            ));
        }
        if params.fingerprint() != fingerprint {
            return Err(StepError::retry(anyhow::anyhow!(
                "signing key changed during the task"
            )));
        }
        Ok(params)
    }
}

/// Parse and check an RPM without rewriting the sealed inode or reading the payload.
///
/// # Errors
///
/// Returns a permanent error for missing files, unsupported formats, invalid
/// RPMs or timestamps too far ahead of the signer, and a retryable error for I/O
/// failures or a conflicting signing claim.
pub async fn prepare(task: &Task, name: &str) -> Result<Preparation, StepError> {
    let path = RepoLayout::job_file(task.job.job_id, task.job.job_attempt, name)
        .map_err(|error| sealed_error(error, name))?;
    let format = select::classify(name);
    if !format.rpm_dispatchable() {
        return Err(unsupported(name));
    }
    let reader = task
        .store
        .volume
        .open_object(&path)
        .await
        .map_err(|error| sealed_error(error, name))?;
    if format != Artifact::Rpm {
        return Ok(Preparation::Unsigned);
    }
    let ino = reader.ino();
    let file = prepare_rpm(reader, path, name, task.build_time, &task.key).await?;
    if task.bound_key.is_some() && !file.already_signed {
        let index = task
            .files
            .binary_search_by(|file| file.name.as_str().cmp(name))
            .map_err(|_| StepError::permanent("final RPM is absent from the sealed manifest"))?;
        let sealed = &task.files[index];
        let reader = task
            .store
            .volume
            .open_object(&file.path)
            .await
            .map_err(|error| sealed_error(error, name))?;
        if reader.ino() != ino {
            return Err(replaced(&file.path));
        }
        let (reader, digest) = reader.sha256().await.map_err(StepError::retry)?;
        let mut expected = [0; 32];
        hex::decode_to_slice(sealed.sha256.as_str(), &mut expected).map_err(StepError::retry)?;
        if reader.len() != sealed.size || digest != expected {
            return Err(StepError::permanent(format!(
                "sealed final pesign RPM changed: {name}"
            )));
        }
    }
    if file.already_signed {
        let mut newest = task.lock.write().await;
        check_claim(*newest, task.claim_number)?;
        let current = task
            .store
            .volume
            .open_object(&file.path)
            .await
            .map_err(|error| sealed_error(error, name))?;
        if current.ino() != ino {
            return Err(replaced(&file.path));
        }
        // Treat a verified skip like a replacement: older claims may not
        // invalidate the signature even when the inode has not changed.
        *newest = task.claim_number;
        return Ok(Preparation::AlreadySigned);
    }
    Ok(Preparation::Prepared(file))
}

async fn prepare_rpm(
    reader: obsr_filestore::ObjectReader,
    path: VolumePath,
    name: &str,
    build_time: Option<u64>,
    key: &Detached<SigParams>,
) -> Result<Prepared, StepError> {
    let len = reader.len();
    let rpm = tokio::task::spawn_blocking(move || RpmFile::read(reader.into_file(), len))
        .await
        .map_err(StepError::retry)?
        .map_err(|error| match error {
            StepError::Permanent(message) => StepError::permanent(format!("{name}: {message}")),
            error => error,
        })?;
    let timestamp = match build_time {
        Some(time) => time,
        None => rpm.build_time()?,
    };
    let now = key.created();
    let requested = requested_time(timestamp, now).ok_or_else(|| {
        StepError::permanent(format!(
            "{name}: build timestamp {timestamp} is too far in the future \
             (signer time {now}, tolerance {FUTURE_TOLERANCE} seconds)"
        ))
    })?;
    let key_created = key.public_key().primary_key.created_at().as_secs();
    let already_signed = expected_created(requested, key_created, now)
        .is_some_and(|created| rpm.already_signed(key, created));
    Ok(Prepared {
        rpm,
        path,
        requested,
        already_signed,
    })
}

/// Durably replace the sealed path with a new inode, leaving existing hard links intact.
///
/// # Errors
///
/// Returns an error if the signature does not match, another claim changed
/// the result, or storage cannot write an atomic replacement.
pub async fn write_back(
    task: &Task,
    file: Prepared,
    signed: Detached<Signed>,
) -> Result<(), StepError> {
    check_claim(*task.lock.read().await, task.claim_number)?;
    let (path, writer, pinned) =
        write_signed_rpm(&task.store.volume, &task.key, file, signed).await?;
    let lock = Arc::clone(&task.lock);
    let claim_number = task.claim_number;
    // The final operation owns the lock through renaming and recording the
    // winner, even if the caller stops waiting while filestore is publishing.
    tokio::spawn(async move {
        let mut newest = lock.write().await;
        check_claim(*newest, claim_number)?;
        if !writer
            .commit_replace_if_current(&path, pinned)
            .await
            .map_err(|error| sealed_error(error, path.as_str()))?
        {
            return Err(replaced(&path));
        }
        *newest = claim_number;
        Ok(())
    })
    .await
    .map_err(StepError::retry)?
}

pub(super) async fn sign_private_rpm(
    volume: &Volume,
    path: VolumePath,
    name: &str,
    project: &ProjectName,
    key: &Detached<SigParams>,
    client: &SignClient,
) -> Result<Option<ObjectInfo>, StepError> {
    let reader = volume
        .open_object(&path)
        .await
        .map_err(|error| sealed_error(error, name))?;
    let file = prepare_rpm(reader, path, name, None, key).await?;
    if file.already_signed {
        return Ok(None);
    }
    let signed = file
        .params_for(project, key.fingerprint(), None, client)
        .await?
        .digest(file.header())?
        .sign(client)
        .await?;
    let (path, writer, pinned) = write_signed_rpm(volume, key, file, signed).await?;
    let info = writer.info();
    if !writer.commit_replace_if_current(&path, pinned).await? {
        return Err(replaced(&path));
    }
    Ok(Some(info))
}

async fn write_signed_rpm(
    volume: &Volume,
    key: &Detached<SigParams>,
    mut file: Prepared,
    signed: Detached<Signed>,
) -> Result<(VolumePath, ObjectWriter, File), StepError> {
    let packet = signed.to_binary()?;
    if signed.fingerprint() != key.fingerprint()
        || !rpm::verifies(&packet, key.public_key(), signed.created(), file.header())
    {
        return Err(StepError::retry(anyhow::anyhow!(
            "signature does not match the prepared RPM"
        )));
    }
    let prefix = file.rpm.signed_prefix(packet)?;
    let mut writer = volume.writer().await?;
    writer
        .write_bytes(prefix.into())
        .await
        .map_err(StepError::retry)?;
    writer
        .write_bytes(file.rpm.headers.header.into())
        .await
        .map_err(StepError::retry)?;
    let mut payload = tokio::fs::File::from_std(file.rpm.payload);
    let mut stream = ReaderStream::with_capacity(&mut payload, COPY_CHUNK_BYTES);
    while let Some(chunk) = stream
        .try_next()
        .await
        .context("reading pinned RPM payload")
        .map_err(StepError::retry)?
    {
        writer.write_bytes(chunk).await.map_err(StepError::retry)?;
    }
    let pinned = payload.into_std().await;
    Ok((file.path, writer, pinned))
}

fn check_claim(newest: i32, claim_number: i32) -> Result<(), StepError> {
    if newest > claim_number {
        return Err(StepError::retry(anyhow::anyhow!(
            "a newer claim already verified a signature for this build attempt"
        )));
    }
    Ok(())
}

fn replaced(path: &VolumePath) -> StepError {
    StepError::retry(anyhow::anyhow!(
        "sealed result {} was replaced during signing",
        path.as_str()
    ))
}

fn requested_time(requested: u64, now: u32) -> Option<u32> {
    u32::try_from(requested)
        .ok()
        .filter(|&requested| requested <= now.saturating_add(FUTURE_TOLERANCE))
}

fn expected_created(requested: u32, key_created: u32, now: u32) -> Option<u32> {
    (key_created <= now).then(|| requested.clamp(key_created, now))
}

pub(super) fn sealed_error(error: StoreError, name: &str) -> StepError {
    match error {
        StoreError::NotFound | StoreError::UnexpectedEntry => {
            StepError::permanent(format!("sealed result {name} is missing or not regular"))
        }
        StoreError::InvalidPath | StoreError::CrossDevice => {
            StepError::permanent(format!("invalid sealed result path {name}"))
        }
        error => StepError::retry(anyhow::Error::new(error).context(format!("opening {name}"))),
    }
}

pub(super) fn unsupported(name: &str) -> StepError {
    StepError::permanent(format!("signing is not supported for result {name}"))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tonic::{Code, Status};

    use super::{FUTURE_TOLERANCE, StepError, expected_created, requested_time};

    #[test]
    fn permanent_signer_statuses_preserve_a_useful_diagnostic() {
        for (code, diagnostic) in [
            (
                Code::NotFound,
                "no signing key is available for the project",
            ),
            (
                Code::InvalidArgument,
                "signer rejected the signing request: InvalidArgument",
            ),
            (
                Code::OutOfRange,
                "signer rejected the signing request: OutOfRange",
            ),
        ] {
            let error = StepError::from(Status::new(code, "invalid signing request"));
            let StepError::Permanent(message) = error else {
                panic!("{code:?} should settle the claim as a permanent failure, got {error:?}");
            };
            assert_eq!(message, diagnostic, "{code:?}");
        }
    }

    #[test]
    fn unavailable_signer_statuses_signal_deferral_and_label_the_outage() {
        for (code, label) in [
            (Code::Unavailable, "unavailable"),
            (Code::Cancelled, "cancelled"),
            (Code::DeadlineExceeded, "deadline_exceeded"),
            (Code::ResourceExhausted, "resource_exhausted"),
            (Code::Unauthenticated, "unauthenticated"),
            (Code::PermissionDenied, "permission_denied"),
        ] {
            let error = StepError::from(Status::new(code, "signer cannot serve the request"));
            let StepError::Unavailable {
                code: actual_label,
                error: status,
            } = error
            else {
                panic!("{code:?} should defer the claim, got {error:?}");
            };
            assert_eq!(actual_label, label, "{code:?}");
            assert_eq!(status.code(), code, "{code:?}");
        }
    }

    #[test]
    fn other_signer_statuses_leave_the_claim_for_lease_recovery() {
        for code in [
            Code::Ok,
            Code::Unknown,
            Code::AlreadyExists,
            Code::FailedPrecondition,
            Code::Aborted,
            Code::Unimplemented,
            Code::Internal,
            Code::DataLoss,
        ] {
            let error = StepError::from(Status::new(code, "unexpected signer status"));
            assert!(
                matches!(error, StepError::Retry(_)),
                "{code:?} should abandon the claim for lease recovery, got {error:?}"
            );
        }
    }

    proptest! {
        #[test]
        fn signing_time_stays_within_key_and_signer_clock(
            requested in any::<u32>(), key_created in any::<u32>(), now in any::<u32>(),
        ) {
            let key_created = key_created.min(now);
            match requested_time(u64::from(requested), now) {
                Some(requested) => {
                    let created = expected_created(requested, key_created, now)
                        .expect("the key is no later than the signer clock");
                    prop_assert!((key_created..=now).contains(&created));
                    if (key_created..=now).contains(&requested) {
                        prop_assert_eq!(created, requested);
                    }
                    if requested < key_created {
                        prop_assert_eq!(created, key_created);
                    }
                    if requested > now {
                        prop_assert_eq!(created, now);
                        prop_assert!(requested - now <= FUTURE_TOLERANCE);
                    }
                }
                None => prop_assert!(i64::from(requested) - i64::from(now) > i64::from(FUTURE_TOLERANCE)),
            }
        }

        #[test]
        fn signing_time_handles_future_threshold_without_wrapping(now in any::<u32>()) {
            let threshold = now.saturating_add(FUTURE_TOLERANCE);
            prop_assert_eq!(requested_time(u64::from(threshold), now), Some(threshold));
            prop_assert_eq!(requested_time(u64::from(threshold) + 1, now), None);
        }
    }
}
