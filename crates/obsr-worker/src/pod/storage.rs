use std::fs::{self, File};
use std::io::Write as _;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Component, Path};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::{Digest as _, Md5};
use obsr_proto::{
    capability::CapabilityToken,
    worker::v1::{
        BeginUploadResponse, JobOutcome, ResolveInputsResponse, ResourceTelemetry, ResultFile,
    },
};
use obsr_storage_client::worker::{ConflictKind, DataPlaneError, TrustedOrigins, WorkerDataPlane};
use prost::Message;
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, open, openat2};
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{sleep, timeout},
};

use super::{
    NATIVE_PREFLIGHT_EXIT_CODE, PHASE_BADHOST_EXIT_CODE, PHASE_FAILED_EXIT_CODE,
    PHASE_FENCED_EXIT_CODE,
    frames::{MAX_FRAME_BYTES, Manifest, validate_names, validate_telemetry},
    local_arch, native, parse_buildinfo,
    payload::{BuildInput, INPUT, OUTPUT, Payload, WORK, bounded},
};
use crate::{
    executor::{BuildResult, args, results::STAGED_RESULTS, rpmlist},
    inputs,
};

const HANDOFF: &str = ".pod-result";
const TICKET: &str = "/ticket";
const MAX_TOKEN_BYTES: usize = 8 * 1024;
const MAX_TARGET_BYTES: usize = 16 * 1024;
// Kubernetes refreshes projected Secrets via a periodic kubelet reconciliation.
const ROTATION_TIMEOUT: Duration = Duration::from_secs(150);
const READ_INTERVAL: Duration = Duration::from_secs(1);
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);
const CONFINED: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

// The phase diagnostic must not print projected tokens, upload URLs, or raw
// job payload errors. InputError and DataPlaneError already redact those.
#[derive(Debug, thiserror::Error)]
pub(super) enum PhaseError {
    #[error("{0}")]
    InvalidJob(&'static str),
    #[error("{0}")]
    Infrastructure(&'static str),
    #[error("{0}")]
    NativePreflight(#[source] native::PreflightFailure),
    #[error("verifying and fetching inputs: {0}")]
    Inputs(inputs::InputError),
    #[error("staging build artifact: {0}")]
    Upload(DataPlaneError),
}

impl PhaseError {
    fn scratch(error: anyhow::Error, operation: &'static str) -> Self {
        match error.downcast::<native::PreflightFailure>() {
            Ok(refusal) => Self::NativePreflight(refusal),
            Err(_) => Self::Infrastructure(operation),
        }
    }

    pub(super) fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidJob(_) => PHASE_FAILED_EXIT_CODE,
            Self::Infrastructure(_) => PHASE_BADHOST_EXIT_CODE,
            Self::NativePreflight(_) => NATIVE_PREFLIGHT_EXIT_CODE,
            Self::Inputs(inputs::InputError::Storage(DataPlaneError::Conflict(
                ConflictKind::Fenced,
            )))
            | Self::Upload(DataPlaneError::Conflict(ConflictKind::Fenced)) => {
                PHASE_FENCED_EXIT_CODE
            }
            Self::Inputs(error) => phase_outcome(error.outcome()),
            // An upload protocol error or unclassified conflict describes the
            // staging service, not the validity of the completed package.
            Self::Upload(DataPlaneError::Protocol | DataPlaneError::Conflict(_)) => {
                PHASE_BADHOST_EXIT_CODE
            }
            Self::Upload(error) => phase_outcome(inputs::classify(error)),
        }
    }
}

fn phase_outcome(outcome: Option<JobOutcome>) -> i32 {
    match outcome {
        Some(JobOutcome::Failed) => PHASE_FAILED_EXIT_CODE,
        // A rejected credential is not evidence that the attempt was fenced.
        _ => PHASE_BADHOST_EXIT_CODE,
    }
}

pub(super) async fn fetch() -> Result<(), PhaseError> {
    let Payload {
        buildinfo,
        inputs,
        trusted_origins,
        storage_ca,
        jobs,
        job_id,
        native,
        ..
    } = Payload::read().map_err(|_| PhaseError::Infrastructure("reading projected job payload"))?;
    let info =
        parse_buildinfo(&buildinfo).map_err(|_| PhaseError::InvalidJob("invalid buildinfo XML"))?;
    let arch =
        local_arch().map_err(|_| PhaseError::Infrastructure("detecting worker architecture"))?;
    let plan = args::validate_for_arch(&arch, &info)
        .map_err(|_| PhaseError::InvalidJob("invalid or unsupported buildinfo"))?;
    let resolved = ResolveInputsResponse::decode(inputs.as_slice())
        .map_err(|_| PhaseError::InvalidJob("invalid resolved input manifest"))?;
    drop(inputs);
    let native_stage = if let Some(native) = native {
        let cap = native::input_budget(&native)
            .map_err(|error| PhaseError::scratch(error, "checking native RPM input scratch"))?;
        let stage = tempfile::tempdir_in(INPUT)
            .map_err(|_| PhaseError::Infrastructure("creating native RPM input staging"))?;
        Some((native, stage, cap))
    } else {
        None
    };
    let (work, cap) = native_stage
        .as_ref()
        .map_or((Path::new(WORK), None), |(_, stage, cap)| {
            (stage.path(), Some(*cap))
        });
    let plane = data_plane(trusted_origins, storage_ca.as_deref())?;
    let mut tickets = Tickets::start(Phase::Fetch)
        .await
        .map_err(|_| PhaseError::Infrastructure("reading projected fetch ticket"))?;
    let prepared = loop {
        let previous = tickets.snapshot.borrow().token.clone();
        match inputs::stage(&plane, work, &plan, &resolved, &tickets.cap, cap).await {
            Ok(inputs) => break inputs,
            Err(error) if error.unauthorized() => {
                drop(
                    tickets
                        .wait(
                            |ticket| ticket.token != previous,
                            "waiting for a renewed fetch ticket",
                        )
                        .await?,
                );
            }
            Err(error) => return Err(PhaseError::Inputs(error)),
        }
    };
    if let Some((native, stage, cap)) = native_stage {
        native::pack(stage.path(), &plan, &prepared, native, job_id, jobs, cap).map_err(
            |error| {
                if error.is::<std::io::Error>()
                    || error.is::<rustix::io::Errno>()
                    || error.is::<tempfile::PersistError>()
                {
                    PhaseError::Infrastructure("packing native RPM inputs")
                } else {
                    PhaseError::InvalidJob("invalid or unsupported native RPM inputs")
                }
            },
        )?;
        return stage
            .close()
            .map_err(|_| PhaseError::Infrastructure("clearing unpacked native RPM inputs"));
    }
    let work = Path::new(WORK);
    let list = rpmlist::render(&info, &prepared.packages)
        .map_err(|_| PhaseError::InvalidJob("invalid build dependency list"))?;
    fs::write(work.join(".build.rpmlist"), list)
        .map_err(|_| PhaseError::Infrastructure("writing build dependency list"))?;
    BuildInput { buildinfo, jobs }
        .write(work)
        .map_err(|_| PhaseError::Infrastructure("writing build input handoff"))
}

pub(super) async fn transfer() -> Result<(), PhaseError> {
    let Payload {
        trusted_origins,
        storage_ca,
        native,
        buildinfo,
        ..
    } = Payload::read().map_err(|_| PhaseError::Infrastructure("reading projected job payload"))?;
    let native_bytes = native.map(|input| input.output_bytes);
    let work = Path::new(if native_bytes.is_some() { OUTPUT } else { WORK });
    let (mut result, mut outcome) = transfer_handoff(work, native_bytes)?;
    let mut files = if let Some(native_bytes) = native_bytes {
        let (bytes, count) = native::output_budget(native_bytes)
            .map_err(|_| PhaseError::Infrastructure("checking native RPM output limits"))?;
        if outcome == JobOutcome::Succeeded
            && !result.names.iter().all(|name| name.ends_with(".rpm"))
        {
            return Err(PhaseError::Infrastructure(
                "invalid native RPM artifact name",
            ));
        }
        checked_artifacts(work, &result.names, Some((bytes, count)))
    } else {
        artifact_paths(work, &result.names)
    }
    .map_err(|_| PhaseError::Infrastructure("checking staged build artifacts"))?;
    if native_bytes.is_some() && outcome == JobOutcome::Genbuildreqs {
        let info = parse_buildinfo(&buildinfo)
            .map_err(|_| PhaseError::InvalidJob("invalid buildinfo XML"))?;
        let repeated =
            repeated_requirements(work, info.genbuildreqs.as_ref().map(|pin| pin.as_str()))
                .map_err(|_| {
                    PhaseError::Infrastructure("checking native RPM dynamic requirements")
                })?;
        if repeated {
            files.clear();
            result.names.clear();
            outcome = JobOutcome::Failed;
        }
    }
    let plane = data_plane(trusted_origins, storage_ca.as_deref())?;
    let mut tickets = Tickets::start(Phase::Transfer)
        .await
        .map_err(|_| PhaseError::Infrastructure("reading projected transfer ticket"))?;
    if files.is_empty() {
        drop(tickets.wait_for_upload().await?);
    }
    let mut manifest = Vec::with_capacity(files.len());
    for (name, path) in result.names.iter().zip(files) {
        let uploaded = loop {
            let (token, target, expires_at) = {
                let ticket = tickets.wait_for_upload().await?;
                let begin = ticket
                    .upload
                    .as_ref()
                    .expect("wait matched a ticket with an upload target");
                let target = plane
                    .upload_target(begin)
                    .map_err(|_| PhaseError::Infrastructure("invalid projected upload target"))?;
                (ticket.token.clone(), target, begin.expires_at)
            };
            match plane.upload_file(&target, name, &tickets.cap, &path).await {
                Ok(uploaded) => break uploaded,
                Err(DataPlaneError::Unauthorized) => {
                    drop(
                        tickets
                            .wait(
                                |next| next.token != token,
                                "waiting for a renewed transfer ticket",
                            )
                            .await?,
                    );
                }
                Err(DataPlaneError::UploadExpired) => {
                    drop(
                        tickets
                            .wait(
                                |next| {
                                    next.upload
                                        .as_ref()
                                        .is_some_and(|upload| upload.expires_at > expires_at)
                                },
                                "waiting for a renewed upload target",
                            )
                            .await?,
                    );
                }
                Err(error) => return Err(PhaseError::Upload(error)),
            }
        };
        manifest.push(ResultFile::from(&uploaded));
    }
    Manifest {
        outcome,
        files: manifest,
        telemetry: result.telemetry,
    }
    .emit()
    .map_err(|_| PhaseError::Infrastructure("emitting transfer manifest"))
}

fn transfer_handoff(
    work: &Path,
    native_bytes: Option<u64>,
) -> Result<(Handoff, JobOutcome), PhaseError> {
    if let Some(bytes) = native_bytes {
        native::scratch(work, true, Some(bytes))
            .map_err(|error| PhaseError::scratch(error, "checking native RPM output scratch"))?;
    }
    Handoff::read(work).map_err(|_| PhaseError::Infrastructure("reading build result handoff"))
}

fn data_plane(origins: Vec<String>, ca: Option<&str>) -> Result<WorkerDataPlane, PhaseError> {
    let mut plane = WorkerDataPlane::builder(
        TrustedOrigins::new(origins)
            .map_err(|_| PhaseError::Infrastructure("invalid configured storage origins"))?,
    );
    if let Some(ca) = ca {
        plane = plane.ca_pem(ca.as_bytes());
    }
    plane
        .build()
        .map_err(|_| PhaseError::Infrastructure("configuring worker storage client"))
}

fn check_regular(dir: &OwnedFd, path: impl AsRef<Path>) -> Result<OwnedFd> {
    let file = openat2(
        dir,
        path.as_ref(),
        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        CONFINED,
    )?;
    let stat = fstat(&file)?;
    ensure!(
        FileType::from_raw_mode(stat.st_mode).is_file() && stat.st_nlink == 1,
        "unsafe worker phase file"
    );
    Ok(file)
}

fn open_regular(dir: &OwnedFd, path: impl AsRef<Path>) -> Result<File> {
    let fd = check_regular(dir, path)?;
    Ok(File::open(format!("/proc/self/fd/{}", fd.as_raw_fd()))?)
}

pub(super) fn open_phase_file(root: &Path, name: impl AsRef<Path>) -> Result<File> {
    open_regular(&open(root, DIRECTORY, Mode::empty())?, name)
}

fn repeated_requirements(root: &Path, pin: Option<&str>) -> Result<bool> {
    let path = Path::new(STAGED_RESULTS).join(native::GENERATED);
    let bytes = bounded(open_phase_file(root, path)?, native::GENERATED_MAX_BYTES)?;
    let lines = bytes
        .strip_suffix(b"\n")
        .context("missing final newline in native RPM dynamic requirements")?;
    ensure!(
        lines.split(|&byte| byte == b'\n').all(|line| {
            !line.trim_ascii().is_empty() && line.iter().all(|byte| (b' '..=b'~').contains(byte))
        }),
        "invalid native RPM dynamic requirements"
    );
    Ok(pin.is_some_and(|pin| {
        let digest: [u8; 16] = Md5::digest(&bytes).into();
        u128::from_str_radix(pin, 16).ok() == Some(u128::from_be_bytes(digest))
    }))
}

fn artifact_paths(root: &Path, names: &[String]) -> Result<Vec<std::path::PathBuf>> {
    checked_artifacts(root, names, None)
}

fn checked_artifacts(
    root: &Path,
    names: &[String],
    budget: Option<(u64, u32)>,
) -> Result<Vec<std::path::PathBuf>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    ensure!(
        budget.is_none_or(|(_, count)| names.len() <= count as usize),
        "too many native RPM artifacts"
    );
    let dir = open(root, DIRECTORY, Mode::empty())?;
    let mut bytes_left = budget.map(|(bytes, _)| bytes);
    names
        .iter()
        .map(|name| {
            let relative = Path::new(STAGED_RESULTS).join(name);
            let fd = check_regular(&dir, &relative).context("checking staged build artifact")?;
            if let Some(left) = &mut bytes_left {
                let size = u64::try_from(fstat(&fd)?.st_size)?;
                ensure!(size != 0, "empty native RPM artifact");
                *left = left
                    .checked_sub(size)
                    .context("native RPM artifacts exceed their byte limit")?;
            }
            Ok(root.join(relative))
        })
        .collect()
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Handoff {
    #[prost(enumeration = "JobOutcome", tag = "1")]
    outcome: i32,
    #[prost(string, repeated, tag = "2")]
    names: Vec<String>,
    #[prost(message, optional, tag = "3")]
    telemetry: Option<ResourceTelemetry>,
}

impl Handoff {
    pub(super) fn write(root: &Path, result: BuildResult) -> Result<()> {
        let result = Self {
            outcome: result.outcome as i32,
            names: result.files.into_keys().collect(),
            telemetry: result.telemetry,
        };
        result.validate()?;
        ensure!(
            result.encoded_len() <= MAX_FRAME_BYTES,
            "oversized build result handoff"
        );
        File::create_new(root.join(HANDOFF))?.write_all(&result.encode_to_vec())?;
        Ok(())
    }

    fn read(root: &Path) -> Result<(Self, JobOutcome)> {
        let dir = open(root, DIRECTORY, Mode::empty())?;
        let data = bounded(open_regular(&dir, HANDOFF)?, MAX_FRAME_BYTES)?;
        let result = Self::decode(data.as_slice())?;
        let outcome = result.validate()?;
        Ok((result, outcome))
    }

    fn validate(&self) -> Result<JobOutcome> {
        let outcome = JobOutcome::try_from(self.outcome).context("invalid build outcome")?;
        validate_names(
            outcome,
            self.names.iter().map(String::as_str),
            self.names.len(),
        )?;
        validate_telemetry(self.telemetry.as_ref())?;
        Ok(outcome)
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Fetch,
    Transfer,
}

#[derive(PartialEq)]
struct Ticket {
    token: CapabilityToken,
    upload: Option<BeginUploadResponse>,
}

impl Ticket {
    fn read(root: &Path, phase: Phase) -> Result<Self> {
        // AtomicWriter replaces `..data`, not individual key files. Pin a single
        // revision so matching capability and target expiry are observed together.
        let generation = fs::read_link(root.join("..data"))?;
        let mut parts = generation.components();
        ensure!(
            matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none(),
            "invalid ticket projection"
        );
        let dir = open(root.join(generation), DIRECTORY, Mode::empty())?;
        let token = bounded(open_regular(&dir, "token")?, MAX_TOKEN_BYTES)?;
        // Do not include the credential or bytes of its parse error in diagnostics.
        let token = String::from_utf8(token)
            .ok()
            .context("invalid job ticket encoding")?;
        let token = CapabilityToken::try_from(token)?;
        let upload = if matches!(phase, Phase::Transfer) {
            let upload = bounded(open_regular(&dir, "upload")?, MAX_TARGET_BYTES)?;
            if upload.is_empty() {
                None
            } else {
                let bytes = STANDARD
                    .decode(upload)
                    .context("invalid upload target framing")?;
                Some(
                    BeginUploadResponse::decode(bytes.as_slice())
                        .context("invalid upload target")?,
                )
            }
        } else {
            None
        };
        Ok(Self { token, upload })
    }
}

struct Tickets {
    cap: watch::Receiver<CapabilityToken>,
    snapshot: watch::Receiver<Ticket>,
    watcher: JoinHandle<()>,
}

impl Tickets {
    async fn start(phase: Phase) -> Result<Self> {
        let first = timeout(ROTATION_TIMEOUT, async {
            loop {
                match Ticket::read(Path::new(TICKET), phase) {
                    Ok(ticket) => return Ok(ticket),
                    Err(error)
                        if error
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                            || error
                                .downcast_ref::<rustix::io::Errno>()
                                .is_some_and(|error| *error == rustix::io::Errno::NOENT) =>
                    {
                        sleep(READ_INTERVAL).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        })
        .await
        .context("timed out waiting for projected ticket")??;
        let (cap_tx, cap) = watch::channel(first.token.clone());
        let (snapshot_tx, snapshot) = watch::channel(first);
        let watcher = tokio::spawn(async move {
            loop {
                sleep(READ_INTERVAL).await;
                if let Ok(ticket) = Ticket::read(Path::new(TICKET), phase) {
                    snapshot_tx.send_if_modified(|current| {
                        if *current == ticket {
                            return false;
                        }
                        cap_tx.send_replace(ticket.token.clone());
                        *current = ticket;
                        true
                    });
                }
            }
        });
        Ok(Self {
            cap,
            snapshot,
            watcher,
        })
    }

    async fn wait(
        &mut self,
        predicate: impl FnMut(&Ticket) -> bool,
        message: &'static str,
    ) -> Result<watch::Ref<'_, Ticket>, PhaseError> {
        timeout(ROTATION_TIMEOUT, self.snapshot.wait_for(predicate))
            .await
            .map_err(|_| PhaseError::Infrastructure(message))?
            .map_err(|_| PhaseError::Infrastructure(message))
    }

    async fn wait_for_upload(&mut self) -> Result<watch::Ref<'_, Ticket>, PhaseError> {
        self.wait(
            |ticket| ticket.upload.is_some(),
            "waiting for projected upload target",
        )
        .await
    }
}

impl Drop for Tickets {
    fn drop(&mut self) {
        self.watcher.abort();
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn phase_errors_distinguish_job_input_host_and_fencing() {
        use DataPlaneError as Error;
        use PhaseError::{Inputs, Upload};

        for (error, code) in [
            (
                Inputs(inputs::InputError::Manifest("invalid source manifest")),
                PHASE_FAILED_EXIT_CODE,
            ),
            (Inputs(Error::NotFound.into()), PHASE_FAILED_EXIT_CODE),
            (
                Inputs(Error::DigestMismatch.into()),
                PHASE_BADHOST_EXIT_CODE,
            ),
            (Inputs(Error::Unauthorized.into()), PHASE_BADHOST_EXIT_CODE),
            (
                Inputs(Error::Conflict(ConflictKind::Fenced).into()),
                PHASE_FENCED_EXIT_CODE,
            ),
            (Upload(Error::TooLarge), PHASE_FAILED_EXIT_CODE),
            (Upload(Error::Timeout), PHASE_BADHOST_EXIT_CODE),
            (Upload(Error::Protocol), PHASE_BADHOST_EXIT_CODE),
            (Upload(Error::Unauthorized), PHASE_BADHOST_EXIT_CODE),
            (Upload(Error::UploadExpired), PHASE_BADHOST_EXIT_CODE),
            (
                Upload(Error::Conflict(ConflictKind::Unknown)),
                PHASE_BADHOST_EXIT_CODE,
            ),
            (
                Upload(Error::Conflict(ConflictKind::Fenced)),
                PHASE_FENCED_EXIT_CODE,
            ),
        ] {
            assert_eq!(error.exit_code(), code, "{error}");
        }
    }

    #[test]
    fn native_scratch_errors_reserve_preflight_exit_for_confirmed_mismatch() -> Result<()> {
        let volume = tempfile::tempdir()?;
        let missing = volume.path().join("missing");
        let operation = "checking native RPM input scratch";
        for (path, expected) in [
            (volume.path(), NATIVE_PREFLIGHT_EXIT_CODE),
            (missing.as_path(), PHASE_BADHOST_EXIT_CODE),
        ] {
            let error = native::scratch(path, false, Some(0)).unwrap_err();
            assert_eq!(PhaseError::scratch(error, operation).exit_code(), expected);
        }
        let budget_error = native::output_budget(0).unwrap_err();
        assert_eq!(
            PhaseError::scratch(budget_error, operation).exit_code(),
            PHASE_BADHOST_EXIT_CODE
        );
        Ok(())
    }

    #[test]
    fn native_transfer_checks_geometry_before_opening_the_handoff() -> Result<()> {
        let volume = tempfile::tempdir()?;
        let missing_handoff = transfer_handoff(volume.path(), None).unwrap_err();
        assert_eq!(missing_handoff.exit_code(), PHASE_BADHOST_EXIT_CODE);
        let mismatch = transfer_handoff(volume.path(), Some(0)).unwrap_err();
        assert_eq!(mismatch.exit_code(), NATIVE_PREFLIGHT_EXIT_CODE);
        let missing_volume = transfer_handoff(&volume.path().join("missing"), Some(0)).unwrap_err();
        assert_eq!(missing_volume.exit_code(), PHASE_BADHOST_EXIT_CODE);
        Ok(())
    }

    #[test]
    fn invalid_storage_configuration_reports_badhost_without_echoing_credentials() {
        let error = data_plane(vec!["https://user:private@store.test".into()], None)
            .err()
            .expect("storage origins must not embed credentials");
        assert_eq!(error.exit_code(), PHASE_BADHOST_EXIT_CODE);
        assert!(!error.to_string().contains("private"));
    }

    #[test]
    fn pending_target_is_absent_until_projected_revision_changes() {
        let volume = tempfile::tempdir().unwrap();
        let root = volume.path();
        let target = BeginUploadResponse {
            upload_url: "https://store.test/worker/upload/1/2".into(),
            max_chunk_bytes: 1024,
            expires_at: 42,
        };
        for (generation, token, upload) in [
            ("..old", "obsrcap.old", String::new()),
            (
                "..new",
                "obsrcap.new",
                STANDARD.encode(target.encode_to_vec()),
            ),
        ] {
            let dir = root.join(generation);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("token"), token).unwrap();
            fs::write(dir.join("upload"), upload).unwrap();
        }
        symlink("..old", root.join("..data")).unwrap();
        assert!(
            Ticket::read(root, Phase::Transfer)
                .unwrap()
                .upload
                .is_none()
        );
        symlink("..new", root.join("..data_tmp")).unwrap();
        fs::rename(root.join("..data_tmp"), root.join("..data")).unwrap();
        let rotated = Ticket::read(root, Phase::Transfer).unwrap();
        assert_eq!(rotated.token.as_str(), "obsrcap.new");
        assert_eq!(rotated.upload, Some(target));
    }

    #[test]
    fn transfer_consumes_only_regular_files_in_the_staged_directory() {
        let work = tempfile::tempdir().unwrap();
        let root = work.path();
        let staged = root.join(STAGED_RESULTS);
        fs::create_dir(&staged).unwrap();
        let file = staged.join("valid.rpm");
        fs::write(&file, b"package").unwrap();
        let paths = artifact_paths(root, &["valid.rpm".into()]).unwrap();
        assert_eq!(paths.as_slice(), std::slice::from_ref(&file));
        symlink(&file, staged.join("symlink.rpm")).unwrap();
        assert!(artifact_paths(root, &["symlink.rpm".into()]).is_err());
        fs::hard_link(file, staged.join("hardlink.rpm")).unwrap();
        assert!(artifact_paths(root, &["hardlink.rpm".into()]).is_err());
        fs::rename(&staged, root.join("other")).unwrap();
        symlink("other", staged).unwrap();
        assert!(artifact_paths(root, &["valid.rpm".into()]).is_err());
    }

    #[test]
    fn native_transfer_checks_the_aggregate_size_before_upload() -> Result<()> {
        let volume = tempfile::tempdir()?;
        let staged = volume.path().join(STAGED_RESULTS);
        fs::create_dir(&staged)?;
        let names = ["main.rpm".into(), "source.src.rpm".into()];
        fs::write(staged.join(&names[0]), b"main")?;
        fs::write(staged.join(&names[1]), b"source")?;
        assert!(checked_artifacts(volume.path(), &names, Some((9, 2))).is_err());
        assert!(checked_artifacts(volume.path(), &names, Some((10, 1))).is_err());
        assert_eq!(
            checked_artifacts(volume.path(), &names, Some((10, 2)))?,
            [staged.join(&names[0]), staged.join(&names[1])]
        );
        Ok(())
    }

    #[test]
    fn native_transfer_suppresses_only_repeated_dynamic_requirements() -> Result<()> {
        let volume = tempfile::tempdir()?;
        let staged = volume.path().join(STAGED_RESULTS);
        fs::create_dir(&staged)?;
        let bytes = b"pkgconfig(demo)\n";
        fs::write(staged.join(native::GENERATED), bytes)?;
        let pin = hex::encode(Md5::digest(bytes));
        assert!(repeated_requirements(volume.path(), Some(&pin))?);
        fs::write(staged.join(native::GENERATED), b"pkgconfig(changed)\n")?;
        assert!(!repeated_requirements(volume.path(), Some(&pin))?);
        Ok(())
    }
}
