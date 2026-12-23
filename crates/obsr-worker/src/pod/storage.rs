use std::fs::{self, File};
use std::io::Write as _;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Component, Path};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_proto::{
    capability::CapabilityToken,
    worker::v1::{
        BeginUploadResponse, JobOutcome, ResolveInputsResponse, ResourceTelemetry, ResultFile,
    },
};
use obsr_storage_client::worker::{DataPlaneError, TrustedOrigins, WorkerDataPlane};
use prost::Message;
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, open, openat2};
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{sleep, timeout},
};

use super::{
    frames::{MAX_FRAME_BYTES, Manifest, validate_names, validate_telemetry},
    local_arch, parse_buildinfo,
    payload::{BuildInput, Payload, WORK, bounded},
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

pub(super) async fn fetch() -> Result<()> {
    let work = Path::new(WORK);
    let Payload {
        buildinfo,
        inputs,
        trusted_origins,
        storage_ca,
        jobs,
        ..
    } = Payload::read()?;
    let info = parse_buildinfo(&buildinfo)?;
    let arch = local_arch()?;
    let plan = args::validate_for_arch(&arch, &info)?;
    let resolved = ResolveInputsResponse::decode(inputs.as_slice())
        .context("invalid resolved input manifest")?;
    drop(inputs);
    let plane = data_plane(trusted_origins, storage_ca.as_deref())?;
    let mut tickets = Tickets::start(Phase::Fetch).await?;
    let prepared = loop {
        let previous = tickets.snapshot.borrow().token.clone();
        match inputs::stage(&plane, None, work, &plan, &resolved, &tickets.cap, None).await {
            Ok(inputs) => break inputs,
            Err(error) if error.unauthorized() => {
                tickets
                    .wait(|ticket| ticket.token != previous)
                    .await
                    .context("waiting for a renewed fetch ticket")?;
            }
            Err(error) => return Err(error).context("verifying and fetching inputs"),
        }
    };
    let list = rpmlist::render(&info, &prepared.packages)?;
    fs::write(work.join(".build.rpmlist"), list)?;
    BuildInput { buildinfo, jobs }.write(work)
}

pub(super) async fn transfer() -> Result<()> {
    let work = Path::new(WORK);
    let result = Handoff::read(work)?;
    let outcome = JobOutcome::try_from(result.outcome).context("invalid build outcome")?;
    let files = artifact_paths(work, &result.names)?;
    let Payload {
        trusted_origins,
        storage_ca,
        ..
    } = Payload::read()?;
    let plane = data_plane(trusted_origins, storage_ca.as_deref())?;
    let mut tickets = Tickets::start(Phase::Transfer).await?;
    if files.is_empty() {
        tickets.wait(|ticket| ticket.upload.is_some()).await?;
    }
    let mut manifest = Vec::with_capacity(files.len());
    for (name, path) in result.names.iter().zip(files) {
        let uploaded = loop {
            let ticket = tickets.wait(|ticket| ticket.upload.is_some()).await?;
            let begin = ticket.upload.as_ref().context("upload target is missing")?;
            let target = plane.upload_target(begin)?;
            match plane.upload_file(&target, name, &tickets.cap, &path).await {
                Ok(uploaded) => break uploaded,
                Err(DataPlaneError::Unauthorized) => {
                    tickets.wait(|next| next.token != ticket.token).await?;
                }
                Err(DataPlaneError::UploadExpired) => {
                    tickets
                        .wait(|next| {
                            next.upload
                                .as_ref()
                                .is_some_and(|upload| upload.expires_at > begin.expires_at)
                        })
                        .await?;
                }
                Err(error) => return Err(error).context("staging build artifact"),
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
}

fn data_plane(origins: Vec<String>, ca: Option<&str>) -> Result<WorkerDataPlane> {
    let mut plane = WorkerDataPlane::builder(TrustedOrigins::new(origins)?);
    if let Some(ca) = ca {
        plane = plane.ca_pem(ca.as_bytes());
    }
    Ok(plane.build()?)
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

fn artifact_paths(root: &Path, names: &[String]) -> Result<Vec<std::path::PathBuf>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let dir = open(root, DIRECTORY, Mode::empty())?;
    names
        .iter()
        .map(|name| {
            let relative = Path::new(STAGED_RESULTS).join(name);
            check_regular(&dir, &relative).context("checking staged build artifact")?;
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
        File::create_new(root.join(HANDOFF))?.write_all(&result.encode_to_vec())?;
        Ok(())
    }

    fn read(root: &Path) -> Result<Self> {
        let dir = open(root, DIRECTORY, Mode::empty())?;
        let data = bounded(open_regular(&dir, HANDOFF)?, MAX_FRAME_BYTES)?;
        let result = Self::decode(data.as_slice())?;
        result.validate()?;
        Ok(result)
    }

    fn validate(&self) -> Result<()> {
        let outcome = JobOutcome::try_from(self.outcome).context("invalid build outcome")?;
        validate_names(
            outcome,
            self.names.iter().map(String::as_str),
            self.names.len(),
        )?;
        validate_telemetry(self.telemetry.as_ref())
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Fetch,
    Transfer,
}

#[derive(Clone, PartialEq)]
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

    async fn wait(&mut self, mut predicate: impl FnMut(&Ticket) -> bool) -> Result<Ticket> {
        let ticket = timeout(ROTATION_TIMEOUT, self.snapshot.wait_for(&mut predicate))
            .await
            .context("timed out waiting for upload target or ticket renewal")??;
        Ok((*ticket).clone())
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
}
