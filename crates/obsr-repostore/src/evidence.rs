//! Local, opt-in copies of accepted build results for isolated QA deployments.

use std::collections::BinaryHeap;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::num::NonZeroU64;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, ensure};
use obsr_db::build::jobs::JobAttempt;
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_proto::dataplane::{MAX_RESULT_NAME_BYTES, validate_result_name};
use obsr_storage_client::v1::{CommitFile, MAX_RESULT_FILES};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex, OwnedMutexGuard};

const CONTROL: &str = ".archive";
const PENDING: &str = "pending";
const EVICTED: &str = "evicted";
const MANIFEST: &str = "manifest.json";
const FILES: &str = "files";
const PRIVATE_DIR: u32 = 0o700;
const READABLE_DIR: u32 = 0o750;
const READ_ONLY_FILE: u32 = 0o440;
const BUFFER_SIZE: usize = 64 * 1024;
const EVICTION_BATCH: usize = 64;

/// Settings for a private local archive of accepted results from isolated QA builds.
#[derive(Clone, Debug)]
pub struct EvidenceSettings {
    /// Absolute archive directory beneath an existing, trusted parent directory.
    pub root: PathBuf,
    /// Maximum combined logical bytes of copied files and archive manifests.
    pub max_bytes: NonZeroU64,
}

#[derive(Debug)]
pub(crate) struct EvidenceStore(Arc<Mutex<Archive>>);

#[derive(Debug)]
struct Archive {
    root: PathBuf,
    identity: DirectoryIdentity,
    max_bytes: u64,
    usage: Option<Usage>,
    _lock: Volume,
}

#[derive(Clone, Copy, Debug)]
struct DirectoryIdentity {
    device: u64,
    uid: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct Usage {
    bytes: u64,
    newest: u64,
}

pub(crate) struct Pending {
    archive: Option<OwnedMutexGuard<Archive>>,
    job: JobAttempt,
    size: u64,
}

#[derive(Serialize)]
struct Manifest<'a> {
    version: u8,
    job_id: i64,
    attempt: u32,
    files: Vec<ManifestFile<'a>>,
}

#[derive(Serialize)]
struct ManifestFile<'a> {
    name: &'a str,
    size: u64,
    sha256: &'a str,
}

impl EvidenceStore {
    pub(crate) async fn open(settings: EvidenceSettings, volume_root: &Path) -> Result<Self> {
        let EvidenceSettings { root, max_bytes } = settings;
        let volume_root = volume_root.to_owned();
        let (root, identity) = blocking(move || open_root(&root, &volume_root)).await?;
        // Reuse the volume's no-follow, cross-process lock in a private namespace.
        let lock = Volume::open(
            root.join(CONTROL),
            VolumeIdentity::new("repo-evidence", "v1"),
            VolumeOptions::default(),
        )
        .await
        .map_err(|_| anyhow!("cannot exclusively open evidence archive control directory"))?;
        let archive = blocking(move || {
            let mut archive = Archive {
                root,
                identity,
                max_bytes: max_bytes.get(),
                usage: None,
                _lock: lock,
            };
            archive.recover()?;
            archive.make_room(0)?;
            Ok(archive)
        })
        .await?;
        Ok(Self(Arc::new(Mutex::new(archive))))
    }

    pub(crate) async fn prepare(
        &self,
        volume: &Volume,
        job: JobAttempt,
        files: &[CommitFile],
    ) -> Result<Option<Pending>> {
        ensure!(
            job.id.get() > 0 && job.attempt.get() > 0,
            "invalid evidence attempt"
        );
        ensure!(files.len() <= MAX_RESULT_FILES, "too many evidence files");
        let mut archive = self.0.clone().lock_owned().await;
        let mut entries: Vec<_> = files.iter().collect();
        for file in &entries {
            validate_result_name(&file.name).map_err(|_| anyhow!("invalid evidence filename"))?;
            ensure!(
                !sensitive_name(&file.name),
                "sensitive marker in evidence filename"
            );
        }
        entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        ensure!(
            entries.windows(2).all(|pair| pair[0].name != pair[1].name),
            "duplicate evidence filename"
        );
        let manifest = serde_json::to_vec(&Manifest {
            version: 1,
            job_id: job.id.get(),
            attempt: job.attempt.get(),
            files: entries
                .iter()
                .map(|file| ManifestFile {
                    name: &file.name,
                    size: file.size,
                    sha256: file.sha256.as_str(),
                })
                .collect(),
        })
        .map_err(|_| anyhow!("cannot encode evidence manifest"))?;
        let size = entries
            .iter()
            .try_fold(manifest.len() as u64, |total, file| {
                total.checked_add(file.size)
            })
            .filter(|size| *size <= archive.max_bytes)
            .context("evidence attempt exceeds archive budget")?;
        // The caller holds the attempt write lock across both passes. Check
        // every pinned seal file before writing a manifest or any archive bytes.
        for file in &entries {
            let source = open_sealed(volume, job, file).await?;
            let size = file.size;
            blocking(move || scan_content(source, size)).await?;
        }
        let pending = blocking(move || {
            archive.recover()?;
            if archive.existing_matches(job, &manifest)? {
                return Ok(None);
            }
            archive.make_room(size)?;
            let pending = Pending {
                archive: Some(archive),
                job,
                size,
            };
            let root = pending.archive().control(PENDING);
            create_dir(&root, READABLE_DIR)?;
            create_dir(&root.join(FILES), READABLE_DIR)?;
            let mut output = new_file(&root.join(MANIFEST))?;
            output.write_all(&manifest)?;
            seal_file(&output)?;
            Ok(Some(pending))
        })
        .await?;
        let Some(mut pending) = pending else {
            return Ok(None);
        };
        for file in entries {
            let source = open_sealed(volume, job, file).await?;
            let path = pending.archive().control(PENDING).join(FILES);
            let name = file.name.clone();
            let size = file.size;
            let mut expected = [0; 32];
            hex::decode_to_slice(file.sha256.as_str(), &mut expected)
                .map_err(|_| anyhow!("invalid sealed evidence digest"))?;
            pending = blocking(move || {
                copy_verified(source, path, &name, size, expected)?;
                Ok(pending)
            })
            .await?;
        }
        Ok(Some(
            blocking(move || {
                sync_tree(
                    &pending.archive().control(PENDING),
                    pending.archive().identity,
                )?;
                Ok(pending)
            })
            .await?,
        ))
    }
}

async fn open_sealed(volume: &Volume, job: JobAttempt, file: &CommitFile) -> Result<File> {
    let path = RepoLayout::job_file(job.id, job.attempt, &file.name)
        .map_err(|_| anyhow!("invalid sealed evidence path"))?;
    let source = volume
        .open_object(&path)
        .await
        .map_err(|_| anyhow!("cannot open sealed evidence file"))?;
    ensure!(source.len() == file.size, "sealed evidence size mismatch");
    Ok(source.into_file())
}

const TOKEN_PREFIXES: &[&[u8]] = &[
    b"ghp_",
    b"gho_",
    b"ghu_",
    b"ghs_",
    b"ghr_",
    b"github_pat_",
    b"glpat-",
    b"xoxb-",
    b"xoxp-",
];
const SECRET_FIELDS: &[&[u8]] = &[
    b"password",
    b"passwd",
    b"credential",
    b"credentials",
    b"secret",
    b"token",
    b"api_key",
    b"api-key",
    b"authorization",
    b"ticket",
    b"lease_key",
    b"signing_key",
    b"private_key",
];
const PRIVATE_KEY_HEADERS: &[&[u8]] = &[
    b"-----begin private key-----",
    b"-----begin encrypted private key-----",
    b"-----begin rsa private key-----",
    b"-----begin dsa private key-----",
    b"-----begin ec private key-----",
    b"-----begin openssh private key-----",
    b"-----begin pgp private key block-----",
];
// Keep enough lookahead for the longest field/header plus optional quotes
// and up to 16 bytes of ASCII spacing before a field separator.
const MARKER_LOOKAHEAD: usize = 64;

fn starts_marker(bytes: &[u8], marker: &[u8]) -> bool {
    bytes
        .get(..marker.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(marker))
}

fn sensitive_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.split('/').any(|component| {
        let stem = component.split('.').next().unwrap_or_default();
        matches!(
            component,
            ".netrc"
                | ".git-credentials"
                | ".env"
                | "id_rsa"
                | "id_dsa"
                | "id_ecdsa"
                | "id_ed25519"
        ) || matches!(
            stem,
            "private_key" | "signing_key" | "lease_key" | "ticket" | "credentials"
        ) || TOKEN_PREFIXES.iter().any(|prefix| {
            component
                .as_bytes()
                .windows(prefix.len())
                .any(|window| window == *prefix)
        })
    }) || sensitive_bytes(name.as_bytes(), name.len())
}

fn sensitive_bytes(bytes: &[u8], starts: usize) -> bool {
    for (offset, &first) in bytes[..starts].iter().enumerate() {
        let suffix = &bytes[offset..];
        match first.to_ascii_lowercase() {
            b'-' if PRIVATE_KEY_HEADERS
                .iter()
                .any(|marker| starts_marker(suffix, marker)) =>
            {
                return true;
            }
            b'g' | b'x'
                if TOKEN_PREFIXES
                    .iter()
                    .any(|marker| starts_marker(suffix, marker)) =>
            {
                return true;
            }
            b'b' if starts_marker(suffix, b"bearer ") => return true,
            b'a' | b'c' | b'l' | b'p' | b's' | b't' => {
                for field in SECRET_FIELDS {
                    if first.eq_ignore_ascii_case(&field[0]) && starts_marker(suffix, field) {
                        let mut tail = &suffix[field.len()..];
                        if tail.starts_with(b"\"") || tail.starts_with(b"'") {
                            tail = &tail[1..];
                        }
                        let separator = tail
                            .iter()
                            .take(17)
                            .find(|&&byte| !matches!(byte, b' ' | b'\t'));
                        if matches!(separator, Some(b'=' | b':')) {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn scan_content(source: File, size: u64) -> Result<()> {
    ensure!(
        source.metadata()?.nlink() == 1,
        "sealed evidence file has multiple links"
    );
    let mut source = source.take(size);
    let mut buffer = [0; BUFFER_SIZE + MARKER_LOOKAHEAD];
    let mut carried = 0;
    loop {
        let read = source.read(&mut buffer[carried..])?;
        let filled = carried + read;
        let starts = if read == 0 {
            filled
        } else {
            filled.saturating_sub(MARKER_LOOKAHEAD)
        };
        ensure!(
            !sensitive_bytes(&buffer[..filled], starts),
            "sensitive marker in evidence file"
        );
        if read == 0 {
            ensure!(source.limit() == 0, "sealed evidence size mismatch");
            return Ok(());
        }
        buffer.copy_within(starts..filled, 0);
        carried = filled - starts;
    }
}

impl Pending {
    fn archive(&self) -> &Archive {
        self.archive
            .as_deref()
            .expect("pending evidence owns its archive")
    }

    pub(crate) async fn finish(mut self, accepted: bool) -> Result<()> {
        let mut archive = self
            .archive
            .take()
            .expect("pending evidence owns its archive");
        blocking(move || {
            if !accepted {
                return archive.clear_slot(PENDING);
            }
            let result = archive.publish(self.job, self.size);
            if result.is_err() {
                // These paths are private or empty; a completed rename is never rolled back.
                let _ = archive.clear_slot(PENDING);
                let _ = archive.prune_job(&archive.job_path(self.job));
            }
            result
        })
        .await
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let (Some(archive), Ok(runtime)) =
            (self.archive.take(), tokio::runtime::Handle::try_current())
        {
            // Keep the guard while cleaning up, including if the preparing future was
            // cancelled with blocking I/O in flight. Recovery also clears abandoned slots.
            runtime.spawn_blocking(move || {
                if archive.clear_slot(PENDING).is_err() {
                    tracing::warn!("could not clean up pending evidence archive");
                }
            });
        }
    }
}

impl Archive {
    fn control(&self, slot: &str) -> PathBuf {
        self.root.join(CONTROL).join(slot)
    }

    fn job_path(&self, job: JobAttempt) -> PathBuf {
        self.root.join(job.id.get().to_string())
    }

    fn existing_matches(&self, job: JobAttempt, manifest: &[u8]) -> Result<bool> {
        let job_path = self.job_path(job);
        if !self.identity.directory_exists(&job_path)? {
            return Ok(false);
        }
        let path = job_path.join(job.attempt.get().to_string());
        if !self.identity.directory_exists(&path)? {
            return Ok(false);
        }
        let path = path.join(MANIFEST);
        let meta = self.identity.regular(&path)?;
        ensure!(
            meta.len() == manifest.len() as u64,
            "evidence manifest conflict"
        );
        let mut file = File::open(path)?;
        let mut buffer = [0; BUFFER_SIZE];
        for chunk in manifest.chunks(buffer.len()) {
            let buffer = &mut buffer[..chunk.len()];
            file.read_exact(buffer)?;
            ensure!(buffer == chunk, "evidence manifest conflict");
        }
        // An exact manifest match is idempotent; do not recopy, republish or refresh its age.
        Ok(true)
    }

    fn recover(&mut self) -> Result<()> {
        self.clear_slot(PENDING)?;
        self.clear_slot(EVICTED)?;
        if self.usage.is_none() {
            let mut usage = Usage::default();
            for job in fs::read_dir(&self.root)? {
                let job = job?;
                if job.file_name() == CONTROL {
                    continue;
                }
                let path = job.path();
                ensure!(number::<i64>(&path)? > 0, "invalid evidence job directory");
                self.identity.directory(&path)?;
                for attempt in fs::read_dir(&path)? {
                    let path = attempt?.path();
                    ensure!(
                        number::<u32>(&path)? > 0,
                        "invalid evidence attempt directory"
                    );
                    let age = seconds(self.identity.directory(&path)?.modified()?)?;
                    usage.newest = usage.newest.max(age);
                    usage.bytes = add_bytes(usage.bytes, self.measure_attempt(&path)?)?;
                }
                self.prune_job(&path)?;
            }
            self.usage = Some(usage);
        }
        Ok(())
    }

    fn measure_attempt(&self, path: &Path) -> Result<u64> {
        let manifest = self.identity.regular(&path.join(MANIFEST))?;
        let files = path.join(FILES);
        self.identity.directory(&files)?;
        for entry in fs::read_dir(path)? {
            let name = entry?.file_name();
            ensure!(
                name == MANIFEST || name == FILES,
                "unexpected evidence attempt entry"
            );
        }
        add_bytes(manifest.len(), measure_files(&files, self.identity, 0)?)
    }

    fn make_room(&mut self, pending_size: u64) -> Result<()> {
        let target = self.max_bytes - pending_size;
        while self.usage()?.bytes > target {
            for (_, id, attempt) in self.oldest_attempts()? {
                let job = self.root.join(id.to_string());
                let path = job.join(attempt.to_string());
                self.evict(&job, &path)?;
                if self.usage()?.bytes <= target {
                    break;
                }
            }
        }
        Ok(())
    }

    fn evict(&mut self, job: &Path, path: &Path) -> Result<()> {
        let bytes = self.measure_attempt(path)?;
        // If any operation fails, recover on the next capture before using the quota again.
        let mut usage = self
            .usage
            .take()
            .context("unknown evidence archive usage")?;
        let tombstone = self.control(EVICTED);
        rename_new(path, &tombstone)?;
        sync_parents(path, &tombstone)?;
        self.clear_slot(EVICTED)?;
        self.prune_job(job)?;
        usage.bytes = usage
            .bytes
            .checked_sub(bytes)
            .context("invalid evidence archive usage")?;
        self.usage = Some(usage);
        Ok(())
    }

    fn oldest_attempts(&self) -> Result<Vec<(u64, i64, u32)>> {
        // Cache a bounded batch rather than allocating an index of the entire archive
        // or rescanning every directory for each individual removal.
        let mut oldest = BinaryHeap::with_capacity(EVICTION_BATCH);
        for job in fs::read_dir(&self.root)? {
            let job = job?;
            if job.file_name() == CONTROL {
                continue;
            }
            let job = job.path();
            let id = number::<i64>(&job)?;
            self.identity.directory(&job)?;
            for attempt in fs::read_dir(&job)? {
                let path = attempt?.path();
                let age = seconds(self.identity.directory(&path)?.modified()?)?;
                let key = (age, id, number::<u32>(&path)?);
                if oldest.len() < EVICTION_BATCH {
                    oldest.push(key);
                } else if let Some(mut newest) = oldest.peek_mut()
                    && key < *newest
                {
                    *newest = key;
                }
            }
        }
        ensure!(!oldest.is_empty(), "no evidence attempt available to evict");
        Ok(oldest.into_sorted_vec())
    }

    fn publish(&mut self, job: JobAttempt, size: u64) -> Result<()> {
        let mut usage = self.usage()?;
        let pending = self.control(PENDING);
        let job_path = self.job_path(job);
        if !self.identity.directory_exists(&job_path)? {
            create_dir(&job_path, READABLE_DIR)?;
            sync_dir(&self.root)?;
        }
        let final_path = job_path.join(job.attempt.get().to_string());
        // Persist publication order even across clock rollback and filesystems
        // whose modification timestamps have only whole-second resolution.
        let age = seconds(SystemTime::now())?.max(
            usage
                .newest
                .checked_add(1)
                .context("evidence publication age overflow")?,
        );
        let directory = File::open(&pending)?;
        directory.set_modified(
            UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(age))
                .context("invalid evidence publication time")?,
        )?;
        directory.sync_all()?;
        let age = seconds(directory.metadata()?.modified()?)?;
        ensure!(
            age > usage.newest,
            "evidence filesystem cannot preserve publication order"
        );
        usage.newest = age;
        usage.bytes = add_bytes(usage.bytes, size)?;
        rename_new(&pending, &final_path)?;
        self.usage = Some(usage);
        sync_parents(&pending, &final_path)
    }

    fn usage(&self) -> Result<Usage> {
        self.usage.context("unknown evidence archive usage")
    }

    fn clear_slot(&self, name: &str) -> Result<()> {
        let slot = self.control(name);
        if self.identity.directory_exists(&slot)? {
            // A failed removal must not leave this slot reusable. Recovery retries
            // it before starting another capture or recalculating the quota.
            check_tree(&slot, self.identity, 0)?;
            fs::remove_dir_all(&slot)?;
            sync_dir(&self.root.join(CONTROL))?;
        }
        Ok(())
    }

    fn prune_job(&self, job: &Path) -> Result<()> {
        match fs::remove_dir(job) {
            Ok(()) => Ok(sync_dir(&self.root)?),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }
}

fn open_root(configured: &Path, volume: &Path) -> Result<(PathBuf, DirectoryIdentity)> {
    ensure!(
        configured.is_absolute(),
        "evidence archive root must be absolute"
    );
    let (Some(parent), Some(name)) = (configured.parent(), configured.file_name()) else {
        return Err(anyhow!("invalid evidence archive root"));
    };
    let parent = parent.canonicalize()?;
    let root = parent.join(name);
    let volume = volume.canonicalize()?;
    ensure!(
        !root.starts_with(&volume) && !volume.starts_with(&root),
        "evidence archive overlaps repository volume"
    );
    let volume_meta = fs::metadata(&volume)?;
    ensure!(
        !contains_directory(&parent, &volume_meta)?,
        "evidence archive overlaps repository volume"
    );
    let uid = effective_uid()?;
    let meta = match fs::symlink_metadata(&root) {
        Ok(meta) => {
            ensure!(
                meta.is_dir(),
                "evidence archive root is not a real directory"
            );
            ensure!(
                !contains_directory(&volume, &meta)?,
                "evidence archive overlaps repository volume"
            );
            meta
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match create_dir(&root, PRIVATE_DIR) {
                Ok(()) => sync_dir(&parent)?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            fs::symlink_metadata(&root)?
        }
        Err(error) => return Err(error.into()),
    };
    let identity = DirectoryIdentity {
        device: meta.dev(),
        uid,
    };
    identity.check_directory(&meta)?;
    let control = root.join(CONTROL);
    if !identity.directory_exists(&control)? {
        match create_dir(&control, PRIVATE_DIR) {
            Ok(()) => sync_dir(&root)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    ensure!(
        identity.directory(&control)?.mode() & 0o077 == 0,
        "evidence control directory is not private"
    );
    Ok((root, identity))
}

fn contains_directory(path: &Path, needle: &Metadata) -> Result<bool> {
    for ancestor in path.ancestors() {
        let metadata = fs::metadata(ancestor)?;
        if (metadata.dev(), metadata.ino()) == (needle.dev(), needle.ino()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn effective_uid() -> Result<u32> {
    // Linux exposes the effective (second) UID without adding a syscall dependency.
    for line in BufReader::new(File::open("/proc/self/status")?).lines() {
        let line = line?;
        if let Some(ids) = line.strip_prefix("Uid:") {
            return ids
                .split_ascii_whitespace()
                .nth(1)
                .and_then(|id| id.parse().ok())
                .context("cannot determine evidence service UID");
        }
    }
    Err(anyhow!("cannot determine evidence service UID"))
}

impl DirectoryIdentity {
    fn check_directory(self, metadata: &Metadata) -> Result<()> {
        ensure!(
            metadata.is_dir()
                && metadata.dev() == self.device
                && metadata.uid() == self.uid
                && metadata.mode() & 0o5027 == 0
                && metadata.mode() & PRIVATE_DIR == PRIVATE_DIR,
            "evidence directory is not a private service-owned directory on the archive filesystem"
        );
        Ok(())
    }

    fn directory(self, path: &Path) -> Result<Metadata> {
        let metadata = fs::symlink_metadata(path)?;
        self.check_directory(&metadata)?;
        Ok(metadata)
    }

    fn directory_exists(self, path: &Path) -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                self.check_directory(&metadata)?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn regular(self, path: &Path) -> Result<Metadata> {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_file()
                && metadata.dev() == self.device
                && metadata.uid() == self.uid
                && metadata.nlink() == 1
                && metadata.mode() & 0o7777 == READ_ONLY_FILE,
            "invalid evidence archive file"
        );
        Ok(metadata)
    }
}

fn create_dir(path: &Path, mode: u32) -> io::Result<()> {
    DirBuilder::new().mode(mode).create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    fs::set_permissions(
        path,
        Permissions::from_mode(mode | (metadata.mode() & 0o2000)),
    )
}

fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn seal_file(file: &File) -> io::Result<()> {
    file.set_permissions(Permissions::from_mode(READ_ONLY_FILE))?;
    file.sync_all()
}

fn copy_verified(
    mut source: File,
    mut path: PathBuf,
    name: &str,
    size: u64,
    expected: [u8; 32],
) -> Result<()> {
    ensure!(
        source.metadata()?.nlink() == 1,
        "sealed evidence file has multiple links"
    );
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        if parts.peek().is_some() {
            match create_dir(&path, READABLE_DIR) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    ensure!(
                        fs::symlink_metadata(&path)?.is_dir(),
                        "conflicting evidence path"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    let mut output = new_file(&path)?;
    let mut sha256 = Sha256::new();
    let mut buffer = [0; BUFFER_SIZE];
    let mut remaining = size;
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(read as u64)
            .context("sealed evidence size mismatch")?;
        sha256.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
    }
    ensure!(remaining == 0, "sealed evidence size mismatch");
    ensure!(
        <[u8; 32]>::from(sha256.finalize()) == expected,
        "sealed evidence digest mismatch"
    );
    seal_file(&output)?;
    Ok(())
}

fn sync_tree(path: &Path, identity: DirectoryIdentity) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            identity.directory(&path)?;
            sync_tree(&path, identity)?;
        }
    }
    sync_dir(path)?;
    Ok(())
}

fn measure_files(path: &Path, identity: DirectoryIdentity, prefix: usize) -> Result<u64> {
    let mut sum = 0;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name
            .to_str()
            .context("invalid archived evidence filename")?;
        validate_result_name(name).map_err(|_| anyhow!("invalid archived evidence filename"))?;
        let length = prefix + name.len();
        ensure!(
            length <= MAX_RESULT_NAME_BYTES,
            "archived evidence name is too long"
        );
        let size = if entry.file_type()?.is_dir() {
            identity.directory(&path)?;
            measure_files(&path, identity, length + 1)?
        } else {
            identity.regular(&path)?.len()
        };
        sum = add_bytes(sum, size)?;
    }
    Ok(sum)
}

fn check_tree(path: &Path, identity: DirectoryIdentity, depth: usize) -> Result<()> {
    ensure!(
        depth <= MAX_RESULT_NAME_BYTES / 2 + 1,
        "evidence staging directory is too deep"
    );
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        ensure!(
            metadata.dev() == identity.device,
            "evidence staging spans filesystems"
        );
        if metadata.is_dir() {
            identity.check_directory(&metadata)?;
            check_tree(&entry.path(), identity, depth + 1)?;
        }
    }
    Ok(())
}

fn number<T: std::str::FromStr + ToString>(path: &Path) -> Result<T> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid evidence directory name")?;
    let number: T = name
        .parse()
        .ok()
        .context("invalid evidence directory name")?;
    ensure!(
        name == number.to_string(),
        "invalid evidence directory name"
    );
    Ok(number)
}

fn add_bytes(first: u64, second: u64) -> Result<u64> {
    first
        .checked_add(second)
        .context("evidence archive size overflow")
}

fn seconds(time: SystemTime) -> Result<u64> {
    Ok(time
        .duration_since(UNIX_EPOCH)
        .context("invalid evidence archive time")?
        .as_secs())
}

fn rename_new(source: &Path, destination: &Path) -> Result<()> {
    // All archive writers hold the lifetime filesystem lock and the async guard.
    // In particular, never let rename replace an already existing empty directory.
    match fs::symlink_metadata(destination) {
        Ok(_) => Err(anyhow!("evidence archive destination already exists")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(fs::rename(source, destination)?)
        }
        Err(error) => Err(error.into()),
    }
}

fn sync_parents(source: &Path, destination: &Path) -> Result<()> {
    let destination = sync_dir(
        destination
            .parent()
            .context("missing evidence destination parent")?,
    );
    let source = sync_dir(source.parent().context("missing evidence source parent")?);
    destination?;
    source?;
    Ok(())
}

fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| anyhow!("evidence archive operation interrupted"))?
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::os::unix::fs::symlink;
    use std::pin::pin;
    use std::task::Poll;

    use obsr_model::types::{Attempt, JobId};
    use tempfile::TempDir;

    use super::*;

    struct Fixture {
        _parent: TempDir,
        volume_root: PathBuf,
        root: PathBuf,
        volume: Volume,
    }

    impl Fixture {
        async fn new() -> Result<Self> {
            let parent = tempfile::tempdir()?;
            let volume_root = parent.path().join("volume");
            let root = parent.path().join("evidence");
            fs::create_dir(&volume_root)?;
            let volume = Volume::open(
                &volume_root,
                VolumeIdentity::new("repo", "test"),
                VolumeOptions::default(),
            )
            .await?;
            Ok(Self {
                _parent: parent,
                volume_root,
                root,
                volume,
            })
        }

        async fn open(&self, max_bytes: u64) -> Result<EvidenceStore> {
            EvidenceStore::open(settings(self.root.clone(), max_bytes), &self.volume_root).await
        }

        fn write(&self, job: JobAttempt, name: &str, data: &[u8]) -> Result<CommitFile> {
            let path = self.sealed_path(job, name)?;
            fs::create_dir_all(path.parent().context("missing sealed file parent")?)?;
            fs::write(path, data)?;
            commit_file(name, data)
        }

        fn sealed_path(&self, job: JobAttempt, name: &str) -> Result<PathBuf> {
            let path = RepoLayout::job_file(job.id, job.attempt, name)?;
            Ok(self.volume_root.join(path.as_str()))
        }

        async fn publish(&self, store: &EvidenceStore, job: JobAttempt) -> Result<()> {
            let file = self.write(job, "logfile", b"x")?;
            store
                .prepare(&self.volume, job, &[file])
                .await?
                .context("evidence should fit")?
                .finish(true)
                .await
        }
    }

    fn settings(root: PathBuf, bytes: u64) -> EvidenceSettings {
        EvidenceSettings {
            root,
            max_bytes: NonZeroU64::new(bytes).expect("test budget is positive"),
        }
    }

    fn job(id: i64, attempt: u32) -> JobAttempt {
        JobAttempt {
            id: JobId::new(id),
            attempt: Attempt::new(attempt),
        }
    }

    fn commit_file(name: &str, data: &[u8]) -> Result<CommitFile> {
        Ok(CommitFile {
            name: name.into(),
            size: data.len() as u64,
            sha256: hex::encode(Sha256::digest(data)).parse()?,
            md5: "00000000000000000000000000000000".parse()?,
        })
    }

    #[tokio::test]
    async fn quota_includes_manifest_and_survives_restart() -> Result<()> {
        let fixture = Fixture::new().await?;
        let store = fixture.open(350).await?;
        fixture.publish(&store, job(9, 2)).await?;
        fixture.publish(&store, job(2, 1)).await?;

        let oversized = fixture.write(job(5, 1), "logfile", &[0; 351])?;
        assert!(
            store
                .prepare(&fixture.volume, job(5, 1), &[oversized])
                .await
                .is_err()
        );
        assert!(fixture.root.join("9/2/manifest.json").is_file());
        assert!(fixture.root.join("2/1/manifest.json").is_file());

        drop(store);
        let store = fixture.open(350).await?;
        // The numeric order differs from publication order. Keep both accepted
        // attempts of job 2 and prune the empty directory for job 9.
        fixture.publish(&store, job(2, 2)).await?;
        assert!(!fixture.root.join("9").exists());
        assert!(fixture.root.join("2/1/manifest.json").is_file());
        assert!(fixture.root.join("2/2/manifest.json").is_file());
        Ok(())
    }

    #[tokio::test]
    async fn preparation_holds_archive_until_finish() -> Result<()> {
        let fixture = Fixture::new().await?;
        let store = fixture.open(4096).await?;
        let first = fixture.write(job(1, 1), "logfile", b"accepted")?;
        let second = fixture.write(job(2, 1), "logfile", b"discarded")?;
        let pending = store
            .prepare(&fixture.volume, job(1, 1), &[first])
            .await?
            .context("first sample should be staged")?;
        let second = [second];
        let mut preparing = pin!(store.prepare(&fixture.volume, job(2, 1), &second));
        poll_fn(|cx| {
            assert!(preparing.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(!fixture.root.join("1").exists());
        assert!(
            fixture.open(4096).await.is_err(),
            "a second opener must not clear active staging"
        );
        pending.finish(true).await?;
        preparing
            .await?
            .context("second sample should be staged")?
            .finish(false)
            .await?;
        assert_eq!(
            fs::read(fixture.root.join("1/1/files/logfile"))?,
            b"accepted"
        );
        assert!(!fixture.root.join("2").exists());
        Ok(())
    }

    #[tokio::test]
    async fn exact_manifest_is_idempotent_but_changed_manifest_conflicts() -> Result<()> {
        let fixture = Fixture::new().await?;
        let store = fixture.open(4096).await?;
        let job = job(3, 5);
        let top = fixture.write(job, "logfile", b"xyz")?;
        let nested = fixture.write(job, "artifacts/out.rpm", b"123")?;
        store
            .prepare(&fixture.volume, job, &[top.clone(), nested.clone()])
            .await?
            .context("sample should be staged")?
            .finish(true)
            .await?;

        let root = fixture.root.join("3/5");
        let manifest = fs::read(root.join(MANIFEST))?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&manifest)?,
            serde_json::json!({
                "version": 1, "job_id": 3, "attempt": 5, "files": [
                    {"name": "artifacts/out.rpm", "size": 3, "sha256": nested.sha256.as_str()},
                    {"name": "logfile", "size": 3, "sha256": top.sha256.as_str()},
                ]
            })
        );
        let age = fs::metadata(&root)?.modified()?;
        let changed = fixture.write(job, "logfile", b"abc")?;
        assert!(
            store
                .prepare(&fixture.volume, job, &[nested.clone(), top])
                .await?
                .is_none()
        );
        let error = store
            .prepare(&fixture.volume, job, &[nested, changed])
            .await
            .err()
            .context("different digest must conflict")?;
        assert_eq!(error.to_string(), "evidence manifest conflict");
        assert_eq!(fs::read(root.join(MANIFEST))?, manifest);
        assert_eq!(fs::metadata(&root)?.modified()?, age);
        let path = root.join("files/logfile");
        assert_eq!(fs::read(&path)?, b"xyz");
        assert_eq!(fs::metadata(path)?.mode() & 0o777, 0o440);
        Ok(())
    }

    #[tokio::test]
    async fn unsafe_root_aliases_rejected_without_writing_into_the_volume() -> Result<()> {
        let fixture = Fixture::new().await?;
        let parent = fixture.root.parent().context("missing fixture parent")?;
        let alias = parent.join("alias");
        symlink(&fixture.volume_root, &alias)?;
        assert!(
            EvidenceStore::open(settings(alias.join("nested"), 1024), &fixture.volume_root)
                .await
                .is_err()
        );
        assert!(!fixture.volume_root.join("nested").exists());
        assert!(
            EvidenceStore::open(settings(alias, 1024), &fixture.volume_root)
                .await
                .is_err()
        );
        assert!(
            EvidenceStore::open(settings(parent.to_owned(), 1024), &fixture.volume_root)
                .await
                .is_err()
        );
        assert!(
            EvidenceStore::open(
                settings(PathBuf::from("relative"), 1024),
                &fixture.volume_root
            )
            .await
            .is_err()
        );
        assert!(!fixture.volume_root.join(CONTROL).exists());
        Ok(())
    }

    #[tokio::test]
    async fn existing_archive_must_not_be_group_writable() -> Result<()> {
        let fixture = Fixture::new().await?;
        create_dir(&fixture.root, 0o770)?;
        assert!(fixture.open(1024).await.is_err());
        assert!(!fixture.root.join(CONTROL).exists());
        fs::set_permissions(&fixture.root, Permissions::from_mode(0o750))?;
        let _store = fixture.open(1024).await?;
        assert_eq!(fs::metadata(&fixture.root)?.mode() & 0o777, 0o750);
        Ok(())
    }

    #[tokio::test]
    async fn sensitive_markers_split_across_reads_never_stage_or_evict() -> Result<()> {
        let fixture = Fixture::new().await?;
        let store = fixture.open((BUFFER_SIZE + 640) as u64).await?;
        fixture.publish(&store, job(1, 1)).await?;
        fixture.publish(&store, job(2, 1)).await?;
        fixture.publish(&store, job(3, 1)).await?;
        let sample = job(4, 1);
        for marker in [
            b"Authorization: Basic synthetic".as_slice(),
            b"\"TiCkEt\" \t: \"synthetic\"",
            b"-----BEGIN OPENSSH PRIVATE KEY-----",
            b"ghp_synthetic",
            b"lease_key=synthetic",
        ] {
            for split in 1..marker.len() {
                let mut body = vec![0xff; BUFFER_SIZE + MARKER_LOOKAHEAD - split];
                body.extend_from_slice(marker);
                let file = fixture.write(sample, "logfile", &body)?;
                let error = store
                    .prepare(&fixture.volume, sample, &[file])
                    .await
                    .err()
                    .context("split marker must reject evidence")?;
                assert_eq!(error.to_string(), "sensitive marker in evidence file");
                assert!(!fixture.root.join(CONTROL).join(PENDING).try_exists()?);
                assert!(!fixture.root.join("4").try_exists()?);
                assert!(fixture.root.join("1/1/manifest.json").is_file());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_names_links_and_mismatched_content_do_not_publish() -> Result<()> {
        let fixture = Fixture::new().await?;
        let store = fixture.open(4096).await?;
        let job = job(4, 1);
        let valid = fixture.write(job, "logfile", b"abcd")?;
        for name in ["../logfile", "/logfile", "nested/../logfile"] {
            assert!(
                store
                    .prepare(&fixture.volume, job, &[commit_file(name, b"abcd")?])
                    .await
                    .is_err()
            );
        }
        let path = fixture.sealed_path(job, "logfile")?;
        fs::write(&path, b"dcba")?;
        let error = store
            .prepare(&fixture.volume, job, std::slice::from_ref(&valid))
            .await
            .err()
            .context("digest mismatch must reject the sample")?;
        assert_eq!(error.to_string(), "sealed evidence digest mismatch");
        fs::write(&path, b"abc")?;
        let error = store
            .prepare(&fixture.volume, job, std::slice::from_ref(&valid))
            .await
            .err()
            .context("size mismatch must reject the sample")?;
        assert_eq!(error.to_string(), "sealed evidence size mismatch");
        fs::remove_file(&path)?;
        let target = fixture.volume_root.join("link-target");
        fs::write(&target, b"abcd")?;
        symlink(&target, &path)?;
        assert!(
            store
                .prepare(&fixture.volume, job, std::slice::from_ref(&valid))
                .await
                .is_err()
        );
        fs::remove_file(&path)?;
        fs::hard_link(&target, &path)?;
        assert!(store.prepare(&fixture.volume, job, &[valid]).await.is_err());
        assert!(!fixture.root.join("4").exists());
        Ok(())
    }

    #[tokio::test]
    async fn startup_cleans_abandoned_staging_and_empty_jobs() -> Result<()> {
        let fixture = Fixture::new().await?;
        let store = fixture.open(4096).await?;
        fixture.publish(&store, job(1, 1)).await?;
        drop(store);

        let control = fixture.root.join(CONTROL);
        for slot in [PENDING, EVICTED] {
            let directory = control.join(slot);
            create_dir(&directory, PRIVATE_DIR)?;
            fs::write(directory.join("orphan"), b"not published")?;
        }
        create_dir(&fixture.root.join("2"), PRIVATE_DIR)?;
        let store = fixture.open(4096).await?;
        assert!(!control.join(PENDING).exists());
        assert!(!control.join(EVICTED).exists());
        assert!(!fixture.root.join("2").exists());
        assert_eq!(fs::read(fixture.root.join("1/1/files/logfile"))?, b"x");
        fixture.publish(&store, job(2, 1)).await?;
        Ok(())
    }
}
