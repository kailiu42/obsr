//! Materializes immutable layer trees in a trusted local cache.
//!
//! Keep a [`LayerTree`] alive while mounting or using its path. Consumers must
//! mount the tree read-only: its Git file modes are writable by the cache owner,
//! and writing through any link would change every tree using that inode.
//! The blobs, staging area, and trees must share one filesystem. The filesystem
//! must honor `flock` between all cache users; where virtiofs only locks within
//! a guest, serialize users of the volume and collect before assembly.

use std::{
    fs::{self, DirBuilder, File, FileTimes, OpenOptions, Permissions, TryLockError},
    future::Future,
    io,
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _, TryStreamExt as _, pin_mut};
use obsr_model::types::{ProjectName, Sha256};
use sha2::{Digest as _, Sha256 as Sha256Hasher};
use tempfile::TempPath;
use thiserror::Error;
use tokio::{io::AsyncWriteExt as _, runtime::Handle, task, time};

use crate::{
    client::StorageClient,
    v1::{
        layers::{LayerEntryKind, LayerManifest, LayerRejection},
        matches_sha256,
    },
};

const BLOBS: &str = "blobs";
const TREES: &str = "trees";
const TMP: &str = "tmp";
const LOCKS: &str = "locks";
const CACHE_LOCK: &str = "cache";
const PUBLISH_LOCK: &str = "publish";
const MTIME: SystemTime = SystemTime::UNIX_EPOCH;

/// Streams complete blobs within the caller's authorized layer snapshot.
pub trait LayerBlobSource: Sync {
    /// Opens the complete blob, without buffering the body or retrying mid-stream.
    ///
    /// # Errors
    /// Returns an error if the blob cannot be opened. Body failures are stream errors.
    fn download(
        &self,
        sha256: &Sha256,
    ) -> impl Future<Output = io::Result<impl Stream<Item = io::Result<Bytes>> + Send>> + Send;
}

/// Streams layer blobs using a service-authenticated storage client.
#[derive(Debug)]
pub struct StorageLayerSource<'a> {
    client: &'a StorageClient,
    project: &'a ProjectName,
    snapshot: i64,
}

impl<'a> StorageLayerSource<'a> {
    /// Scopes downloads to one project and snapshot.
    #[must_use]
    pub fn new(client: &'a StorageClient, project: &'a ProjectName, snapshot: i64) -> Self {
        Self {
            client,
            project,
            snapshot,
        }
    }
}

impl LayerBlobSource for StorageLayerSource<'_> {
    async fn download(
        &self,
        sha256: &Sha256,
    ) -> io::Result<impl Stream<Item = io::Result<Bytes>> + Send> {
        let response = self
            .client
            .get_layer_blob(self.project, self.snapshot, sha256, None)
            .await
            .map_err(io::Error::other)?;
        Ok(response.bytes_stream().map_err(io::Error::other))
    }
}

/// A local layer cache operation failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LayerCacheError {
    /// The shared manifest validator rejected the manifest before assembly.
    #[error("invalid layer manifest: {0:?}")]
    InvalidManifest(LayerRejection),
    /// The manifest could not be encoded for its content-addressed tree key.
    #[error("cannot encode layer manifest")]
    ManifestEncoding(#[from] serde_json::Error),
    /// The source failed to open or stream a blob.
    #[error("cannot download layer blob {sha256}")]
    Download {
        /// Content address being requested.
        sha256: Sha256,
        /// Failure returned by the source.
        #[source]
        source: io::Error,
    },
    /// The blob did not match its expected size, digest, or published mode.
    #[error("layer blob {0} failed verification")]
    InvalidBlob(Sha256),
    /// The cache layout does not support hard links or atomic rename.
    #[error("layer cache blobs, trees and staging must share one filesystem")]
    CrossDevice,
    /// Old trees need to be collected before another hard link can be created.
    #[error("layer blob hard link limit reached; collect old trees before retrying")]
    LinkLimit,
    /// Another local filesystem operation failed.
    #[error("layer cache IO error")]
    Io(#[source] io::Error),
}

impl From<io::Error> for LayerCacheError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::CrossesDevices => Self::CrossDevice,
            io::ErrorKind::TooManyLinks => Self::LinkLimit,
            _ => Self::Io(error),
        }
    }
}

/// Holds a shared use lock protecting a published layer tree from local GC.
#[derive(Debug)]
#[must_use = "keep this guard alive for as long as the tree is in use"]
pub struct LayerTree {
    path: PathBuf,
    _use_lock: File,
}

impl LayerTree {
    /// Returns the root of the complete repository, not the layer subdirectory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Counts entries removed by a successful garbage collection.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LayerCacheGc {
    /// Unused trees older than the collection cutoff.
    pub trees: usize,
    /// Blob inodes no longer linked into any tree.
    pub blobs: usize,
}

/// A filesystem cache shared by trusted processes in one execution trust domain.
#[derive(Debug, Clone)]
pub struct LayerCache {
    root: Arc<Path>,
}

impl LayerCache {
    /// Opens or creates the local cache in a directory writable only by trusted users.
    ///
    /// # Errors
    /// Returns an error if the cache directories cannot be opened on one filesystem.
    pub async fn open(root: impl AsRef<Path>) -> Result<Self, LayerCacheError> {
        let root = root.as_ref().to_owned();
        disk(move || {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&root)?;
            let root = root.canonicalize()?;
            let dev = root.metadata()?.dev();
            for name in [BLOBS, TREES, TMP, LOCKS] {
                let path = root.join(name);
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&path)?;
                if path.metadata()?.dev() != dev {
                    return Err(LayerCacheError::CrossDevice);
                }
            }
            Ok(Self { root: root.into() })
        })
        .await
    }

    /// Verifies the manifest, fetches missing blobs, and atomically publishes its tree.
    ///
    /// Keeps assembly and blob publication excluded from garbage collection. The
    /// returned guard protects this tree, not the whole cache, from later collection.
    ///
    /// # Errors
    /// Returns an error if validation, download, blob verification, or a local
    /// filesystem operation fails. Cross-filesystem links are never emulated.
    pub async fn assemble(
        &self,
        manifest: LayerManifest,
        source: &impl LayerBlobSource,
    ) -> Result<LayerTree, LayerCacheError> {
        let exclude_gc = Arc::new(lock(self.lock_path(CACHE_LOCK), LockMode::Shared).await?);
        let local = self.clone();
        let guard = Arc::clone(&exclude_gc);
        let prepared = disk(move || {
            let _exclude_gc = guard;
            manifest
                .validate()
                .map_err(LayerCacheError::InvalidManifest)?;
            let digest = Sha256Hasher::digest(manifest.canonical_bytes()?);
            let key = hex_digest(&digest);
            let path = local.root.join(TREES).join(&key);
            if directory_exists(&path)? {
                return Ok(Prepared::Existing(local.use_tree(&key, path)?));
            }

            let mut missing = Vec::new();
            for entry in &manifest.entries {
                if let Some((sha256, size, mode)) = file_fields(&entry.kind) {
                    let path = local.blob_path(sha256, mode);
                    if !blob_exists(&path, sha256, size, mode)? {
                        missing.push(MissingBlob {
                            sha256: sha256.clone(),
                            size,
                            mode,
                            path,
                        });
                    }
                }
            }
            Ok(Prepared::Missing {
                manifest,
                key,
                path,
                missing,
            })
        })
        .await?;
        let (manifest, key, path, missing) = match prepared {
            Prepared::Existing(tree) => return Ok(tree),
            Prepared::Missing {
                manifest,
                key,
                path,
                missing,
            } => (manifest, key, path, missing),
        };

        for blob in missing {
            self.fetch_blob(blob, source, &exclude_gc).await?;
        }
        let local = self.clone();
        disk(move || {
            let _exclude_gc = exclude_gc;
            local.publish_tree(&manifest, &key, path)
        })
        .await
    }

    /// Collects trees last acquired before `cutoff`, then unreferenced blobs.
    ///
    /// Trees with live use guards are always skipped. Blobs with any remaining
    /// hard links are never evicted or modified.
    ///
    /// # Errors
    /// Returns an error if the cache cannot be locked or files cannot be removed.
    pub async fn gc(&self, cutoff: SystemTime) -> Result<LayerCacheGc, LayerCacheError> {
        let exclude_assembly = lock(self.lock_path(CACHE_LOCK), LockMode::Exclusive).await?;
        let local = self.clone();
        disk(move || {
            let _exclude_assembly = exclude_assembly;
            local.collect(cutoff)
        })
        .await
    }

    async fn fetch_blob(
        &self,
        blob: MissingBlob,
        source: &impl LayerBlobSource,
        exclude_gc: &Arc<File>,
    ) -> Result<(), LayerCacheError> {
        // Stripe only misses to avoid duplicate transfers without growing the
        // lock namespace with every digest the cache has ever seen.
        let stripe = format!("blob-{}", &blob.sha256.as_str()[..2]);
        let download_lock = lock(self.lock_path(stripe), LockMode::Exclusive).await?;
        let tmp = self.root.join(TMP);
        let guard = Arc::clone(exclude_gc);
        let handle = Handle::current();
        let stage = disk(move || {
            let _exclude_gc = guard;
            if blob_exists(&blob.path, &blob.sha256, blob.size, blob.mode)? {
                return Ok(None);
            }
            let (file, path) = tempfile::NamedTempFile::new_in(tmp)?.into_parts();
            Ok(Some((
                blob,
                file,
                PendingPath {
                    path: Some(path),
                    handle,
                },
            )))
        })
        .await?;
        let Some((blob, file, mut temp)) = stage else {
            return Ok(());
        };

        let mut file = tokio::fs::File::from_std(file);
        let verified = download_blob(source, &blob, &mut file).await;
        let guard = Arc::clone(exclude_gc);
        let file = file.into_std().await;
        disk(move || {
            let _exclude_gc = guard;
            let _download_lock = download_lock;
            // Take ownership here so errors also remove the staging name on
            // the blocking pool before returning to the caller.
            let temp = temp
                .path
                .take()
                .expect("staged blob owns its temporary path");
            verified?;
            file.set_permissions(Permissions::from_mode(blob.mode))?;
            file.set_times(FileTimes::new().set_modified(MTIME))?;
            file.sync_all()?;
            match fs::hard_link(&temp, &blob.path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    blob_exists(&blob.path, &blob.sha256, blob.size, blob.mode)?;
                    Ok(())
                }
                Err(error) => Err(error.into()),
            }
        })
        .await
    }

    fn lock_path(&self, name: impl AsRef<Path>) -> PathBuf {
        self.root.join(LOCKS).join(name)
    }

    fn blob_path(&self, sha256: &Sha256, mode: u32) -> PathBuf {
        self.root.join(BLOBS).join(format!("{sha256}.{mode:o}"))
    }

    fn use_tree(&self, key: &str, path: PathBuf) -> Result<LayerTree, LayerCacheError> {
        let file = open_lock(&self.lock_path(key))?;
        // Only GC takes this lock exclusively, and it cannot run under our
        // shared cache lock.
        file.lock_shared()?;
        file.set_times(FileTimes::new().set_modified(SystemTime::now()))?;
        Ok(LayerTree {
            path,
            _use_lock: file,
        })
    }

    fn publish_tree(
        &self,
        manifest: &LayerManifest,
        key: &str,
        path: PathBuf,
    ) -> Result<LayerTree, LayerCacheError> {
        let stage = tempfile::tempdir_in(self.root.join(TMP))?;
        let tree = stage.path().join("tree");
        fs::create_dir(&tree)?;
        for entry in &manifest.entries {
            let dest = tree.join(entry.path.as_str());
            fs::create_dir_all(dest.parent().expect("manifest paths have a parent"))?;
            if let Some((sha256, _, mode)) = file_fields(&entry.kind) {
                fs::hard_link(self.blob_path(sha256, mode), dest)?;
            }
        }
        // No later write through a path in the tree can follow a symlink.
        for entry in &manifest.entries {
            if let LayerEntryKind::Symlink { target } = &entry.kind {
                symlink(target, tree.join(entry.path.as_str()))?;
            }
        }

        // Even an empty tree must not overwrite an existing publication.
        // Serialize only the check and rename, not independent staging work.
        let publish = open_lock(&self.lock_path(PUBLISH_LOCK))?;
        publish.lock()?;
        if !directory_exists(&path)? {
            fs::rename(&tree, &path)?;
        }
        drop(publish);
        self.use_tree(key, path)
    }

    fn collect(&self, cutoff: SystemTime) -> Result<LayerCacheGc, LayerCacheError> {
        let tmp = self.root.join(TMP);
        for entry in fs::read_dir(&tmp)? {
            let entry = entry?;
            let result = match entry.file_type() {
                Ok(kind) if kind.is_dir() => fs::remove_dir_all(entry.path()),
                Ok(_) => fs::remove_file(entry.path()),
                Err(error) => Err(error),
            };
            // A cancelled download may also be unlinking its staging name.
            if let Err(error) = result
                && error.kind() != io::ErrorKind::NotFound
            {
                return Err(error.into());
            }
        }

        let mut report = LayerCacheGc::default();
        for entry in fs::read_dir(self.root.join(TREES))? {
            let entry = entry?;
            let name = entry.file_name();
            if !digest_name(name.as_encoded_bytes()) || !entry.file_type()?.is_dir() {
                continue;
            }
            let use_path = self.lock_path(&name);
            let use_lock = open_lock(&use_path)?;
            match use_lock.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => continue,
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
            if use_lock.metadata()?.modified()? >= cutoff {
                continue;
            }
            let retired = tempfile::tempdir_in(&tmp)?;
            // A process crash during recursive deletion must not leave a
            // partially populated tree at its published content address.
            fs::rename(entry.path(), retired.path().join("tree"))?;
            fs::remove_file(use_path)?;
            retired.close()?;
            report.trees += 1;
        }
        for entry in fs::read_dir(self.root.join(BLOBS))? {
            let entry = entry?;
            let name = entry.file_name();
            let candidate = [b".644", b".755"].iter().any(|suffix| {
                name.as_encoded_bytes()
                    .strip_suffix(suffix.as_slice())
                    .is_some_and(digest_name)
            });
            if candidate {
                let metadata = entry.metadata()?;
                if metadata.is_file() && metadata.nlink() == 1 {
                    fs::remove_file(entry.path())?;
                    report.blobs += 1;
                }
            }
        }
        Ok(report)
    }
}

enum Prepared {
    Existing(LayerTree),
    Missing {
        manifest: LayerManifest,
        key: String,
        path: PathBuf,
        missing: Vec<MissingBlob>,
    },
}

struct MissingBlob {
    sha256: Sha256,
    size: u64,
    mode: u32,
    path: PathBuf,
}

struct PendingPath {
    path: Option<TempPath>,
    handle: Handle,
}

impl Drop for PendingPath {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            // Cancellation may run on the async executor.
            self.handle.spawn_blocking(move || drop(path));
        }
    }
}

async fn download_blob(
    source: &impl LayerBlobSource,
    blob: &MissingBlob,
    file: &mut tokio::fs::File,
) -> Result<(), LayerCacheError> {
    let download_error = |source| LayerCacheError::Download {
        sha256: blob.sha256.clone(),
        source,
    };
    let invalid = || LayerCacheError::InvalidBlob(blob.sha256.clone());
    let stream = source
        .download(&blob.sha256)
        .await
        .map_err(download_error)?;
    pin_mut!(stream);
    let mut remaining = blob.size;
    let mut hasher = Sha256Hasher::new();
    while let Some(bytes) = stream.next().await {
        let bytes = bytes.map_err(download_error)?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(invalid)?;
        hasher.update(&bytes);
        file.write_all(&bytes).await?;
    }
    if remaining != 0 || !matches_sha256(&hasher.finalize(), &blob.sha256) {
        return Err(invalid());
    }
    file.flush().await?;
    Ok(())
}

fn file_fields(kind: &LayerEntryKind) -> Option<(&Sha256, u64, u32)> {
    match kind {
        LayerEntryKind::File { sha256, size } => Some((sha256, *size, 0o644)),
        LayerEntryKind::Exec { sha256, size } => Some((sha256, *size, 0o755)),
        LayerEntryKind::Symlink { .. } | LayerEntryKind::Gitlink => None,
    }
}

fn directory_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(io::Error::other("invalid layer cache tree")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn blob_exists(
    path: &Path,
    sha256: &Sha256,
    size: u64,
    mode: u32,
) -> Result<bool, LayerCacheError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() == size && meta.mode() & 0o7777 == mode => {
            Ok(true)
        }
        Ok(_) => Err(LayerCacheError::InvalidBlob(sha256.clone())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn hex_digest(digest: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(digest.len() * 2);
    for &byte in digest {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 15)]));
    }
    hex
}

fn digest_name(name: &[u8]) -> bool {
    name.len() == 64
        && name
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn open_lock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

#[derive(Clone, Copy)]
enum LockMode {
    Shared,
    Exclusive,
}

async fn lock(path: PathBuf, mode: LockMode) -> Result<File, LayerCacheError> {
    let mut file = disk(move || Ok(open_lock(&path)?)).await?;
    loop {
        // A contended flock must not occupy a blocking worker: the holder may
        // need the same pool to finish a download or publish its tree.
        let (opened, result) = disk(move || {
            let result = match mode {
                LockMode::Shared => file.try_lock_shared(),
                LockMode::Exclusive => file.try_lock(),
            };
            Ok((file, result))
        })
        .await?;
        file = opened;
        match result {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => time::sleep(Duration::from_millis(10)).await,
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
    }
}

async fn disk<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, LayerCacheError> + Send + 'static,
) -> Result<T, LayerCacheError> {
    task::spawn_blocking(work).await.map_err(io::Error::other)?
}
