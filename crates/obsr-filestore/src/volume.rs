use std::{
    ffi::CStr,
    fs::{File, TryLockError},
    hash::{Hash, Hasher},
    io::{Read, Write},
    os::fd::{AsFd, OwnedFd},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use rustix::{
    fs::{self, AtFlags, CWD, Dev, Dir, FileType, Mode, OFlags, RenameFlags, Stat, StatVfs},
    path::Arg,
};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, OwnedRwLockReadGuard, RwLock};

use crate::{
    StoreError, VolumePath,
    path::{IDENTITY, LOCK, STAGING},
};

const LOCK_STRIPES: usize = 64;
pub(crate) const FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
const DIR_MODE: Mode = FILE_MODE.union(Mode::XUSR);
const NO_FOLLOW: OFlags = OFlags::CLOEXEC.union(OFlags::NOFOLLOW);
const DIR_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(NO_FOLLOW);
pub(crate) const FILE_FLAGS: OFlags = OFlags::NONBLOCK.union(NO_FOLLOW);

/// Per-volume limits for incoming objects.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VolumeOptions {
    /// Maximum bytes in one object, or no maximum when unset.
    pub max_object_bytes: Option<u64>,
    /// Available filesystem bytes to leave for other writes.
    pub reserve_free_bytes: u64,
}

/// Filesystem block usage for the device containing the volume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilesystemUsage {
    /// Bytes currently allocated on the filesystem.
    pub used_bytes: u64,
    /// Total filesystem bytes, including any reserved blocks.
    pub total_bytes: u64,
}

/// Stable identity of the shard that owns a volume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VolumeIdentity {
    kind: String,
    shard: String,
}

impl VolumeIdentity {
    /// Creates an identity from a storage kind and shard identifier.
    pub fn new(kind: impl Into<String>, shard: impl ToString) -> Self {
        Self {
            kind: kind.into(),
            shard: shard.to_string(),
        }
    }

    fn marker(&self) -> Result<String, StoreError> {
        if !valid_identity_component(&self.kind) || !valid_identity_component(&self.shard) {
            return Err(StoreError::InvalidIdentity);
        }
        Ok(format!("obsr-volume-v1\n{}\n{}\n", self.kind, self.shard))
    }
}

pub(crate) fn valid_identity_component(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && !value.chars().any(char::is_control)
}

/// The exclusive primary handle to a local POSIX volume.
///
/// The Pod must have exclusive control of the volume's contents and mount topology.
/// The filesystem lock prevents a second primary opener, but a repository volume
/// can concurrently have a publisher writing its own reserved namespace.
#[derive(Clone, Debug)]
pub struct Volume(pub(crate) Arc<Inner>);

#[derive(Debug)]
pub(crate) struct Inner {
    pub(crate) root: OwnedFd,
    pub(crate) stage: OwnedFd,
    pub(crate) device: Dev,
    pub(crate) options: VolumeOptions,
    pub(crate) tree: Arc<RwLock<()>>,
    pub(crate) space: Mutex<()>,
    _lock: File,
    directories: Mutex<()>,
    paths: [Arc<AsyncMutex<()>>; LOCK_STRIPES],
    sequence: AtomicU64,
}

impl Volume {
    /// Locks an existing volume root, verifies the identity and clears abandoned staging entries.
    ///
    /// # Errors
    ///
    /// Fails if the root is not a real directory, another opener owns it, the
    /// identity differs, staging spans filesystems, or filesystem setup fails.
    pub async fn open(
        root: impl AsRef<Path>,
        identity: VolumeIdentity,
        options: VolumeOptions,
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_owned();
        blocking(move || Self::open_sync(root, identity, options)).await
    }

    fn open_sync(
        path: PathBuf,
        identity: VolumeIdentity,
        options: VolumeOptions,
    ) -> Result<Self, StoreError> {
        let expected = identity.marker()?;
        let root = open_root(&path)?;
        let device = fs::fstat(&root)?.st_dev;
        let lock = fs::openat(
            &root,
            LOCK,
            OFlags::RDWR | OFlags::CREATE | FILE_FLAGS,
            FILE_MODE,
        )?;
        check_regular(&lock, device)?;
        let lock = File::from(lock);
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StoreError::Locked),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }

        let has_identity = match open_regular(&root, IDENTITY, device) {
            Ok(file) => {
                let mut bytes = Vec::with_capacity(expected.len() + 1);
                file.take((expected.len() + 1) as u64)
                    .read_to_end(&mut bytes)?;
                if bytes != expected.as_bytes() {
                    return Err(StoreError::InvalidIdentity);
                }
                true
            }
            Err(StoreError::NotFound) => false,
            Err(err) => return Err(err),
        };

        let stage = ensure_child(&root, STAGING, device)?;
        clear_directory(&stage, device)?;
        if !has_identity {
            let mut marker = new_file(&stage, "identity")?;
            marker.write_all(expected.as_bytes())?;
            marker.sync_all()?;
            fs::renameat_with(&stage, "identity", &root, IDENTITY, RenameFlags::NOREPLACE)?;
        }
        fs::fsync(&root)?;
        fs::fsync(&stage)?;

        Ok(Self(Arc::new(Inner {
            root,
            stage,
            device,
            options,
            tree: Arc::new(RwLock::new(())),
            space: Mutex::new(()),
            _lock: lock,
            directories: Mutex::new(()),
            paths: std::array::from_fn(|_| Arc::new(AsyncMutex::new(()))),
            sequence: AtomicU64::new(0),
        })))
    }

    pub(crate) async fn lock_path(
        &self,
        path: &VolumePath,
    ) -> (OwnedRwLockReadGuard<()>, OwnedMutexGuard<()>) {
        let tree = self.0.tree.clone().read_owned().await;
        let mut hasher = std::hash::DefaultHasher::new();
        path.hash(&mut hasher);
        let stripe = (hasher.finish() % LOCK_STRIPES as u64) as usize;
        let path = self.0.paths[stripe].clone().lock_owned().await;
        (tree, path)
    }

    pub(crate) fn open_directory(&self, path: Option<&str>) -> Result<OwnedFd, StoreError> {
        walk(&self.0.root, path, |dir, name| {
            open_child(dir, name, self.0.device)
        })
    }

    pub(crate) fn ensure_parent(&self, path: &VolumePath) -> Result<OwnedFd, StoreError> {
        // Don't let another publisher observe a newly created parent before
        // the mkdir has been synced by its creator.
        let _directories = self
            .0
            .directories
            .lock()
            .expect("volume directory mutex poisoned");
        walk(&self.0.root, path.split_parent().0, |dir, name| {
            ensure_child(dir, name, self.0.device)
        })
    }

    /// Reports the bytes available to unprivileged writers on this volume.
    ///
    /// # Errors
    ///
    /// Returns an error if the filesystem cannot report available space.
    pub async fn available_bytes(&self) -> Result<u64, StoreError> {
        let volume = self.clone();
        blocking(move || volume.space_info().map(|(_, available)| available)).await
    }

    /// Reports physical filesystem usage without traversing stored objects.
    ///
    /// # Errors
    ///
    /// Returns an error if the filesystem cannot report its usage.
    pub async fn filesystem_usage(&self) -> Result<FilesystemUsage, StoreError> {
        let volume = self.clone();
        blocking(move || {
            let stats = fs::fstatvfs(&volume.0.root)?;
            let block = allocation_unit(&stats);
            Ok(FilesystemUsage {
                used_bytes: stats
                    .f_blocks
                    .saturating_sub(stats.f_bfree)
                    .saturating_mul(block),
                total_bytes: stats.f_blocks.saturating_mul(block),
            })
        })
        .await
    }

    pub(crate) fn check_free_space(&self, offset: u64, length: u64) -> Result<(), StoreError> {
        let reserve = self.0.options.reserve_free_bytes;
        if reserve == 0 {
            return Ok(());
        }
        let (block, available) = self.space_info()?;
        let new_blocks = (offset + length).div_ceil(block) - offset.div_ceil(block);
        let needed = new_blocks.saturating_mul(block);
        if available.saturating_sub(reserve) < needed || available < reserve {
            return Err(StoreError::InsufficientSpace);
        }
        Ok(())
    }

    fn space_info(&self) -> Result<(u64, u64), StoreError> {
        let stats = fs::fstatvfs(&self.0.stage)?;
        let block = allocation_unit(&stats);
        Ok((block, stats.f_bavail.saturating_mul(block)))
    }

    pub(crate) fn next_stage_name(&self) -> String {
        self.0.sequence.fetch_add(1, Ordering::Relaxed).to_string()
    }
}

fn allocation_unit(stats: &StatVfs) -> u64 {
    if stats.f_frsize == 0 {
        stats.f_bsize.max(1)
    } else {
        stats.f_frsize
    }
}

pub(crate) fn open_root(path: &Path) -> Result<OwnedFd, StoreError> {
    if path.as_os_str().is_empty() {
        return Err(StoreError::InvalidPath);
    }
    let start = if path.is_absolute() { "/" } else { "." };
    let mut dir = fs::openat(CWD, start, DIR_FLAGS, Mode::empty())?;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => dir = fs::openat(&dir, name, DIR_FLAGS, Mode::empty())?,
            _ => return Err(StoreError::InvalidPath),
        }
    }
    Ok(dir)
}

pub(crate) fn walk(
    root: &OwnedFd,
    path: Option<&str>,
    mut next: impl FnMut(std::os::fd::BorrowedFd<'_>, &str) -> Result<OwnedFd, StoreError>,
) -> Result<OwnedFd, StoreError> {
    let mut components = path.into_iter().flat_map(|path| path.split('/'));
    let Some(first) = components.next() else {
        return root.try_clone().map_err(StoreError::from);
    };
    let mut dir = next(root.as_fd(), first)?;
    for name in components {
        dir = next(dir.as_fd(), name)?;
    }
    Ok(dir)
}

pub(crate) fn open_child(
    dir: impl AsFd,
    name: impl Arg,
    device: Dev,
) -> Result<OwnedFd, StoreError> {
    let child = fs::openat(dir, name, DIR_FLAGS, Mode::empty())?;
    check_device(&fs::fstat(&child)?, device)?;
    Ok(child)
}

fn ensure_child(dir: impl AsFd, name: &str, device: Dev) -> Result<OwnedFd, StoreError> {
    match open_child(&dir, name, device) {
        Err(StoreError::NotFound) => {
            fs::mkdirat(&dir, name, DIR_MODE)?;
            let child = open_child(&dir, name, device)?;
            fs::fsync(dir)?;
            Ok(child)
        }
        other => other,
    }
}

pub(crate) fn check_device(stat: &Stat, device: Dev) -> Result<(), StoreError> {
    if stat.st_dev != device {
        return Err(StoreError::CrossDevice);
    }
    Ok(())
}

pub(crate) fn entry_type(
    dir: impl AsFd,
    name: impl Arg,
    device: Dev,
) -> Result<FileType, StoreError> {
    let stat = entry_stat(dir, name, device)?;
    Ok(FileType::from_raw_mode(stat.st_mode))
}

pub(crate) fn entry_stat(dir: impl AsFd, name: impl Arg, device: Dev) -> Result<Stat, StoreError> {
    let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    check_device(&stat, device)?;
    Ok(stat)
}

pub(crate) fn check_destination(
    dir: &OwnedFd,
    name: &str,
    device: Dev,
    allowed_type: FileType,
) -> Result<(), StoreError> {
    match entry_type(dir, name, device) {
        Ok(kind) if kind == allowed_type => Ok(()),
        Err(StoreError::NotFound) => Ok(()),
        Ok(_) => Err(StoreError::UnexpectedEntry),
        Err(error) => Err(error),
    }
}

pub(crate) fn check_regular(fd: impl AsFd, device: Dev) -> Result<(), StoreError> {
    let stat = fs::fstat(fd)?;
    check_device(&stat, device)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(StoreError::UnexpectedEntry);
    }
    Ok(())
}

pub(crate) fn open_regular(
    dir: impl AsFd,
    name: impl Arg,
    device: Dev,
) -> Result<File, StoreError> {
    let fd = fs::openat(dir, name, OFlags::RDONLY | FILE_FLAGS, Mode::empty())?;
    check_regular(&fd, device)?;
    Ok(File::from(fd))
}

pub(crate) fn new_file(dir: impl AsFd, name: &str) -> Result<File, StoreError> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | FILE_FLAGS;
    Ok(File::from(fs::openat(dir, name, flags, FILE_MODE)?))
}

pub(crate) fn new_directory(dir: impl AsFd, name: impl Arg) -> Result<(), StoreError> {
    fs::mkdirat(dir, name, DIR_MODE)?;
    Ok(())
}

pub(crate) fn clear_directory(dir: impl AsFd, device: Dev) -> Result<(), StoreError> {
    for entry in Dir::read_from(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if dot_entry(name) {
            continue;
        }
        if entry_type(&dir, name, device)? == FileType::Directory {
            let child = open_child(&dir, name, device)?;
            clear_directory(child, device)?;
            fs::unlinkat(&dir, name, AtFlags::REMOVEDIR)?;
        } else {
            fs::unlinkat(&dir, name, AtFlags::empty())?;
        }
    }
    Ok(())
}

pub(crate) fn dot_entry(name: &CStr) -> bool {
    matches!(name.to_bytes(), b"." | b"..")
}

pub(crate) async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    tokio::task::spawn_blocking(operation).await?
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum StageKind {
    File,
    Directory,
}

#[derive(Debug)]
pub(crate) struct StageEntry {
    pub(crate) volume: Volume,
    pub(crate) name: String,
    kind: StageKind,
    active: bool,
}

impl StageEntry {
    pub(crate) fn new(volume: Volume, name: String, kind: StageKind) -> Self {
        Self {
            volume,
            name,
            kind,
            active: true,
        }
    }

    pub(crate) fn publish(
        &mut self,
        parent: &OwnedFd,
        name: &str,
        flags: RenameFlags,
    ) -> Result<(), StoreError> {
        let stage = &self.volume.0.stage;
        if flags.is_empty() {
            fs::renameat(stage, &self.name, parent, name)?;
        } else {
            fs::renameat_with(stage, &self.name, parent, name, flags)?;
        }
        self.active = false;
        fs::fsync(parent)?;
        fs::fsync(stage)?;
        Ok(())
    }

    fn clear(&self) -> Result<(), StoreError> {
        let stage = &self.volume.0.stage;
        let flags = match self.kind {
            StageKind::File => AtFlags::empty(),
            StageKind::Directory => {
                let dir = open_child(stage, &self.name, self.volume.0.device)?;
                clear_directory(dir, self.volume.0.device)?;
                AtFlags::REMOVEDIR
            }
        };
        fs::unlinkat(stage, &self.name, flags)?;
        Ok(())
    }
}

impl Drop for StageEntry {
    fn drop(&mut self) {
        if self.active
            && let Err(error) = self.clear()
            && !matches!(error, StoreError::NotFound)
        {
            tracing::warn!(%error, staging_entry = %self.name, "could not clean abandoned volume staging entry");
        }
    }
}
