use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, DirBuilder, File, FileTimes, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, Weak},
    time::SystemTime,
};

use anyhow::{Context as _, ensure};
use obsr_proto::{capability::CapabilityToken, worker::v1::BinaryInput};
use obsr_storage_client::worker::{DataPlaneError, InputFile, WorkerDataPlane};
use rustix::{
    fs::{self as rfs, FlockOperation, Mode, OFlags},
    process,
};
use sha2::{Digest, Sha256, digest::Output};
use tempfile::TempDir;
use tokio::{
    sync::{Mutex, watch},
    task,
};

use crate::config::Cache;

const TEMPORARY: &str = ".tmp";
const ARTIFACT: &str = "artifact";
const PRIVATE_DIR: u32 = 0o700;
const READ_ONLY: u32 = 0o444;
const OTHER_WRITE: u32 = 0o022;

type Flight = Mutex<Option<Download>>;

/// A verified binary store shared by all slots on this worker.
pub(crate) struct BinaryCache {
    dir: PathBuf,
    limit: u64,
    index: Mutex<Index>,
    flights: Mutex<HashMap<Box<str>, Weak<Flight>>>,
    _lock: File,
}

/// The validated digest used for the path is the one checked by the data plane.
pub(crate) struct BinaryFile<'a> {
    manifest: &'a BinaryInput,
    input: InputFile,
}

impl BinaryFile<'_> {
    pub(crate) fn name(&self) -> &str {
        &self.manifest.name
    }

    pub(crate) fn filename(&self) -> &str {
        &self.manifest.filename
    }
}

impl<'a> TryFrom<&'a BinaryInput> for BinaryFile<'a> {
    type Error = DataPlaneError;

    fn try_from(manifest: &'a BinaryInput) -> Result<Self, Self::Error> {
        Ok(Self {
            input: InputFile::try_from(manifest)?,
            manifest,
        })
    }
}

struct Download {
    dir: TempDir,
    size: u64,
}

impl BinaryCache {
    /// Exclusively opens the cache, drops abandoned downloads and reapplies the size limit.
    pub(crate) async fn open(config: &Cache) -> anyhow::Result<Self> {
        let dir = config.dir.clone();
        let limit = config.size;
        task::spawn_blocking(move || Self::open_disk(dir, limit))
            .await
            .context("opening binary cache")?
    }

    fn open_disk(dir: PathBuf, limit: u64) -> anyhow::Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(PRIVATE_DIR)
            .create(&dir)?;
        let directory = open_nofollow(&dir, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let metadata = directory.metadata()?;
        let uid = process::geteuid().as_raw();
        ensure!(
            metadata.uid() == uid,
            "binary cache must be owned by the worker"
        );
        // Fresh volume mountpoints may be world-writable. Tighten that mode before
        // trusting any entries; the no-follow descriptor refers to the directory itself.
        if metadata.mode() & OTHER_WRITE != 0 {
            directory.set_permissions(Permissions::from_mode(
                metadata.mode() & 0o7777 & !OTHER_WRITE,
            ))?;
        }
        let lock = File::from(rfs::open(
            dir.join(".lock"),
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )?);
        let metadata = lock.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.nlink() == 1
                && metadata.uid() == uid
                && metadata.mode() & OTHER_WRITE == 0,
            "invalid binary cache lock file"
        );
        rfs::flock(&lock, FlockOperation::NonBlockingLockExclusive)
            .context("acquiring exclusive binary cache lock")?;

        let tmp = dir.join(TEMPORARY);
        match fs::remove_dir_all(&tmp) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("clearing abandoned binary downloads"),
        }
        DirBuilder::new().mode(PRIVATE_DIR).create(&tmp)?;
        let mut index = Index::load(&dir, uid)?;
        index.trim(&dir, limit)?;
        Ok(Self {
            dir,
            limit,
            index: Mutex::new(index),
            flights: Mutex::default(),
            _lock: lock,
        })
    }

    /// Bytes that can still be added to the indexed cache after startup trim.
    pub(crate) async fn remaining_growth(&self) -> u64 {
        let bytes = self.index.lock().await.bytes;
        self.limit
            .saturating_sub(u64::try_from(bytes).unwrap_or(u64::MAX))
    }

    /// The filesystem on which new cache entries are written.
    pub(crate) fn directory(&self) -> &Path {
        &self.dir
    }

    /// Uses an entry only after verifying its SHA-256, or fetches it through the data plane.
    ///
    /// The destination must be a fresh path in the caller's private staging directory.
    pub(crate) async fn materialize(
        &self,
        plane: &WorkerDataPlane,
        cap: &watch::Receiver<CapabilityToken>,
        binary: &BinaryFile<'_>,
        dest: &Path,
    ) -> Result<(), DataPlaneError> {
        let digest = binary.manifest.sha256.as_str();
        let size = binary.manifest.size;
        let flight = self.flight(digest).await;
        let mut downloaded = flight.lock().await;
        let cached = cache_path(&self.dir, digest);

        // Keep the just-downloaded inode available while callers are waiting, even
        // if it is bigger than the cache or another key evicts its cache link.
        let hit = if let Some(download) = downloaded.as_ref() {
            Some(Materialized::stage(
                &download.dir.path().join(ARTIFACT),
                dest,
            )?)
        } else {
            self.stage_hit(digest, &cached, dest).await?
        };
        if let Some(hit) = hit {
            let (matches, actual_size) = hit.check(dest, digest).await?;
            if matches {
                if actual_size != size {
                    return Err(DataPlaneError::Protocol);
                }
                if let Some(download) = downloaded.as_ref() {
                    self.publish(digest, &cached, download).await?;
                }
                metrics::counter!("obsr_worker_cache_hits_total").increment(1);
                return Ok(());
            }
            // The cache is only an optimization. A damaged entry must never be
            // used, but need not fail the job if the storage copy is still sound.
            fs::remove_file(dest)?;
            self.index.lock().await.remove(&self.dir, digest)?;
            *downloaded = None;
        }

        metrics::counter!("obsr_worker_cache_misses_total").increment(1);
        let temp = tempfile::tempdir_in(self.dir.join(TEMPORARY))?;
        let artifact = temp.path().join(ARTIFACT);
        let outcome = plane.download(&binary.input, cap, &artifact).await?;
        metrics::counter!("obsr_worker_download_bytes_total").increment(outcome.size);
        fs::set_permissions(&artifact, Permissions::from_mode(READ_ONLY))?;
        let download = Download {
            dir: temp,
            size: outcome.size,
        };
        self.publish(digest, &cached, &download).await?;
        *downloaded = Some(download);
        Materialized::stage(&artifact, dest)?.finish(dest).await?;
        Ok(())
    }

    async fn flight(&self, digest: &str) -> Arc<Flight> {
        let mut flights = self.flights.lock().await;
        if let Some(flight) = flights.get(digest).and_then(Weak::upgrade) {
            return flight;
        }
        // Prune cancelled and completed flights before growing the table.
        if flights.len() == flights.capacity() {
            flights.retain(|_, flight| flight.strong_count() != 0);
        }
        let flight = Arc::new(Mutex::new(None));
        flights.insert(digest.into(), Arc::downgrade(&flight));
        flight
    }

    async fn stage_hit(
        &self,
        digest: &str,
        cached: &Path,
        dest: &Path,
    ) -> io::Result<Option<Materialized>> {
        // Pin the entry (link or open) before dropping the index lock; eviction
        // can then safely unlink its cache name while the caller verifies it.
        let mut index = self.index.lock().await;
        if !index.by_digest.contains_key(digest) {
            return Ok(None);
        }
        match Materialized::stage(cached, dest) {
            Ok(staged) => {
                staged.mark_used()?;
                index.touch(digest);
                Ok(Some(staged))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && !cached.try_exists()? => {
                index.forget(digest);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    async fn publish(&self, digest: &str, path: &Path, download: &Download) -> io::Result<()> {
        if download.size > self.limit {
            return Ok(());
        }
        let mut index = self.index.lock().await;
        let artifact = download.dir.path().join(ARTIFACT);
        open_nofollow(&artifact, OFlags::RDONLY)?.set_times(used_now())?;
        if index.by_digest.contains_key(digest) {
            index.touch(digest);
            return Ok(());
        }
        let bucket = self.dir.join(&digest[..2]);
        match DirBuilder::new().mode(PRIVATE_DIR).create(&bucket) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&bucket)?;
                if !metadata.is_dir()
                    || metadata.mode() & OTHER_WRITE != 0
                    || metadata.uid() != process::geteuid().as_raw()
                {
                    return Err(io::Error::other("invalid binary cache bucket"));
                }
            }
            Err(error) => return Err(error),
        }
        index.trim(&self.dir, self.limit - download.size)?;
        // No asynchronous cancellation point separates publication and accounting.
        let pending = download.dir.path().join("publish");
        fs::hard_link(artifact, &pending)?;
        if let Err(error) = fs::rename(&pending, path) {
            let _ = fs::remove_file(pending);
            return Err(error);
        }
        index.insert(digest.into(), download.size);
        Ok(())
    }
}

#[derive(Default)]
struct Index {
    by_digest: HashMap<Arc<str>, u64>,
    by_use: BTreeMap<u64, (Arc<str>, u64)>,
    sequence: u64,
    bytes: u128,
}

impl Index {
    fn load(dir: &Path, uid: u32) -> anyhow::Result<Self> {
        let mut files = Vec::new();
        for bucket in fs::read_dir(dir)? {
            let bucket = bucket?;
            let prefix = bucket.file_name();
            let Some(prefix) = prefix.to_str().filter(|name| is_lower_hex(name, 2)) else {
                continue;
            };
            let metadata = fs::symlink_metadata(bucket.path())?;
            ensure!(
                metadata.is_dir() && metadata.uid() == uid && metadata.mode() & OTHER_WRITE == 0,
                "invalid binary cache bucket"
            );
            for file in fs::read_dir(bucket.path())? {
                let file = file?;
                let name = file.file_name();
                let Some(digest) = name
                    .to_str()
                    .filter(|name| is_lower_hex(name, 64) && name.starts_with(prefix))
                else {
                    continue;
                };
                let metadata = fs::symlink_metadata(file.path())?;
                if metadata.is_file() && metadata.uid() == uid && metadata.mode() & 0o222 == 0 {
                    files.push((metadata.modified()?, Arc::from(digest), metadata.len()));
                } else {
                    // Unlink invalid entries without following links.
                    fs::remove_file(file.path())?;
                }
            }
        }
        files.sort_unstable();
        let mut result = Self::default();
        for (_, digest, size) in files {
            result.insert(digest, size);
        }
        Ok(result)
    }

    fn insert(&mut self, digest: Arc<str>, size: u64) {
        self.sequence += 1;
        self.by_digest.insert(Arc::clone(&digest), self.sequence);
        self.by_use.insert(self.sequence, (digest, size));
        self.bytes += u128::from(size);
    }

    fn touch(&mut self, digest: &str) {
        let order = self
            .by_digest
            .get_mut(digest)
            .expect("touching an indexed digest");
        let entry = self
            .by_use
            .remove(order)
            .expect("an indexed digest has an LRU entry");
        self.sequence += 1;
        *order = self.sequence;
        self.by_use.insert(self.sequence, entry);
    }

    fn forget(&mut self, digest: &str) {
        if let Some(order) = self.by_digest.remove(digest) {
            let (_, size) = self
                .by_use
                .remove(&order)
                .expect("an indexed digest has an LRU entry");
            self.bytes -= u128::from(size);
        }
    }

    fn remove(&mut self, dir: &Path, digest: &str) -> io::Result<()> {
        if self.by_digest.contains_key(digest) {
            match fs::remove_file(cache_path(dir, digest)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            self.forget(digest);
        }
        Ok(())
    }

    fn trim(&mut self, dir: &Path, limit: u64) -> io::Result<()> {
        while self.bytes > u128::from(limit) {
            let (_, (digest, _)) = self
                .by_use
                .first_key_value()
                .expect("a nonempty cache has an LRU entry");
            let digest = Arc::clone(digest);
            self.remove(dir, &digest)?;
        }
        Ok(())
    }
}

enum Materialized {
    Linked(File),
    Copy(File),
}

impl Materialized {
    fn stage(source: &Path, dest: &Path) -> io::Result<Self> {
        match fs::hard_link(source, dest) {
            Ok(()) => Ok(Self::Linked(open_artifact(dest)?.0)),
            Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
                Ok(Self::Copy(open_artifact(source)?.0))
            }
            Err(error) => Err(error),
        }
    }

    fn mark_used(&self) -> io::Result<()> {
        match self {
            Self::Linked(file) | Self::Copy(file) => file.set_times(used_now()),
        }
    }

    async fn check(self, dest: &Path, digest: &str) -> io::Result<(bool, u64)> {
        let (file, copy_path) = match self {
            Self::Linked(file) => (file, None),
            Self::Copy(file) => (file, Some(dest.to_owned())),
        };
        let (actual, size) = disk(move || {
            let mut copy = copy_path.map(File::create_new).transpose()?;
            let (actual, size) = digest_reader::<Sha256>(file, |bytes| {
                if let Some(copy) = copy.as_mut() {
                    copy.write_all(bytes)?;
                }
                Ok(())
            })?;
            if let Some(copy) = copy {
                copy.set_permissions(Permissions::from_mode(READ_ONLY))?;
            }
            Ok((actual, size))
        })
        .await?;
        Ok((digest_eq(&actual, digest), size))
    }

    async fn finish(self, dest: &Path) -> io::Result<()> {
        if let Self::Copy(mut file) = self {
            let dest = dest.to_owned();
            disk(move || {
                let mut copy = File::create_new(dest)?;
                io::copy(&mut file, &mut copy)?;
                copy.set_permissions(Permissions::from_mode(READ_ONLY))
            })
            .await?;
        }
        Ok(())
    }
}

fn cache_path(dir: &Path, digest: &str) -> PathBuf {
    dir.join(&digest[..2]).join(digest)
}

fn open_nofollow(path: &Path, flags: OFlags) -> io::Result<File> {
    rfs::open(
        path,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(Into::into)
}

fn open_artifact(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let file = open_nofollow(path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.mode() & 0o222 != 0 {
        return Err(io::Error::other("invalid binary cache entry"));
    }
    Ok((file, metadata))
}

/// Replaces a staged package's shared inode without writing through any existing link.
pub(super) fn detach_artifact(path: &Path) -> io::Result<()> {
    let (mut file, metadata) = open_artifact(path)?;
    if metadata.nlink() <= 1 {
        return Ok(());
    }
    let directory = path
        .parent()
        .expect("staged package has a parent directory");
    let mut copy = tempfile::NamedTempFile::new_in(directory)?;
    io::copy(&mut file, copy.as_file_mut())?;
    copy.as_file()
        .set_permissions(Permissions::from_mode(READ_ONLY))?;
    copy.persist(path)?;
    Ok(())
}

fn used_now() -> FileTimes {
    FileTimes::new().set_modified(SystemTime::now())
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) async fn disk<T: Send + 'static>(
    run: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    task::spawn_blocking(run)
        .await
        .map_err(|_| io::Error::other("input file task failed"))?
}

pub(super) fn digest_reader<D: Digest>(
    mut file: File,
    mut consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<(Output<D>, u64)> {
    let mut digest = D::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => {
                let bytes = &buf[..read];
                consume(bytes)?;
                digest.update(bytes);
                size += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok((digest.finalize(), size))
}

pub(super) fn digest_eq(actual: &[u8], expected: &str) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    expected.len() == actual.len() * 2
        && actual
            .iter()
            .zip(expected.as_bytes().as_chunks::<2>().0)
            .all(|(&byte, &pair)| {
                pair == [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xf)]]
            })
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::symlink, time::Duration};

    use obsr_storage_client::worker::TrustedOrigins;

    use super::*;

    const ALPHA: &str = "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8";
    const BETA: &str = "f44e64e75f3948e9f73f8dfa94721c4ce8cbb4f265c4790c702b2d41cfbf2753";
    const GAMMA: &str = "be9d587defa1f0c09ef49eb17e206983a5f8f8289e4281860bd0ee5a19592c67";

    fn seed(dir: &Path, digest: &str, data: &[u8], age: u64) -> PathBuf {
        let path = cache_path(dir, digest);
        fs::create_dir(dir.join(&digest[..2])).expect("create cache shard");
        let mut file = File::create(&path).expect("create cache entry");
        file.write_all(data).expect("seed cache entry");
        file.set_times(
            FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(age)),
        )
        .expect("set deterministic LRU timestamp");
        file.set_permissions(Permissions::from_mode(READ_ONLY))
            .expect("protect cache entry");
        path
    }

    #[test]
    fn startup_locks_the_cache_and_evicts_oldest_persisted_entries() {
        let dir = tempfile::tempdir().expect("cache directory");
        let old = seed(dir.path(), ALPHA, b"alpha", 1);
        let new = seed(dir.path(), BETA, b"beta", 2);
        let abandoned = dir.path().join(TEMPORARY).join("interrupted");
        fs::create_dir_all(&abandoned).expect("seed abandoned transfer");

        let cache = BinaryCache::open_disk(dir.path().to_owned(), 5).expect("open cache");
        assert!(!old.exists());
        assert_eq!(fs::read(&new).expect("retained entry"), b"beta");
        assert!(!abandoned.exists());
        assert!(BinaryCache::open_disk(dir.path().to_owned(), 0).is_err());
        assert!(
            new.exists(),
            "a second daemon did not evict a live daemon's entry"
        );
        drop(cache);
        BinaryCache::open_disk(dir.path().to_owned(), 0).expect("released cache lock");
        assert!(!new.exists());
    }

    #[tokio::test]
    async fn cache_hit_protects_the_recent_entry_from_eviction() {
        let dir = tempfile::tempdir().expect("cache directory");
        let alpha = seed(dir.path(), ALPHA, b"alpha", 1);
        let beta = seed(dir.path(), BETA, b"beta", 2);
        let cache = BinaryCache::open_disk(dir.path().to_owned(), 10).expect("open cache");
        let root = tempfile::tempdir_in(dir.path()).expect("a build root on the same filesystem");
        let path = root.path().join("alpha.rpm");
        let hit = cache
            .stage_hit(ALPHA, &alpha, &path)
            .await
            .expect("stage hit")
            .expect("cached alpha");
        assert_eq!(
            hit.check(&path, ALPHA).await.expect("verify cached alpha"),
            (true, 5)
        );
        let original = fs::metadata(&alpha).expect("cache inode");
        let staged = fs::metadata(&path).expect("build inode");
        assert_eq!(
            (original.dev(), original.ino()),
            (staged.dev(), staged.ino())
        );

        let temp = tempfile::tempdir_in(dir.path().join(TEMPORARY)).expect("download location");
        let payload = temp.path().join(ARTIFACT);
        fs::write(&payload, b"gamma").expect("fixture bytes of a verified download");
        fs::set_permissions(payload, Permissions::from_mode(READ_ONLY))
            .expect("protect verified bytes");
        let gamma = cache_path(dir.path(), GAMMA);
        cache
            .publish(GAMMA, &gamma, &Download { dir: temp, size: 5 })
            .await
            .expect("publish verified download");
        assert!(!beta.exists(), "the less recently used binary was evicted");
        assert_eq!(fs::read(gamma).expect("new cache entry"), b"gamma");
        assert_eq!(fs::read(alpha).expect("recent cache hit"), b"alpha");
        assert_eq!(fs::read(path).expect("materialized binary"), b"alpha");
    }

    #[tokio::test]
    async fn exposed_package_writes_cannot_change_the_cache_or_another_slot() {
        let dir = tempfile::tempdir().expect("cache directory");
        let shared = seed(dir.path(), ALPHA, b"alpha", 1);
        let first = tempfile::tempdir_in(dir.path()).expect("first build root");
        let second = tempfile::tempdir_in(dir.path()).expect("second build root");
        let exposed = first.path().join("alpha.rpm");
        let other = second.path().join("alpha.rpm");
        for path in [&exposed, &other] {
            Materialized::stage(&shared, path)
                .expect("stage a cached package on the same filesystem")
                .finish(path)
                .await
                .expect("materialize a cached package");
        }

        let packages = BTreeMap::from([("alpha".into(), exposed.clone())]);
        crate::inputs::isolate_packages(&packages)
            .await
            .expect("prepare exposed archives");
        assert_eq!(fs::read(&exposed).expect("isolated archive"), b"alpha");
        assert_eq!(
            fs::metadata(&exposed).expect("isolated permissions").mode() & 0o222,
            0
        );
        fs::set_permissions(&exposed, Permissions::from_mode(0o644))
            .expect("change permissions on this slot's archive");
        fs::write(exposed, b"changed").expect("update this slot's archive");

        assert_eq!(fs::read(shared).expect("cache entry"), b"alpha");
        assert_eq!(fs::read(other).expect("other slot's archive"), b"alpha");
    }

    #[tokio::test]
    async fn corrupted_hit_and_rejected_download_never_materialize_a_binary() {
        let dir = tempfile::tempdir().expect("cache directory");
        let corrupt = seed(dir.path(), ALPHA, b"omega", 1);
        let cache = BinaryCache::open_disk(dir.path().to_owned(), 10).expect("open cache");
        let root = tempfile::tempdir_in(dir.path()).expect("build root");
        let dest = root.path().join("alpha.rpm");
        let plane = WorkerDataPlane::builder(
            TrustedOrigins::new(["https://store.example"]).expect("trusted origin"),
        )
        .build()
        .expect("data plane for a URL that is rejected before networking");
        let (_, cap) = watch::channel(
            CapabilityToken::try_from("obsrcap.v1.test-token".to_owned()).expect("capability"),
        );
        let manifest = BinaryInput {
            sha256: ALPHA.to_owned(),
            size: 5,
            url: "https://untrusted.example/alpha.rpm".to_owned(),
            ..BinaryInput::default()
        };
        let binary = BinaryFile::try_from(&manifest).expect("valid manifest");

        assert!(matches!(
            cache.materialize(&plane, &cap, &binary, &dest).await,
            Err(DataPlaneError::UntrustedUrl)
        ));
        assert!(
            !corrupt.exists(),
            "the bad cache entry was rejected rather than indexed again"
        );
        assert!(
            !dest.exists(),
            "the build cannot consume the corrupted bytes"
        );
        assert!(
            fs::read_dir(dir.path().join(TEMPORARY))
                .expect("download staging")
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn copy_fallback_preserves_bytes_and_read_only_mode() {
        let dir = tempfile::tempdir().expect("cache directory");
        let source = seed(dir.path(), ALPHA, b"alpha", 1);
        let dest = dir.path().join("alpha.rpm");
        let copy = Materialized::Copy(File::open(&source).expect("pinned source descriptor"));
        fs::remove_file(source).expect("cache entry evicted while the descriptor is pinned");
        assert_eq!(
            copy.check(&dest, ALPHA)
                .await
                .expect("verify the copied bytes"),
            (true, 5)
        );
        assert_eq!(fs::read(&dest).expect("copied package"), b"alpha");
        assert_eq!(
            fs::metadata(&dest).expect("copy permissions").mode() & 0o222,
            0
        );
    }

    #[test]
    fn cache_bucket_cannot_redirect_files_outside_the_cache() {
        let dir = tempfile::tempdir().expect("cache directory");
        let outside = tempfile::tempdir().expect("another directory");
        symlink(outside.path(), dir.path().join(&ALPHA[..2])).expect("seed an unsafe bucket");
        assert!(BinaryCache::open_disk(dir.path().to_owned(), 10).is_err());
        assert!(
            fs::read_dir(outside.path())
                .expect("untouched external directory")
                .next()
                .is_none()
        );
    }
}
