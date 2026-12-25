use std::{
    collections::{HashMap, HashSet},
    ops::ControlFlow,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use obsr_filestore::{
    DirectoryEntry, FilesystemUsage, LockedObject, NewObject, ObjectIdentity, ObjectReader,
    ObjectWriter, StoreError, Volume, VolumePath,
};
use obsr_model::types::Sha256;
use obsr_storage_client::cache::{CacheClass, CacheCreation, CacheKey, CacheMetadata};
use sha2::{Digest as _, Sha256 as Hasher};
use tokio::sync::Mutex as AsyncMutex;

use crate::footer::{self, Footer};

const TOUCH_GRANULARITY: Duration = Duration::from_secs(60);
const CLASSES: [CacheClass; 4] = [
    CacheClass::Sstate,
    CacheClass::Download,
    CacheClass::Plan,
    CacheClass::Attribution,
];

/// Immutable, domain-scoped cache objects stored on an exclusive local volume.
#[derive(Clone, Debug)]
pub struct CacheStore {
    volume: Volume,
    accounting: Arc<Accounting>,
}

/// An open cache object. Read at most `metadata.size` bytes to exclude the trailer.
#[derive(Debug)]
pub struct CacheObject {
    pub metadata: CacheMetadata,
    pub file: tokio::fs::File,
}

/// Observed cache entry and its identity for conditional removal.
#[derive(Debug, Clone)]
pub struct CacheCandidate {
    pub key: CacheKey,
    pub metadata: CacheMetadata,
    pub mtime: SystemTime,
    pub allocated_bytes: u64,
    body_size: u64,
    identity: ObjectIdentity,
    address: Address,
}

/// Accounted logical body size and object count for one cache namespace.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CacheUsage {
    pub bytes: u64,
    pub objects: u64,
}

type Namespace = (i64, CacheClass);

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
struct Bucket {
    namespace: Namespace,
    prefix: u8,
}

#[derive(Debug, Clone)]
struct Address {
    bucket: Bucket,
    path: VolumePath,
}

#[derive(Debug)]
struct Accounting {
    usage: Mutex<Usage>,
    initialized: AsyncMutex<bool>,
    gates: [AsyncMutex<()>; 256],
}

#[derive(Debug, Default)]
struct Usage {
    namespaces: HashMap<Namespace, CacheUsage>,
    buckets: HashMap<Bucket, CacheUsage>,
}

impl CacheStore {
    /// Uses a volume opened with the cache shard's identity.
    pub fn new(volume: Volume) -> Self {
        Self {
            volume,
            accounting: Arc::new(Accounting {
                usage: Mutex::default(),
                initialized: AsyncMutex::new(false),
                gates: std::array::from_fn(|_| AsyncMutex::new(())),
            }),
        }
    }

    /// Starts a private cache upload.
    ///
    /// # Errors
    ///
    /// Fails if the volume cannot allocate a staging file.
    pub async fn stage(&self) -> Result<ObjectWriter, StoreError> {
        self.volume.writer().await
    }

    /// Publishes a verified body and its metadata as one immutable object.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Collision`] when the same key holds different content,
    /// or the volume error if staging data cannot be published.
    pub async fn publish(
        &self,
        writer: ObjectWriter,
        key: &CacheKey,
        lease: Option<SystemTime>,
    ) -> Result<CacheCreation, StoreError> {
        let address = Address::new(key)?;
        let info = writer.info();
        let trailer = footer::encode(info.size, info.sha256, key.path().as_str())?;
        let store = self.clone();
        let key = key.clone();
        // Publication and the accounting update must finish together even on client cancellation.
        tokio::spawn(async move {
            let bucket = address.bucket;
            let _gate = store.accounting.gate(bucket).lock().await;
            let existing_address = address.clone();
            let outcome = store
                .volume
                .commit_new_with_trailer(writer, &address.path, trailer, lease, move |object| {
                    match inspect(object.reader(), &key, &existing_address.path)? {
                        Inspection::Valid(found)
                            if found.size == info.size && found.sha256 == info.sha256 =>
                        {
                            touch(&object, bucket.namespace, lease);
                            Ok(true)
                        }
                        Inspection::Valid(_) | Inspection::OtherKey => {
                            report_conflict(&existing_address);
                            Err(StoreError::Collision)
                        }
                        Inspection::Invalid => {
                            report_corruption(&existing_address);
                            Ok(false)
                        }
                    }
                })
                .await?;
            Ok(match outcome {
                NewObject::Created => {
                    store.accounting.adjust(bucket, info.size, true);
                    CacheCreation::Created
                }
                NewObject::Present => CacheCreation::AlreadyPresent,
                NewObject::ReplacedInvalid => {
                    store.recount_bucket(bucket).await?;
                    CacheCreation::Created
                }
            })
        })
        .await?
    }

    /// Opens a validated object and protects it from GC until at least `lease`, if supplied.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] for absent or corrupt objects or an I/O error.
    pub async fn get(
        &self,
        key: &CacheKey,
        lease: Option<SystemTime>,
    ) -> Result<CacheObject, StoreError> {
        self.open(key, Some(lease)).await
    }

    /// Opens a validated object without refreshing its access timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] for absent or corrupt objects or an I/O error.
    pub async fn get_untouched(&self, key: &CacheKey) -> Result<CacheObject, StoreError> {
        self.open(key, None).await
    }

    async fn open(
        &self,
        key: &CacheKey,
        refresh: Option<Option<SystemTime>>,
    ) -> Result<CacheObject, StoreError> {
        let address = Address::new(key)?;
        let namespace = address.bucket.namespace;
        let key = key.clone();
        let path = address.path.clone();
        let (reader, inspection) = self
            .volume
            .with_object(&address.path, move |object| {
                let inspection = inspect(object.reader(), &key, &path)?;
                if let Some(lease) = refresh
                    && matches!(inspection, Inspection::Valid(_))
                {
                    touch(&object, namespace, lease);
                }
                Ok(inspection)
            })
            .await?;
        match inspection {
            Inspection::Valid(footer) => Ok(CacheObject {
                metadata: metadata(&footer)?,
                file: tokio::fs::File::from_std(reader.into_file()),
            }),
            Inspection::OtherKey => Err(StoreError::NotFound),
            Inspection::Invalid => {
                if refresh.is_none() {
                    return Err(StoreError::NotFound);
                }
                report_corruption(&address);
                let store = self.clone();
                tokio::spawn(async move {
                    let _gate = store.accounting.gate(address.bucket).lock().await;
                    let result = async {
                        if store
                            .volume
                            .remove_if_unchanged(&address.path, reader.identity())
                            .await?
                        {
                            store.recount_bucket(address.bucket).await?;
                        }
                        Ok::<_, StoreError>(())
                    }
                    .await;
                    if let Err(error) = result {
                        tracing::warn!(%error, path_hash = address.hash(), "could not clean corrupt cache object");
                    }
                })
                .await?;
                Err(StoreError::NotFound)
            }
        }
    }

    /// Visits validated objects with bounded traversal state.
    ///
    /// The visitor runs on the blocking pool without path or accounting locks.
    ///
    /// # Errors
    ///
    /// Returns volume I/O errors.
    pub async fn scan<T: Send + 'static>(
        &self,
        domain: i64,
        class: CacheClass,
        state: T,
        mut visit: impl FnMut(&mut T, CacheCandidate) -> ControlFlow<()> + Send + 'static,
    ) -> Result<T, StoreError> {
        let namespace = (domain, class);
        self.volume
            .scan_directory(
                namespace_path(namespace)?,
                1,
                state,
                move |state, path, entry| {
                    if let DirectoryEntry::File(reader) = entry
                        && let Some((key, footer, bucket)) = scan_footer(namespace, &path, &reader)?
                    {
                        return Ok(visit(
                            state,
                            CacheCandidate {
                                key,
                                metadata: metadata(&footer)?,
                                mtime: reader.mtime(),
                                allocated_bytes: reader.allocated_bytes(),
                                body_size: footer.size,
                                identity: reader.identity(),
                                address: Address { bucket, path },
                            },
                        ));
                    }
                    Ok(ControlFlow::Continue(()))
                },
            )
            .await
    }

    /// Removes the candidate if no writer or reader changed it after the scan.
    ///
    /// # Errors
    ///
    /// Returns volume I/O errors.
    pub async fn remove_if_unchanged(
        &self,
        candidate: &CacheCandidate,
    ) -> Result<bool, StoreError> {
        let store = self.clone();
        let address = candidate.address.clone();
        let identity = candidate.identity;
        let size = candidate.body_size;
        tokio::spawn(async move {
            let _gate = store.accounting.gate(address.bucket).lock().await;
            let removed = store
                .volume
                .remove_if_unchanged(&address.path, identity)
                .await?;
            if removed {
                store.accounting.adjust(address.bucket, size, false);
            }
            Ok(removed)
        })
        .await?
    }

    /// Accounts for objects already present at startup. Call before starting GC.
    ///
    /// Only mutations sharing a bucket with the current scan are serialized.
    /// Other buckets and reads remain available during initialization.
    ///
    /// # Errors
    ///
    /// Returns volume I/O errors. A subsequent call can retry initialization.
    pub async fn initialize_usage(&self) -> Result<(), StoreError> {
        let mut initialized = self.accounting.initialized.lock().await;
        if *initialized {
            return Ok(());
        }
        let domains = self
            .volume
            .scan_directory("objects".parse()?, 0, Vec::new(), |domains, path, entry| {
                let name = basename(&path);
                if matches!(entry, DirectoryEntry::Directory)
                    && !name.starts_with(['+', '-', '0'])
                    && let Ok(domain) = name.parse::<i64>()
                {
                    domains.push(domain);
                }
                Ok(ControlFlow::Continue(()))
            })
            .await?;
        for domain in domains {
            for class in CLASSES {
                let namespace = (domain, class);
                let prefixes = self
                    .volume
                    .scan_directory(
                        namespace_path(namespace)?,
                        0,
                        Vec::new(),
                        |prefixes, path, entry| {
                            if matches!(entry, DirectoryEntry::Directory) {
                                let prefix = basename(&path);
                                if prefix.len() == 2
                                    && let Ok(parsed) = u8::from_str_radix(prefix, 16)
                                    && prefix
                                        .bytes()
                                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                                {
                                    prefixes.push(parsed);
                                }
                            }
                            Ok(ControlFlow::Continue(()))
                        },
                    )
                    .await?;
                for prefix in prefixes {
                    let bucket = Bucket { namespace, prefix };
                    let _gate = self.accounting.gate(bucket).lock().await;
                    self.recount_bucket(bucket).await?;
                }
            }
        }
        *initialized = true;
        Ok(())
    }

    /// Accounted logical cache usage for one domain and class.
    pub fn usage(&self, domain: i64, class: CacheClass) -> CacheUsage {
        self.accounting
            .usage
            .lock()
            .expect("cache usage lock poisoned")
            .namespaces
            .get(&(domain, class))
            .copied()
            .unwrap_or_default()
    }

    /// Domains with any accounted objects, including those no longer registered in PG.
    pub fn usage_domains(&self) -> Vec<i64> {
        let usage = self
            .accounting
            .usage
            .lock()
            .expect("cache usage lock poisoned");
        usage
            .namespaces
            .keys()
            .map(|&(domain, _)| domain)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect()
    }

    /// Physical filesystem allocation, including non-cache data.
    ///
    /// # Errors
    ///
    /// Returns volume I/O errors.
    pub async fn physical_usage(&self) -> Result<FilesystemUsage, StoreError> {
        self.volume.filesystem_usage().await
    }

    // The caller holds the bucket gate, so a scan replaces its total without racing mutations.
    async fn recount_bucket(&self, bucket: Bucket) -> Result<(), StoreError> {
        let count = self
            .volume
            .scan_directory(
                bucket.path()?,
                0,
                CacheUsage::default(),
                move |count, path, entry| {
                    if let DirectoryEntry::File(reader) = entry
                        && let Some((_, footer, _)) = scan_footer(bucket.namespace, &path, &reader)?
                    {
                        count.bytes += footer.size;
                        count.objects += 1;
                    }
                    Ok(ControlFlow::Continue(()))
                },
            )
            .await?;
        self.accounting
            .usage
            .lock()
            .expect("cache usage lock poisoned")
            .set_bucket(bucket, count);
        Ok(())
    }
}

impl Accounting {
    fn gate(&self, bucket: Bucket) -> &AsyncMutex<()> {
        &self.gates[usize::from(bucket.prefix)]
    }

    fn adjust(&self, bucket: Bucket, size: u64, created: bool) {
        let mut usage = self.usage.lock().expect("cache usage lock poisoned");
        let previous = usage.buckets.get(&bucket).copied().unwrap_or_default();
        let count = if created {
            CacheUsage {
                bytes: previous.bytes + size,
                objects: previous.objects + 1,
            }
        } else {
            CacheUsage {
                bytes: previous.bytes.saturating_sub(size),
                objects: previous.objects.saturating_sub(1),
            }
        };
        usage.set_bucket(bucket, count);
    }
}

impl Usage {
    fn set_bucket(&mut self, bucket: Bucket, count: CacheUsage) {
        let previous = if count.objects == 0 {
            self.buckets.remove(&bucket)
        } else {
            self.buckets.insert(bucket, count)
        }
        .unwrap_or_default();
        let total = self.namespaces.entry(bucket.namespace).or_default();
        total.bytes = total.bytes - previous.bytes + count.bytes;
        total.objects = total.objects - previous.objects + count.objects;
        if total.objects == 0 {
            self.namespaces.remove(&bucket.namespace);
        }
    }
}

impl Address {
    fn new(key: &CacheKey) -> Result<Self, StoreError> {
        let digest = Hasher::digest(key.path().as_str());
        let bucket = Bucket {
            namespace: (key.domain(), key.class()),
            prefix: digest[0],
        };
        let (domain, class) = bucket.namespace;
        let prefix = bucket.prefix;
        let hash = hex::encode(digest);
        let path = format!("objects/{domain}/{}/{prefix:02x}/{hash}", class.as_str()).parse()?;
        Ok(Self { bucket, path })
    }

    fn hash(&self) -> &str {
        basename(&self.path)
    }
}

impl Bucket {
    fn path(self) -> Result<VolumePath, StoreError> {
        let (domain, class) = self.namespace;
        format!("objects/{domain}/{}/{:02x}", class.as_str(), self.prefix).parse()
    }
}

fn namespace_path((domain, class): Namespace) -> Result<VolumePath, StoreError> {
    format!("objects/{domain}/{}", class.as_str()).parse()
}

fn basename(path: &VolumePath) -> &str {
    path.as_str().rsplit('/').next().unwrap_or_default()
}

fn scan_footer(
    namespace @ (domain, class): Namespace,
    path: &VolumePath,
    reader: &ObjectReader,
) -> Result<Option<(CacheKey, Footer, Bucket)>, StoreError> {
    let Some((parent, name)) = path.as_str().rsplit_once('/') else {
        return Ok(None);
    };
    let Some((_, prefix)) = parent.rsplit_once('/') else {
        return Ok(None);
    };
    if prefix.len() != 2 || name.len() != 64 {
        return Ok(None);
    }
    let Some(footer) = footer::read(reader)? else {
        return Ok(None);
    };
    let digest = Hasher::digest(footer.path.as_bytes());
    let mut hex = [0; 64];
    hex::encode_to_slice(&digest[..], &mut hex).map_err(|_| StoreError::InvalidPath)?;
    if name.as_bytes() != hex || prefix.as_bytes() != &hex[..2] {
        return Ok(None);
    }
    let Ok(key) = CacheKey::new(domain, class, &footer.path) else {
        return Ok(None);
    };
    let bucket = Bucket {
        namespace,
        prefix: digest[0],
    };
    Ok(Some((key, footer, bucket)))
}

enum Inspection {
    Valid(Footer),
    OtherKey,
    Invalid,
}

fn inspect(
    reader: &ObjectReader,
    key: &CacheKey,
    path: &VolumePath,
) -> Result<Inspection, StoreError> {
    let Some(footer) = footer::read(reader)? else {
        return Ok(Inspection::Invalid);
    };
    if footer.path == key.path().as_str() {
        return Ok(Inspection::Valid(footer));
    }
    if let Ok(other) = CacheKey::new(key.domain(), key.class(), &footer.path)
        && Address::new(&other)?.path == *path
    {
        return Ok(Inspection::OtherKey);
    }
    Ok(Inspection::Invalid)
}

fn metadata(footer: &Footer) -> Result<CacheMetadata, StoreError> {
    Ok(CacheMetadata {
        size: footer.size,
        sha256: Sha256::try_from(hex::encode(footer.sha256))
            .map_err(|_| StoreError::InvalidPath)?,
    })
}

fn touch(object: &LockedObject<'_>, (domain, class): Namespace, lease: Option<SystemTime>) {
    if let Err(error) = object.touch(SystemTime::now(), lease, TOUCH_GRANULARITY) {
        metrics::counter!(
            "obsr_cachestore_touch_failures_total",
            "domain" => domain.to_string(),
            "class" => class.as_str(),
        )
        .increment(1);
        tracing::warn!(%error, domain, class = class.as_str(), "could not refresh cache object");
    }
}

fn report_conflict(address: &Address) {
    let (domain, class) = address.bucket.namespace;
    metrics::counter!(
        "obsr_cachestore_put_conflicts_total",
        "domain" => domain.to_string(),
        "class" => class.as_str(),
    )
    .increment(1);
    tracing::warn!(
        domain,
        class = class.as_str(),
        path_hash = address.hash(),
        "cache object conflict"
    );
}

fn report_corruption(address: &Address) {
    let (domain, class) = address.bucket.namespace;
    metrics::counter!(
        "obsr_cachestore_corrupt_objects_total",
        "domain" => domain.to_string(),
        "class" => class.as_str(),
    )
    .increment(1);
    tracing::warn!(
        domain,
        class = class.as_str(),
        path_hash = address.hash(),
        "invalid cache object footer"
    );
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use obsr_filestore::{VolumeIdentity, VolumeOptions};
    use tokio::{io::AsyncReadExt as _, task::JoinSet};

    use super::*;

    async fn open_volume(root: &Path) -> Result<CacheStore, StoreError> {
        let volume = Volume::open(
            root,
            VolumeIdentity::new("cache", 1),
            VolumeOptions::default(),
        )
        .await?;
        Ok(CacheStore::new(volume))
    }

    async fn put(
        store: &CacheStore,
        key: &CacheKey,
        body: &[u8],
        lease: Option<SystemTime>,
    ) -> Result<CacheCreation, StoreError> {
        let mut writer = store.stage().await?;
        writer.write_chunk(body).await?;
        store.publish(writer, key, lease).await
    }

    async fn candidates(store: &CacheStore) -> Result<Vec<CacheCandidate>, StoreError> {
        store
            .scan(1, CacheClass::Sstate, Vec::new(), |items, item| {
                items.push(item);
                ControlFlow::Continue(())
            })
            .await
    }

    #[tokio::test]
    async fn same_key_parallel_publication_has_one_winner() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = tempfile::tempdir()?;
        let store = open_volume(root.path()).await?;
        let key = CacheKey::new(1, CacheClass::Sstate, "hash/key")?;
        let mut tasks = JoinSet::new();
        let body = [b"first", b"other"];
        for index in 0..32 {
            let store = store.clone();
            let key = key.clone();
            tasks.spawn(async move { put(&store, &key, body[index % 2], None).await });
        }
        let (mut created, mut identical, mut collisions) = (0, 0, 0);
        while let Some(result) = tasks.join_next().await {
            match result? {
                Ok(CacheCreation::Created) => created += 1,
                Ok(CacheCreation::AlreadyPresent) => identical += 1,
                Err(StoreError::Collision) => collisions += 1,
                Err(error) => return Err(error.into()),
            }
        }
        assert_eq!((created, identical, collisions), (1, 15, 16));
        let CacheObject { metadata, file } = store.get_untouched(&key).await?;
        let mut bytes = Vec::new();
        file.take(metadata.size).read_to_end(&mut bytes).await?;
        assert!(
            body.iter()
                .any(|candidate| candidate.as_slice() == bytes.as_slice())
        );
        assert_eq!(
            metadata.sha256.as_str(),
            hex::encode(Hasher::digest(&bytes))
        );
        assert_eq!(
            store.usage(1, CacheClass::Sstate),
            CacheUsage {
                bytes: 5,
                objects: 1
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn replay_renews_lease_before_stale_candidate_can_be_unlinked()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let store = open_volume(root.path()).await?;
        let key = CacheKey::new(1, CacheClass::Sstate, "state")?;
        let first_lease = SystemTime::now() + Duration::from_secs(3600);
        put(&store, &key, b"data", Some(first_lease)).await?;
        let first = candidates(&store).await?.pop().expect("created object");
        let next_lease = first_lease + Duration::from_secs(1);
        assert_eq!(
            put(&store, &key, b"data", Some(next_lease)).await?,
            CacheCreation::AlreadyPresent
        );
        assert!(!store.remove_if_unchanged(&first).await?);
        let second = candidates(&store).await?.pop().expect("retained object");
        assert!(second.mtime >= next_lease);
        let read_lease = next_lease + Duration::from_secs(1);
        let CacheObject { metadata, file } = store.get(&key, Some(read_lease)).await?;
        assert!(!store.remove_if_unchanged(&second).await?);
        let third = candidates(&store).await?.pop().expect("renewed object");
        assert!(third.mtime >= read_lease);
        assert!(store.remove_if_unchanged(&third).await?);
        assert!(matches!(
            store.get_untouched(&key).await,
            Err(StoreError::NotFound)
        ));
        let mut data = Vec::new();
        file.take(metadata.size).read_to_end(&mut data).await?;
        assert_eq!(data, b"data");
        assert_eq!(store.usage(1, CacheClass::Sstate), CacheUsage::default());
        Ok(())
    }

    #[tokio::test]
    async fn startup_cleans_staging_and_recounts_only_complete_objects()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let store = open_volume(root.path()).await?;
        let valid = CacheKey::new(1, CacheClass::Sstate, "intact/blob")?;
        let broken = CacheKey::new(1, CacheClass::Sstate, "broken/blob")?;
        put(&store, &valid, b"intact", None).await?;
        put(&store, &broken, b"broken", None).await?;
        drop(store);
        let damaged = root.path().join(Address::new(&broken)?.path.as_str());
        fs::OpenOptions::new()
            .write(true)
            .open(&damaged)?
            .set_len(6)?;
        let abandoned = root.path().join(".tmp/abandoned");
        fs::write(&abandoned, b"partial")?;

        let reopened = open_volume(root.path()).await?;
        assert!(!abandoned.exists());
        reopened.initialize_usage().await?;
        assert_eq!(
            reopened.usage(1, CacheClass::Sstate),
            CacheUsage {
                bytes: 6,
                objects: 1
            }
        );
        assert!(matches!(
            reopened.get_untouched(&broken).await,
            Err(StoreError::NotFound)
        ));
        assert!(damaged.exists());
        assert!(matches!(
            reopened.get(&broken, None).await,
            Err(StoreError::NotFound)
        ));
        assert!(!damaged.exists());
        assert_eq!(reopened.get_untouched(&valid).await?.metadata.size, 6);
        assert_eq!(
            put(&reopened, &broken, b"new", None).await?,
            CacheCreation::Created
        );
        assert_eq!(
            reopened.usage(1, CacheClass::Sstate),
            CacheUsage {
                bytes: 9,
                objects: 2
            }
        );
        Ok(())
    }
}
