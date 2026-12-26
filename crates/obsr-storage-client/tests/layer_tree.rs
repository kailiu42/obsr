#![cfg(all(feature = "layer-tree", unix))]

use std::{
    collections::HashMap,
    fmt::Write as _,
    fs, io,
    os::unix::fs::MetadataExt as _,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _, stream};
use obsr_model::types::Sha256;
use obsr_storage_client::{
    layer_tree::{LayerBlobSource, LayerCache, LayerCacheError, LayerCacheGc},
    v1::layers::{LayerEntry, LayerEntryKind, LayerManifest, TreePath},
};
use sha2::{Digest as _, Sha256 as Sha256Hasher};
use tokio::{sync::Notify, time::timeout};

fn sha256(data: &[u8]) -> Sha256 {
    let mut hex = String::with_capacity(64);
    for byte in Sha256Hasher::digest(data) {
        write!(hex, "{byte:02x}").expect("write to string");
    }
    hex.parse().expect("hex digest")
}

fn blob(path: &str, data: &[u8]) -> LayerEntry {
    LayerEntry {
        path: TreePath::parse(path).expect("valid tree path"),
        kind: LayerEntryKind::File {
            sha256: sha256(data),
            size: data.len() as u64,
        },
    }
}

fn exec(path: &str, data: &[u8]) -> LayerEntry {
    LayerEntry {
        path: TreePath::parse(path).expect("valid tree path"),
        kind: LayerEntryKind::Exec {
            sha256: sha256(data),
            size: data.len() as u64,
        },
    }
}

fn symlink(path: &str, target: &str) -> LayerEntry {
    LayerEntry {
        path: TreePath::parse(path).expect("valid tree path"),
        kind: LayerEntryKind::Symlink {
            target: target.into(),
        },
    }
}

fn manifest(entries: Vec<LayerEntry>) -> LayerManifest {
    LayerManifest {
        version: 1,
        entries,
    }
}

struct Source {
    blobs: HashMap<Sha256, &'static [u8]>,
    downloads: AtomicUsize,
}

impl Source {
    fn new(data: impl IntoIterator<Item = &'static [u8]>) -> Self {
        Self {
            blobs: data.into_iter().map(|data| (sha256(data), data)).collect(),
            downloads: AtomicUsize::new(0),
        }
    }

    fn downloads(&self) -> usize {
        self.downloads.load(Ordering::Relaxed)
    }
}

impl LayerBlobSource for Source {
    async fn download(
        &self,
        sha256: &Sha256,
    ) -> io::Result<impl Stream<Item = io::Result<Bytes>> + Send> {
        self.downloads.fetch_add(1, Ordering::Relaxed);
        let bytes = *self
            .blobs
            .get(sha256)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let (first, last) = bytes.split_at(bytes.len() / 2);
        Ok(stream::iter([
            Ok(Bytes::from_static(first)),
            Ok(Bytes::from_static(last)),
        ]))
    }
}

fn fingerprint(path: &Path) -> (u64, (i64, i64), u64) {
    let meta = fs::metadata(path).expect("source file metadata");
    (meta.ino(), (meta.mtime(), meta.mtime_nsec()), meta.len())
}

fn aggressive_cutoff() -> SystemTime {
    SystemTime::now() + Duration::from_secs(60)
}

#[tokio::test]
async fn new_snapshots_only_fetch_changes_and_preserve_shared_inodes() {
    let dir = tempfile::tempdir().expect("cache parent");
    let cache = LayerCache::open(dir.path()).await.expect("open cache");
    let unchanged = b"unchanged".as_slice();
    let original = b"before".as_slice();
    let changed = b"after".as_slice();
    let modes = b"script".as_slice();
    let source = Source::new([unchanged, original, changed, modes]);

    let first_manifest = manifest(vec![
        blob("meta/changed", original),
        symlink("meta/current", "unchanged"),
        blob("meta/unchanged", unchanged),
        blob("scripts/tool", modes),
    ]);
    let tree_key = first_manifest.tree_key().expect("tree key");
    assert_eq!(
        tree_key,
        sha256(
            &first_manifest
                .canonical_bytes()
                .expect("canonical manifest")
        )
    );
    let first = cache
        .assemble(first_manifest, &source)
        .await
        .expect("first snapshot");
    assert_eq!(
        first.path(),
        dir.path().join("trees").join(tree_key.as_str())
    );
    assert_eq!(source.downloads(), 3);
    // Even a caller's subsequent access to a published blob must not update
    // its mtime, nor may another snapshot chmod the shared inode in place.
    let before = fingerprint(&first.path().join("meta/unchanged"));
    let edited = fingerprint(&first.path().join("meta/changed"));
    let script = fingerprint(&first.path().join("scripts/tool"));
    assert_eq!(before.1, (0, 0));
    assert_eq!(edited.1, before.1);
    assert_eq!(script.1, before.1);
    assert_eq!(
        fs::read(first.path().join("meta/current")).expect("follow relative symlink"),
        unchanged
    );

    let second = cache
        .assemble(
            manifest(vec![
                blob("meta/changed", changed),
                blob("meta/unchanged", unchanged),
                blob("scripts/tool", modes),
            ]),
            &source,
        )
        .await
        .expect("changed snapshot");
    assert_eq!(source.downloads(), 4);
    assert_eq!(fingerprint(&second.path().join("meta/unchanged")), before);
    let after = fingerprint(&second.path().join("meta/changed"));
    assert_ne!(after.0, edited.0);
    assert_ne!(after.2, edited.2);
    assert_eq!(after.1, edited.1);
    assert_eq!(
        fs::read(second.path().join("meta/changed")).expect("new content"),
        changed
    );

    let third = cache
        .assemble(
            manifest(vec![
                blob("meta/changed", changed),
                blob("meta/unchanged", unchanged),
                exec("scripts/tool", modes),
            ]),
            &source,
        )
        .await
        .expect("mode change");
    assert_eq!(source.downloads(), 5);
    let new_script = fingerprint(&third.path().join("scripts/tool"));
    assert_ne!(new_script.0, script.0);
    assert_eq!((new_script.1, new_script.2), (script.1, script.2));
    for (tree, mode) in [(&first, 0o644), (&second, 0o644), (&third, 0o755)] {
        let path = tree.path().join("scripts/tool");
        assert_eq!(
            fs::metadata(&path).expect("script metadata").mode() & 0o777,
            mode
        );
        assert_eq!(fs::read(path).expect("script content"), modes);
    }

    let old_root = first.path().to_owned();
    drop(first);
    let gc = cache
        .gc(aggressive_cutoff())
        .await
        .expect("collect first tree");
    assert_eq!(gc, LayerCacheGc { trees: 1, blobs: 1 });
    assert!(!old_root.exists());
    assert_eq!(fingerprint(&second.path().join("meta/unchanged")), before);
    assert_eq!(fingerprint(&third.path().join("meta/unchanged")), before);
}

#[tokio::test]
async fn simultaneous_assemblies_share_blobs_and_independent_tree_guards() {
    let dir = tempfile::tempdir().expect("cache parent");
    let one = LayerCache::open(dir.path()).await.expect("open cache");
    let two = LayerCache::open(dir.path()).await.expect("open same cache");
    let payload = b"shared".as_slice();
    let source = Source::new([payload]);
    let (first, second, distinct) = tokio::join!(
        one.assemble(manifest(vec![blob("file", payload)]), &source),
        two.assemble(manifest(vec![blob("file", payload)]), &source),
        one.assemble(
            manifest(vec![blob("dir/file", payload), blob("dir/twin", payload)]),
            &source,
        )
    );
    let first = first.expect("first user of tree");
    let second = second.expect("second user of tree");
    let distinct = distinct.expect("other tree");
    assert_eq!(source.downloads(), 1);
    assert_eq!(first.path(), second.path());
    assert_ne!(first.path(), distinct.path());
    let original = fingerprint(&first.path().join("file"));
    assert_eq!(fingerprint(&distinct.path().join("dir/file")), original);
    assert_eq!(fingerprint(&distinct.path().join("dir/twin")), original);

    let root = first.path().to_owned();
    drop(first);
    assert_eq!(
        two.gc(aggressive_cutoff())
            .await
            .expect("collect while in use"),
        LayerCacheGc::default()
    );
    assert_eq!(fingerprint(&second.path().join("file")), original);
    drop(second);
    assert_eq!(
        two.gc(SystemTime::UNIX_EPOCH)
            .await
            .expect("retain recent trees"),
        LayerCacheGc::default()
    );
    assert_eq!(
        two.gc(aggressive_cutoff())
            .await
            .expect("collect unused tree"),
        LayerCacheGc { trees: 1, blobs: 0 }
    );
    assert!(!root.exists());
    assert_eq!(fingerprint(&distinct.path().join("dir/file")), original);
    let rebuilt = one
        .assemble(manifest(vec![blob("file", payload)]), &source)
        .await
        .expect("rebuild using existing blob");
    assert_eq!(source.downloads(), 1);
    assert_eq!(fingerprint(&rebuilt.path().join("file")), original);
    drop((rebuilt, distinct));
    assert_eq!(
        two.gc(aggressive_cutoff())
            .await
            .expect("collect both trees"),
        LayerCacheGc { trees: 2, blobs: 1 }
    );
}

struct BrokenBody;

impl LayerBlobSource for BrokenBody {
    async fn download(
        &self,
        _sha256: &Sha256,
    ) -> io::Result<impl Stream<Item = io::Result<Bytes>> + Send> {
        Ok(stream::iter([
            Ok(Bytes::from_static(b"go")),
            Err(io::ErrorKind::ConnectionReset.into()),
        ]))
    }
}

#[tokio::test]
async fn interrupted_and_bad_downloads_do_not_publish_partial_blobs() {
    let dir = tempfile::tempdir().expect("cache parent");
    let cache = LayerCache::open(dir.path()).await.expect("open cache");
    let payload = b"good".as_slice();
    let snapshot = || manifest(vec![blob("file", payload)]);
    let error = cache
        .assemble(snapshot(), &BrokenBody)
        .await
        .expect_err("interrupted body must fail");
    assert!(matches!(
        error,
        LayerCacheError::Download { source, .. }
            if source.kind() == io::ErrorKind::ConnectionReset
    ));

    for bytes in [b"evil".as_slice(), b"longer".as_slice(), b"go".as_slice()] {
        let source = Source {
            blobs: [(sha256(payload), bytes)].into(),
            downloads: AtomicUsize::new(0),
        };
        let error = cache
            .assemble(snapshot(), &source)
            .await
            .expect_err("mismatched size or digest must fail");
        assert!(matches!(error, LayerCacheError::InvalidBlob(_)));
    }
    for name in ["tmp", "blobs", "trees"] {
        assert_eq!(
            fs::read_dir(dir.path().join(name))
                .expect("cache directory")
                .count(),
            0,
            "{name} was left populated after rejected downloads"
        );
    }
    let source = Source::new([payload]);
    let tree = cache
        .assemble(snapshot(), &source)
        .await
        .expect("retry after interrupted download");
    assert_eq!(source.downloads(), 1);
    assert_eq!(
        fs::read(tree.path().join("file")).expect("verified file"),
        payload
    );
}

#[derive(Default)]
struct PausedSource {
    paused: Notify,
    resume: Notify,
}

impl LayerBlobSource for PausedSource {
    async fn download(
        &self,
        _sha256: &Sha256,
    ) -> io::Result<impl Stream<Item = io::Result<Bytes>> + Send> {
        Ok(
            stream::iter([Ok(Bytes::from_static(b"part"))]).chain(stream::once(async {
                self.paused.notify_one();
                self.resume.notified().await;
                Ok(Bytes::from_static(b"ial"))
            })),
        )
    }
}

#[tokio::test]
async fn gc_excludes_in_flight_assembly_then_skips_the_live_tree() {
    let dir = tempfile::tempdir().expect("cache parent");
    let cache = LayerCache::open(dir.path()).await.expect("open cache");
    let collector = LayerCache::open(dir.path()).await.expect("open same cache");
    let source = PausedSource::default();
    let payload = b"partial";
    let (tree, gc) = tokio::join!(
        cache.assemble(manifest(vec![blob("file", payload)]), &source),
        async {
            source.paused.notified().await;
            assert_eq!(
                fs::read_dir(dir.path().join("trees"))
                    .expect("published trees")
                    .count(),
                0,
                "a consumer must not see an unfinished tree"
            );
            let collection = collector.gc(aggressive_cutoff());
            tokio::pin!(collection);
            assert!(
                timeout(Duration::from_millis(100), &mut collection)
                    .await
                    .is_err()
            );
            source.resume.notify_one();
            collection.await
        },
    );
    let tree = tree.expect("assemble while collector is waiting");
    assert_eq!(gc.expect("finish collection"), LayerCacheGc::default());
    assert_eq!(
        fs::read(tree.path().join("file")).expect("published file"),
        payload
    );
    drop(tree);
    assert_eq!(
        collector
            .gc(aggressive_cutoff())
            .await
            .expect("collect after release"),
        LayerCacheGc { trees: 1, blobs: 1 }
    );
}

#[tokio::test]
async fn cancelling_download_releases_cache_locks_and_allows_retry() {
    let dir = tempfile::tempdir().expect("cache parent");
    let cache = LayerCache::open(dir.path()).await.expect("open cache");
    let paused = PausedSource::default();
    let payload = b"partial".as_slice();
    let snapshot = || manifest(vec![blob("file", payload)]);
    {
        let assembly = cache.assemble(snapshot(), &paused);
        tokio::pin!(assembly);
        tokio::select! {
            result = &mut assembly => panic!("finished before receiving complete body: {result:?}"),
            () = paused.paused.notified() => {}
        }
    }
    let report = timeout(Duration::from_secs(2), cache.gc(aggressive_cutoff()))
        .await
        .expect("cancelled assembly must not retain the cache lock")
        .expect("discard abandoned staging");
    assert_eq!(report, LayerCacheGc::default());
    assert_eq!(
        fs::read_dir(dir.path().join("tmp"))
            .expect("staging directory")
            .count(),
        0
    );

    let source = Source::new([payload]);
    let tree = cache
        .assemble(snapshot(), &source)
        .await
        .expect("download lock released and blob assembled after cancellation");
    assert_eq!(source.downloads(), 1);
    assert_eq!(
        fs::read(tree.path().join("file")).expect("verified file"),
        payload
    );
}
