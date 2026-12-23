use std::{
    convert::Infallible,
    error::Error,
    fs::{self, File, Metadata},
    os::unix::fs::{MetadataExt, symlink},
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use futures_util::{TryStreamExt, poll};
use md5::{Digest, Md5};
use obsr_filestore::{
    MIN_GC_GRACE, ObjectInfo, ObjectReader, StoreError, Volume, VolumeIdentity, VolumeOptions,
    VolumePath, WriteOutcome,
};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::sync::{Barrier, oneshot};

type TestResult = Result<(), Box<dyn Error>>;

fn path(value: &str) -> VolumePath {
    value.parse().expect("test path is valid")
}

fn identity() -> VolumeIdentity {
    VolumeIdentity::new("source", 42)
}

async fn open(root: &TempDir) -> Result<Volume, StoreError> {
    Volume::open(root.path(), identity(), VolumeOptions::default()).await
}

async fn replace(volume: &Volume, path: &VolumePath, bytes: &[u8]) -> Result<(), StoreError> {
    let mut writer = volume.writer().await?;
    writer.write_chunk(bytes).await?;
    writer.commit_replace(path).await
}

async fn publish(
    volume: &Volume,
    dir: &VolumePath,
    name: &str,
    bytes: &[u8],
) -> Result<WriteOutcome, StoreError> {
    let mut writer = volume.writer().await?;
    writer.write_chunk(bytes).await?;
    writer.commit_content_addressed(dir, name).await
}

async fn read_range(
    reader: ObjectReader,
    offset: u64,
    size: u64,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let mut stream = reader.range(offset, size).await?;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.try_next().await? {
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn assert_staging_empty(root: &TempDir) -> std::io::Result<()> {
    assert!(root.path().join(".tmp").read_dir()?.next().is_none());
    Ok(())
}

fn age(root: &Path, path: &VolumePath) -> std::io::Result<()> {
    let old = UNIX_EPOCH + Duration::from_secs(1_000);
    File::open(root.join(path.as_str()))?.set_modified(old)
}

fn ctime(metadata: &Metadata) -> SystemTime {
    UNIX_EPOCH
        + Duration::new(
            metadata
                .ctime()
                .try_into()
                .expect("test files are post-epoch"),
            metadata
                .ctime_nsec()
                .try_into()
                .expect("valid ctime fraction"),
        )
}

// commit_replace sets a precise mtime that can lead the filesystem's coarse ctime.
fn collectible_at(file: &Path) -> std::io::Result<SystemTime> {
    let metadata = fs::metadata(file)?;
    Ok(ctime(&metadata).max(metadata.modified()?) + MIN_GC_GRACE)
}

fn wait_for_fs_tick(root: &Path, previous: SystemTime) -> std::io::Result<()> {
    // Observe the filesystem clock without changing the inode under test.
    let probe = root.join("clock-probe");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        fs::write(&probe, b"tick")?;
        if ctime(&fs::metadata(&probe)?) > previous {
            return Ok(());
        }
        assert!(
            Instant::now() < deadline,
            "filesystem clock did not advance past {previous:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[tokio::test]
async fn exclusive_open_checks_identity_before_cleaning_abandoned_staging() -> TestResult {
    let root = TempDir::new()?;
    let outside = TempDir::new()?;
    let outside_file = outside.path().join("keep");
    fs::write(&outside_file, b"untouched")?;
    let volume = open(&root).await?;
    let stage = root.path().join(".tmp");
    fs::create_dir(stage.join("snapshot"))?;
    fs::write(stage.join("snapshot/blob"), b"partial")?;
    fs::write(stage.join("upload"), b"partial")?;
    symlink(&outside_file, stage.join("link"))?;

    assert!(matches!(open(&root).await, Err(StoreError::Locked)));
    drop(volume);
    assert!(matches!(
        Volume::open(
            root.path(),
            VolumeIdentity::new("repository", 42),
            VolumeOptions::default()
        )
        .await,
        Err(StoreError::InvalidIdentity)
    ));
    assert!(stage.join("upload").exists());

    let _volume = open(&root).await?;
    assert_staging_empty(&root)?;
    assert_eq!(fs::read(&outside_file)?, b"untouched");
    Ok(())
}

#[tokio::test]
async fn content_addressed_link_shares_an_inode_without_overwriting_a_collision() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let base = path("sources/base");
    let link = path("sources/link");
    let collision = path("sources/collision");
    let data = b"unchanged";
    let info = ObjectInfo {
        md5: Md5::digest(data).into(),
        sha256: Sha256::digest(data).into(),
        size: data.len() as u64,
    };
    publish(&volume, &base, "file", data).await?;
    assert_eq!(
        volume
            .link_content_addressed(&base, &link, "file", info)
            .await?,
        WriteOutcome::Created,
    );
    let source_path = base.content_addressed(info.md5, "file")?;
    let link_path = link.content_addressed(info.md5, "file")?;
    assert_eq!(
        fs::metadata(root.path().join(source_path.as_str()))?.ino(),
        fs::metadata(root.path().join(link_path.as_str()))?.ino(),
    );
    assert_eq!(
        volume
            .link_content_addressed(&base, &link, "file", info)
            .await?,
        WriteOutcome::Deduplicated,
    );
    let occupied = collision.content_addressed(info.md5, "file")?;
    replace(&volume, &occupied, b"different").await?;
    assert!(matches!(
        volume
            .link_content_addressed(&base, &collision, "file", info)
            .await,
        Err(StoreError::Collision),
    ));
    assert_eq!(fs::read(root.path().join(occupied.as_str()))?, b"different");
    assert_staging_empty(&root)?;
    Ok(())
}

#[tokio::test]
async fn link_content_addressed_keeps_source_mtime() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let source = path("sources/base");
    let destination = path("sources/link");
    let bytes = b"shared content";
    let info = ObjectInfo {
        md5: Md5::digest(bytes).into(),
        sha256: Sha256::digest(bytes).into(),
        size: bytes.len() as u64,
    };
    publish(&volume, &source, "file", bytes).await?;
    let source_file = root
        .path()
        .join(source.content_addressed(info.md5, "file")?.as_str());
    let destination_file = root
        .path()
        .join(destination.content_addressed(info.md5, "file")?.as_str());
    let original = fs::metadata(&source_file)?;
    let mtime = original.modified()?;
    let mut previous_ctime = ctime(&original);

    for outcome in [WriteOutcome::Created, WriteOutcome::Deduplicated] {
        wait_for_fs_tick(root.path(), previous_ctime)?;
        assert_eq!(
            volume
                .link_content_addressed(&source, &destination, "file", info)
                .await?,
            outcome,
        );
        let source_meta = fs::metadata(&source_file)?;
        let destination_meta = fs::metadata(&destination_file)?;
        assert_eq!(source_meta.ino(), original.ino(), "{outcome:?}");
        assert_eq!(destination_meta.ino(), original.ino(), "{outcome:?}");
        assert_eq!(source_meta.modified()?, mtime, "{outcome:?}");
        assert_eq!(destination_meta.modified()?, mtime, "{outcome:?}");
        let renewed_ctime = ctime(&source_meta);
        assert!(
            renewed_ctime > previous_ctime,
            "{outcome:?} did not renew ctime"
        );
        assert_eq!(ctime(&destination_meta), renewed_ctime, "{outcome:?}");
        previous_ctime = renewed_ctime;
    }
    Ok(())
}

#[tokio::test]
async fn path_validation_and_operations_do_not_follow_links() -> TestResult {
    let root = TempDir::new()?;
    let outside = TempDir::new()?;
    fs::write(outside.path().join("file"), b"outside")?;
    symlink(outside.path(), root.path().join("escape"))?;
    symlink(outside.path().join("file"), root.path().join("leaf"))?;
    let volume = open(&root).await?;

    for invalid in [
        "",
        "/absolute",
        "a//b",
        "a/./b",
        "a/../b",
        "a/",
        "a\0b",
        ".tmp/1",
        ".lock",
        ".obsr-volume",
    ] {
        assert!(
            matches!(invalid.parse::<VolumePath>(), Err(StoreError::InvalidPath)),
            "{invalid:?}"
        );
    }
    assert!(matches!(
        VolumePath::validate_content_addressed_name(&"é".repeat(112)),
        Err(StoreError::InvalidPath)
    ));
    assert_eq!(
        path("sources/pkg")
            .content_addressed([0xab; 16], "x")?
            .as_str(),
        "sources/pkg/abababababababababababababababab-x"
    );

    assert!(matches!(
        Volume::open(
            root.path().join("escape"),
            identity(),
            VolumeOptions::default()
        )
        .await,
        Err(StoreError::UnexpectedEntry)
    ));
    for target in [path("escape/file"), path("leaf")] {
        assert!(matches!(
            volume.open_object(&target).await,
            Err(StoreError::UnexpectedEntry)
        ));
        assert!(matches!(
            volume.object_mtimes(vec![target.clone()]).await,
            Err(StoreError::UnexpectedEntry)
        ));
        assert!(matches!(
            volume.renew(&target).await,
            Err(StoreError::UnexpectedEntry)
        ));
        assert!(matches!(
            replace(&volume, &target, b"inside").await,
            Err(StoreError::UnexpectedEntry)
        ));
    }
    assert_eq!(fs::read(outside.path().join("file"))?, b"outside");
    assert_staging_empty(&root)?;
    Ok(())
}

#[tokio::test]
async fn object_mtimes_match_open_objects_in_input_order() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let first = path("objects/a");
    let second = path("objects/b");
    let third = path("root");
    for (object, mtime) in [
        (&first, UNIX_EPOCH + Duration::from_millis(1_000_250)),
        (&second, UNIX_EPOCH - Duration::from_millis(1_500)),
        (&third, UNIX_EPOCH + Duration::from_secs(2_000)),
    ] {
        replace(&volume, object, b"object").await?;
        File::open(root.path().join(object.as_str()))?.set_modified(mtime)?;
    }

    let paths = vec![second.clone(), first, third, second];
    let mut expected = Vec::with_capacity(paths.len());
    for object in &paths {
        expected.push(volume.open_object(object).await?.mtime());
    }
    assert_eq!(volume.object_mtimes(paths).await?, expected);
    Ok(())
}

#[tokio::test]
async fn object_mtimes_reject_missing_objects_and_directories() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let object = path("objects/present");
    replace(&volume, &object, b"object").await?;

    assert!(matches!(
        volume
            .object_mtimes(vec![object, path("objects/missing")])
            .await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        volume.object_mtimes(vec![path("objects")]).await,
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(volume.object_mtimes(Vec::new()).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn chunks_compute_both_hashes_and_readers_keep_the_original_inode() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let target = path("objects/raw");
    let mut writer = volume.writer().await?;
    writer.write_chunk(b"012").await?;
    writer.write_bytes(Bytes::from_static(b"3456789")).await?;
    let info = writer.info();
    assert_eq!(info.size, 10);
    assert_eq!(info.md5, <[u8; 16]>::from(Md5::digest(b"0123456789")));
    assert_eq!(info.sha256, <[u8; 32]>::from(Sha256::digest(b"0123456789")));
    assert!(matches!(
        volume.open_object(&target).await,
        Err(StoreError::NotFound)
    ));
    writer.commit_replace(&target).await?;
    let original = volume.open_object(&target).await?;
    assert_eq!(original.len(), 10);
    let ino = original.ino();

    let bad_interval = volume.open_object(&target).await?;
    assert!(matches!(
        bad_interval.range(u64::MAX, 10).await,
        Err(StoreError::InvalidRange)
    ));
    let end = volume.open_object(&target).await?;
    assert!(
        read_range(end, 10, 0)
            .await
            .expect("empty range")
            .is_empty()
    );

    replace(&volume, &target, b"abcdefghij").await?;
    let current = volume.open_object(&target).await?;
    assert_ne!(current.ino(), ino);
    assert_eq!(
        read_range(current, 0, 3).await.expect("current object"),
        b"abc"
    );
    let (original, digest) = original.sha256().await?;
    assert_eq!(digest, info.sha256);
    assert_eq!(
        read_range(original, 0, 4).await.expect("original range"),
        b"0123"
    );
    Ok(())
}

#[tokio::test]
async fn dropped_and_over_limit_writes_leave_no_objects() -> TestResult {
    let root = TempDir::new()?;
    let volume = Volume::open(
        root.path(),
        identity(),
        VolumeOptions {
            max_object_bytes: Some(4),
            reserve_free_bytes: 0,
        },
    )
    .await?;
    let target = path("object");
    let mut writer = volume.writer().await?;
    writer.write_chunk(b"ab").await?;
    assert!(matches!(
        writer.write_chunk(b"cde").await,
        Err(StoreError::ObjectTooLarge)
    ));
    assert_staging_empty(&root)?;
    assert!(matches!(
        writer.commit_replace(&target).await,
        Err(StoreError::IncompleteWrite)
    ));

    let mut writer = volume.writer().await?;
    writer.write_chunk(b"abcd").await?;
    drop(writer);
    assert_staging_empty(&root)?;
    assert!(matches!(
        volume.open_object(&target).await,
        Err(StoreError::NotFound)
    ));
    replace(&volume, &target, b"abcd").await?;
    Ok(())
}

#[tokio::test]
async fn unavailable_free_reserve_refuses_new_uploads() -> TestResult {
    let root = TempDir::new()?;
    let volume = Volume::open(
        root.path(),
        identity(),
        VolumeOptions {
            reserve_free_bytes: u64::MAX,
            ..VolumeOptions::default()
        },
    )
    .await?;
    assert!(matches!(
        volume.writer().await,
        Err(StoreError::InsufficientSpace)
    ));
    assert_staging_empty(&root)?;
    Ok(())
}

#[test]
fn a_cancelled_pending_chunk_cannot_be_published() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()?
        .block_on(async {
            let root = TempDir::new()?;
            let volume = open(&root).await?;
            let target = path("object");
            let mut writer = volume.writer().await?;
            writer.write_chunk(b"accepted").await?;

            let (started_tx, started_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started_tx
                    .send(())
                    .expect("test waiting for blocking worker");
                resume_rx
                    .blocking_recv()
                    .expect("test resumes blocking worker");
            });
            started_rx.await?;
            let mut chunk = Box::pin(writer.write_chunk(b"cancelled"));
            assert!(poll!(&mut chunk).is_pending());
            drop(chunk);
            let info = writer.info();
            assert_eq!(info.size, 8);
            assert_eq!(info.md5, <[u8; 16]>::from(Md5::digest(b"accepted")));
            assert_eq!(info.sha256, <[u8; 32]>::from(Sha256::digest(b"accepted")));
            assert!(matches!(
                writer.commit_replace(&target).await,
                Err(StoreError::IncompleteWrite)
            ));
            resume_tx.send(()).expect("blocking worker remains alive");
            blocker.await?;

            // With one blocking thread, this begins after the cancelled append
            // has relinquished its staging file.
            assert!(matches!(
                volume.open_object(&target).await,
                Err(StoreError::NotFound)
            ));
            assert_staging_empty(&root)?;
            Ok(())
        })
}

#[tokio::test]
async fn conditional_replacement_preserves_the_winning_inode() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let target = path("objects/raw");
    replace(&volume, &target, b"original").await?;
    let pinned = volume.open_object(&target).await?.into_file();
    let mut winner = volume.writer().await?;
    winner.write_chunk(b"new bytes").await?;
    let mut stale = volume.writer().await?;
    stale.write_chunk(b"stale bytes").await?;

    assert!(
        winner
            .commit_replace_if_current(&target, pinned.try_clone()?)
            .await?
    );
    let winning_inode = volume.open_object(&target).await?.ino();
    assert!(!stale.commit_replace_if_current(&target, pinned).await?);
    assert_eq!(volume.open_object(&target).await?.ino(), winning_inode);
    assert_eq!(fs::read(root.path().join(target.as_str()))?, b"new bytes");
    assert_staging_empty(&root)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_replacements_never_expose_a_partial_file() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let target = path("replaced");
    let input = (0_u8..16)
        .map(|byte| vec![byte; 12_345])
        .collect::<Vec<_>>();
    let matches_input = input.iter().map(Sha256::digest).collect::<Vec<_>>();
    replace(&volume, &target, &input[0]).await?;
    let start = Arc::new(Barrier::new(input.len() + 1));
    let mut writes = Vec::new();
    for bytes in input {
        let volume = volume.clone();
        let target = target.clone();
        let start = Arc::clone(&start);
        writes.push(tokio::spawn(async move {
            start.wait().await;
            let mut writer = volume.writer().await?;
            writer.write_bytes(bytes.into()).await?;
            writer.commit_replace(&target).await
        }));
    }
    start.wait().await;
    for _ in 0..32 {
        let reader = volume.open_object(&target).await?;
        let len = reader.len();
        let seen = read_range(reader, 0, len)
            .await
            .expect("read committed object");
        assert!(matches_input.contains(&Sha256::digest(&seen)));
    }
    for write in writes {
        write.await??;
    }
    assert_staging_empty(&root)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_deduplication_creates_once_and_rejects_equal_size_collisions() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let dir = path("sources/package");
    let bytes = b"same object";
    let md5 = Md5::digest(bytes).into();
    let start = Arc::new(Barrier::new(16));
    let mut writes = Vec::new();
    for _ in 0..16 {
        let volume = volume.clone();
        let dir = dir.clone();
        let start = Arc::clone(&start);
        writes.push(tokio::spawn(async move {
            start.wait().await;
            let mut writer = volume.writer().await?;
            writer.write_chunk(bytes).await?;
            writer.commit_content_addressed(&dir, "file").await
        }));
    }
    let mut created = 0;
    for write in writes {
        if write.await?? == WriteOutcome::Created {
            created += 1;
        }
    }
    assert_eq!(created, 1);
    let published = dir.content_addressed(md5, "file")?;
    assert_eq!(fs::read(root.path().join(published.as_str()))?, bytes);

    let conflict = dir.content_addressed(md5, "collision")?;
    replace(&volume, &conflict, b"diff object").await?;
    let original = volume.open_object(&conflict).await?;
    assert!(matches!(
        publish(&volume, &dir, "collision", bytes).await,
        Err(StoreError::Collision)
    ));
    assert_eq!(
        fs::read(root.path().join(conflict.as_str()))?,
        b"diff object"
    );
    assert_eq!(original.ino(), volume.open_object(&conflict).await?.ino());
    assert_staging_empty(&root)?;
    Ok(())
}

#[tokio::test]
async fn sha256_publish_validates_uploads_without_replacing_existing_objects() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let object = path("blobs/object");
    let digest = Sha256::digest(b"ab").into();
    let mut wrong = volume.writer().await?;
    wrong.write_chunk(b"ax").await?;
    assert!(matches!(
        wrong.commit_verified_sha256(&object, digest).await,
        Err(StoreError::DigestMismatch)
    ));
    assert!(matches!(
        volume.open_object(&object).await,
        Err(StoreError::NotFound)
    ));

    for outcome in [WriteOutcome::Created, WriteOutcome::Deduplicated] {
        let previous = volume.open_object(&object).await.ok();
        let mut writer = volume.writer().await?;
        writer.write_bytes(Bytes::from_static(b"a")).await?;
        writer.write_chunk(b"b").await?;
        assert_eq!(
            writer.commit_verified_sha256(&object, digest).await?,
            outcome
        );
        if let Some(previous) = previous {
            let current = volume.open_object(&object).await?;
            assert_eq!(current.ino(), previous.ino());
            assert_eq!(current.mtime(), previous.mtime());
        }
    }

    let original = volume.open_object(&object).await?;
    for expected in [digest, Sha256::digest(b"ax").into()] {
        let mut wrong = volume.writer().await?;
        wrong.write_chunk(b"ax").await?;
        let result = wrong.commit_verified_sha256(&object, expected).await;
        if expected == digest {
            assert!(matches!(result, Err(StoreError::DigestMismatch)));
        } else {
            assert!(matches!(result, Err(StoreError::Collision)));
        }
    }
    assert_eq!(fs::read(root.path().join(object.as_str()))?, b"ab");
    assert_eq!(volume.open_object(&object).await?.ino(), original.ino());
    assert_staging_empty(&root)?;
    Ok(())
}

#[tokio::test]
async fn snapshots_hold_old_inodes_and_publish_without_clobbering() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let src = path("source");
    let src_file = path("source/sub/blob");
    let snap1 = path("snapshots/one");
    let snap2 = path("snapshots/two");
    let current = path("snapshots/current");

    replace(&volume, &src_file, b"first").await?;
    fs::create_dir(root.path().join("source/empty"))?;
    volume.snapshot_tree(&src, &snap1).await?;
    let first = volume.open_object(&path("snapshots/one/sub/blob")).await?;
    assert_eq!(first.ino(), volume.open_object(&src_file).await?.ino());
    assert!(root.path().join("snapshots/one/empty").is_dir());
    volume.replace_symlink(&current, &path("one")).await?;
    assert_eq!(volume.read_symlink(&current).await?, "one");
    assert_eq!(
        fs::read(root.path().join("snapshots/current/sub/blob"))?,
        b"first"
    );

    replace(&volume, &src_file, b"second").await?;
    assert!(matches!(
        volume.snapshot_tree(&src, &snap1).await,
        Err(StoreError::AlreadyExists)
    ));
    volume.snapshot_tree(&src, &snap2).await?;
    volume.replace_symlink(&current, &path("two")).await?;
    assert_eq!(
        fs::read(root.path().join("snapshots/current/sub/blob"))?,
        b"second"
    );
    assert_eq!(
        fs::read(root.path().join("snapshots/one/sub/blob"))?,
        b"first"
    );
    assert_ne!(
        first.ino(),
        volume
            .open_object(&path("snapshots/two/sub/blob"))
            .await?
            .ino()
    );
    assert!(matches!(
        volume
            .open_object(&path("snapshots/current/sub/blob"))
            .await,
        Err(StoreError::UnexpectedEntry)
    ));
    assert_staging_empty(&root)?;
    Ok(())
}

#[tokio::test]
async fn snapshot_failure_does_not_publish_a_partial_tree() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    replace(&volume, &path("src/nested/file"), b"data").await?;
    symlink("nested/file", root.path().join("src/link"))?;
    assert!(matches!(
        volume.snapshot_tree(&path("src"), &path("snapshot")).await,
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(!root.path().join("snapshot").exists());
    assert_staging_empty(&root)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_visible_snapshot_already_has_every_file() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let src = root.path().join("source");
    fs::create_dir(&src)?;
    let files = (0..24)
        .map(|index| format!("file-{index}"))
        .collect::<Vec<_>>();
    for file in &files {
        fs::write(src.join(file), file.as_bytes())?;
    }

    let destination = root.path().join("destination");
    let observed = tokio::spawn(async move {
        loop {
            match fs::metadata(&destination) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    tokio::task::yield_now().await;
                }
                Err(error) => return Err(error),
            }
        }
        for file in files {
            assert_eq!(fs::read(destination.join(&file))?, file.as_bytes());
        }
        Ok::<_, std::io::Error>(())
    });
    volume
        .snapshot_tree(&path("source"), &path("destination"))
        .await?;
    observed.await??;
    Ok(())
}

#[tokio::test]
async fn deduplicated_publish_keeps_mtime_and_renews_gc_age() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let dir = path("objects");
    let bytes = b"immutable content";
    let object = dir.content_addressed(Md5::digest(bytes).into(), "blob")?;
    let file = root.path().join(object.as_str());
    assert_eq!(
        publish(&volume, &dir, "blob", bytes).await?,
        WriteOutcome::Created,
    );
    let before = fs::metadata(&file)?;
    let c0 = ctime(&before);
    wait_for_fs_tick(root.path(), c0)?;

    assert_eq!(
        publish(&volume, &dir, "blob", bytes).await?,
        WriteOutcome::Deduplicated,
    );
    let after = fs::metadata(&file)?;
    assert_eq!(after.modified()?, before.modified()?);
    let c1 = ctime(&after);
    assert!(c1 > c0, "deduplication did not renew ctime");

    let midpoint = c0 + c1.duration_since(c0)? / 2;
    let stats = volume
        .sweep(&dir, MIN_GC_GRACE, midpoint + MIN_GC_GRACE, |_| async {
            Ok::<_, Infallible>(false)
        })
        .await?;
    assert_eq!(stats.candidates, 0);

    let stats = volume
        .sweep(&dir, MIN_GC_GRACE, c1 + MIN_GC_GRACE, |_| async {
            Ok::<_, Infallible>(false)
        })
        .await?;
    assert_eq!((stats.candidates, stats.removed), (1, 1));
    assert!(matches!(
        volume.open_object(&object).await,
        Err(StoreError::NotFound)
    ));
    Ok(())
}

#[tokio::test]
async fn sweep_removes_only_old_unreferenced_objects_and_keeps_renewals() -> TestResult {
    let root = TempDir::new()?;
    let outside = TempDir::new()?;
    let volume = open(&root).await?;
    let dir = path("objects");
    let kept = path("objects/nested/referenced");
    let removed = path("objects/orphan");
    let backdated = path("objects/backdated");
    let renewed = dir.content_addressed(Md5::digest(b"bytes").into(), "blob")?;
    replace(&volume, &kept, b"still referenced").await?;
    replace(&volume, &backdated, b"recent ctime").await?;
    publish(&volume, &dir, "blob", b"bytes").await?;
    fs::write(outside.path().join("external"), b"not an object")?;
    age(outside.path(), &path("external"))?;
    symlink(outside.path(), root.path().join("objects/external"))?;
    replace(&volume, &removed, b"orphaned").await?;
    let now = collectible_at(&root.path().join(removed.as_str()))?
        .max(collectible_at(&root.path().join(kept.as_str()))?);
    wait_for_fs_tick(root.path(), now - MIN_GC_GRACE)?;
    // Backdating mtime does not make recently changed metadata collectible.
    age(root.path(), &backdated)?;
    assert_eq!(
        publish(&volume, &dir, "blob", b"bytes").await?,
        WriteOutcome::Deduplicated
    );

    assert!(matches!(
        volume
            .sweep(
                &dir,
                MIN_GC_GRACE - Duration::from_secs(1),
                now,
                |_| async { Ok::<_, Infallible>(false) }
            )
            .await,
        Err(StoreError::GraceTooShort)
    ));
    let stats = volume
        .sweep(&dir, MIN_GC_GRACE, now, |path| async move {
            Ok::<_, Infallible>(path.as_str() == "objects/nested/referenced")
        })
        .await?;
    assert_eq!(
        (stats.candidates, stats.referenced, stats.removed),
        (2, 1, 1)
    );
    assert!(volume.open_object(&kept).await.is_ok());
    assert!(volume.open_object(&renewed).await.is_ok());
    assert!(volume.open_object(&backdated).await.is_ok());
    assert!(matches!(
        volume.open_object(&removed).await,
        Err(StoreError::NotFound)
    ));
    assert_eq!(fs::read(outside.path().join("external"))?, b"not an object");
    Ok(())
}

#[tokio::test]
async fn sweep_retains_an_object_when_its_reference_lookup_fails() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let object = path("objects/orphan");
    replace(&volume, &object, b"keep until known").await?;
    let file = root.path().join(object.as_str());
    let now = collectible_at(&file)?;
    let result = volume
        .sweep(&path("objects"), MIN_GC_GRACE, now, |_| async {
            Err(std::io::Error::other("reference database unavailable"))
        })
        .await;
    assert!(matches!(result, Err(StoreError::Reference(_))));
    assert_eq!(fs::read(file)?, b"keep until known");
    Ok(())
}

#[tokio::test]
async fn renewal_protects_object_from_sweep_without_changing_mtime() -> TestResult {
    let root = TempDir::new()?;
    let volume = open(&root).await?;
    let object = path("objects/blob");
    assert!(matches!(
        volume.renew(&object).await,
        Err(StoreError::NotFound)
    ));
    replace(&volume, &object, b"content").await?;
    let file = root.path().join(object.as_str());
    let before = fs::metadata(&file)?;
    let now = collectible_at(&file)?;
    wait_for_fs_tick(root.path(), now - MIN_GC_GRACE)?;

    volume.renew(&object).await?;
    let after = fs::metadata(&file)?;
    assert_eq!(after.ino(), before.ino());
    assert_eq!(after.modified()?, before.modified()?);
    assert!(ctime(&after) > ctime(&before));
    let stats = volume
        .sweep(&path("objects"), MIN_GC_GRACE, now, |_| async {
            Ok::<_, Infallible>(false)
        })
        .await?;
    assert_eq!(stats.removed, 0);
    assert_eq!(fs::read(file)?, b"content");
    Ok(())
}

#[test]
fn sweep_and_reupload_serialize_the_reference_check_and_publication() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()?
        .block_on(async {
            let root = TempDir::new()?;
            let volume = open(&root).await?;
            let dir = path("objects");
            let bytes = b"orphan";
            let object = dir.content_addressed(Md5::digest(bytes).into(), "file")?;
            publish(&volume, &dir, "file", bytes).await?;
            let file = root.path().join(object.as_str());
            let before = fs::metadata(&file)?;
            let old_ctime = ctime(&before);
            let now = old_ctime + MIN_GC_GRACE;
            wait_for_fs_tick(root.path(), old_ctime)?;
            let mut writer = volume.writer().await?;
            writer.write_chunk(bytes).await?;

            let (entered_tx, entered_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            let check_volume = volume.clone();
            let check_dir = dir.clone();
            let sweep = tokio::spawn(async move {
                let mut channels = Some((entered_tx, resume_rx));
                check_volume
                    .sweep(&check_dir, MIN_GC_GRACE, now, move |_| {
                        let (entered, resume) = channels.take().expect("only one aged object");
                        async move {
                            entered.send(()).expect("test waits for reference check");
                            resume.await.expect("test resumes reference check");
                            Ok::<_, Infallible>(false)
                        }
                    })
                    .await
            });
            entered_rx.await?;
            let mut renew = Box::pin(volume.renew(&object));
            assert!(poll!(&mut renew).is_pending());
            let mut commit = Box::pin(writer.commit_content_addressed(&dir, "file"));
            assert!(poll!(&mut commit).is_pending());
            assert_eq!(
                volume.open_object(&object).await?.mtime(),
                before.modified()?
            );
            assert_eq!(ctime(&fs::metadata(&file)?), old_ctime);
            resume_tx.send(()).expect("reference check remains active");
            assert_eq!(sweep.await??.removed, 1);
            assert!(matches!(renew.await, Err(StoreError::NotFound)));
            assert_eq!(commit.await?, WriteOutcome::Created);
            assert_eq!(fs::read(file)?, bytes);
            Ok(())
        })
}
