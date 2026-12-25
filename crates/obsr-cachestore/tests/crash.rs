use std::{path::Path, process::Stdio, time::Duration};

use obsr_cachestore::CacheStore;
use obsr_filestore::{StoreError, Volume, VolumeIdentity, VolumeOptions};
use obsr_storage_client::cache::{CacheClass, CacheCreation, CacheKey};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader},
    process::Command,
    time::timeout,
};

const CRASH_DIR: &str = "OBSR_CACHE_CRASH_TEST_DIR";
const READY: &str = "cache staged; safe to kill";
const WAIT: Duration = Duration::from_secs(5);

async fn open(path: &Path) -> CacheStore {
    CacheStore::new(
        Volume::open(
            path,
            VolumeIdentity::new("cache", "crash-test"),
            VolumeOptions::default(),
        )
        .await
        .expect("open cache volume"),
    )
}

fn key(name: &str) -> CacheKey {
    CacheKey::new(1, CacheClass::Sstate, name).expect("cache key")
}

#[tokio::test]
#[ignore = "the crash recovery test runs this helper in a subprocess"]
async fn crash_child() {
    let root = std::env::var_os(CRASH_DIR).expect("test volume");
    let store = open(Path::new(&root)).await;
    let mut saved = store.stage().await.expect("stage committed value");
    saved
        .write_chunk(b"complete")
        .await
        .expect("write committed value");
    assert_eq!(
        store
            .publish(saved, &key("committed"), None)
            .await
            .expect("publish"),
        CacheCreation::Created
    );
    let mut partial = store.stage().await.expect("stage partial value");
    partial
        .write_chunk(b"partial")
        .await
        .expect("write partial value");
    println!("{READY}");
    std::future::pending::<()>().await;
    drop(partial);
}

#[tokio::test]
async fn process_kill_does_not_publish_staging() {
    let root = tempfile::tempdir().expect("create volume directory");
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--ignored", "--exact", "crash_child", "--nocapture"])
        .env(CRASH_DIR, root.path())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn cache writer process");
    let mut lines = BufReader::new(child.stdout.take().expect("child stdout")).lines();
    timeout(WAIT, async {
        while let Some(line) = lines.next_line().await.expect("read child status") {
            if line.contains(READY) {
                return;
            }
        }
        panic!("child exited before staging an object");
    })
    .await
    .expect("child stages object");
    child.kill().await.expect("kill writer before publication");
    let store = open(root.path()).await;
    let saved = store
        .get(&key("committed"), None)
        .await
        .expect("published value survived");
    let mut body = Vec::new();
    saved
        .file
        .take(saved.metadata.size)
        .read_to_end(&mut body)
        .await
        .expect("read published body");
    assert_eq!(body, b"complete");
    assert!(matches!(
        store.get(&key("partial"), None).await,
        Err(StoreError::NotFound)
    ));
    let mut replacement = store.stage().await.expect("stage after recovery");
    replacement
        .write_chunk(b"replacement")
        .await
        .expect("write after recovery");
    assert_eq!(
        store
            .publish(replacement, &key("partial"), None)
            .await
            .expect("publish after recovery"),
        CacheCreation::Created
    );
}
