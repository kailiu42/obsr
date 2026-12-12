use std::{error::Error, fs};

use tempfile::TempDir;

use super::{
    PublishArea, PublishedEntry, SnapshotEntry, SnapshotName, StoreError,
    download::{Target, confirm_current, list_directory, resolve},
};
use crate::{Volume, VolumeIdentity, VolumeOptions};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const REPO: i64 = 41;

async fn initialize() -> TestResult<(TempDir, Volume, PublishArea)> {
    let root = TempDir::new()?;
    let volume = Volume::open(
        root.path(),
        VolumeIdentity::new("repo", "shared-shard"),
        VolumeOptions::default(),
    )
    .await?;
    let area = PublishArea::open(root.path())?;
    Ok((root, volume, area))
}

#[tokio::test]
async fn listing_rejects_a_snapshot_reaped_mid_listing() -> TestResult {
    let (_root, volume, area) = initialize().await?;
    let repo = area.repository(REPO)?;
    let first = SnapshotName::new(1)?;
    let second = SnapshotName::new(2)?;
    let seal = |name, rpm: &str| -> TestResult {
        let stage = repo.stage(name)?;
        fs::write(stage.tree_path().join(rpm), b"rpm")?;
        fs::create_dir(stage.tree_path().join("repodata"))?;
        stage.write_manifest(b"manifest")?;
        stage.seal()?;
        Ok(())
    };
    seal(&first, "a.rpm")?;
    repo.lock().await?.set_current(Some(&first))?;
    let dir = &repo.0.dir;
    let device = repo.device();
    let (resolved, Target::Directory(tree)) = resolve(dir, None, device)? else {
        return Err("expected the root directory".into());
    };
    confirm_current(dir, &resolved, device)?;

    seal(&second, "b.rpm")?;
    let guard = repo.lock().await?;
    guard.set_current(Some(&second))?;
    guard.trash(&SnapshotEntry {
        name: first,
        staged: false,
    })?;
    // Stop the reap after one unlink, while the old tree is still readable.
    fs::remove_file(
        repo.path()
            .join(".trash")
            .join(resolved.as_str())
            .join("tree/a.rpm"),
    )?;
    let partial = list_directory(&tree, device)?;
    assert_eq!(partial.len(), 1);
    assert_eq!(partial[0].name, "repodata");
    assert!(matches!(
        confirm_current(dir, &resolved, device),
        Err(StoreError::NotFound)
    ));
    guard.reap_trash()?;
    drop(guard);

    let PublishedEntry::Directory(entries) = volume.open_published(REPO, None).await? else {
        return Err("expected the new root directory".into());
    };
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, "b.rpm");
    assert_eq!(entries[1].name, "repodata");
    repo.lock().await?.set_current(None)?;
    assert!(matches!(
        confirm_current(dir, &second, device),
        Err(StoreError::NotFound)
    ));
    Ok(())
}

#[tokio::test]
async fn retirement_succeeds_when_a_stale_handle_recreates_the_lock() -> TestResult {
    let (root, _volume, area) = initialize().await?;
    let repo = area.repository(REPO)?;
    let stale = area.repository(REPO)?;
    let guard = repo.lock().await?;
    assert!(guard.remove_if_empty_with(|| {
        assert!(matches!(stale.lock_sync(), Err(StoreError::NotFound)));
    })?);
    assert!(!repo.path().try_exists()?);
    let published = root.path().join("published");
    let mut remaining = fs::read_dir(&published)?;
    let retired = remaining.next().ok_or("missing retired directory")??;
    assert!(remaining.next().is_none());
    assert!(
        retired
            .file_name()
            .to_string_lossy()
            .starts_with(".retired-41-")
    );
    assert!(retired.path().join(".lock").is_file());
    assert!(area.repositories()?.is_empty());
    assert!(fs::read_dir(published)?.next().is_none());
    assert!(area.existing_repository(REPO)?.is_none());
    Ok(())
}
