use std::{fs, path::PathBuf};

use obsr_filestore::{PublishArea, Volume, VolumeIdentity, VolumeOptions};
use proptest::prelude::*;
use tempfile::TempDir;

use super::{
    Authority, Duration, GRACE, References, Result, Selection, SnapshotEntry, SnapshotName,
    SystemTime, UNIX_EPOCH, eligible, sweep,
};

const REPOSITORY: i64 = 42;

fn entry(generation: i64, nonce: u64, staged: bool) -> SnapshotEntry {
    SnapshotEntry {
        name: format!("{generation}-{nonce:016x}")
            .parse()
            .expect("valid test snapshot name"),
        staged,
    }
}

proptest! {
    #[test]
    fn neither_authoritative_nor_visible_snapshot_is_eligible(
        generation in 1..i64::MAX,
        nonce in any::<u64>(),
        pg in any::<bool>(),
    ) {
        let entry = entry(generation, nonce, false);
        let authority = Authority {
            generation: Some(generation + 1),
            snapshot: pg.then(|| entry.name.clone()),
        };
        let references = References { authority: &authority, current: (!pg).then_some(&entry.name) };
        prop_assert!(!eligible(&entry, &references, Some(Duration::ZERO), GRACE));
    }

    #[test]
    fn no_directory_at_or_beyond_the_generation_fence_is_eligible(
        generation in 1..1000i64,
        ahead in 0..1000i64,
        staged in any::<bool>(),
    ) {
        let authority = Authority { generation: Some(generation), snapshot: None };
        let references = References { authority: &authority, current: None };
        let entry = entry(generation + ahead, 0, staged);
        prop_assert!(!eligible(&entry, &references, Some(Duration::ZERO), GRACE));
    }

    #[test]
    fn short_grace_and_clock_rollback_prevent_deletion(
        first_seen in 1..1_000_000u64,
        age in 0..GRACE.as_secs(),
        staged in any::<bool>(),
    ) {
        let authority = Authority { generation: None, snapshot: None };
        let references = References { authority: &authority, current: None };
        let entry = entry(1, 0, staged);
        let observed = Duration::from_secs(first_seen);
        prop_assert!(!eligible(&entry, &references, Some(observed), observed + Duration::from_secs(age)));
        prop_assert!(!eligible(&entry, &references, Some(observed), observed - Duration::from_nanos(1)));
    }
}

struct Fixture {
    root: TempDir,
    repository: PathBuf,
    area: PublishArea,
}

impl Fixture {
    async fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        Volume::open(
            root.path(),
            VolumeIdentity::new("repo", "test"),
            VolumeOptions::default(),
        )
        .await?;
        let repository = root.path().join("published").join(REPOSITORY.to_string());
        fs::create_dir_all(&repository)?;
        let area = PublishArea::open(root.path())?;
        Ok(Self {
            root,
            repository,
            area,
        })
    }

    fn add(&self, entry: &SnapshotEntry) -> Result<()> {
        fs::create_dir_all(self.repository.join(entry.directory_name()).join("tree"))?;
        Ok(())
    }

    fn exists(&self, entry: &SnapshotEntry) -> bool {
        self.repository.join(entry.directory_name()).exists()
    }

    fn reopen(&mut self) -> Result<()> {
        self.area = PublishArea::open(self.root.path())?;
        Ok(())
    }

    async fn set_current(&self, target: Option<&SnapshotName>) -> Result<()> {
        let repo = self
            .area
            .existing_repository(REPOSITORY)?
            .expect("repository exists");
        repo.lock().await?.set_current(target)?;
        Ok(())
    }

    async fn sweep(&self, authority: &Authority, now: SystemTime) -> Result<()> {
        let repo = self
            .area
            .existing_repository(REPOSITORY)?
            .expect("repository exists");
        sweep(&repo.lock().await?, authority, now, Selection::All)
    }
}

#[tokio::test]
async fn sweep_uses_persisted_age_but_preserves_both_references_and_the_fence() -> Result<()> {
    let mut fixture = Fixture::new().await?;
    let pg = entry(1, 11, false);
    let visible = entry(2, 22, false);
    let old = entry(3, 33, false);
    let staged_twin = entry(1, 11, true);
    let staging = entry(4, 44, true);
    let future = entry(5, 55, false);
    for entry in [&pg, &visible, &old, &staged_twin, &staging, &future] {
        fixture.add(entry)?;
    }
    fixture.set_current(Some(&visible.name)).await?;
    let authority = Authority {
        generation: Some(4),
        snapshot: Some(pg.name.clone()),
    };
    let start = UNIX_EPOCH + Duration::from_secs(24 * 60 * 60);
    fixture.sweep(&authority, start).await?;
    fixture.reopen()?;
    fixture
        .sweep(&authority, start + GRACE - Duration::from_nanos(1))
        .await?;
    assert!(fixture.exists(&old) && fixture.exists(&staged_twin));
    fixture.sweep(&authority, start + GRACE).await?;

    assert!(!fixture.exists(&old) && !fixture.exists(&staged_twin));
    for entry in [&pg, &visible, &staging, &future] {
        assert!(
            fixture.exists(entry),
            "sweep removed protected directory {}",
            entry.directory_name(),
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_seal_published_between_sweeps_still_gets_a_full_grace_period() -> Result<()> {
    let fixture = Fixture::new().await?;
    let sealed = entry(1, 7, false);
    fixture.add(&sealed)?;
    let start = UNIX_EPOCH + Duration::from_secs(24 * 60 * 60);
    let publishing = Authority {
        generation: Some(1),
        snapshot: None,
    };
    fixture.sweep(&publishing, start).await?;

    fixture.set_current(Some(&sealed.name)).await?;
    fixture.set_current(None).await?;
    let unpublished = Authority {
        generation: Some(3),
        snapshot: None,
    };
    fixture.sweep(&unpublished, start + GRACE).await?;
    assert!(fixture.exists(&sealed));
    fixture.sweep(&unpublished, start + GRACE * 2).await?;
    assert!(!fixture.exists(&sealed));
    Ok(())
}

#[tokio::test]
async fn a_deleted_repository_reaps_interrupted_trash_and_retires_after_grace() -> Result<()> {
    let fixture = Fixture::new().await?;
    let trashed = entry(1, 1, false);
    let staged = entry(i64::MAX, 2, true);
    fixture.add(&trashed)?;
    fixture.add(&staged)?;
    let repo = fixture
        .area
        .existing_repository(REPOSITORY)?
        .expect("repository exists");
    repo.lock().await?.trash(&trashed)?;
    let authority = Authority {
        generation: None,
        snapshot: None,
    };
    let start = UNIX_EPOCH + Duration::from_secs(24 * 60 * 60);
    fixture.sweep(&authority, start).await?;
    let trash = fixture.repository.join(".trash");
    assert!(!trash.exists() || trash.read_dir()?.next().is_none());
    assert!(fixture.exists(&staged));

    fixture.sweep(&authority, start + GRACE).await?;
    assert!(fixture.area.existing_repository(REPOSITORY)?.is_none());
    Ok(())
}
