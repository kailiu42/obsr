use std::{error::Error, fs, os::unix::fs::symlink};

use bytes::Bytes;
use md5::{Digest, Md5};
use obsr_filestore::{
    AppendOutcome, StoreError, Volume, VolumeIdentity, VolumeOptions, VolumePath,
};
use sha2::Sha256;

type TestResult = Result<(), Box<dyn Error>>;

#[tokio::test]
async fn conditional_append_survives_reopen_and_does_not_repeat_bytes() -> TestResult {
    let root = tempfile::tempdir()?;
    let identity = VolumeIdentity::new("repo", 1);
    let options = VolumeOptions {
        max_object_bytes: Some(3),
        ..VolumeOptions::default()
    };
    let file: VolumePath = "incoming/7/1/result".parse()?;
    let empty: VolumePath = "incoming/7/1/empty".parse()?;
    let volume = Volume::open(root.path(), identity.clone(), options).await?;
    assert_eq!(
        volume.append_at(&empty, 0, vec![]).await?,
        AppendOutcome::Appended(0)
    );
    assert!(volume.open_object(&empty).await?.is_empty());
    assert_eq!(
        volume
            .append_at(&file, 1, vec![Bytes::from_static(b"ab")])
            .await?,
        AppendOutcome::OffsetMismatch(0)
    );
    assert!(matches!(
        volume.open_object(&file).await,
        Err(StoreError::NotFound)
    ));
    assert_eq!(
        volume
            .append_at(&file, 0, vec![Bytes::from_static(b"ab")])
            .await?,
        AppendOutcome::Appended(2)
    );
    drop(volume);

    let volume = Volume::open(root.path(), identity, options).await?;
    assert_eq!(
        volume
            .append_at(&file, 0, vec![Bytes::from_static(b"ab")])
            .await?,
        AppendOutcome::OffsetMismatch(2)
    );
    assert!(matches!(
        volume
            .append_at(&file, 2, vec![Bytes::from_static(b"cd")])
            .await,
        Err(StoreError::ObjectTooLarge)
    ));
    assert_eq!(
        volume
            .append_at(&file, 2, vec![Bytes::from_static(b"c")])
            .await?,
        AppendOutcome::Appended(3)
    );
    let info = volume.digest_object(&file).await?;
    let md5: [u8; 16] = Md5::digest(b"abc").into();
    let sha256: [u8; 32] = Sha256::digest(b"abc").into();
    assert_eq!((info.size, info.md5, info.sha256), (3, md5, sha256));
    Ok(())
}

#[tokio::test]
async fn append_rejects_aliases_to_existing_bytes() -> TestResult {
    let root = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let volume = Volume::open(
        root.path(),
        VolumeIdentity::new("repo", 1),
        VolumeOptions::default(),
    )
    .await?;
    let protected = root.path().join("protected");
    fs::write(&protected, b"unchanged")?;
    symlink(&protected, root.path().join("leaf"))?;
    symlink(outside.path(), root.path().join("parent"))?;
    fs::hard_link(&protected, root.path().join("alias"))?;

    for path in ["leaf", "parent/new", "alias"] {
        assert!(matches!(
            volume
                .append_at(&path.parse()?, 9, vec![Bytes::from_static(b"bad")])
                .await,
            Err(StoreError::UnexpectedEntry)
        ));
    }
    assert!(matches!(
        volume.digest_object(&"leaf".parse()?).await,
        Err(StoreError::UnexpectedEntry)
    ));
    assert_eq!(fs::read(protected)?, b"unchanged");
    assert!(!outside.path().join("new").exists());
    Ok(())
}
