use obsr_backend::Backend;
use obsr_backend::diagnostics::v1::{
    DaemonRole, Diagnostics, SourceState, StorageFilter, StorageKind, StoragePressure,
    StorageVolume,
};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_db::testing::TestDb;
use time::OffsetDateTime;

#[tokio::test]
async fn storage_binds_pressure_to_registered_shard_without_exposing_its_location()
-> anyhow::Result<()> {
    let db = TestDb::start().await;
    let mut tx = db.db().pool().begin().await?;
    let source = PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Src,
                name: "private-volume-source",
                internal_url: "http://private-src.test",
                external_url: "https://storage.test/private-source-path",
                default: ShardDefault::Promote,
            },
        )
        .await?;
    let repo = PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Repo,
                name: "private-volume-repo",
                internal_url: "http://private-repo.test",
                external_url: "https://storage.test/private-repo-path",
                default: ShardDefault::Keep,
            },
        )
        .await?;
    tx.commit().await?;

    let token = tempfile::NamedTempFile::new()?;
    let backend = Backend::connect(db.db().clone(), token.path())?;
    let diagnostics = Diagnostics::new(&backend, None, "health");
    let report = StorageVolume {
        role: DaemonRole::Srcstore,
        shard_id: source.id,
        available_bytes: 10,
        reserve_bytes: 11,
        observed_at_unix_seconds: OffsetDateTime::now_utc().unix_timestamp().try_into()?,
    };
    let reports = [
        report,
        StorageVolume {
            // This registered ID belongs to a different storage role.
            shard_id: repo.id,
            ..report
        },
    ];
    let snapshot = diagnostics
        .storage(StorageFilter::default(), None, 2, &reports)
        .await?;
    let source_health = snapshot
        .data
        .iter()
        .find(|shard| shard.shard_id == source.id)
        .unwrap();
    let repo_health = snapshot
        .data
        .iter()
        .find(|shard| shard.shard_id == repo.id)
        .unwrap();
    let capacity = source_health.volume.expect("attributed source volume");
    assert_eq!(capacity.pressure, StoragePressure::BelowReserve);
    assert_eq!(capacity.available_bytes, 10);
    assert_eq!(capacity.reserve_bytes, 11);
    assert_eq!(source_health.source.state, SourceState::Fresh);
    assert_eq!(repo_health.source.state, SourceState::Unavailable);
    assert!(repo_health.volume.is_none());
    assert!(snapshot.partial);

    let response = serde_json::to_string(&snapshot)?;
    for registration in [source, repo] {
        assert!(!response.contains(&registration.name));
        assert!(!response.contains(&registration.internal_url));
        assert!(!response.contains(&registration.external_url));
    }
    let first = diagnostics
        .storage(StorageFilter::default(), None, 1, &reports)
        .await?;
    let cursor = first.next_cursor.expect("more than one registration");
    assert_eq!(cursor, first.data[0].shard_id);
    let second = diagnostics
        .storage(StorageFilter::default(), Some(cursor), 1, &reports)
        .await?;
    assert!(second.next_cursor.is_none());
    assert!(second.data[0].shard_id > cursor);
    let other_kind = match second.data[0].role {
        DaemonRole::Srcstore => StorageKind::Repository,
        _ => StorageKind::Source,
    };
    let mismatch = diagnostics
        .storage(
            StorageFilter {
                kind: Some(other_kind),
                shard_id: Some(second.data[0].shard_id),
            },
            None,
            1,
            &reports,
        )
        .await?;
    assert!(mismatch.data.is_empty());
    Ok(())
}
