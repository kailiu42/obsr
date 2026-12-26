#![cfg(feature = "testing")]

use obsr_db::build::meta::{
    BuildMeta, BuildMetaContents, BuildMetaRepository, INLINE_META_LIMIT, PgBuildMeta, delete_if,
    meta_md5,
};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository};
use obsr_db::build::{BuildError, Target};
use obsr_db::testing::TestDb;
use obsr_model::types::{Attempt, JobId, MultibuildName};
use sqlx::PgPool;

async fn target(pool: &PgPool) -> Target {
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(pool)
    .await
    .expect("seed shard assignments");
    let repository_id = sqlx::query_scalar(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Build', src.id, repo.id
             FROM storage_shards src CROSS JOIN storage_shards repo
             WHERE src.kind = 'src' AND repo.kind = 'repo'
             RETURNING id
         )
         INSERT INTO repositories (project_id, name)
         SELECT id, 'standard' FROM project RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create a build repository");
    Target {
        repository_id,
        arch: "x86_64".parse().expect("valid architecture"),
    }
}

#[tokio::test]
async fn build_meta_batches_are_target_scoped() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let target = target(pool).await;
    let other_arch = Target {
        repository_id: target.repository_id,
        arch: "aarch64".parse().expect("valid architecture"),
    };
    let inline_pkg = "tool:tests".parse().expect("valid flavor name");
    let volume_pkg = "lib".parse().expect("valid package name");
    let missing_pkg = "missing".parse().expect("valid package name");
    let text = "é\n";
    let inline = BuildMeta {
        srcmd5: "0123456789abcdef0123456789abcdef"
            .parse()
            .expect("valid source checksum"),
        meta_md5: meta_md5(text),
        is_fake: true,
        contents: BuildMetaContents::Inline(text.to_owned()),
        job_id: JobId::new(10),
        job_attempt: Attempt::new(2),
        consecutive_failures: 3,
    };
    let volume_size = INLINE_META_LIMIT as u64 + 1;
    let volume = BuildMeta {
        meta_md5: "900150983cd24fb0d6963f7d28e17f72"
            .parse()
            .expect("valid metadata checksum"),
        contents: BuildMetaContents::OnVolume { size: volume_size },
        job_id: JobId::new(11),
        job_attempt: Attempt::new(1),
        is_fake: false,
        consecutive_failures: 0,
        ..inline.clone()
    };
    let mut tx = pool.begin().await.expect("begin metadata import");
    for (write_target, package, metadata) in [
        (&target, &inline_pkg, &inline),
        (&target, &volume_pkg, &volume),
        (&other_arch, &inline_pkg, &volume),
    ] {
        PgBuildMeta
            .put(&mut tx, write_target, package, metadata)
            .await
            .expect("import metadata");
    }
    tx.commit().await.expect("commit metadata");

    let mut conn = pool.acquire().await.expect("acquire read connection");
    let packages = [inline_pkg.clone(), missing_pkg, volume_pkg.clone()];
    let stored = PgBuildMeta
        .get_many(&mut conn, &target, &packages)
        .await
        .expect("read requested metadata");
    assert_eq!(stored.len(), 2, "omit missing packages");
    assert_eq!(stored[&inline_pkg].metadata, inline);
    assert_eq!(stored[&volume_pkg].metadata, volume);

    let summaries = PgBuildMeta
        .list(&mut conn, &target)
        .await
        .expect("list summaries");
    assert_eq!(
        summaries
            .iter()
            .map(|s| &s.package_name)
            .collect::<Vec<_>>(),
        [&volume_pkg, &inline_pkg],
        "list only the target's packages, in package-name order",
    );
    for (summary, size) in summaries.iter().zip([volume_size, text.len() as u64]) {
        let row = &stored[&summary.package_name];
        assert_eq!(summary.srcmd5, row.metadata.srcmd5);
        assert_eq!(summary.meta_md5, row.metadata.meta_md5);
        assert_eq!(summary.is_fake, row.metadata.is_fake);
        assert_eq!(
            summary.consecutive_failures,
            row.metadata.consecutive_failures
        );
        assert_eq!(summary.updated_at, row.updated_at);
        assert_eq!(summary.meta_size, size);
    }

    let to_delete = [inline_pkg.clone(), packages[1].clone(), inline_pkg.clone()];
    let mut tx = pool.begin().await.expect("begin batch delete");
    assert_eq!(
        PgBuildMeta
            .delete_many(&mut tx, &target, &to_delete)
            .await
            .expect("delete selected metadata"),
        1,
        "missing and repeated requests do not count as deleted rows",
    );
    tx.commit().await.expect("commit batch delete");
    let remaining = PgBuildMeta
        .get_many(&mut conn, &target, &packages)
        .await
        .expect("read survivors");
    assert_eq!(
        remaining,
        [(volume_pkg, stored[&packages[2]].clone())].into()
    );
    assert_eq!(
        PgBuildMeta
            .get(&mut conn, &other_arch, &inline_pkg)
            .await
            .expect("read other arch")
            .expect("other architecture unaffected")
            .metadata,
        volume,
    );
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn conditional_meta_delete_requires_the_exact_attempt_or_absence() -> Result<(), BuildError> {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let target = target(pool).await;
    let package = "tool:tests".parse()?;
    let metadata = BuildMeta {
        srcmd5: "0123456789abcdef0123456789abcdef".parse()?,
        meta_md5: meta_md5("meta"),
        is_fake: false,
        contents: BuildMetaContents::Inline("meta".into()),
        job_id: JobId::new(10),
        job_attempt: Attempt::new(2),
        consecutive_failures: 0,
    };
    let mut tx = pool.begin().await?;
    assert!(delete_if(&mut tx, &target, &package, None).await?);
    PgBuildMeta
        .put(&mut tx, &target, &package, &metadata)
        .await?;
    assert!(!delete_if(&mut tx, &target, &package, None).await?);
    assert!(
        !delete_if(
            &mut tx,
            &target,
            &package,
            Some((metadata.job_id, Attempt::new(1)))
        )
        .await?
    );
    assert!(
        delete_if(
            &mut tx,
            &target,
            &package,
            Some((metadata.job_id, metadata.job_attempt))
        )
        .await?
    );
    tx.commit().await?;
    let mut conn = pool.acquire().await?;
    assert!(
        PgBuildMeta
            .get(&mut conn, &target, &package)
            .await?
            .is_none()
    );
    drop(conn);
    test.close().await;
    Ok(())
}

#[tokio::test]
async fn success_meta_round_trips_replaces_and_cascades() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let target = target(pool).await;
    let inline_pkg: MultibuildName = "tool:tests".parse().expect("valid flavor name");
    let volume_pkg = "lib".parse().expect("valid package name");
    let missing_pkg: MultibuildName = "missing".parse().expect("valid package name");
    let inline = SuccessMeta {
        srcmd5: "0123456789abcdef0123456789abcdef01234567"
            .parse()
            .expect("valid Git source checksum"),
        meta_md5: "900150983cd24fb0d6963f7d28e17f72"
            .parse()
            .expect("valid metadata checksum"),
        contents: BuildMetaContents::Inline("abc\n".to_owned()),
        job_id: JobId::new(20),
        job_attempt: Attempt::new(1),
    };
    let volume = SuccessMeta {
        meta_md5: "0bee89b07a248e27c83fc3d5951213c1"
            .parse()
            .expect("valid metadata checksum"),
        contents: BuildMetaContents::OnVolume {
            size: INLINE_META_LIMIT as u64 + 1,
        },
        job_id: JobId::new(21),
        job_attempt: Attempt::new(3),
        ..inline.clone()
    };
    let mut tx = pool.begin().await.expect("begin successful imports");
    PgSuccessMeta
        .put(&mut tx, &target, &inline_pkg, &inline)
        .await
        .expect("store inline metadata");
    PgSuccessMeta
        .put(&mut tx, &target, &volume_pkg, &volume)
        .await
        .expect("store volume reference");
    tx.commit().await.expect("commit successful imports");

    let mut conn = pool.acquire().await.expect("acquire read connection");
    let packages = [inline_pkg.clone(), volume_pkg.clone(), missing_pkg.clone()];
    let stored = PgSuccessMeta
        .get_many(&mut conn, &target, &packages)
        .await
        .expect("read successful imports");
    assert_eq!(stored.len(), 2, "omit missing packages");
    assert_eq!(stored[&inline_pkg].metadata, inline);
    assert_eq!(stored[&volume_pkg].metadata, volume);

    let wrong = SuccessMeta {
        meta_md5: volume.meta_md5.clone(),
        ..inline
    };
    let mut tx = pool.begin().await.expect("begin import with bad checksum");
    assert!(matches!(
        PgSuccessMeta
            .put(&mut tx, &target, &inline_pkg, &wrong)
            .await,
        Err(BuildError::InvalidInput),
    ));
    tx.rollback().await.expect("roll back invalid import");

    let mut tx = pool.begin().await.expect("begin replacement import");
    PgSuccessMeta
        .put(&mut tx, &target, &inline_pkg, &volume)
        .await
        .expect("replace inline metadata with a volume reference");
    assert_eq!(
        PgSuccessMeta
            .delete_many(&mut tx, &target, &[volume_pkg, missing_pkg])
            .await
            .expect("delete requested metadata"),
        1,
    );
    tx.commit().await.expect("commit replacement and deletion");
    let remaining = PgSuccessMeta
        .get_many(&mut conn, &target, &packages)
        .await
        .expect("read successful metadata after deletion");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[&inline_pkg].metadata, volume);

    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(target.repository_id)
        .execute(&mut *conn)
        .await
        .expect("delete repository with existing successful metadata");
    assert!(
        PgSuccessMeta
            .get_many(&mut conn, &target, &packages)
            .await
            .expect("read after repository deletion")
            .is_empty(),
        "repository deletion cascades to successful metadata",
    );
    drop(conn);
    test.close().await;
}
