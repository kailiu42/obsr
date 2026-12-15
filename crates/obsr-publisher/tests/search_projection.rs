pub mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_db::advisory;
use obsr_db::publish::{
    PgPublishWithdrawals, PublishState, PublishWithdrawalRepository as _, PublishedRepo,
};
use obsr_db::search::query::{Details, PgSearch, SearchPage};
use obsr_db::source::meta::{
    FlagSpec, ProjectMetaChildren, RepositoryPathKind, RepositoryPathSpec, RepositorySpec,
};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{
    PgProjects, ProjectMetaSpec, ProjectRepository as _, ProjectViewer,
};
use obsr_db::tasks::{PgTaskQueue, TaskHandler as _};
use obsr_model::search::{Page, Predicate, Resource};
use obsr_model::types::{FlagKind, FlagState, RepoStateCode};
use obsr_publisher::{Publisher, testing};

use common::{ARM, FIRST, Fixture, PACKAGE, PROJECT, RPM1, SECOND, X86};

async fn search(f: &Fixture, resource: Resource) -> Result<SearchPage> {
    Ok(PgSearch::search(
        &mut *f.db().pool().acquire().await?,
        ProjectViewer::Anonymous,
        resource,
        &Predicate::All,
        Page::default(),
    )
    .await?)
}

fn name(row: &PublishedRepo) -> Result<&str> {
    row.current_snapshot.as_deref().context("served snapshot")
}

async fn erase_batch(f: &Fixture, row: &PublishedRepo) -> Result<()> {
    sqlx::query("DELETE FROM published_search_batches WHERE repository_id = $1 AND snapshot = $2")
        .bind(f.id)
        .bind(name(row)?)
        .execute(f.db().pool())
        .await?;
    Ok(())
}

async fn assert_binary(f: &Fixture, filename: &str, expected_version: &str) -> Result<()> {
    let page = search(f, Resource::PublishedBinary).await?;
    let [row] = page.rows.as_slice() else {
        anyhow::bail!("expected one binary, found {:?}", page.rows);
    };
    let Details::Published {
        filename: actual,
        package,
        version,
        versrel,
        ..
    } = &row.details
    else {
        anyhow::bail!("expected a published binary");
    };
    assert_eq!(row.name, PACKAGE);
    assert_eq!(actual, &format!("noarch/{filename}"));
    assert_eq!(package.as_deref(), Some(PACKAGE));
    assert_eq!(version.as_deref(), Some(expected_version));
    assert_eq!(
        versrel.as_deref(),
        Some(format!("{expected_version}-1").as_str())
    );
    Ok(())
}

#[tokio::test]
async fn rebuild_uses_immutable_pointer_not_live_results_or_the_directory_generation() -> Result<()>
{
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.replace(ARM, 1, &[(FIRST, RPM1)], RepoStateCode::Finished)
        .await?;
    f.publisher.publish(f.id, None).await?;
    let first = f.status().await?;
    assert_binary(&f, FIRST, "1").await?;
    assert_eq!(search(&f, Resource::PublishedPattern).await?.matches, 0);
    let repoinfo = search(&f, Resource::PublishedRepoInfo).await?;
    assert_eq!(repoinfo.matches, 1);
    assert_eq!(repoinfo.rows[0].name, "standard");

    f.import(X86, 2).await?;
    f.with_tool("/bin/false")
        .publish(f.id, None)
        .await
        .expect_err("metadata generation must fail");
    let failed = f.status().await?;
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(name(&failed)?, name(&first)?);
    assert_binary(&f, FIRST, "1").await?;
    erase_batch(&f, &first).await?;
    f.publisher
        .backfill_search(f.id, first.generation, name(&first)?)
        .await?;
    assert_eq!(search(&f, Resource::PublishedBinary).await?.matches, 0);
    for _ in 0..2 {
        f.publisher
            .backfill_search(f.id, failed.generation, name(&failed)?)
            .await?;
        assert_binary(&f, FIRST, "1").await?;
    }

    let target = f.target(ARM)?;
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, &target, None)
        .await?;
    tx.commit().await?;
    let old_link = f.current()?;
    let generation = testing::begin(&f.publisher, f.id, None)
        .await?
        .context("next round")?;
    let _current = testing::stage(&f.area, f.db(), f.id, generation)
        .await?
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await?
        .switch(f.db())
        .await?;
    let second = f.status().await?;
    assert_binary(&f, SECOND, "2").await?;
    assert_eq!(
        f.current()?,
        old_link,
        "search follows committed PG before Flip"
    );
    testing::recover(&f.publisher, f.id).await?;
    assert_ne!(f.current()?, old_link);

    f.unpublish(false).await?;
    f.publisher
        .backfill_search(f.id, second.generation, name(&second)?)
        .await?;
    assert!(f.current()?.is_dir(), "the volume pointer hasn't flipped");
    assert_eq!(search(&f, Resource::PublishedBinary).await?.matches, 0);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn rebuild_survives_architecture_removal_and_complete_replays_need_no_volume() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let served = f.status().await?;
    erase_batch(&f, &served).await?;

    let mut tx = f.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("project")?;
    let mut metadata = project_meta(&[])?;
    metadata.children.repositories[0].architectures.clear();
    PgProjects
        .replace_meta(&mut tx, project.id, &metadata)
        .await?;
    tx.commit().await?;

    let wrong_shard = Publisher::new(
        f.db().clone(),
        f.area.clone(),
        f.signer.client(),
        f.tool.clone(),
        f.shard_id + 1,
    );
    let snapshot = name(&served)?;
    let error = wrong_shard
        .backfill_search(f.id, served.generation, snapshot)
        .await
        .expect_err("a pending projection must not read from the wrong shard");
    assert!(error.to_string().contains("different repository shard"));

    f.publisher
        .backfill_search(f.id, served.generation, snapshot)
        .await?;
    assert_binary(&f, FIRST, "1").await?;
    fs::remove_dir_all(f.current()?)?;
    f.publisher
        .backfill_search(f.id, served.generation, snapshot)
        .await?;
    assert_binary(&f, FIRST, "1").await?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn switch_rejects_recreated_producer_without_revealing_staged_facts() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let current = f.status().await?;
    f.import(X86, 2).await?;
    let generation = testing::begin(&f.publisher, f.id, None)
        .await?
        .context("next round")?;
    let sealed = testing::stage(&f.area, f.db(), f.id, generation)
        .await?
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await?;
    assert_binary(&f, FIRST, "1").await?;
    let mut tx = f.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("project")?;
    PgPackages.soft_delete(&mut tx, f.package_id).await?;
    let replacement = PgPackages
        .create(&mut tx, project.id, &PACKAGE.parse()?)
        .await?;
    tx.commit().await?;
    let error = sealed
        .switch(f.db())
        .await
        .expect_err("staged producer changed");
    assert!(
        error
            .to_string()
            .contains("source producer identity changed")
    );
    assert_eq!(name(&f.status().await?)?, name(&current)?);
    assert_eq!(search(&f, Resource::PublishedBinary).await?.matches, 0);

    f.publisher.publish(f.id, None).await?;
    assert_eq!(search(&f, Resource::PublishedBinary).await?.matches, 0);
    assert!(!f.current()?.join("tree/noarch").join(SECOND).exists());

    // Identical bytes are not proof of identity; only a genuinely new import
    // (a different build attempt owned by the new package) makes v2 searchable.
    f.import(X86, 2).await?;
    f.publisher.publish(f.id, None).await?;
    assert_binary(&f, SECOND, "2").await?;
    let owner: i64 = sqlx::query_scalar(
        "SELECT package_id FROM current_published_search_entries
         WHERE repository_id = $1 AND kind = 'binary'",
    )
    .bind(f.id)
    .fetch_one(f.db().pool())
    .await?;
    assert_eq!(owner, replacement.id);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn verified_v1_backfills_in_place_without_a_checkpoint_or_withdrawal() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let row = f.status().await?;
    erase_batch(&f, &row).await?;
    let current = f.current()?;
    let manifest = f.legacy_manifest()?;
    let group = &manifest["groups"][0];
    let artifact = &group["primary"];
    // The oldest flat RPM manifest did not record an originating job.
    let bytes = serde_json::to_vec(&serde_json::json!({
        "inputs": manifest["inputs"],
        "files": [{
            "arch": group["arch"],
            "package": group["package"],
            "filename": artifact["filename"],
            "binary_id": artifact["binary_id"],
            "sha256": artifact["sha256"],
            "size": artifact["size"],
        }],
    }))?;
    fs::write(current.join("manifest.json"), &bytes)?;
    fs::write(
        current.join("tree/repoinfo.xml"),
        "<repoinfo><name>archived-standard</name></repoinfo>",
    )?;
    // Make publication impossible without offering a withdrawal-only round.
    sqlx::query("DELETE FROM prpa_state WHERE repository_id = $1")
        .bind(f.id)
        .execute(f.db().pool())
        .await?;
    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1")
        .bind(f.id)
        .execute(f.db().pool())
        .await?;

    f.publisher.check_search_provenance().await?;
    for _ in 0..2 {
        f.publisher
            .backfill_search(f.id, row.generation, name(&row)?)
            .await?;
        assert_binary(&f, FIRST, "1").await?;
    }
    let repoinfo = search(&f, Resource::PublishedRepoInfo).await?;
    assert_eq!(repoinfo.matches, 1);
    assert_eq!(repoinfo.rows[0].name, "archived-standard");
    assert_eq!(f.status().await?, row);
    assert_eq!(f.current()?, current);
    assert_eq!(fs::read(current.join("manifest.json"))?, bytes);
    assert!(
        PgTaskQueue::new(f.db())
            .claim(&f.queue(), 1, Duration::from_secs(30), "repair")
            .await?
            .is_empty(),
        "a proven snapshot needs no republish",
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn a_missing_v1_receipt_never_masks_a_conflicting_receipt() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.import(ARM, 2).await?;
    f.publisher.publish(f.id, None).await?;
    let row = f.status().await?;
    erase_batch(&f, &row).await?;
    let mut manifest = f.legacy_manifest()?;
    let groups = manifest["groups"].as_array().context("legacy groups")?;
    let [first, second] = groups.as_slice() else {
        anyhow::bail!("expected two legacy groups");
    };
    sqlx::query("DELETE FROM binary_provenance WHERE binary_id = $1")
        .bind(
            first["primary"]["binary_id"]
                .as_i64()
                .context("first binary ID")?,
        )
        .execute(f.db().pool())
        .await?;
    sqlx::query("UPDATE binary_provenance SET job_attempt = job_attempt + 1 WHERE binary_id = $1")
        .bind(
            second["primary"]["binary_id"]
                .as_i64()
                .context("second binary ID")?,
        )
        .execute(f.db().pool())
        .await?;

    let path = f.current()?.join("manifest.json");
    let queue = PgTaskQueue::new(f.db());
    for _ in 0..2 {
        fs::write(&path, serde_json::to_vec(&manifest)?)?;
        let error = f
            .publisher
            .backfill_search(f.id, row.generation, name(&row)?)
            .await
            .expect_err("conflicting evidence forbids backfill");
        assert!(error.to_string().contains("conflicting build provenance"));
        assert_eq!(search(&f, Resource::PublishedBinary).await?.matches, 0);
        assert!(
            queue
                .claim(&f.queue(), 1, Duration::from_secs(30), "repair")
                .await?
                .is_empty()
        );
        manifest["groups"]
            .as_array_mut()
            .context("legacy groups")?
            .reverse();
    }
    assert_eq!(f.status().await?, row);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn legacy_gap_requests_normal_republish_only_after_digest_verification() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let row = f.status().await?;
    erase_batch(&f, &row).await?;
    let path = f.current()?.join("manifest.json");
    // Install the exact old on-disk schema in this isolated volume.
    let mut manifest = f.legacy_manifest()?;
    let good = serde_json::to_vec(&manifest)?;
    manifest["groups"][0]["primary"]["sha256"] = "0".repeat(64).into();
    fs::write(&path, serde_json::to_vec(&manifest)?)?;
    let queue = PgTaskQueue::new(f.db());
    let error = f
        .publisher
        .backfill_search(f.id, row.generation, name(&row)?)
        .await
        .expect_err("digest must be checked before declaring a legacy gap");
    assert!(error.to_string().contains("content mismatch"));
    assert!(
        queue
            .claim(&f.queue(), 1, Duration::from_secs(30), "repair")
            .await?
            .is_empty()
    );

    fs::write(path, good)?;
    f.publisher.check_search_provenance().await?;
    sqlx::query(
        "UPDATE binary_provenance SET job_attempt = job_attempt + 1 WHERE repository_id = $1",
    )
    .bind(f.id)
    .execute(f.db().pool())
    .await?;
    let conflict = f
        .publisher
        .backfill_search(f.id, row.generation, name(&row)?)
        .await
        .expect_err("conflicting receipts are not recoverable by republication");
    assert!(
        conflict
            .to_string()
            .contains("conflicting build provenance")
    );
    assert!(
        queue
            .claim(&f.queue(), 1, Duration::from_secs(30), "repair")
            .await?
            .is_empty(),
        "conflicts must not enqueue republication",
    );
    sqlx::query("DELETE FROM binary_provenance WHERE repository_id = $1")
        .bind(f.id)
        .execute(f.db().pool())
        .await?;
    let gap = f
        .publisher
        .check_search_provenance()
        .await
        .expect_err("missing exact receipt");
    assert!(format!("{gap:#}").contains(FIRST));
    let error = f
        .publisher
        .backfill_search(f.id, row.generation, name(&row)?)
        .await
        .expect_err("provenance cannot be guessed from the live build row");
    assert!(error.to_string().contains("normal republish required"));
    assert_eq!(search(&f, Resource::PublishedBinary).await?.matches, 0);
    f.import(X86, 2).await?;
    f.with_tool("/bin/false")
        .publish(f.id, None)
        .await
        .expect_err("failed publish must retain the served legacy snapshot");
    let failed = f.status().await?;
    assert_eq!(name(&failed)?, name(&row)?);
    let error = f
        .publisher
        .backfill_search(f.id, failed.generation, name(&failed)?)
        .await
        .expect_err("the new generation still has an unfixed legacy gap");
    assert!(error.to_string().contains("normal republish required"));

    let stale = queue
        .claim(&f.queue(), 1, Duration::from_secs(30), "repair")
        .await?
        .pop()
        .context("legacy republish for the superseded generation")?;
    f.publisher.handle(&stale).await?;
    queue.complete(&stale).await?;
    assert_eq!(f.status().await?.generation, failed.generation);
    let claim = queue
        .claim(&f.queue(), 1, Duration::from_secs(30), "repair")
        .await?
        .pop()
        .context("normal publish task")?;
    f.publisher.handle(&claim).await?;
    queue.complete(&claim).await?;
    assert_ne!(name(&f.status().await?)?, name(&row)?);
    assert_binary(&f, SECOND, "2").await?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn only_published_metadata_creates_pattern_and_repoinfo_facts() -> Result<()> {
    let f = Fixture::start().await?;
    let tool = f.tool.with_file_name("metadata-generator");
    fs::write(
        &tool,
        r#"#!/bin/sh
set -eu
for tree do :; done
cd "$tree"
mkdir repodata
printf '<repomd><data type="patterns"><location href="repodata/patterns.xml"/></data></repomd>' >repodata/repomd.xml
printf '<patterns><pattern><name>desktop</name></pattern><pattern><name>desktop</name></pattern></patterns>' >repodata/patterns.xml
printf '<repoinfo><name>stable</name></repoinfo>' >repoinfo.xml
"#,
    )?;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
    f.import(X86, 1).await?;
    f.with_tool(tool).publish(f.id, None).await?;
    let pattern = search(&f, Resource::PublishedPattern).await?;
    assert_eq!(pattern.matches, 1);
    assert_eq!(pattern.rows[0].name, "desktop");
    let repoinfo = search(&f, Resource::PublishedRepoInfo).await?;
    assert_eq!(repoinfo.matches, 1);
    assert_eq!(repoinfo.rows[0].name, "stable");
    f.close().await;
    Ok(())
}

fn repository(paths: &[&str]) -> Result<RepositorySpec> {
    Ok(RepositorySpec {
        name: "standard".parse()?,
        rebuild: None,
        block: None,
        linked_build: None,
        paths: paths
            .iter()
            .map(|path| {
                Ok(RepositoryPathSpec {
                    kind: RepositoryPathKind::Path,
                    target: path.parse()?,
                })
            })
            .collect::<Result<_>>()?,
        architectures: vec![X86.parse()?, ARM.parse()?],
    })
}

fn project_meta(paths: &[&str]) -> Result<ProjectMetaSpec> {
    Ok(ProjectMetaSpec {
        children: ProjectMetaChildren {
            repositories: vec![repository(paths)?],
            ..Default::default()
        },
        ..Default::default()
    })
}

#[tokio::test]
async fn a_carried_binary_keeps_its_original_effective_path_identity() -> Result<()> {
    let f = Fixture::start().await?;
    let mut tx = f.db().pool().begin().await?;
    let own = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("project")?;
    let base = PgProjects.create(&mut tx, &"Base".parse()?).await?;
    let middle = PgProjects.create(&mut tx, &"Intermediate".parse()?).await?;
    let replacement = PgProjects.create(&mut tx, &"Replacement".parse()?).await?;
    for project in [&base, &replacement] {
        PgProjects
            .replace_meta(&mut tx, project.id, &project_meta(&[])?)
            .await?;
    }
    PgProjects
        .replace_meta(&mut tx, middle.id, &project_meta(&["Base/standard"])?)
        .await?;
    PgProjects
        .replace_meta(&mut tx, own.id, &project_meta(&["Intermediate/standard"])?)
        .await?;
    tx.commit().await?;

    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let first = search(&f, Resource::PublishedBinary).await?;
    assert!(matches!(
        &first.rows[0].details,
        Details::Published { path_project: Some(path), .. } if path == "Base"
    ));

    let mut tx = f.db().pool().begin().await?;
    PgProjects
        .replace_meta(&mut tx, own.id, &project_meta(&["Replacement/standard"])?)
        .await?;
    tx.commit().await?;
    f.replace(X86, 2, &[], RepoStateCode::Building).await?;
    f.import(ARM, 2).await?;
    f.publisher.publish(f.id, None).await?;
    let page = search(&f, Resource::PublishedBinary).await?;
    assert_eq!(page.matches, 2);
    let [new, carried] = page.rows.as_slice() else {
        anyhow::bail!("expected one fresh and one carried binary");
    };
    assert!(matches!(
        &new.details,
        Details::Published { path_project: Some(path), .. } if path == "Replacement"
    ));
    assert!(matches!(
        &carried.details,
        Details::Published { path_project: Some(path), .. } if path == "Base"
    ));

    let mut tx = f.db().pool().begin().await?;
    let mut metadata = project_meta(&[])?;
    metadata.children.flags.push(FlagSpec {
        kind: FlagKind::Access,
        state: FlagState::Disable,
        arch: None,
        repository: None,
    });
    PgProjects.replace_meta(&mut tx, base.id, &metadata).await?;
    tx.commit().await?;
    assert_binary(&f, SECOND, "2").await?;
    f.close().await;
    Ok(())
}
