//! Publication demand and acknowledgments use the current scheduler policy and fence.

pub mod common;
#[path = "requests/rotation.rs"]
mod rotation;

use std::time::Duration;

use anyhow::{Context, Result};
use common::{ARM, FIRST, Fixture, PROJECT, SECOND, X86};
use obsr_db::advisory;
use obsr_db::events::{self, EventConsumer, NewEvent};
use obsr_db::publish::{
    PgPublishWithdrawals, PgPublishedRepos, PublishInputs, PublishState,
    PublishWithdrawalRepository, PublishedRepoRepository,
};
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::tasks::{PgTaskQueue, TaskFailure, TaskHandler};
use obsr_model::events::{EventPayload, RepoFinishedV1, RepoFinishedV2};
use obsr_model::types::{FlagKind, FlagState, Sha256};
use obsr_publisher::Publisher;
use obsr_publisher::testing::{consume, covered, sweep};
use serde_json::{Value, json};
use sha2::Digest as _;

const RPM_MD: [&str; 3] = ["spec", "rpm", "rpm-md"];

async fn emit<E: EventPayload>(f: &Fixture, event: E) -> Result<()> {
    let mut tx = f.db().pool().begin().await?;
    events::append(
        &mut tx,
        &NewEvent {
            kind: E::TYPE,
            version: E::VERSION.try_into()?,
            payload: &serde_json::to_value(event)?,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn delayed_events_cannot_republish_after_withdrawal() -> Result<()> {
    let f = Fixture::start().await?;
    let consumer = EventConsumer::register(
        f.db().pool(),
        "delayed",
        Some(&[RepoFinishedV2::TYPE.into()]),
    )
    .await?;
    let queue = PgTaskQueue::new(f.db());
    let id = f.id.try_into()?;
    f.import(X86, 1).await?;
    emit(&f, RepoFinishedV1::new(f.prpa(X86)?)).await?;
    emit(&f, RepoFinishedV2::new(f.prpa(X86)?, id, None)).await?;
    f.publisher.publish(f.id, None).await?;
    let old = f.status().await?.generation.try_into()?;
    emit(&f, RepoFinishedV2::new(f.prpa(X86)?, id, Some(old))).await?;
    let withdrawn = f.unpublish(false).await?;
    // The same project and repository names on a different repository ID
    // represent a deleted incarnation. Never route this event by name alone.
    emit(
        &f,
        RepoFinishedV2::new(
            f.prpa(X86)?,
            (f.id + 1).try_into()?,
            Some(withdrawn.try_into()?),
        ),
    )
    .await?;
    let other = Publisher::new(
        f.db().clone(),
        f.area.clone(),
        f.signer.client(),
        f.tool.clone(),
        f.shard_id + 1,
    );
    let unrelated =
        EventConsumer::register(f.db().pool(), "other", Some(&[RepoFinishedV2::TYPE.into()]))
            .await?;
    common::deliver(&other, &unrelated, 4).await?;
    let lease = Duration::from_secs(120);
    assert!(
        queue
            .claim(&format!("publish:{}", f.shard_id + 1), 10, lease, "other")
            .await?
            .is_empty()
    );
    common::deliver(&f.publisher, &consumer, 4).await?;
    assert_eq!(consume(&f.publisher, &consumer).await?, 0);
    assert!(
        queue
            .claim(&f.queue(), 10, lease, "delayed")
            .await?
            .is_empty()
    );
    obsr_publisher::testing::sweep(&f.publisher).await?;
    assert!(!f.root().join("current").is_symlink());
    let row = f.status().await?;
    assert_eq!(row.generation, withdrawn);
    assert_eq!(row.state, PublishState::Unpublished);
    assert!(row.current_snapshot.is_none());
    let input = f.import(X86, 2).await?;
    let fresh = RepoFinishedV2::new(f.prpa(X86)?, id, Some(withdrawn.try_into()?));
    let mut earlier = f.db().pool().begin().await?;
    sqlx::query("SELECT pg_current_xact_id()")
        .execute(&mut *earlier)
        .await?;
    emit(&f, fresh.clone()).await?;
    emit(&f, fresh).await?;
    assert_eq!(consume(&f.publisher, &consumer).await?, 0);
    earlier.commit().await?;
    common::deliver(&f.publisher, &consumer, 2).await?;
    let claims = queue.claim(&f.queue(), 10, lease, "fresh").await?;
    assert_eq!(claims.len(), 2);
    for claim in claims {
        f.publisher.handle(&claim).await?;
        queue.complete(&claim).await?;
        let row = f.status().await?;
        assert_eq!(row.state, PublishState::Published);
        assert_eq!(row.generation, withdrawn + 2);
        assert_eq!(row.inputs[f.prpa(X86)?.arch()], input);
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn queued_request_rechecks_the_fence_after_waiting_for_another_withdrawal() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let first = f.unpublish(false).await?;
    let consumer =
        EventConsumer::register(f.db().pool(), "race", Some(&[RepoFinishedV2::TYPE.into()]))
            .await?;
    let event = RepoFinishedV2::new(f.prpa(X86)?, f.id.try_into()?, Some(first.try_into()?));
    emit(&f, event.clone()).await?;
    common::deliver(&f.publisher, &consumer, 1).await?;
    let queue = PgTaskQueue::new(f.db());
    let claim = queue
        .claim(&f.queue(), 1, Duration::from_secs(120), "race")
        .await?
        .pop()
        .context("queued before withdrawal")?;
    emit(&f, event).await?;
    let mut tx = f.db().pool().begin().await?;
    obsr_db::advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    let g = PgPublishedRepos.begin(&mut tx, f.id).await?;
    let second = PgPublishedRepos.unpublish(&mut tx, f.id, g).await?;
    let release = async move {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
                AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
        )
        .fetch_one(&mut *tx)
        .await?
        {
            tokio::task::yield_now().await;
        }
        tx.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            async {
                f.publisher
                    .handle(&claim)
                    .await
                    .map_err(anyhow::Error::from)
            },
            release
        )
    })
    .await
    .context("Begin must wait for Unpublish")??;
    queue.complete(&claim).await?;
    common::deliver(&f.publisher, &consumer, 1).await?;
    assert!(
        queue
            .claim(&f.queue(), 1, Duration::from_secs(120), "late")
            .await?
            .is_empty()
    );
    assert_eq!(f.status().await?.generation, second);
    assert!(!f.root().join("current").is_symlink());
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn recreated_repository_ignores_old_identity_and_unknown_versions_do_not_stall_delivery()
-> Result<()> {
    let f = Fixture::start().await?;
    let consumer = EventConsumer::register(
        f.db().pool(),
        "recreated",
        Some(&[RepoFinishedV2::TYPE.into()]),
    )
    .await?;
    let target = f.prpa(X86)?;
    emit(
        &f,
        RepoFinishedV2::new(target.clone(), f.id.try_into()?, None),
    )
    .await?;
    let mut tx = f.db().pool().begin().await?;
    let project_id: i64 =
        sqlx::query_scalar("DELETE FROM repositories WHERE id=$1 RETURNING project_id")
            .bind(f.id)
            .fetch_one(&mut *tx)
            .await?;
    let id: i64 =
        sqlx::query_scalar("INSERT INTO repositories(project_id,name) VALUES ($1,$2) RETURNING id")
            .bind(project_id)
            .bind(target.repository().as_str())
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query(
        "INSERT INTO repository_architectures(repository_id,arch,position) VALUES ($1,$2,0)",
    )
    .bind(id)
    .bind(X86)
    .execute(&mut *tx)
    .await?;
    events::append(
        &mut tx,
        &NewEvent {
            kind: RepoFinishedV2::TYPE,
            version: 3,
            payload: &serde_json::json!({}),
        },
    )
    .await?;
    tx.commit().await?;
    common::deliver(&f.publisher, &consumer, 2).await?;
    let queue = PgTaskQueue::new(f.db());
    let lease = Duration::from_secs(120);
    assert!(queue.claim(&f.queue(), 1, lease, "gone").await?.is_empty());
    let mut tx = f.db().pool().begin().await?;
    assert!(PgPublishedRepos.get(&mut tx, id).await?.is_none());
    let generation = PgPublishedRepos.begin(&mut tx, id).await?;
    tx.commit().await?;
    emit(&f, RepoFinishedV1::new(target)).await?;
    common::deliver(&f.publisher, &consumer, 1).await?;
    let task = queue
        .claim(&f.queue(), 1, lease, "legacy")
        .await?
        .pop()
        .context("V1 delivery")?;
    assert_eq!(
        task.item.payload,
        serde_json::json!({"repository_id":id, "fence":generation})
    );
    f.close().await;
    Ok(())
}

async fn checkpoint_policy(f: &Fixture, format: [&str; 3], dirty: bool) -> Result<Sha256> {
    let (check, digest) = common::publication_checkpoint(f, format).await?;
    sqlx::query(
        "UPDATE prpa_state SET lastcheck = lastcheck || $2, dirty = $3 AND arch = $4
         WHERE repository_id = $1",
    )
    .bind(f.id)
    .bind(&check)
    .bind(dirty)
    .bind(X86)
    .execute(f.db().pool())
    .await?;
    Ok(digest)
}

#[tokio::test]
async fn sweep_retries_policy_only_demand_and_ack_rejects_an_uncovered_policy() -> Result<()> {
    let f = Fixture::start().await?;
    f.import_signed(X86, 1).await?;
    f.import_signed(ARM, 2).await?;
    f.publisher.publish(f.id, None).await?;
    let legacy = f.status().await?;
    let old_tree = f.current()?;
    assert!(legacy.policy_digest.is_none());

    checkpoint_policy(&f, RPM_MD, true).await?;
    let fence = Some(legacy.generation);
    assert!(
        !matches!(covered(&f.publisher, f.id, fence).await, Ok(true)),
        "a dirty policy checkpoint was acknowledged despite unchanged binary generations"
    );
    let expected = checkpoint_policy(&f, RPM_MD, false).await?;
    assert!(!covered(&f.publisher, f.id, fence).await?);

    let queue = PgTaskQueue::new(f.db());
    let lease = Duration::from_secs(120);
    sweep(&f.publisher).await?;
    let claim = queue
        .claim(&f.queue(), 1, lease, "policy")
        .await?
        .pop()
        .context("sweep enqueues policy-only demand")?;
    f.publisher.handle(&claim).await?;
    queue.complete(&claim).await?;
    let current = f.status().await?;
    let current_tree = f.current()?;
    assert_eq!(current.inputs, legacy.inputs);
    assert_eq!(current.policy_digest.as_ref(), Some(&expected));
    assert_ne!(current_tree, old_tree);
    assert!(covered(&f.publisher, f.id, fence).await?);
    sweep(&f.publisher).await?;
    assert!(
        queue
            .claim(&f.queue(), 1, lease, "policy")
            .await?
            .is_empty()
    );

    checkpoint_policy(&f, ["spec", "rpm", "apk"], false).await?;
    let fence = Some(current.generation);
    assert!(!matches!(
        covered(&f.publisher, f.id, fence).await,
        Ok(true)
    ));
    let error = f
        .publisher
        .publish(f.id, fence)
        .await
        .expect_err("an incompatible format triple must not fall back to rpm-md");
    assert!(
        format!("{error:#}").contains("incompatible publication format"),
        "{error:#}"
    );
    assert_eq!(f.status().await?, current);
    assert_eq!(f.current()?, current_tree);
    f.close().await;
    Ok(())
}

async fn set_arch_policy(f: &Fixture, arch: &str, check: &Value) -> Result<()> {
    sqlx::query(
        "UPDATE prpa_state SET lastcheck = lastcheck || $3, checked_at = clock_timestamp()
         WHERE repository_id = $1 AND arch = $2",
    )
    .bind(f.id)
    .bind(arch)
    .bind(check)
    .execute(f.db().pool())
    .await?;
    Ok(())
}

async fn policy_disabling(f: &Fixture, arch: &str) -> Result<(Value, Sha256)> {
    let mut tx = f.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("fixture project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    meta.children
        .flags
        .retain(|flag| flag.kind != FlagKind::Publish);
    meta.children.flags.push(FlagSpec {
        kind: FlagKind::Publish,
        state: FlagState::Disable,
        repository: None,
        arch: Some(arch.parse()?),
    });
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    tx.commit().await?;

    let (mut check, _) = common::publication_checkpoint(f, RPM_MD).await?;
    let policy = &mut check["publication_policy"];
    policy["architectures"][arch]["publish"] = json!(false);
    policy.sort_all_objects();
    let digest: Sha256 = hex::encode(sha2::Sha256::digest(serde_json::to_vec(policy)?)).parse()?;
    check["policy_digest"] = json!(&digest);
    Ok((check, digest))
}

async fn mark_arch_unpublished(f: &Fixture, arch: &str) -> Result<()> {
    // An Unpublished S1 checkpoint retains its old policy, if it ever had one.
    sqlx::query(
        "UPDATE prpa_state
         SET state = 'unpublished',
             lastcheck = CASE WHEN lastcheck ? 'publication_policy' THEN lastcheck
                              ELSE '{\"published_generation\": null}'::jsonb END
         WHERE repository_id = $1 AND arch = $2",
    )
    .bind(f.id)
    .bind(arch)
    .execute(f.db().pool())
    .await?;
    Ok(())
}

async fn disable_arm(f: &Fixture) -> Result<(Value, Sha256)> {
    let (check, digest) = policy_disabling(f, ARM).await?;
    mark_arch_unpublished(f, ARM).await?;
    set_arch_policy(f, X86, &check).await?;
    Ok((check, digest))
}

async fn withdraw_arch(f: &Fixture, arch: &str) -> Result<()> {
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, &f.target(arch)?, None)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn first_publication_does_not_wait_for_a_disabled_architecture() -> Result<()> {
    let f = Fixture::start().await?;
    let x86 = f.import_signed(X86, 1).await?;
    f.import_signed(ARM, 2).await?;
    let (_, digest) = disable_arm(&f).await?;
    assert!(!covered(&f.publisher, f.id, None).await?);
    f.publisher.publish(f.id, None).await?;

    let current = f.status().await?;
    assert_eq!(current.policy_digest.as_ref(), Some(&digest));
    assert_eq!(
        current.inputs,
        PublishInputs::from([(f.target(X86)?.arch, x86)])
    );
    let tree = f.current()?.join("tree/noarch");
    assert!(tree.join(FIRST).try_exists()?);
    assert!(!tree.join(SECOND).try_exists()?);
    assert!(covered(&f.publisher, f.id, None).await?);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn republication_retries_while_finished_architectures_exclude_each_other() -> Result<()> {
    let f = Fixture::start().await?;
    let arm = f.import_signed(ARM, 2).await?;
    let (old_policy, old_digest) = policy_disabling(&f, X86).await?;
    set_arch_policy(&f, ARM, &old_policy).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    assert_eq!(before.state, PublishState::Published);
    assert_eq!(before.policy_digest.as_ref(), Some(&old_digest));
    assert_eq!(
        before.inputs,
        PublishInputs::from([(f.target(ARM)?.arch, arm)])
    );
    let old_tree = f.current()?.join("tree/noarch");
    assert!(old_tree.join(SECOND).try_exists()?);
    assert!(!old_tree.join(FIRST).try_exists()?);

    let consumer = EventConsumer::register(
        f.db().pool(),
        "republication",
        Some(&[RepoFinishedV2::TYPE.into()]),
    )
    .await?;
    let id = f.id.try_into()?;
    emit(
        &f,
        RepoFinishedV2::new(f.prpa(ARM)?, id, Some(before.generation.try_into()?)),
    )
    .await?;
    let withdrawn = f.unpublish(false).await?;
    sweep(&f.publisher).await?;
    let unpublished = f.status().await?;
    assert_eq!(unpublished.state, PublishState::Unpublished);
    assert_eq!(unpublished.generation, withdrawn);
    let pointer = f.root().join("current");
    assert!(!pointer.is_symlink());

    let (new_policy, new_digest) = policy_disabling(&f, ARM).await?;
    let x86 = f.import_signed(X86, 1).await?;
    set_arch_policy(&f, X86, &new_policy).await?;

    let queue = PgTaskQueue::new(f.db());
    let queue_name = f.queue();
    let lease = Duration::from_secs(120);
    common::deliver(&f.publisher, &consumer, 1).await?;
    assert!(
        queue
            .claim(&queue_name, 1, lease, "old-fence")
            .await?
            .is_empty(),
        "the delayed event must not cross whole-repository Unpublish"
    );
    emit(
        &f,
        RepoFinishedV2::new(f.prpa(X86)?, id, Some(withdrawn.try_into()?)),
    )
    .await?;
    common::deliver(&f.publisher, &consumer, 1).await?;
    let claim = queue
        .claim(&queue_name, 1, lease, "republication")
        .await?
        .pop()
        .context("x86 publication request at the new fence")?;
    let failure =
        f.publisher.handle(&claim).await.expect_err(
            "both clean Finished checkpoints must vote, even if they exclude each other",
        );
    assert!(
        matches!(&failure, TaskFailure::Retry(reason) if reason.contains("architectures disagree on publication policy")),
        "the request failed for the wrong reason: {failure:?}"
    );
    queue.fail(&claim, &failure).await?;
    let fence = Some(withdrawn);
    assert!(!matches!(
        covered(&f.publisher, f.id, fence).await,
        Ok(true)
    ));
    assert_eq!(f.status().await?, unpublished);
    assert!(!pointer.is_symlink());

    // S1 disables ARM without changing its last policy or emitting repo.finished.
    mark_arch_unpublished(&f, ARM).await?;
    assert_eq!(consume(&f.publisher, &consumer).await?, 0);
    sqlx::query("UPDATE tasks SET run_at = now() WHERE id = $1 AND state = 'pending'")
        .bind(claim.id)
        .execute(f.db().pool())
        .await?;
    let retry = queue
        .claim(&queue_name, 1, lease, "republication")
        .await?
        .pop()
        .context("the same request must remain queued for retry")?;
    assert_eq!(retry.id, claim.id);
    f.publisher.handle(&retry).await?;
    assert!(covered(&f.publisher, f.id, fence).await?);
    queue.complete(&retry).await?;

    let current = f.status().await?;
    assert_eq!(current.state, PublishState::Published);
    assert_eq!(current.policy_digest.as_ref(), Some(&new_digest));
    assert_eq!(
        current.inputs,
        PublishInputs::from([(f.target(X86)?.arch, x86)])
    );
    let tree = f.current()?.join("tree/noarch");
    assert!(tree.join(FIRST).try_exists()?);
    assert!(!tree.join(SECOND).try_exists()?);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn disabling_a_published_architecture_drops_its_inputs_and_allows_update_and_ack()
-> Result<()> {
    let f = Fixture::start().await?;
    let x86 = f.import_signed(X86, 1).await?;
    f.import_signed(ARM, 2).await?;
    let (check, _) = common::publication_checkpoint(&f, RPM_MD).await?;
    set_arch_policy(&f, X86, &check).await?;
    assert!(
        f.publisher.publish(f.id, None).await.is_err(),
        "an enabled ARM checkpoint must agree with x86"
    );
    checkpoint_policy(&f, RPM_MD, false).await?;
    f.publisher.publish(f.id, None).await?;
    let fence = Some(f.status().await?.generation);
    let tree = f.current()?.join("tree/noarch");
    assert!(tree.join(FIRST).try_exists()?);
    assert!(tree.join(SECOND).try_exists()?);

    let (check, digest) = disable_arm(&f).await?;
    withdraw_arch(&f, ARM).await?;
    assert!(!covered(&f.publisher, f.id, fence).await?);
    f.publisher.publish(f.id, fence).await?;
    let current = f.status().await?;
    assert_eq!(current.policy_digest.as_ref(), Some(&digest));
    assert_eq!(
        current.inputs,
        PublishInputs::from([(f.target(X86)?.arch, x86)])
    );
    let tree = f.current()?.join("tree/noarch");
    assert!(tree.join(FIRST).try_exists()?);
    assert!(!tree.join(SECOND).try_exists()?);
    assert!(covered(&f.publisher, f.id, fence).await?);

    let x86 = f.import_signed(X86, 2).await?;
    set_arch_policy(&f, X86, &check).await?;
    let fence = Some(current.generation);
    assert!(!covered(&f.publisher, f.id, fence).await?);
    let queue = PgTaskQueue::new(f.db());
    let lease = Duration::from_secs(120);
    sweep(&f.publisher).await?;
    let claim = queue
        .claim(&f.queue(), 1, lease, "enabled-arch")
        .await?
        .pop()
        .context("update of the enabled architecture should be queued")?;
    f.publisher.handle(&claim).await?;
    queue.complete(&claim).await?;
    assert!(covered(&f.publisher, f.id, fence).await?);
    let current = f.status().await?;
    assert_eq!(
        current.inputs,
        PublishInputs::from([(f.target(X86)?.arch, x86)])
    );
    let tree = f.current()?.join("tree/noarch");
    assert!(!tree.join(FIRST).try_exists()?);
    assert!(tree.join(SECOND).try_exists()?);
    sweep(&f.publisher).await?;
    assert!(
        queue
            .claim(&f.queue(), 1, lease, "enabled-arch")
            .await?
            .is_empty()
    );

    sqlx::query("UPDATE prpa_state SET state = 'building' WHERE repository_id = $1 AND arch = $2")
        .bind(f.id)
        .bind(X86)
        .execute(f.db().pool())
        .await?;
    withdraw_arch(&f, X86).await?;
    let fence = Some(current.generation);
    f.publisher.publish(f.id, fence).await?;
    assert!(f.status().await?.served_empty);
    assert!(!f.current()?.join("tree/noarch").join(SECOND).try_exists()?);
    assert!(covered(&f.publisher, f.id, fence).await?);
    f.close().await;
    Ok(())
}
