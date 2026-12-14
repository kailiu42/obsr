pub mod common;

use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_db::advisory;
use obsr_db::sign::{PgSigningKeys, SigningKeyRepository as _};
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageMetaSpec, PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository as _};
use obsr_filestore::SnapshotName;
use obsr_model::types::{FlagKind, FlagState, RepoStateCode};
use obsr_publisher::{Publisher, testing};

use common::{ARM, FIRST, Fixture, PROJECT, RPM1, RPM2, SECOND, X86, verify_metadata};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Boundary {
    Acquire,
    Recover,
    Begin,
    Stage,
    Meta,
    SignMeta,
    Seal,
    Switch,
    Flip,
    Ack,
}

// Returning at the requested durable boundary drops all local round state
// and the PG session, without a graceful failure transition or cleanup.
async fn crash_after(f: &Fixture, stop: Boundary) -> Result<()> {
    let _session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
    if stop == Boundary::Acquire {
        return Ok(());
    }
    testing::recover(&f.publisher, f.id).await?;
    if stop == Boundary::Recover {
        return Ok(());
    }
    let g = testing::begin(&f.publisher, f.id, None)
        .await?
        .context("uncovered input")?;
    if stop == Boundary::Begin {
        return Ok(());
    }
    let staged = testing::stage(&f.area, f.db(), f.id, g).await?;
    if stop == Boundary::Stage {
        return Ok(());
    }
    let meta = staged.meta(&f.tool).await?;
    if stop == Boundary::Meta {
        return Ok(());
    }
    let signed = meta.sign(&f.signer.client()).await?;
    if stop == Boundary::SignMeta {
        return Ok(());
    }
    let sealed = signed.seal().await?;
    if stop == Boundary::Seal {
        return Ok(());
    }
    let _current = sealed.switch(f.db()).await?;
    if stop == Boundary::Switch {
        return Ok(());
    }
    testing::recover(&f.publisher, f.id).await?;
    if stop == Boundary::Ack {
        assert!(testing::covered(&f.publisher, f.id, None).await?);
    }
    Ok(())
}

async fn crash_schedule(f: &Fixture) -> Result<()> {
    use Boundary::*;

    for (index, stop) in [
        Acquire, Recover, Begin, Stage, Meta, SignMeta, Seal, Switch, Flip, Ack,
    ]
    .into_iter()
    .enumerate()
    {
        let previous = f.current()?;
        let version = if index % 2 == 0 { 2 } else { 1 };
        let generation = f.import(X86, version).await?;
        crash_after(f, stop).await?;
        let committed = f.status().await?;
        let target = f
            .root()
            .join(committed.current_snapshot.as_ref().context("PG pointer")?);
        assert_eq!(target == previous, stop < Switch, "{stop:?}");
        assert_eq!(f.current()? == previous, stop < Flip, "{stop:?}");

        let restarted = f.with_tool(&f.tool);
        testing::recover(&restarted, f.id).await?;
        assert_eq!(f.current()?, target);
        assert_eq!(
            f.status().await?,
            committed,
            "recovery wrote PG at {stop:?}"
        );
        restarted.publish(f.id, None).await?;
        let row = f.status().await?;
        assert_eq!(row.inputs[&f.target(X86)?.arch], generation);
        if stop >= Switch {
            assert_eq!(
                row, committed,
                "replayed a committed generation at {stop:?}"
            );
        }
        let (name, bytes) = if version == 1 {
            (FIRST, RPM1)
        } else {
            (SECOND, RPM2)
        };
        assert_eq!(
            fs::read(f.current()?.join("tree/noarch").join(name))?,
            bytes
        );
    }
    Ok(())
}

async fn seal_pending(f: &Fixture) -> Result<testing::Snapshot<testing::Sealed>> {
    let g = testing::begin(&f.publisher, f.id, None)
        .await?
        .context("uncovered input")?;
    testing::stage(&f.area, f.db(), f.id, g)
        .await?
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await
}

#[tokio::test]
async fn readers_see_complete_snapshots_across_crash_and_restart_at_every_boundary() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    {
        let schedule = crash_schedule(&f);
        tokio::pin!(schedule);
        let mut reads = tokio::time::interval(Duration::from_millis(2));
        reads.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last = None;
        loop {
            let snapshot = f.current()?;
            let name: SnapshotName = snapshot
                .file_name()
                .context("current target")?
                .to_str()
                .context("snapshot name")?
                .parse()?;
            let generation = name.generation();
            assert!(
                last.is_none_or(|g| g <= generation),
                "current moved backwards"
            );
            if last != Some(generation) {
                verify_metadata(&snapshot.join("tree"))?;
                last = Some(generation);
            }
            assert!(snapshot.join("tree/repodata/repomd.xml.asc").is_file());
            tokio::select! {
                result = &mut schedule => {
                    result?;
                    break;
                }
                _ = reads.tick() => {}
            }
        }
    }
    verify_metadata(&f.current()?.join("tree"))?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn newly_finished_architecture_invalidates_the_sealed_round() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let previous = f.current()?;
    f.import(X86, 2).await?;
    let session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
    let sealed = seal_pending(&f).await?;
    let arm = f.import(ARM, 2).await?;
    let error = sealed
        .switch(f.db())
        .await
        .expect_err("the captured architecture set is stale");
    assert!(
        error.downcast_ref::<testing::RoundInvalidated>().is_some(),
        "{error:#}"
    );
    testing::recover(&f.publisher, f.id).await?;
    drop(session);
    assert!(!testing::covered(&f.publisher, f.id, None).await?);
    assert_eq!(f.status().await?.inputs, before.inputs);
    assert_eq!(f.current()?, previous);
    f.publisher.publish(f.id, None).await?;
    assert_eq!(f.status().await?.inputs[&f.target(ARM)?.arch], arm);
    assert_eq!(
        fs::read(f.current()?.join("tree/noarch").join(SECOND))?,
        RPM2
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn tightening_source_access_after_seal_never_exposes_the_captured_source() -> Result<()> {
    const SOURCE: &str = "pkg-2-1.src.rpm";
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let previous = f.current()?;
    f.replace(
        X86,
        2,
        &[(SECOND, RPM2), (SOURCE, RPM2)],
        RepoStateCode::Finished,
    )
    .await?;

    let session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
    let sealed = seal_pending(&f).await?;
    assert!(
        f.root()
            .join(sealed.name().as_str())
            .join("tree/src")
            .join(SOURCE)
            .is_file()
    );
    let mut protected = PackageMetaSpec::default();
    protected.children.flags.push(FlagSpec {
        kind: FlagKind::SourceAccess,
        state: FlagState::Disable,
        repository: None,
        arch: None,
    });
    let mut tx = f.db().pool().begin().await?;
    PgPackages
        .replace_meta(&mut tx, f.package_id, &protected)
        .await?;
    tx.commit().await?;

    let error = sealed
        .switch(f.db())
        .await
        .expect_err("permissions narrowed after seal");
    assert!(
        error.downcast_ref::<testing::RoundInvalidated>().is_some(),
        "{error:#}"
    );
    testing::recover(&f.publisher, f.id).await?;
    assert_eq!(f.current()?, previous);
    drop(session);
    f.publisher.publish(f.id, None).await?;
    let tree = f.current()?.join("tree");
    assert!(tree.join("noarch").join(SECOND).is_file());
    assert!(!tree.join("src").join(SOURCE).try_exists()?);
    verify_metadata(&tree)?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn retiring_the_key_after_seal_preserves_the_old_snapshot() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let previous = f.current()?;
    f.import(X86, 2).await?;

    let session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
    let sealed = seal_pending(&f).await?;
    let mut tx = f.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("fixture project")?;
    PgSigningKeys
        .retire_project_key(&mut tx, project.id)
        .await?
        .context("the key used to sign the metadata")?;
    tx.commit().await?;

    let error = sealed
        .switch(f.db())
        .await
        .expect_err("retired key must not reach the serving pointer");
    assert!(
        error.downcast_ref::<testing::RoundInvalidated>().is_some(),
        "{error:#}"
    );
    testing::recover(&f.publisher, f.id).await?;
    assert_eq!(f.current()?, previous);
    assert!(!testing::covered(&f.publisher, f.id, None).await?);
    verify_metadata(&previous.join("tree"))?;
    drop(session);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn losing_the_committed_tree_does_not_acknowledge_an_unservable_snapshot() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let root = f.root();
    let moved = root.with_file_name("temporarily-unmounted");
    fs::rename(&root, &moved)?;

    f.publisher
        .publish(f.id, None)
        .await
        .expect_err("PG coverage cannot replace an absent serving tree");
    assert_eq!(f.status().await?, before);
    fs::rename(&moved, &root)?;
    f.publisher.publish(f.id, None).await?;
    assert_eq!(f.status().await?, before);
    verify_metadata(&f.current()?.join("tree"))?;
    f.close().await;
    Ok(())
}
