pub mod common;

use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_db::advisory;
use obsr_filestore::SnapshotName;
use obsr_publisher::{Publisher, testing};

use common::{ARM, FIRST, Fixture, RPM1, RPM2, SECOND, X86, verify_metadata};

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
async fn an_import_after_stage_survives_switch_and_ack() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    let session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
    let g = testing::begin(&f.publisher, f.id, None)
        .await?
        .context("uncovered input")?;
    let staged = testing::stage(&f.area, f.db(), f.id, g).await?;
    let arm = f.import(ARM, 2).await?;
    let _current = staged
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await?
        .switch(f.db())
        .await?;
    testing::recover(&f.publisher, f.id).await?;
    drop(session);
    assert!(!testing::covered(&f.publisher, f.id, None).await?);
    assert!(!f.status().await?.inputs.contains_key(&f.target(ARM)?.arch));
    assert!(!f.current()?.join("tree/noarch").join(SECOND).try_exists()?);
    f.publisher.publish(f.id, None).await?;
    assert_eq!(f.status().await?.inputs[&f.target(ARM)?.arch], arm);
    assert_eq!(
        fs::read(f.current()?.join("tree/noarch").join(SECOND))?,
        RPM2
    );
    f.close().await;
    Ok(())
}
