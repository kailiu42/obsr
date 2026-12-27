#[path = "publish_round/apk.rs"]
mod apk;
#[path = "publish_round/arch.rs"]
mod arch;
pub mod common;
#[path = "publish_round/transfer.rs"]
mod transfer;
#[path = "publish_round/unsupported_policy.rs"]
mod unsupported_policy;
#[cfg(feature = "testing")]
#[path = "publish_round/yocto.rs"]
mod yocto;
#[cfg(feature = "testing")]
#[path = "publish_round/yocto_feed.rs"]
mod yocto_feed;

use std::fs;
use std::os::unix::fs::MetadataExt as _;

use anyhow::Result;
use obsr_db::advisory;
use obsr_db::publish::{PgPublishWithdrawals, PublishState, PublishWithdrawalRepository as _};
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageMetaSpec, PackageRepository as _, PgPackages};
use obsr_model::types::{FlagKind, FlagState, RepoStateCode};
use obsr_publisher::Publisher;
use obsr_storage_client::sign::testing::Fault;

use common::{ARM, FIRST, Fixture, RPM1, RPM2, SECOND, X86, verify_metadata};

#[tokio::test]
async fn served_empty_tracks_artifacts_without_changing_the_published_state() -> Result<()> {
    let f = Fixture::start().await?;
    let target = f.target(X86)?;
    let generation = f.replace(X86, 1, &[], RepoStateCode::Finished).await?;
    f.publisher.publish(f.id, None).await?;
    let empty = f.status().await?;
    assert_eq!(empty.state, PublishState::Published);
    assert_eq!(empty.inputs[&target.arch], generation);
    assert!(empty.served_empty, "finished input had no RPMs");
    verify_metadata(&f.current()?.join("tree"))?;

    f.import(X86, 2).await?;
    f.publisher.publish(f.id, Some(empty.generation)).await?;
    let populated = f.status().await?;
    assert_eq!(populated.state, PublishState::Published);
    assert!(!populated.served_empty, "snapshot serves an RPM");
    assert_eq!(
        fs::read(f.current()?.join("tree/noarch").join(SECOND))?,
        RPM2
    );

    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, &target, None)
        .await?;
    tx.commit().await?;
    f.publisher
        .publish(f.id, Some(populated.generation))
        .await?;
    let withdrawn = f.status().await?;
    assert_eq!(withdrawn.state, PublishState::Published);
    assert_eq!(withdrawn.inputs, populated.inputs);
    assert!(withdrawn.served_empty, "withdrawal removed the last RPM");
    let tree = f.current()?.join("tree");
    assert!(!tree.join("noarch").join(SECOND).try_exists()?);
    verify_metadata(&tree)?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn publishes_once_and_carries_over_only_the_last_finished_view() -> Result<()> {
    let f = Fixture::start().await?;
    let generation = f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let first = f.current()?;
    let published = f.status().await?;
    assert_eq!(published.state, PublishState::Published);
    assert_eq!(published.inputs[&f.target(X86)?.arch], generation);
    assert_eq!(
        first,
        f.root()
            .join(published.current_snapshot.as_ref().expect("snapshot"))
    );
    let rpm = first.join("tree/noarch").join(FIRST);
    assert_eq!(
        fs::metadata(&rpm)?.ino(),
        fs::metadata(f.build(X86).join(FIRST))?.ino()
    );
    verify_metadata(&first.join("tree"))?;
    let repo = fs::read_to_string(first.join("tree/Test:Core.repo"))?;
    assert!(repo.contains("https://download.test/repositories/Test:/Core/standard"));
    assert!(repo.contains("/repodata/repomd.xml.key"));

    f.publisher.publish(f.id, None).await?;
    assert_eq!(f.status().await?, published);
    assert_eq!(f.snapshots().await?.len(), 1);

    // The x86 build directory and index have advanced, but the scheduler
    // has not yet declared it finished. Only aarch64 should advance.
    f.replace(X86, 2, &[(SECOND, RPM2)], RepoStateCode::Building)
        .await?;
    let arm = f.import(ARM, 2).await?;
    f.publisher
        .publish(f.id, Some(published.generation))
        .await?;
    let row = f.status().await?;
    assert_eq!(row.inputs[&f.target(X86)?.arch], generation);
    assert_eq!(row.inputs[&f.target(ARM)?.arch], arm);
    let next = f.current()?.join("tree/noarch");
    assert_eq!(
        fs::metadata(next.join(FIRST))?.ino(),
        fs::metadata(&rpm)?.ino()
    );
    assert_eq!(fs::read(next.join(SECOND))?, RPM2);
    assert_eq!(fs::read(rpm)?, RPM1);
    assert!(!first.join("tree/noarch").join(SECOND).try_exists()?);
    f.close().await;
    Ok(())
}

async fn disable_sourceaccess(f: &Fixture) -> Result<()> {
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
    Ok(())
}

#[tokio::test]
async fn package_sourceaccess_filters_before_deduplicating_same_content() -> Result<()> {
    let f = Fixture::start().await?;
    disable_sourceaccess(&f).await?;
    let private = [
        ("src", "pkg-1-1.src.rpm"),
        ("nosrc", "pkg-1-1.nosrc.rpm"),
        (X86, "pkg-debuginfo-1-1.x86_64.rpm"),
        (X86, "pkg-debugsource-1-1.x86_64.rpm"),
    ];
    let mut files = vec![(FIRST, RPM1)];
    files.extend(private.map(|(_, name)| (name, RPM1)));
    f.replace(X86, 1, &files, RepoStateCode::Finished).await?;
    f.replace(ARM, 2, &[(FIRST, RPM1)], RepoStateCode::Finished)
        .await?;
    f.publisher.publish(f.id, None).await?;
    let tree = f.current()?.join("tree");
    assert_eq!(fs::read(tree.join("noarch").join(FIRST))?, RPM1);
    for (arch, name) in private {
        assert!(!tree.join(arch).join(name).try_exists()?, "leaked {name}");
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn different_content_at_the_same_target_keeps_the_served_snapshot() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let previous = f.current()?;
    f.replace(ARM, 2, &[(FIRST, RPM2)], RepoStateCode::Finished)
        .await?;
    f.publisher
        .publish(f.id, None)
        .await
        .expect_err("conflicting content must not be resolved by architecture precedence");
    assert_eq!(f.current()?, previous);
    assert_eq!(fs::read(previous.join("tree/noarch").join(FIRST))?, RPM1);
    verify_metadata(&previous.join("tree"))?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn failures_never_replace_the_last_good_snapshot_or_seal_partial_output() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let good = f.status().await?;
    let previous = f.current()?;
    f.import(X86, 2).await?;
    let marker = f.build(X86).join(".job");
    let correct = fs::read(&marker)?;
    let failed = f.with_tool("/bin/false");
    for (publisher, fault, job) in [
        (&f.publisher, Fault::None, b"11/1".as_slice()),
        (&f.publisher, Fault::None, b"12/2".as_slice()),
        (&failed, Fault::None, correct.as_slice()),
        (&f.publisher, Fault::MissingKey, correct.as_slice()),
        (&f.publisher, Fault::BackendError, correct.as_slice()),
        (&f.publisher, Fault::BadSignature, correct.as_slice()),
    ] {
        fs::write(&marker, job)?;
        f.signer.set_fault(fault);
        let before = f.status().await?;
        assert!(
            publisher
                .publish(f.id, Some(good.generation))
                .await
                .is_err()
        );
        let row = f.status().await?;
        assert!(row.generation > before.generation);
        assert_eq!(row.state, PublishState::Failed);
        assert!(row.last_error.is_some());
        assert_eq!(row.current_snapshot, good.current_snapshot);
        assert_eq!(row.inputs, good.inputs);
        assert_eq!(f.current()?, previous);
        let sealed = f
            .snapshots()
            .await?
            .into_iter()
            .filter(|s| !s.staged)
            .count();
        assert_eq!(sealed, 1, "a failed round sealed a snapshot");
    }
    f.signer.set_fault(Fault::None);
    f.publisher.publish(f.id, Some(good.generation)).await?;
    assert_eq!(f.status().await?.state, PublishState::Published);
    assert_eq!(
        fs::read(f.current()?.join("tree/noarch").join(SECOND))?,
        RPM2
    );
    verify_metadata(&previous.join("tree"))?;
    f.close().await;
    Ok(())
}
