pub mod common;

use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use obsr_db::advisory;
use obsr_db::publish::{PgPublishWithdrawals, PublishWithdrawalRepository, Withdrawal};
use obsr_db::tasks::{PgTaskQueue, TaskHandler};
use obsr_model::types::{MultibuildName, RepoStateCode};
use obsr_publisher::{Publisher, testing};

use common::{ARM, FIRST, Fixture, PACKAGE, RPM1, RPM2, SECOND, X86};

async fn withdraw(f: &Fixture, arch: &str, packages: Option<&[MultibuildName]>) -> Result<()> {
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, &f.target(arch)?, packages)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn withdrawals(f: &Fixture) -> Result<Vec<Withdrawal>> {
    let mut conn = f.db().pool().acquire().await?;
    Ok(PgPublishWithdrawals.list(&mut conn, f.id, None).await?)
}

#[tokio::test]
async fn package_withdrawal_matches_exact_provenance_until_its_arch_advances() -> Result<()> {
    const FLAVOR: &str = "obsr-repostore-fixture:flavor";
    const FLAVOR_RPM: &str = "obsr-repostore-fixture-flavor-1-1.noarch.rpm";
    let f = Fixture::start().await?;
    let packages: &[common::PackageResults<'_>] =
        &[(PACKAGE, &[(FIRST, RPM1)]), (FLAVOR, &[(FLAVOR_RPM, RPM1)])];
    f.replace_packages(X86, 1, packages, RepoStateCode::Finished)
        .await?;
    f.import(ARM, 2).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let tree = f.current()?.join("tree/noarch");
    assert_eq!(fs::read(tree.join(FIRST))?, RPM1);

    withdraw(&f, X86, Some(&[PACKAGE.parse()?])).await?;
    f.publisher.publish(f.id, Some(before.generation)).await?;
    assert_eq!(f.status().await?.inputs, before.inputs);
    let tree = f.current()?.join("tree/noarch");
    assert!(!tree.join(FIRST).try_exists()?);
    assert_eq!(fs::read(tree.join(FLAVOR_RPM))?, RPM1);
    assert_eq!(fs::read(tree.join(SECOND))?, RPM2);
    let rows = withdrawals(&f).await?;
    assert!(matches!(rows.as_slice(), [row] if row.applied));

    f.import(ARM, 2).await?;
    f.publisher.publish(f.id, None).await?;
    assert!(!f.current()?.join("tree/noarch").join(FIRST).try_exists()?);

    let generation = f
        .replace_packages(X86, 3, packages, RepoStateCode::Finished)
        .await?;
    f.publisher.publish(f.id, None).await?;
    assert_eq!(f.status().await?.inputs[&f.target(X86)?.arch], generation);
    assert_eq!(
        fs::read(f.current()?.join("tree/noarch").join(FIRST))?,
        RPM1
    );
    assert!(withdrawals(&f).await?.is_empty());
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn whole_arch_withdrawal_filters_a_carry_only_snapshot() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.import(ARM, 2).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;

    f.replace(X86, 3, &[], RepoStateCode::Building).await?;
    f.replace(ARM, 3, &[], RepoStateCode::Building).await?;
    withdraw(&f, X86, None).await?;
    f.publisher.publish(f.id, Some(before.generation)).await?;

    let tree = f.current()?.join("tree/noarch");
    assert!(!tree.join(FIRST).try_exists()?);
    assert_eq!(fs::read(tree.join(SECOND))?, RPM2);
    let row = f.status().await?;
    assert_eq!(row.inputs, before.inputs);
    assert!(!row.served_empty, "carried aarch64 RPM is still served");
    let rows = withdrawals(&f).await?;
    assert!(matches!(rows.as_slice(), [row] if row.applied));
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn maintenance_can_settle_a_withdrawal_with_no_arch_input() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    f.replace(X86, 2, &[], RepoStateCode::Building).await?;
    withdraw(&f, ARM, None).await?;

    testing::sweep(&f.publisher).await?;
    let queue = PgTaskQueue::new(f.db());
    let claim = queue
        .claim(&f.queue(), 1, Duration::from_secs(120), "withdrawal")
        .await?
        .pop()
        .context("maintenance did not queue the pending withdrawal")?;
    f.publisher.handle(&claim).await?;
    queue.complete(&claim).await?;

    assert_eq!(f.status().await?.inputs, before.inputs);
    assert_eq!(
        fs::read(f.current()?.join("tree/noarch").join(FIRST))?,
        RPM1
    );
    assert!(withdrawals(&f).await?.is_empty());
    assert!(testing::covered(&f.publisher, f.id, None).await?);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn a_withdrawal_after_capture_prevents_switch_and_is_retried() -> Result<()> {
    let f = Fixture::start().await?;
    f.import(X86, 1).await?;
    f.import(ARM, 2).await?;
    f.publisher.publish(f.id, None).await?;
    let previous = f.current()?;
    let fence = Some(f.status().await?.generation);
    withdraw(&f, ARM, None).await?;

    let session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
    let generation = testing::begin(&f.publisher, f.id, fence)
        .await?
        .context("uncovered withdrawal")?;
    let staged = testing::stage(&f.area, f.db(), f.id, generation).await?;
    withdraw(&f, X86, Some(&[PACKAGE.parse()?])).await?;
    let error = staged
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await?
        .switch(f.db())
        .await
        .expect_err("the new withdrawal applies to the sealed snapshot");
    assert!(
        error.downcast_ref::<testing::RoundInvalidated>().is_some(),
        "{error:#}"
    );
    testing::recover(&f.publisher, f.id).await?;
    drop(session);

    assert_eq!(f.current()?, previous);
    assert!(withdrawals(&f).await?.iter().all(|row| !row.applied));
    assert!(!testing::covered(&f.publisher, f.id, fence).await?);

    f.publisher.publish(f.id, fence).await?;
    let tree = f.current()?.join("tree/noarch");
    assert!(!tree.join(FIRST).try_exists()?);
    assert!(!tree.join(SECOND).try_exists()?);
    assert!(testing::covered(&f.publisher, f.id, fence).await?);
    f.close().await;
    Ok(())
}
