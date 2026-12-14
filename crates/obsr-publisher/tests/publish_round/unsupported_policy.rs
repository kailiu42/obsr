use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use obsr_db::advisory;
use obsr_db::build::SchedulerEpoch;
use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository as _, PrpaStateUpdate};
use obsr_db::publish::{
    PgPublishWithdrawals, PublishInputs, PublishState, PublishWithdrawalRepository as _, Withdrawal,
};
use obsr_model::types::{MultibuildName, RepoStateCode, Sha256};
#[cfg(feature = "testing")]
use obsr_publisher::testing::covered;
use serde_json::json;
use sha2::Digest as _;

use crate::common::{
    ARM, FIRST, Fixture, PACKAGE, SECOND, X86, publication_checkpoint, verify_metadata,
};

const RPM_MD: [&str; 3] = ["spec", "rpm", "rpm-md"];
const DEBIAN: [&str; 3] = ["dsc", "deb", "debian"];
const ARCH: [&str; 3] = ["arch", "arch", "arch"];
const DEB: &[u8] = include_bytes!("../../../obsr-repostore/tests/data/widget_1_amd64.deb");

async fn update_checkpoint(
    f: &Fixture,
    arch: &str,
    update: impl FnOnce(&mut PrpaStateUpdate),
) -> Result<()> {
    let target = f.target(arch)?;
    let mut tx = f.db().pool().begin().await?;
    let mut state = PgPrpaState
        .load(&mut tx, &target)
        .await?
        .context("fixture scheduler checkpoint")?;
    update(&mut state.content);
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: state.epoch,
    };
    PgPrpaState
        .store_if_changed(&mut tx, &epoch, &target, &state.content)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn set_policy(f: &Fixture, format: [&str; 3], publishing: &[&str]) -> Result<Sha256> {
    let (mut check, mut digest) = publication_checkpoint(f, format).await?;
    if publishing != [X86, ARM] {
        let policy = &mut check["publication_policy"];
        for arch in [X86, ARM] {
            policy["architectures"][arch]["publish"] = json!(publishing.contains(&arch));
        }
        policy.sort_all_objects();
        digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(policy)?)).parse()?;
        check["policy_digest"] = json!(&digest);
    }
    for arch in publishing {
        update_checkpoint(f, arch, |state| {
            let lastcheck = state.lastcheck.as_mut().expect("fixture lastcheck");
            lastcheck["publication_policy"] = check["publication_policy"].clone();
            lastcheck["policy_digest"] = check["policy_digest"].clone();
        })
        .await?;
    }
    Ok(digest)
}

async fn assert_policy_refused(f: &Fixture, fence: Option<i64>) {
    f.publisher
        .publish(f.id, fence)
        .await
        .expect_err("unsupported publication demand must not be acknowledged");
}

#[tokio::test]
async fn unsupported_checkpoints_cannot_publish_an_empty_rpm_repo_or_replace_the_last_snapshot()
-> Result<()> {
    let f = Fixture::start().await?;
    for arch in [X86, ARM] {
        f.replace(arch, 1, &[("app.deb", DEB)], RepoStateCode::Finished)
            .await?;
    }
    set_policy(&f, DEBIAN, &[X86, ARM]).await?;
    assert_policy_refused(&f, None).await;
    assert!(
        f.row().await?.is_none(),
        "unsupported demand must not Begin"
    );
    assert!(!f.root().join("current").is_symlink());
    assert!(f.snapshots().await?.is_empty());

    f.import_signed(X86, 2).await?;
    let rpm = fs::read(f.build(X86).join(SECOND))?;
    f.replace(ARM, 2, &[], RepoStateCode::Finished).await?;
    let digest = set_policy(&f, RPM_MD, &[X86, ARM]).await?;
    f.publisher.publish(f.id, None).await?;
    let previous = f.current()?;
    let good = f.status().await?;
    assert_eq!(good.policy_digest.as_ref(), Some(&digest));
    assert_eq!(fs::read(previous.join("tree/noarch").join(SECOND))?, rpm);

    for arch in [X86, ARM] {
        f.replace(arch, 3, &[], RepoStateCode::Finished).await?;
    }
    for format in [DEBIAN, ARCH] {
        set_policy(&f, format, &[X86, ARM]).await?;
        assert_policy_refused(&f, Some(good.generation)).await;
        assert_eq!(f.status().await?, good);
        assert_eq!(f.current()?, previous);
        assert_eq!(fs::read(previous.join("tree/noarch").join(SECOND))?, rpm);
    }
    verify_metadata(&previous.join("tree"))?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn disabled_arch_with_historical_debian_policy_does_not_block_same_generation_rpm()
-> Result<()> {
    let f = Fixture::start().await?;
    let x86 = f.import_signed(X86, 1).await?;
    let rpm1 = fs::read(f.build(X86).join(FIRST))?;
    let arm = f.import_signed(ARM, 2).await?;
    let rpm2 = fs::read(f.build(ARM).join(SECOND))?;
    let digest = set_policy(&f, RPM_MD, &[X86, ARM]).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let previous = f.current()?;
    let x86_arch = f.target(X86)?.arch;
    let arm_arch = f.target(ARM)?.arch;
    assert_eq!(
        before.inputs,
        PublishInputs::from([(x86_arch.clone(), x86), (arm_arch, arm)])
    );
    assert_eq!(before.policy_digest.as_ref(), Some(&digest));
    assert_eq!(fs::read(previous.join("tree/noarch").join(SECOND))?, rpm2);

    set_policy(&f, DEBIAN, &[X86, ARM]).await?;
    assert_policy_refused(&f, Some(before.generation)).await;
    assert_eq!(f.status().await?, before);
    assert_eq!(f.current()?, previous);

    // The x86 binary generation is unchanged, and the unpublished ARM
    // checkpoint retains its old Debian policy.
    let digest = set_policy(&f, RPM_MD, &[X86]).await?;
    update_checkpoint(&f, ARM, |state| state.state = RepoStateCode::Unpublished).await?;
    f.publisher.publish(f.id, Some(before.generation)).await?;

    let after = f.status().await?;
    assert_eq!(after.state, PublishState::Published);
    assert!(after.generation > before.generation);
    assert_eq!(after.inputs, PublishInputs::from([(x86_arch, x86)]));
    assert_eq!(after.policy_digest.as_ref(), Some(&digest));
    let current = f.current()?;
    assert_ne!(current, previous);
    let tree = current.join("tree");
    assert_eq!(fs::read(tree.join("noarch").join(FIRST))?, rpm1);
    assert!(!tree.join("noarch").join(SECOND).try_exists()?);
    verify_metadata(&tree)?;
    #[cfg(feature = "testing")]
    assert!(covered(&f.publisher, f.id, Some(after.generation)).await?);
    f.close().await;
    Ok(())
}

fn entries(dir: &Path) -> Result<BTreeSet<OsString>> {
    Ok(fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<_>>()?)
}

async fn withdrawals(f: &Fixture) -> Result<Vec<Withdrawal>> {
    let mut conn = f.db().pool().acquire().await?;
    Ok(PgPublishWithdrawals.list(&mut conn, f.id, None).await?)
}

#[tokio::test]
async fn withdrawals_switch_only_sealed_rpms_without_acknowledging_completed_debian() -> Result<()>
{
    const FLAVOR: &str = "obsr-repostore-fixture:flavor";
    const FLAVOR_RPM: &str = "obsr-repostore-fixture-flavor-1-1.noarch.rpm";
    let f = Fixture::start().await?;
    f.import_signed(X86, 1).await?;
    let rpm1 = fs::read(f.build(X86).join(FIRST))?;
    let x86 = f
        .replace_packages(
            X86,
            1,
            &[
                (PACKAGE, &[(FIRST, &rpm1)]),
                (FLAVOR, &[(FLAVOR_RPM, &rpm1)]),
            ],
            RepoStateCode::Finished,
        )
        .await?;
    let arm = f.import_signed(ARM, 2).await?;
    let rpm2 = fs::read(f.build(ARM).join(SECOND))?;
    let digest = set_policy(&f, RPM_MD, &[X86, ARM]).await?;
    f.publisher.publish(f.id, None).await?;
    let mut before = f.status().await?;
    let mut previous = f.current()?;
    let old_tree = previous.join("tree");
    let root_entries = entries(&old_tree)?;
    let noarch = old_tree.join("noarch");
    let target = f.target(X86)?;
    assert_eq!(
        before.inputs,
        PublishInputs::from([(target.arch.clone(), x86), (f.target(ARM)?.arch, arm)])
    );
    assert_eq!(before.policy_digest.as_ref(), Some(&digest));
    assert_eq!(fs::read(noarch.join(FIRST))?, rpm1);
    assert_eq!(fs::read(noarch.join(FLAVOR_RPM))?, rpm1);
    assert_eq!(fs::read(noarch.join(SECOND))?, rpm2);

    let debian_x86 = f
        .replace_packages(
            X86,
            3,
            &[
                (PACKAGE, &[("app.deb", DEB)]),
                (FLAVOR, &[("flavor.deb", DEB)]),
            ],
            RepoStateCode::Finished,
        )
        .await?;
    f.replace(ARM, 3, &[("app.deb", DEB)], RepoStateCode::Finished)
        .await?;
    set_policy(&f, DEBIAN, &[X86, ARM]).await?;
    assert_policy_refused(&f, Some(before.generation)).await;
    assert_eq!(f.status().await?, before);
    assert_eq!(f.current()?, previous);

    let package: MultibuildName = PACKAGE.parse()?;
    for (settled, scope) in [Some(&package), None].into_iter().enumerate() {
        let mut tx = f.db().pool().begin().await?;
        advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
        PgPublishWithdrawals
            .withdraw(&mut tx, &target, scope.map(std::slice::from_ref))
            .await?;
        tx.commit().await?;

        let mut expected = withdrawals(&f).await?;
        assert_eq!(expected.len(), settled + 1);
        let pending = expected
            .iter_mut()
            .find(|row| !row.applied)
            .context("new withdrawal must be pending")?;
        assert_eq!(pending.arch, target.arch);
        assert_eq!(pending.package_name.as_ref(), scope);
        assert_eq!(pending.full_generation, debian_x86);
        pending.applied = true;
        assert!(expected.iter().all(|row| row.applied));

        // The withdrawal switches the served RPM snapshot, but the Debian
        // demand is still not covered by that switch.
        assert_policy_refused(&f, Some(before.generation)).await;
        let after = f.status().await?;
        assert_eq!(after.state, PublishState::Published);
        assert!(after.generation > before.generation);
        assert!(after.last_error.is_none());
        assert!(!after.served_empty);
        assert_eq!(after.inputs, before.inputs);
        assert_eq!(after.policy_digest, before.policy_digest);
        let current = f.current()?;
        assert_ne!(current, previous);
        assert_eq!(
            current,
            f.root()
                .join(after.current_snapshot.as_ref().expect("switched snapshot"))
        );
        let tree = current.join("tree");
        assert_eq!(entries(&tree)?, root_entries);
        let noarch = tree.join("noarch");
        let mut names = BTreeSet::from([OsString::from(SECOND)]);
        if scope.is_some() {
            names.insert(OsString::from(FLAVOR_RPM));
            assert_eq!(fs::read(noarch.join(FLAVOR_RPM))?, rpm1);
        }
        assert_eq!(entries(&noarch)?, names);
        assert_eq!(fs::read(noarch.join(SECOND))?, rpm2);
        verify_metadata(&tree)?;
        assert_eq!(withdrawals(&f).await?, expected, "settle the captured seq");

        let fence = Some(after.generation);
        #[cfg(feature = "testing")]
        assert!(
            !matches!(covered(&f.publisher, f.id, fence).await, Ok(true)),
            "settling the withdrawal must not cover the Debian demand"
        );
        assert_policy_refused(&f, fence).await;
        assert_eq!(f.status().await?, after);
        assert_eq!(f.current()?, current);
        before = after;
        previous = current;
    }
    f.close().await;
    Ok(())
}
