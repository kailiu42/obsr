use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use obsr_db::advisory;
use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository as _, PrpaStateUpdate};
use obsr_db::build::{SchedulerEpoch, Target};
use obsr_db::publish::{
    PgPublishWithdrawals, PublishInputs, PublishState, PublishWithdrawalRepository as _, Withdrawal,
};
use obsr_model::types::{MultibuildName, RepoStateCode, Sha256};
#[cfg(feature = "testing")]
use obsr_publisher::testing::covered;
use roxmltree::Document;
use serde_json::json;
use sha2::Digest as _;

use crate::apk::{UPSTREAM_APK, UPSTREAM_NAME};
use crate::common::{
    ARM, FIRST, Fixture, PACKAGE, SECOND, X86, publication_checkpoint, verify_metadata, verify_rpm,
};

const RPM_MD: [&str; 3] = ["spec", "rpm", "rpm-md"];
const APK: [&str; 3] = ["apk", "apk", "apk"];
const INCOMPATIBLE: [&str; 3] = ["spec", "rpm", "apk"];
const FLAVOR: &str = "obsr-repostore-fixture:flavor";

pub(super) async fn update_checkpoint(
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

pub(super) async fn set_policy(
    f: &Fixture,
    format: [&str; 3],
    publishing: &[&str],
) -> Result<Sha256> {
    let (mut check, mut digest) = publication_checkpoint(f, format).await?;
    if f.architectures().any(|arch| !publishing.contains(&arch)) {
        let policy = &mut check["publication_policy"];
        for arch in f.architectures() {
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

async fn assert_policy_refused(f: &Fixture, fence: Option<i64>, reason: &str) {
    let error = f
        .publisher
        .publish(f.id, fence)
        .await
        .expect_err("incompatible publication demand must not be acknowledged");
    assert!(format!("{error:#}").contains(reason), "{error:#}");
}

#[tokio::test]
async fn incompatible_checkpoints_cannot_publish_an_empty_rpm_repo_or_replace_the_last_snapshot()
-> Result<()> {
    let f = Fixture::start().await?;
    for arch in [X86, ARM] {
        f.replace(arch, 1, &[], RepoStateCode::Finished).await?;
    }
    set_policy(&f, INCOMPATIBLE, &[X86, ARM]).await?;
    assert_policy_refused(&f, None, "incompatible publication format").await;
    assert!(
        f.row().await?.is_none(),
        "incompatible demand must not Begin"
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
    set_policy(&f, INCOMPATIBLE, &[X86, ARM]).await?;
    assert_policy_refused(&f, Some(good.generation), "incompatible publication format").await;
    assert_eq!(f.status().await?, good);
    assert_eq!(f.current()?, previous);
    assert_eq!(fs::read(previous.join("tree/noarch").join(SECOND))?, rpm);
    verify_metadata(&previous.join("tree"))?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn disabled_arch_with_historical_apk_policy_does_not_block_same_generation_rpm() -> Result<()>
{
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

    let (apk, _) = publication_checkpoint(&f, APK).await?;
    update_checkpoint(&f, ARM, |state| {
        let checkpoint = state.lastcheck.as_mut().expect("fixture checkpoint");
        checkpoint["publication_policy"] = apk["publication_policy"].clone();
        checkpoint["policy_digest"] = apk["policy_digest"].clone();
    })
    .await?;
    assert_policy_refused(
        &f,
        Some(before.generation),
        "architectures disagree on publication policy",
    )
    .await;
    assert_eq!(f.status().await?, before);
    assert_eq!(f.current()?, previous);

    // The x86 binary generation is unchanged, and the unpublished ARM
    // checkpoint retains its old APK policy.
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

pub(super) async fn withdrawals(f: &Fixture) -> Result<Vec<Withdrawal>> {
    let mut conn = f.db().pool().acquire().await?;
    Ok(PgPublishWithdrawals.list(&mut conn, f.id, None).await?)
}

pub(super) async fn record_withdrawal(
    f: &Fixture,
    target: &Target,
    package: Option<&MultibuildName>,
) -> Result<()> {
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, target, package.map(std::slice::from_ref))
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn searchable_binaries(f: &Fixture) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT filename FROM current_published_search_entries
         WHERE repository_id = $1 AND kind = 'binary'",
    )
    .bind(f.id)
    .fetch_all(f.db().pool())
    .await?)
}

#[tokio::test]
async fn package_withdrawal_settles_while_a_new_rpm_is_missing_provenance() -> Result<()> {
    let f = Fixture::start().await?;
    let target = f.target(X86)?;
    let first_generation = f.import_signed(X86, 1).await?;
    let first_policy = set_policy(&f, RPM_MD, &[X86]).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let tree = f.root().join("current/tree");
    assert_eq!(
        before.inputs,
        PublishInputs::from([(target.arch.clone(), first_generation)])
    );
    assert_eq!(before.policy_digest.as_ref(), Some(&first_policy));
    assert_eq!(
        fs::read(tree.join("noarch").join(FIRST))?,
        fs::read(f.build(X86).join(FIRST))?
    );
    assert_eq!(searchable_binaries(&f).await?, [format!("noarch/{FIRST}")]);

    f.import_signed(X86, 2).await?;
    let rpm2 = fs::read(f.build(X86).join(SECOND))?;
    // Use another producer so a withdrawal for A cannot exclude B during selection.
    let packages: &[crate::common::PackageResults<'_>] =
        &[(PACKAGE, &[]), (FLAVOR, &[(SECOND, &rpm2)])];
    let unproven = f
        .replace_packages(X86, 2, packages, RepoStateCode::Finished)
        .await?;
    f.replace(ARM, 2, &[], RepoStateCode::Finished).await?;
    let new_policy = set_policy(&f, RPM_MD, &[X86, ARM]).await?;
    assert!(unproven > first_generation);
    assert_ne!(new_policy, first_policy);

    // Simulate an import from before receipts, leaving the RPM and its result row intact.
    let deleted = sqlx::query(
        "DELETE FROM binary_provenance p USING binaries b
         WHERE p.binary_id = b.id AND b.repository_id = $1 AND b.arch = $2 AND b.filename = $3",
    )
    .bind(f.id)
    .bind(X86)
    .bind(SECOND)
    .execute(f.db().pool())
    .await?;
    assert_eq!(deleted.rows_affected(), 1, "remove only B's live receipt");
    f.publisher.check_search_provenance().await?;

    let package = PACKAGE.parse()?;
    record_withdrawal(&f, &target, Some(&package)).await?;
    let mut expected = withdrawals(&f).await?;
    let [pending] = expected.as_mut_slice() else {
        anyhow::bail!("expected one package withdrawal, got {expected:?}");
    };
    assert!(!pending.applied);
    assert_eq!(pending.full_generation, unproven);
    pending.applied = true;

    let fence = Some(before.generation);
    f.publisher
        .publish(f.id, fence)
        .await
        .expect_err("settling the withdrawal must not acknowledge B's publication demand");
    let after = f.status().await?;
    assert_eq!(after.state, PublishState::Published);
    assert!(after.generation > before.generation);
    assert_ne!(after.current_snapshot, before.current_snapshot);
    assert!(after.served_empty);
    assert_eq!(after.inputs, before.inputs);
    assert_eq!(after.policy_digest, before.policy_digest);
    assert_eq!(withdrawals(&f).await?, expected);
    assert_eq!(
        f.current()?,
        f.root().join(
            after
                .current_snapshot
                .context("sealed withdrawal snapshot")?
        )
    );
    assert!(!tree.join("noarch").join(FIRST).try_exists()?);
    assert!(!tree.join("noarch").join(SECOND).try_exists()?);
    verify_metadata(&tree)?;
    assert!(searchable_binaries(&f).await?.is_empty());
    #[cfg(feature = "testing")]
    assert!(!covered(&f.publisher, f.id, fence).await?);

    let proven = f
        .replace_packages(X86, 2, packages, RepoStateCode::Finished)
        .await?;
    assert!(proven > unproven);
    set_policy(&f, RPM_MD, &[X86, ARM]).await?;
    f.publisher.publish(f.id, fence).await?;
    let published = f.status().await?;
    assert_eq!(published.inputs[&target.arch], proven);
    assert_eq!(published.policy_digest, Some(new_policy));
    assert!(!tree.join("noarch").join(FIRST).try_exists()?);
    assert_eq!(fs::read(tree.join("noarch").join(SECOND))?, rpm2);
    assert_eq!(searchable_binaries(&f).await?, [format!("noarch/{SECOND}")]);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn withdrawals_switch_only_sealed_rpms_without_acknowledging_unproven_apk() -> Result<()> {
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

    // Model a snapshot written by the old publisher after the new importer
    // began recording receipts. All current result rows will be replaced below.
    let legacy = f.legacy_manifest()?;
    fs::write(previous.join("manifest.json"), serde_json::to_vec(&legacy)?)?;
    f.publisher.check_search_provenance().await?;
    let apk_x86 = f
        .replace_packages(
            X86,
            3,
            &[(PACKAGE, &[]), (FLAVOR, &[])],
            RepoStateCode::Finished,
        )
        .await?;
    f.replace(
        ARM,
        3,
        &[(UPSTREAM_NAME, UPSTREAM_APK)],
        RepoStateCode::Finished,
    )
    .await?;
    set_policy(&f, APK, &[X86, ARM]).await?;
    // Leave the competing architecture's APK without an import receipt so
    // neither package nor architecture withdrawal can satisfy the newer demand.
    let deleted = sqlx::query(
        "DELETE FROM binary_provenance p USING binaries b
         WHERE p.binary_id = b.id AND b.repository_id = $1 AND b.arch = $2 AND b.filename = $3",
    )
    .bind(f.id)
    .bind(ARM)
    .bind(UPSTREAM_NAME)
    .execute(f.db().pool())
    .await?;
    assert_eq!(deleted.rows_affected(), 1, "remove the APK receipt");

    let package: MultibuildName = PACKAGE.parse()?;
    for (settled, scope) in [Some(&package), None].into_iter().enumerate() {
        record_withdrawal(&f, &target, scope).await?;

        let mut expected = withdrawals(&f).await?;
        assert_eq!(expected.len(), settled + 1);
        let pending = expected
            .iter_mut()
            .find(|row| !row.applied)
            .context("new withdrawal must be pending")?;
        assert_eq!(pending.arch, target.arch);
        assert_eq!(pending.package_name.as_ref(), scope);
        assert_eq!(pending.full_generation, apk_x86);
        pending.applied = true;
        assert!(expected.iter().all(|row| row.applied));

        // The withdrawal switches the served RPM snapshot, but the APK
        // demand is still not covered by that switch.
        f.publisher
            .publish(f.id, Some(before.generation))
            .await
            .expect_err("a sealed RPM withdrawal does not cover the unproven APK");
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
        let searchable = searchable_binaries(&f).await?;
        let expected: BTreeSet<_> = names
            .iter()
            .map(|name| format!("noarch/{}", name.to_string_lossy()))
            .collect();
        assert_eq!(searchable.into_iter().collect::<BTreeSet<_>>(), expected);

        #[cfg(feature = "testing")]
        assert!(
            !covered(&f.publisher, f.id, Some(after.generation)).await?,
            "settling the withdrawal must not cover the APK demand"
        );
        before = after;
        previous = current;
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn retry_withdraws_a_signed_rpm_after_the_only_checkpoint_becomes_broken() -> Result<()> {
    match Command::new("createrepo_c").arg("--version").output() {
        Err(e)
            if e.kind() == ErrorKind::NotFound
                && std::env::var_os("OBSR_REQUIRE_CREATEREPO_C").is_none() =>
        {
            eprintln!("skipping: createrepo_c not found (OBSR_REQUIRE_CREATEREPO_C is unset)");
            return Ok(());
        }
        result => ensure!(
            result.context("starting createrepo_c")?.status.success(),
            "createrepo_c --version failed"
        ),
    }
    let f = Fixture::start().await?;
    let publisher = f.with_tool("createrepo_c");
    let target = f.target(X86)?;
    f.import_signed(X86, 1).await?;
    let rpm1 = fs::read(f.build(X86).join(FIRST))?;
    f.import_signed(X86, 2).await?;
    let rpm2 = fs::read(f.build(X86).join(SECOND))?;
    let rpm_generation = f
        .replace_packages(
            X86,
            2,
            &[(PACKAGE, &[(FIRST, &rpm1)]), (FLAVOR, &[(SECOND, &rpm2)])],
            RepoStateCode::Finished,
        )
        .await?;
    let digest_a = set_policy(&f, RPM_MD, &[X86]).await?;
    publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let previous = f.current()?;
    let tree = previous.join("tree");
    assert_eq!(
        before.inputs,
        PublishInputs::from([(target.arch.clone(), rpm_generation)])
    );
    assert_eq!(before.policy_digest.as_ref(), Some(&digest_a));
    assert_eq!(fs::read(tree.join("noarch").join(FIRST))?, rpm1);
    assert_eq!(fs::read(tree.join("noarch").join(SECOND))?, rpm2);
    assert_primary_rpms(&tree, &[FIRST, SECOND])?;

    let apk_generation = f
        .replace_packages(
            X86,
            3,
            &[(PACKAGE, &[(UPSTREAM_NAME, UPSTREAM_APK)]), (FLAVOR, &[])],
            RepoStateCode::Finished,
        )
        .await?;
    let digest_b = set_policy(&f, APK, &[X86]).await?;
    assert_ne!(digest_a, digest_b);
    let fence = Some(before.generation);
    publisher
        .publish(f.id, fence)
        .await
        .expect_err("an APK not signed by the project key must not replace the RPM tree");
    let failed = f.status().await?;
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(failed.inputs, before.inputs);
    assert_eq!(failed.policy_digest, before.policy_digest);
    assert_eq!(failed.current_snapshot, before.current_snapshot);
    assert_eq!(f.current()?, previous);

    // The scheduler leaves Finished without emitting another event or restoring A.
    update_checkpoint(&f, X86, |state| state.state = RepoStateCode::Broken).await?;
    {
        let mut conn = f.db().pool().acquire().await?;
        let broken = PgPrpaState
            .load(&mut conn, &target)
            .await?
            .context("Broken x86 checkpoint")?;
        assert_eq!(broken.content.state, RepoStateCode::Broken);
        let lastcheck = broken
            .content
            .lastcheck
            .context("retained APK checkpoint")?;
        assert_eq!(lastcheck["policy_digest"], json!(digest_b));
        assert!(
            PgPrpaState
                .load(&mut conn, &f.target(ARM)?)
                .await?
                .is_none()
        );
    }

    let package = PACKAGE.parse()?;
    record_withdrawal(&f, &target, Some(&package)).await?;
    let mut expected = withdrawals(&f).await?;
    let [pending] = expected.as_mut_slice() else {
        anyhow::bail!("expected one package withdrawal, got {expected:?}");
    };
    assert!(!pending.applied, "the withdrawal must start pending");
    assert_eq!(pending.arch, target.arch);
    assert_eq!(pending.package_name.as_ref(), Some(&package));
    assert_eq!(pending.full_generation, apk_generation);
    pending.applied = true;

    publisher.publish(f.id, fence).await?;
    let after = f.status().await?;
    assert_eq!(after.state, PublishState::Published);
    assert!(after.generation > before.generation);
    assert!(!after.served_empty);
    assert_eq!(after.inputs, before.inputs);
    assert_eq!(after.policy_digest, before.policy_digest);
    let current = f.current()?;
    assert_ne!(current, previous);
    assert_eq!(
        current,
        f.root().join(
            after
                .current_snapshot
                .as_ref()
                .context("switched snapshot")?
        )
    );
    let tree = f.root().join("current/tree");
    assert!(!tree.join("noarch").join(FIRST).try_exists()?);
    let remaining = fs::read(tree.join("noarch").join(SECOND))?;
    assert_eq!(remaining, rpm2);
    let served_key = fs::read_to_string(tree.join("repodata/repomd.xml.key"))?;
    verify_rpm(&remaining, &served_key)?;
    assert_primary_rpms(&tree, &[SECOND])?;
    assert_eq!(withdrawals(&f).await?, expected, "settle the captured seq");

    #[cfg(feature = "testing")]
    assert!(
        covered(&publisher, f.id, Some(after.generation)).await?,
        "historical APK check must not keep the request uncovered"
    );
    publisher.publish(f.id, fence).await?;
    assert_eq!(f.status().await?, after);
    assert_eq!(f.current()?, current, "duplicate request must not switch");
    assert_eq!(withdrawals(&f).await?, expected);
    f.close().await;
    Ok(())
}

fn assert_primary_rpms(tree: &Path, expected: &[&str]) -> Result<()> {
    verify_metadata(tree)?;
    let xml = fs::read_to_string(tree.join("repodata/repomd.xml"))?;
    let repomd = Document::parse(&xml)?;
    let primary = repomd
        .descendants()
        .find(|n| n.has_tag_name("data") && n.attribute("type") == Some("primary"))
        .context("primary metadata entry")?;
    let href = primary
        .children()
        .find(|n| n.has_tag_name("location"))
        .and_then(|n| n.attribute("href"))
        .context("primary metadata location")?;
    let checksum = primary
        .children()
        .find(|n| n.has_tag_name("checksum") && n.attribute("type") == Some("sha256"))
        .and_then(|n| n.text())
        .context("primary metadata checksum")?;
    let path = tree.join(href);
    assert_eq!(
        hex::encode(sha2::Sha256::digest(fs::read(&path)?)),
        checksum
    );
    let decoded = Command::new("gzip").arg("-dc").arg(path).output()?;
    ensure!(decoded.status.success(), "cannot decompress {href}");
    let primary = Document::parse(std::str::from_utf8(&decoded.stdout)?)?;
    let mut rpms = Vec::new();
    for package in primary.descendants().filter(|n| n.has_tag_name("package")) {
        let filename = package
            .children()
            .find(|n| n.has_tag_name("location"))
            .and_then(|n| n.attribute("href"))
            .and_then(|href| href.strip_prefix("noarch/"))
            .context("noarch RPM location in primary metadata")?;
        rpms.push(filename);
    }
    rpms.sort_unstable();
    assert_eq!(
        rpms.as_slice(),
        expected,
        "unexpected RPMs in primary metadata"
    );
    Ok(())
}
