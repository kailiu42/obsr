use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use obsr_db::advisory;
use obsr_db::publish::{PgPublishWithdrawals, PublishState, PublishWithdrawalRepository as _};
use obsr_db::tasks::{PgTaskQueue, TaskHandler as _};
use obsr_publisher::testing;
use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use serde_json::{Value, json};

use crate::common::yocto::{Artifact, Composition, Outcome, Payload, Plan, Unit, file_digest};
use crate::common::{Fixture, X86};

const IMAGE: &str = "core-image-minimal";
const SDK_TARGET: &str = "core-image-minimal:do_populate_sdk";
const SDK: &str = "core-image-minimal:sdk";
const IMAGE_PATH: &str = "images/qemux86-64/core-image-minimal.wic.zst";
const SDK_PATH: &str = "sdk/poky-glibc-x86_64-toolchain.sh";
const SPDX_ARCHIVE: &str = "images/qemux86-64/core-image-minimal.spdx.tar.zst";
const SPDX_JSON: &str = "images/qemux86-64/core-image-minimal.spdx.json";

fn succeeded<'a>(target: &'a str, name: &'a str, artifacts: &'a [Artifact<'a>]) -> Unit<'a> {
    Unit {
        target: Some(target),
        name,
        outcome: Outcome::Succeeded(artifacts),
    }
}

async fn install_image(c: &Composition, generation: i64, data: &[u8]) -> Result<i64> {
    let plan = c
        .install(
            generation,
            &[succeeded(
                IMAGE,
                IMAGE,
                &[Artifact::bytes(IMAGE_PATH, data)],
            )],
        )
        .await?;
    Ok(plan.id)
}

fn arch_tree(snapshot: &Path) -> PathBuf {
    snapshot.join("tree").join(X86)
}

fn manifest(tree: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(
        tree.join("build-manifest.json"),
    )?)?)
}

fn linked(build: &Path, published: &Path) -> Result<()> {
    let source = fs::metadata(build)?;
    let served = fs::metadata(published)?;
    assert_eq!((source.dev(), source.ino()), (served.dev(), served.ino()));
    Ok(())
}

fn served_files(root: &Path, dir: &Path, paths: &mut BTreeSet<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            served_files(root, &path, paths)?;
        } else {
            paths.insert(
                path.strip_prefix(root)?
                    .to_str()
                    .context("UTF-8 path")?
                    .to_owned(),
            );
        }
    }
    Ok(())
}

fn verify_checksums(c: &Composition, tree: &Path, artifacts: &[String]) -> Result<()> {
    let sums = fs::read_to_string(tree.join("sha256sums"))?;
    let mut entries = BTreeMap::new();
    for line in sums.lines() {
        let (digest, path) = line.split_once("  ").context("sha256sum record")?;
        assert!(entries.insert(path, digest).is_none(), "duplicate {path}");
        assert_eq!(digest, file_digest(&tree.join(path))?, "{path}");
    }
    let expected = artifacts
        .iter()
        .map(String::as_str)
        .chain(["build-manifest.json"])
        .collect::<BTreeSet<_>>();
    assert_eq!(entries.into_keys().collect::<BTreeSet<_>>(), expected);
    let mut served = BTreeSet::new();
    served_files(tree, tree, &mut served)?;
    assert_eq!(
        served.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        expected
            .into_iter()
            .chain(["sha256sums", "sha256sums.asc"])
            .collect::<BTreeSet<_>>(),
    );
    let (sig, _) =
        DetachedSignature::from_string(&fs::read_to_string(tree.join("sha256sums.asc"))?)?;
    let (key, _) = SignedPublicKey::from_string(c.fixture.signer.public_key())?;
    sig.verify(&key.primary_key, sums.as_bytes())?;
    Ok(())
}

fn assert_pins(c: &Composition, pins: &[(i64, String)], plans: &[i64]) -> Result<()> {
    let snapshot = c.fixture.current()?;
    let name = snapshot
        .file_name()
        .and_then(|name| name.to_str())
        .context("snapshot name")?;
    let expected = plans
        .iter()
        .map(|&plan| (plan, name.to_owned()))
        .collect::<Vec<_>>();
    assert_eq!(pins, expected.as_slice());
    Ok(())
}

#[tokio::test]
async fn publishes_only_configured_images_and_sdks_with_signed_checksums() -> Result<()> {
    let c = Composition::start(
        "kirkstone",
        &[
            (IMAGE, IMAGE),
            (SDK_TARGET, SDK),
            ("never-built", "never-built"),
            ("feed", "feed"),
        ],
    )
    .await?;
    let f = &c.fixture;
    let image = [
        Artifact::bytes(IMAGE_PATH, b"disk image"),
        Artifact::bytes(SPDX_ARCHIVE, b"spdx archive"),
        Artifact::bytes(SPDX_JSON, b"spdx json"),
        Artifact::bytes("rpm/x86_64/closure.rpm", b"rpm feed"),
        Artifact::bytes("deb/amd64/closure.deb", b"deb feed"),
        Artifact::bytes("ipk/x86_64/closure.ipk", b"ipk feed"),
    ];
    let sdk = [Artifact::bytes(SDK_PATH, b"sdk installer")];
    let closure = [Artifact::bytes(
        "images/qemux86-64/closure.wic",
        b"non-target recipe",
    )];
    let plan = c
        .install(
            1,
            &[
                succeeded(IMAGE, IMAGE, &image),
                succeeded(SDK_TARGET, SDK, &sdk),
                Unit {
                    target: None,
                    name: "closure-only",
                    outcome: Outcome::Succeeded(&closure),
                },
                Unit {
                    target: Some("never-built"),
                    name: "never-built",
                    outcome: Outcome::Missing,
                },
                succeeded("feed", "feed", &closure),
            ],
        )
        .await?;
    f.publisher.publish(f.id, None).await?;
    let tree = arch_tree(&f.current()?);
    assert_eq!(
        fs::read_dir(&tree)?
            .map(|entry| Ok(entry?
                .file_name()
                .into_string()
                .expect("UTF-8 fixture name")))
            .collect::<std::io::Result<BTreeSet<_>>>()?,
        [
            IMAGE,
            SDK,
            "build-manifest.json",
            "sha256sums",
            "sha256sums.asc"
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>(),
    );
    for path in ["rpm", "deb", "ipk"] {
        assert!(!tree.join(IMAGE).join(path).try_exists()?);
    }
    assert_eq!(fs::read(tree.join(IMAGE).join(IMAGE_PATH))?, b"disk image");
    assert_eq!(fs::read(tree.join(SDK).join(SDK_PATH))?, b"sdk installer");
    linked(
        &c.view(IMAGE).join(IMAGE_PATH),
        &tree.join(IMAGE).join(IMAGE_PATH),
    )?;

    let m = manifest(&tree)?;
    assert_eq!(m["schema"], "obsr.yocto.build-manifest/1");
    assert_eq!(m["context"]["digest"], plan.context);
    assert_eq!(m["context"]["release"], "kirkstone");
    assert_eq!(m["context"]["machine"], "qemux86-64");
    assert_eq!(m["context"]["distro"], "poky");
    assert_eq!(m["context"]["bitbake"]["project"], "BitBake");
    assert_eq!(m["context"]["layers"][0]["subdir"], "meta");
    assert_eq!(m["contexts"][&plan.context], m["context"]);
    assert_eq!(
        m["signing"],
        json!({"key_fingerprint": c.fingerprint, "checksums": "sha256sums",
               "signature": "sha256sums.asc"}),
    );
    let targets = &m["targets"];
    assert_eq!(targets[IMAGE]["origin"], plan.targets[IMAGE]["origin"]);
    assert_eq!(
        targets[SDK_TARGET]["origin"],
        plan.targets[SDK_TARGET]["origin"]
    );
    assert_eq!(targets[SDK_TARGET]["unit"], SDK);
    assert_eq!(targets[IMAGE]["state"], "succeeded");
    assert_eq!(targets[IMAGE]["stale"], false);
    assert_eq!(targets[IMAGE]["sbom"]["format"], "SPDX-2.2");
    assert_eq!(targets["never-built"]["state"], "blocked");
    assert_eq!(targets["never-built"]["details"], "dependency failed");
    assert_eq!(targets["never-built"]["artifacts"], json!([]));
    assert_eq!(targets["feed"]["state"], "excluded");
    assert!(
        targets["feed"]["details"]
            .as_str()
            .is_some_and(|s| s.contains("reserved"))
    );
    assert!(targets.get("closure-only").is_none());
    let artifacts = [
        (IMAGE, IMAGE_PATH, "image"),
        (IMAGE, SPDX_ARCHIVE, "sbom"),
        (IMAGE, SPDX_JSON, "sbom"),
        (SDK, SDK_PATH, "sdk"),
    ];
    for (unit, path, kind) in artifacts {
        let target = if unit == IMAGE { IMAGE } else { SDK_TARGET };
        let full_path = format!("{unit}/{path}");
        let artifact = targets[target]["artifacts"]
            .as_array()
            .context("artifact list")?
            .iter()
            .find(|artifact| artifact["path"] == full_path)
            .context("artifact receipt")?;
        let file = tree.join(&full_path);
        assert_eq!(
            *artifact,
            json!({"path": full_path, "sha256": file_digest(&file)?,
                   "size": fs::metadata(&file)?.len(), "kind": kind}),
        );
    }
    verify_checksums(
        &c,
        &tree,
        &artifacts.map(|(unit, path, _)| format!("{unit}/{path}")),
    )?;
    assert_pins(&c, &c.pins().await?, &[plan.id])?;
    c.fixture.close().await;
    Ok(())
}

async fn partially_published() -> Result<(Composition, Plan, Plan, PathBuf)> {
    let c = Composition::start("scarthgap", &[(IMAGE, IMAGE), (SDK_TARGET, SDK)]).await?;
    let f = &c.fixture;
    let a = c
        .install(
            1,
            &[
                succeeded(IMAGE, IMAGE, &[Artifact::bytes(IMAGE_PATH, b"first image")]),
                succeeded(
                    SDK_TARGET,
                    SDK,
                    &[Artifact::bytes(SDK_PATH, b"last good SDK")],
                ),
            ],
        )
        .await?;
    f.publisher.publish(f.id, None).await?;
    assert_pins(&c, &c.pins().await?, &[a.id])?;
    let old_sdk = arch_tree(&f.current()?).join(SDK).join(SDK_PATH);

    let b = c
        .install(
            2,
            &[
                succeeded(
                    IMAGE,
                    IMAGE,
                    &[
                        Artifact::bytes(IMAGE_PATH, b"new image"),
                        Artifact::bytes(SPDX_JSON, b"scarthgap spdx"),
                    ],
                ),
                Unit {
                    target: Some(SDK_TARGET),
                    name: SDK,
                    outcome: Outcome::Failed("SDK task failed"),
                },
            ],
        )
        .await?;
    f.publisher.publish(f.id, None).await?;
    Ok((c, a, b, old_sdk))
}

#[tokio::test]
async fn partial_failure_carries_the_stale_sdk_and_pins_both_plans() -> Result<()> {
    let (c, a, b, old_sdk) = partially_published().await?;
    let f = &c.fixture;
    let tree = arch_tree(&f.current()?);
    let m = manifest(&tree)?;
    assert_eq!(m["context"]["digest"], b.context);
    assert_eq!(m["context"]["release"], "scarthgap");
    assert_eq!(m["contexts"][&a.context]["digest"], a.context);
    assert_eq!(m["targets"][IMAGE]["sbom"]["format"], "SPDX-2.2");
    assert_eq!(m["targets"][IMAGE]["origin"], b.targets[IMAGE]["origin"]);
    assert_eq!(m["targets"][IMAGE]["stale"], false);
    assert_eq!(
        m["targets"][SDK_TARGET]["origin"],
        a.targets[SDK_TARGET]["origin"]
    );
    assert_eq!(m["targets"][SDK_TARGET]["state"], "failed");
    assert_eq!(m["targets"][SDK_TARGET]["details"], "SDK task failed");
    assert_eq!(m["targets"][SDK_TARGET]["stale"], true);
    assert_eq!(fs::read(tree.join(IMAGE).join(IMAGE_PATH))?, b"new image");
    let sdk = tree.join(SDK).join(SDK_PATH);
    assert_eq!(fs::read(&sdk)?, b"last good SDK");
    linked(&old_sdk, &sdk)?;
    verify_checksums(
        &c,
        &tree,
        &[
            format!("{IMAGE}/{IMAGE_PATH}"),
            format!("{IMAGE}/{SPDX_JSON}"),
            format!("{SDK}/{SDK_PATH}"),
        ],
    )?;
    assert_pins(&c, &c.pins().await?, &[a.id, b.id])?;
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn withdrawing_the_stale_sdk_releases_only_its_plan() -> Result<()> {
    let (c, a, b, _) = partially_published().await?;
    let f = &c.fixture;
    assert_pins(&c, &c.pins().await?, &[a.id, b.id])?;
    let before = f.status().await?;
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, &f.target(X86)?, Some(&[SDK.parse()?]))
        .await?;
    tx.commit().await?;
    f.publisher.publish(f.id, Some(before.generation)).await?;
    assert_eq!(f.status().await?.inputs, before.inputs);
    let tree = arch_tree(&f.current()?);
    assert!(
        !tree.join(SDK).try_exists()?,
        "selective withdrawal still serves the stale SDK"
    );
    assert_eq!(fs::read(tree.join(IMAGE).join(IMAGE_PATH))?, b"new image");
    let m = manifest(&tree)?;
    assert!(m["targets"].get(SDK_TARGET).is_none());
    assert!(m["contexts"].get(&a.context).is_none());
    verify_checksums(
        &c,
        &tree,
        &[
            format!("{IMAGE}/{IMAGE_PATH}"),
            format!("{IMAGE}/{SPDX_JSON}"),
        ],
    )?;
    assert_pins(&c, &c.pins().await?, &[b.id])?;
    let mut conn = f.db().pool().acquire().await?;
    let withdrawals = PgPublishWithdrawals.list(&mut conn, f.id, None).await?;
    assert!(matches!(withdrawals.as_slice(), [row] if row.applied));
    drop(conn);
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn failed_provider_change_preserves_then_withdraws_the_served_provider() -> Result<()> {
    const TARGET: &str = "virtual/kernel";
    const OLD: &str = "linux-yocto";
    const NEW: &str = "linux-acme";
    const KERNEL: &str = "images/qemux86-64/bzImage";
    let c = Composition::start("kirkstone", &[(TARGET, OLD)]).await?;
    let f = &c.fixture;
    let first = c
        .install(
            1,
            &[succeeded(
                TARGET,
                OLD,
                &[Artifact::bytes(KERNEL, b"old kernel")],
            )],
        )
        .await?;
    f.publisher.publish(f.id, None).await?;
    let old_tree = arch_tree(&f.current()?);
    let failed = Unit {
        target: Some(TARGET),
        name: NEW,
        outcome: Outcome::Failed("new provider failed"),
    };
    c.install(2, std::slice::from_ref(&failed)).await?;
    f.publisher.publish(f.id, None).await?;
    let tree = arch_tree(&f.current()?);
    let relative = format!("{OLD}/{KERNEL}");
    assert_eq!(fs::read(tree.join(&relative))?, b"old kernel");
    linked(&old_tree.join(&relative), &tree.join(&relative))?;
    assert!(!tree.join(NEW).try_exists()?);
    let m = manifest(&tree)?;
    let target = &m["targets"][TARGET];
    assert_eq!(target["unit"], NEW);
    assert_eq!(target["source_unit"], OLD);
    assert_eq!(target["state"], "failed");
    assert_eq!(target["stale"], true);
    assert_eq!(target["origin"], first.targets[TARGET]["origin"]);
    assert_eq!(m["contexts"][&first.context]["digest"], first.context);
    verify_checksums(&c, &tree, std::slice::from_ref(&relative))?;
    assert_pins(&c, &c.pins().await?, &[first.id])?;

    let before = f.status().await?;
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, &f.target(X86)?, Some(&[OLD.parse()?]))
        .await?;
    tx.commit().await?;
    f.publisher.publish(f.id, Some(before.generation)).await?;
    let tree = arch_tree(&f.current()?);
    assert!(!tree.join(OLD).try_exists()?);
    verify_checksums(&c, &tree, &[])?;
    assert!(c.pins().await?.is_empty());

    c.install(3, &[failed]).await?;
    f.publisher.publish(f.id, None).await?;
    let tree = arch_tree(&f.current()?);
    assert!(!tree.join(OLD).try_exists()?);
    assert!(manifest(&tree)?["targets"][TARGET]["origin"].is_null());
    verify_checksums(&c, &tree, &[])?;
    assert!(c.pins().await?.is_empty());
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn stale_and_fresh_targets_can_share_a_provider_without_mixing_attempts() -> Result<()> {
    const ALIAS: &str = "virtual/kernel";
    const OLD: &str = "linux-yocto";
    const NEW: &str = "linux-acme";
    const KERNEL: &str = "images/qemux86-64/bzImage";
    let c = Composition::start("kirkstone", &[(ALIAS, OLD), (OLD, OLD)]).await?;
    let f = &c.fixture;
    let old_files = [Artifact::bytes(KERNEL, b"old kernel")];
    let first = c
        .install(
            1,
            &[
                succeeded(ALIAS, OLD, &old_files),
                succeeded(OLD, OLD, &old_files),
            ],
        )
        .await?;
    f.publisher.publish(f.id, None).await?;
    let canonical = format!("{OLD}/{KERNEL}");
    let old_path = arch_tree(&f.current()?).join(&canonical);

    let failed = Unit {
        target: Some(ALIAS),
        name: NEW,
        outcome: Outcome::Failed("new provider failed"),
    };
    let second = c
        .install(
            2,
            &[
                failed,
                succeeded(OLD, OLD, &[Artifact::bytes(KERNEL, b"new kernel")]),
            ],
        )
        .await?;
    f.publisher.publish(f.id, None).await?;
    let tree = arch_tree(&f.current()?);
    let doc = manifest(&tree)?;
    let old = &doc["targets"][ALIAS];
    let old_origin = &first.targets[ALIAS]["origin"];
    let archived = format!(
        "{OLD}/=stale/{}-{}/{KERNEL}",
        old_origin["job"], old_origin["attempt"]
    );
    assert_eq!(old["source_unit"], OLD);
    assert_eq!(old["stale"], true);
    assert_eq!(old["origin"], *old_origin);
    assert_eq!(old["artifacts"][0]["path"], archived);
    assert_eq!(doc["targets"][OLD]["origin"], second.targets[OLD]["origin"]);
    assert_eq!(doc["targets"][OLD]["artifacts"][0]["path"], canonical);
    assert_eq!(fs::read(tree.join(&archived))?, b"old kernel");
    assert_eq!(fs::read(tree.join(&canonical))?, b"new kernel");
    linked(&old_path, &tree.join(&archived))?;
    linked(&c.view(OLD).join(KERNEL), &tree.join(&canonical))?;
    verify_checksums(&c, &tree, &[archived.clone(), canonical.clone()])?;
    assert_pins(&c, &c.pins().await?, &[first.id, second.id])?;

    let third = c
        .install(
            3,
            &[
                Unit {
                    target: Some(ALIAS),
                    name: NEW,
                    outcome: Outcome::Failed("still failed"),
                },
                succeeded(OLD, OLD, &[Artifact::bytes(KERNEL, b"third kernel")]),
            ],
        )
        .await?;
    f.publisher.publish(f.id, None).await?;
    let tree = arch_tree(&f.current()?);
    linked(&old_path, &tree.join(&archived))?;
    assert_eq!(fs::read(tree.join(&canonical))?, b"third kernel");
    verify_checksums(&c, &tree, &[archived.clone(), canonical.clone()])?;
    assert_pins(&c, &c.pins().await?, &[first.id, third.id])?;

    let before = f.status().await?;
    let target = f.target(X86)?;
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, &target, Some(&[NEW.parse()?]))
        .await?;
    tx.commit().await?;
    f.publisher.publish(f.id, Some(before.generation)).await?;
    let tree = arch_tree(&f.current()?);
    assert!(!tree.join(&archived).try_exists()?);
    assert_eq!(fs::read(tree.join(&canonical))?, b"third kernel");
    verify_checksums(&c, &tree, &[canonical])?;
    assert_pins(&c, &c.pins().await?, &[third.id])?;
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn mixed_attempt_digest_cannot_switch_and_the_same_demand_can_retry() -> Result<()> {
    let c = Composition::start("kirkstone", &[(IMAGE, IMAGE)]).await?;
    let f = &c.fixture;
    let a = install_image(&c, 1, b"old image").await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let old = f.current()?;
    let b = c
        .install(
            2,
            &[succeeded(
                IMAGE,
                IMAGE,
                &[
                    Artifact::bytes(IMAGE_PATH, b"fresh disk"),
                    Artifact::bytes(SPDX_JSON, b"right attempt"),
                ],
            )],
        )
        .await?;
    let changed = c.view(IMAGE).join(SPDX_JSON);
    fs::remove_file(&changed)?;
    // Same size, so a size-only check could pass. The first linked file still
    // belongs to the expected attempt; only this one was replaced.
    fs::write(&changed, b"wrong attempt")?;
    assert!(f.publisher.publish(f.id, None).await.is_err());
    let failed = f.status().await?;
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(failed.inputs, before.inputs);
    assert_eq!(failed.current_snapshot, before.current_snapshot);
    assert_eq!(f.current()?, old);
    assert_eq!(
        fs::read(arch_tree(&old).join(IMAGE).join(IMAGE_PATH))?,
        b"old image"
    );
    assert!(
        f.snapshots()
            .await?
            .iter()
            .all(|entry| entry.staged || entry.name.generation() != failed.generation)
    );
    assert_pins(&c, &c.pins().await?, &[a])?;

    fs::remove_file(&changed)?;
    fs::write(changed, b"right attempt")?;
    f.publisher.publish(f.id, None).await?;
    let tree = arch_tree(&f.current()?);
    assert_eq!(
        fs::read(tree.join(IMAGE).join(SPDX_JSON))?,
        b"right attempt"
    );
    assert_pins(&c, &c.pins().await?, &[b.id])?;
    c.fixture.close().await;
    Ok(())
}

async fn seal_pending(f: &Fixture) -> Result<(i64, testing::Snapshot<testing::Sealed>)> {
    let generation = testing::begin(&f.publisher, f.id, None)
        .await?
        .context("pending round")?;
    let snapshot = testing::stage(&f.area, f.db(), f.id, generation)
        .await?
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await?;
    Ok((generation, snapshot))
}

#[tokio::test]
async fn recover_retries_a_sealed_orphan_and_flips_a_committed_yocto_snapshot() -> Result<()> {
    let c = Composition::start("kirkstone", &[(IMAGE, IMAGE)]).await?;
    let f = &c.fixture;
    let a = install_image(&c, 1, b"old image").await?;
    f.publisher.publish(f.id, None).await?;
    let old = f.current()?;
    let b = install_image(&c, 2, b"new image").await?;
    let orphan_generation = {
        let _session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
        let (generation, _sealed) = seal_pending(f).await?;
        generation
    };
    let orphan = f
        .snapshots()
        .await?
        .into_iter()
        .find(|entry| !entry.staged && entry.name.generation() == orphan_generation)
        .context("first sealed snapshot")?;
    let orphan_path = f.root().join(orphan.directory_name());
    let orphan_manifest = fs::read(arch_tree(&orphan_path).join("build-manifest.json"))?;
    let pending = f.status().await?;
    assert_eq!(pending.inputs[&f.target(X86)?.arch], 1);
    assert_pins(&c, &c.pins().await?, &[a])?;
    let restarted = f.with_tool(&f.tool);
    testing::recover(&restarted, f.id).await?;
    assert_eq!(f.status().await?, pending);
    assert_eq!(f.current()?, old);

    {
        let _session = advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
        let (retry_generation, sealed) = seal_pending(f).await?;
        assert!(retry_generation > orphan_generation);
        let _switched = sealed.switch(f.db()).await?;
    }
    let committed = f.status().await?;
    let name = committed
        .current_snapshot
        .as_ref()
        .context("PG committed snapshot")?;
    let new = f.root().join(name);
    assert_ne!(new, old);
    assert_eq!(f.current()?, old);
    assert_eq!(c.pins().await?, [(b, name.to_owned())]);
    let tree = arch_tree(&new);
    assert_eq!(fs::read(tree.join("build-manifest.json"))?, orphan_manifest);
    assert_eq!(fs::read(tree.join(IMAGE).join(IMAGE_PATH))?, b"new image");

    testing::recover(&restarted, f.id).await?;
    assert_eq!(f.current()?, new);
    restarted.publish(f.id, None).await?;
    assert_eq!(f.status().await?, committed);
    verify_checksums(&c, &tree, &[format!("{IMAGE}/{IMAGE_PATH}")])?;
    let now = testing::tick(&restarted, f.id, SystemTime::now()).await?;
    let old_entry = f
        .snapshots()
        .await?
        .into_iter()
        .find(|entry| old.ends_with(entry.directory_name()))
        .context("superseded snapshot before GC")?;
    testing::collect_one(&restarted, f.id, now, orphan).await?;
    testing::collect_one(&restarted, f.id, now, old_entry).await?;
    assert!(!orphan_path.try_exists()?);
    assert!(!old.try_exists()?);
    assert_eq!(f.current()?, new);
    assert_pins(&c, &c.pins().await?, &[b])?;
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn demand_and_ack_use_plan_generation_even_without_binary_generation() -> Result<()> {
    let c = Composition::start("kirkstone", &[(IMAGE, IMAGE)]).await?;
    let f = &c.fixture;
    install_image(&c, 5, b"image").await?;
    f.publisher.publish(f.id, None).await?;
    let old = f.status().await?;
    let arch = f.target(X86)?.arch;
    assert_eq!(old.inputs[&arch], 5);
    assert!(testing::covered(&f.publisher, f.id, None).await?);
    assert!(
        testing::begin(&f.publisher, f.id, Some(old.generation))
            .await?
            .is_none()
    );

    install_image(&c, 6, b"image").await?;
    assert!(!testing::covered(&f.publisher, f.id, Some(old.generation)).await?);
    testing::sweep(&f.publisher).await?;
    let queue = PgTaskQueue::new(f.db());
    let lease = Duration::from_secs(120);
    let request = queue
        .claim(&f.queue(), 1, lease, "yocto")
        .await?
        .pop()
        .context("advance in input generation enqueues demand")?;
    f.publisher.handle(&request).await?;
    queue.complete(&request).await?;
    let new = f.status().await?;
    assert_ne!(new.current_snapshot, old.current_snapshot);
    assert_eq!(new.policy_digest, old.policy_digest);
    assert_eq!(new.inputs[&arch], 6);
    assert!(testing::covered(&f.publisher, f.id, Some(new.generation)).await?);
    testing::sweep(&f.publisher).await?;
    assert!(queue.claim(&f.queue(), 1, lease, "yocto").await?.is_empty());
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "hashes a >4 GiB sparse artifact; run explicitly on a sparse-file capable volume"]
async fn streams_and_hard_links_a_yocto_artifact_larger_than_u32() -> Result<()> {
    const SIZE: u64 = 4 * 1024 * 1024 * 1024 + 17;
    let c = Composition::start("kirkstone", &[(IMAGE, IMAGE)]).await?;
    let f = &c.fixture;
    c.install(
        1,
        &[succeeded(
            IMAGE,
            IMAGE,
            &[Artifact {
                path: IMAGE_PATH,
                payload: Payload::Sparse(SIZE),
            }],
        )],
    )
    .await?;
    f.publisher.publish(f.id, None).await?;
    let tree = arch_tree(&f.current()?);
    let file = tree.join(IMAGE).join(IMAGE_PATH);
    linked(&c.view(IMAGE).join(IMAGE_PATH), &file)?;
    assert_eq!(fs::metadata(file)?.len(), SIZE);
    assert_eq!(
        manifest(&tree)?["targets"][IMAGE]["artifacts"][0]["size"],
        SIZE
    );
    c.fixture.close().await;
    Ok(())
}
