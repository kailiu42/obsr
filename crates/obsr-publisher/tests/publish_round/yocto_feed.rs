use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use md5::{Digest as _, Md5};
use obsr_db::publish::PublishState;
use obsr_db::source::projects::{PgProjects, ProjectRepository as _};
use obsr_db::yocto::projects;
use obsr_filestore::{PublishedEntry, StoreError};
use obsr_model::yocto::{YoctoFeed, YoctoFeedFormat};
use obsr_publisher::testing;
use obsr_storage_client::sign::testing::Fault;
use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use roxmltree::Document;
use serde_json::Value;

use crate::common::yocto::{Artifact, Composition, Outcome, Plan, Unit, file_digest};
use crate::common::{Fixture, X86, verify_metadata, verify_rpm};

const IMAGE: &str = "core-image-minimal";
const IMAGE_PATH: &str = "images/qemux86-64/core-image-minimal.wic.zst";
const DEPENDENCY: &str = "runtime-data";
const COMMON_IPK: &str = "runtime-data_1.0-r0_all.ipk";
const OLD_IPK: &str = "runtime_1.9-r0_core2-64.ipk";
const NEW_IPK: &str = "runtime_1.10-r0_core2-64.ipk";

fn tar_gz(entries: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    for &(name, bytes) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(bytes.len().try_into()?);
        tar.append_data(&mut header, name, bytes)?;
    }
    Ok(tar.into_inner()?.finish()?)
}

fn ipk(name: &str, version: &str, arch: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let control = format!(
        "Package: {name}\nVersion: {version}\nArchitecture: {arch}\n\
         Maintainer: Fixture <test@example.invalid>\nDescription: Test runtime package\n"
    );
    // Yocto's opkg-build emits gzip-compressed tar, not Debian's outer ar.
    let control = tar_gz(&[("./control", control.as_bytes())])?;
    let data = tar_gz(&[("./usr/share/fixture/data", payload)])?;
    tar_gz(&[
        ("./debian-binary", b"2.0\n"),
        ("./control.tar.gz", &control),
        ("./data.tar.gz", &data),
    ])
}

async fn install_ipk_round(
    c: &Composition,
    generation: i64,
    image: &[u8],
    packages: &[Artifact<'_>],
    common: Option<&[u8]>,
) -> Result<Plan> {
    let mut artifacts = vec![Artifact::bytes(IMAGE_PATH, image)];
    artifacts.extend(packages.iter().map(|package| Artifact {
        path: package.path,
        payload: package.payload,
    }));
    let common = common.map(|bytes| {
        [Artifact::bytes(
            "ipk/all/runtime-data_1.0-r0_all.ipk",
            bytes,
        )]
    });
    c.install(
        generation,
        &[
            Unit {
                target: Some(IMAGE),
                name: IMAGE,
                outcome: Outcome::Succeeded(&artifacts),
            },
            Unit {
                target: None,
                name: DEPENDENCY,
                outcome: common.as_ref().map_or(
                    Outcome::Failed("dependency-only recipe failed"),
                    |packages| Outcome::Succeeded(packages),
                ),
            },
        ],
    )
    .await
}

fn arch_tree(f: &Fixture) -> Result<PathBuf> {
    Ok(f.current()?.join("tree").join(X86))
}

fn verify_signature(f: &Fixture, directory: &Path, signature: &str, bytes: &[u8]) -> Result<()> {
    let (key, _) = SignedPublicKey::from_string(f.signer.public_key())?;
    let (sig, _) = DetachedSignature::from_string(&fs::read_to_string(directory.join(signature))?)?;
    sig.verify(&key.primary_key, bytes)?;
    Ok(())
}

fn manifest(tree: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(
        tree.join("build-manifest.json"),
    )?)?)
}

fn verify_manifest(
    f: &Fixture,
    tree: &Path,
    plan: &Plan,
    format: &str,
    generation: i64,
    expected_packages: &[(&str, &str)],
    expected_units: &[&str],
) -> Result<()> {
    let checksums = fs::read_to_string(tree.join("sha256sums"))?;
    verify_signature(f, tree, "sha256sums.asc", checksums.as_bytes())?;
    let hash = file_digest(&tree.join("build-manifest.json"))?;
    assert!(
        checksums
            .lines()
            .any(|line| line.split_once("  ") == Some((hash.as_str(), "build-manifest.json")))
    );
    let m = manifest(tree)?;
    let feed = &m["feed"];
    assert_eq!(feed["format"], format);
    assert_eq!(feed["generation"], generation);
    assert_eq!(feed["contexts"][&plan.context]["digest"], plan.context);
    assert_eq!(
        feed["origins"].as_object().context("feed origins")?.len(),
        expected_units.len()
    );
    for &unit in expected_units {
        assert_eq!(feed["origins"][unit]["plan_id"], plan.id, "{unit}");
        assert_eq!(
            feed["origins"][unit]["context_digest"], plan.context,
            "{unit}"
        );
    }
    let files = feed["files"].as_array().context("feed files")?;
    for &(arch, basename) in expected_packages {
        let file = files
            .iter()
            .find(|file| file["package_arch"] == arch && file["relative"] == basename)
            .with_context(|| format!("manifest receipt for {arch}/{basename}"))?;
        let path = tree.join("feed").join(arch).join(basename);
        assert_eq!(file["size"], fs::metadata(&path)?.len());
        assert_eq!(file["sha256"], file_digest(&path)?);
    }
    Ok(())
}

fn verify_ipk(
    f: &Fixture,
    tree: &Path,
    arch: &str,
    name: &str,
    version: &str,
    basename: &str,
    bytes: &[u8],
) -> Result<()> {
    let dir = tree.join("feed").join(arch);
    let index = fs::read_to_string(dir.join("Packages"))?;
    let mut compressed = String::new();
    GzDecoder::new(fs::File::open(dir.join("Packages.gz"))?).read_to_string(&mut compressed)?;
    assert_eq!(compressed, index);
    verify_signature(f, &dir, "Packages.sig", index.as_bytes())?;
    let mut fields = BTreeMap::new();
    for (key, value) in index.lines().filter_map(|line| line.split_once(": ")) {
        assert!(
            fields.insert(key, value).is_none(),
            "duplicate {key}: {index}"
        );
    }
    assert_eq!(fields["Package"], name);
    assert_eq!(fields["Version"], version);
    assert_eq!(fields["Architecture"], arch);
    assert_eq!(fields["Filename"], basename);
    assert_eq!(fields["Size"].parse::<usize>()?, bytes.len());
    let package = dir.join(basename);
    assert_eq!(fs::read(&package)?, bytes);
    assert_eq!(fields["MD5Sum"], hex::encode(Md5::digest(bytes)));
    assert_eq!(fields["SHA256sum"], file_digest(&package)?);
    Ok(())
}

#[tokio::test]
async fn yocto_ipk_feed_is_signed_atomic_and_monotonic() -> Result<()> {
    let mut c = Composition::start_with_feed(
        "scarthgap",
        &[(IMAGE, IMAGE)],
        Some(YoctoFeed {
            enabled: true,
            format: YoctoFeedFormat::Ipk,
        }),
    )
    .await?;
    let f = &c.fixture;
    let old = ipk("runtime", "1.9-r0", "core2-64", b"first runtime")?;
    let new = ipk("runtime", "1.10-r0", "core2-64", b"new runtime")?;
    let changed = ipk("runtime", "1.10-r0", "core2-64", b"changed payload")?;
    let common = ipk(DEPENDENCY, "1.0-r0", "all", b"runtime data")?;
    let debug = ipk("runtime-dbg", "1.9-r0", "core2-64", b"debug symbols")?;
    let source = ipk("runtime-src", "1.9-r0", "core2-64", b"source")?;
    let old_packages = [
        Artifact::bytes("ipk/core2-64/runtime_1.9-r0_core2-64.ipk", &old),
        Artifact::bytes("ipk/core2-64/symbols.ipk", &debug),
        Artifact::bytes("ipk/core2-64/source.ipk", &source),
    ];
    let new_packages = [Artifact::bytes(
        "ipk/core2-64/runtime_1.10-r0_core2-64.ipk",
        &new,
    )];
    let changed_packages = [Artifact::bytes(
        "ipk/core2-64/runtime_1.10-r0_core2-64.ipk",
        &changed,
    )];

    install_ipk_round(&c, 1, b"image without feed", &old_packages, None).await?;
    f.publisher.publish(f.id, None).await?;
    let genesis = arch_tree(f)?;
    assert!(!genesis.join("feed").try_exists()?);
    assert!(manifest(&genesis)?.get("feed").is_none());
    assert_eq!(
        fs::read(genesis.join(IMAGE).join(IMAGE_PATH))?,
        b"image without feed"
    );

    // The same version and identical package bytes can be published again.
    for generation in [2, 3] {
        let plan = install_ipk_round(
            &c,
            generation,
            b"image with feed",
            &old_packages,
            Some(&common),
        )
        .await?;
        f.publisher.publish(f.id, None).await?;
        let tree = arch_tree(f)?;
        verify_manifest(
            f,
            &tree,
            &plan,
            "ipk",
            generation,
            &[("core2-64", OLD_IPK), ("all", COMMON_IPK)],
            &[IMAGE, DEPENDENCY],
        )?;
        verify_ipk(f, &tree, "core2-64", "runtime", "1.9-r0", OLD_IPK, &old)?;
        verify_ipk(f, &tree, "all", DEPENDENCY, "1.0-r0", COMMON_IPK, &common)?;
        for excluded in ["symbols.ipk", "source.ipk"] {
            assert!(!tree.join("feed/core2-64").join(excluded).try_exists()?);
        }
    }
    let previous = arch_tree(f)?;
    let previous_manifest = manifest(&previous)?;

    // A failed closure unit vetoes the entire candidate feed, not the image.
    install_ipk_round(&c, 4, b"image advanced", &new_packages, None).await?;
    f.publisher.publish(f.id, None).await?;
    let carried = arch_tree(f)?;
    assert_ne!(carried, previous);
    let carried_manifest = manifest(&carried)?;
    assert_eq!(carried_manifest["feed"], previous_manifest["feed"]);
    assert_ne!(carried_manifest["context"], previous_manifest["context"]);
    assert_eq!(
        fs::read(carried.join(IMAGE).join(IMAGE_PATH))?,
        b"image advanced"
    );
    verify_ipk(f, &carried, "core2-64", "runtime", "1.9-r0", OLD_IPK, &old)?;
    verify_ipk(
        f, &carried, "all", DEPENDENCY, "1.0-r0", COMMON_IPK, &common,
    )?;
    assert!(!carried.join("feed/core2-64").join(NEW_IPK).try_exists()?);

    // opkg orders 1.10 after 1.9 numerically, not lexicographically.
    let plan = install_ipk_round(&c, 5, b"latest image", &new_packages, Some(&common)).await?;
    f.publisher.publish(f.id, None).await?;
    let current = arch_tree(f)?;
    verify_manifest(
        f,
        &current,
        &plan,
        "ipk",
        5,
        &[("core2-64", NEW_IPK), ("all", COMMON_IPK)],
        &[IMAGE, DEPENDENCY],
    )?;
    verify_ipk(f, &current, "core2-64", "runtime", "1.10-r0", NEW_IPK, &new)?;
    assert!(!current.join("feed/core2-64").join(OLD_IPK).try_exists()?);
    let published = f.status().await?;

    for (generation, packages) in [
        (6, old_packages.as_slice()),
        (7, changed_packages.as_slice()),
    ] {
        install_ipk_round(&c, generation, b"not published", packages, Some(&common)).await?;
        assert!(
            f.publisher.publish(f.id, None).await.is_err(),
            "invalid feed at generation {generation} was accepted"
        );
        let rejected = f.status().await?;
        assert_eq!(rejected.state, PublishState::Failed);
        assert_eq!(rejected.current_snapshot, published.current_snapshot);
        assert_eq!(rejected.inputs, published.inputs);
        assert_eq!(arch_tree(f)?, current);
        assert_eq!(
            fs::read(current.join(IMAGE).join(IMAGE_PATH))?,
            b"latest image"
        );
    }

    c.set_feed(YoctoFeed {
        enabled: false,
        format: YoctoFeedFormat::Ipk,
    })
    .await?;
    install_ipk_round(&c, 8, b"feed disabled", &new_packages, Some(&common)).await?;
    let f = &c.fixture;
    f.publisher.publish(f.id, None).await?;
    let disabled = arch_tree(f)?;
    assert_eq!(
        fs::read(disabled.join(IMAGE).join(IMAGE_PATH))?,
        b"feed disabled"
    );
    assert!(!disabled.join("feed").try_exists()?);
    assert!(manifest(&disabled)?.get("feed").is_none());
    assert_ne!(f.status().await?.policy_digest, published.policy_digest);

    c.set_feed(YoctoFeed {
        enabled: true,
        format: YoctoFeedFormat::Ipk,
    })
    .await?;
    install_ipk_round(&c, 9, b"not published", &old_packages, Some(&common)).await?;
    let f = &c.fixture;
    assert!(f.publisher.publish(f.id, None).await.is_err());
    assert_eq!(arch_tree(f)?, disabled);
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn yocto_feed_cannot_switch_or_carry_after_source_grant_is_revoked() -> Result<()> {
    let c = Composition::start_with_feed(
        "kirkstone",
        &[(IMAGE, IMAGE)],
        Some(YoctoFeed {
            enabled: true,
            format: YoctoFeedFormat::Ipk,
        }),
    )
    .await?;
    let f = &c.fixture;
    let common = ipk(DEPENDENCY, "1.0-r0", "all", b"package")?;
    install_ipk_round(&c, 1, b"initial image", &[], Some(&common)).await?;
    f.publisher.publish(f.id, None).await?;
    let original = arch_tree(f)?;
    assert!(original.join("feed/all").join(COMMON_IPK).try_exists()?);
    install_ipk_round(&c, 2, b"replacement image", &[], Some(&common)).await?;

    let round = testing::begin(&f.publisher, f.id, None)
        .await?
        .context("feed round")?;
    let sealed = testing::stage(&f.area, f.db(), f.id, round)
        .await?
        .meta(&f.tool)
        .await?
        .sign(&f.signer.client())
        .await?
        .seal()
        .await?;
    revoke_layer(f).await?;
    let error = sealed
        .switch(f.db())
        .await
        .expect_err("domain grant fences the switch");
    assert_eq!(error.to_string(), "Yocto feed source domain grant changed");
    assert_eq!(arch_tree(f)?, original);

    f.publisher.publish(f.id, None).await?;
    let updated = arch_tree(f)?;
    assert_eq!(
        fs::read(updated.join(IMAGE).join(IMAGE_PATH))?,
        b"replacement image"
    );
    assert!(!updated.join("feed").try_exists()?);
    c.fixture.close().await;
    Ok(())
}

async fn revoke_layer(f: &Fixture) -> Result<()> {
    let mut tx = f.db().pool().begin().await?;
    let layer = PgProjects
        .get_by_name(&mut tx, &"Meta:Test".parse()?)
        .await?
        .context("build layer")?;
    projects::set_domain(&mut tx, layer.id, None).await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn yocto_withdraws_the_served_feed_on_revocation_without_a_new_plan() -> Result<()> {
    let c = Composition::start_with_feed(
        "kirkstone",
        &[(IMAGE, IMAGE)],
        Some(YoctoFeed {
            enabled: true,
            format: YoctoFeedFormat::Ipk,
        }),
    )
    .await?;
    let f = &c.fixture;
    let common = ipk(DEPENDENCY, "1.0-r0", "all", b"package")?;
    install_ipk_round(&c, 1, b"initial image", &[], Some(&common)).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let files = [COMMON_IPK, "Packages", "Packages.gz", "Packages.sig"]
        .map(|name| format!("{X86}/feed/all/{name}").parse())
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    for path in &files {
        assert!(matches!(
            f.volume().open_published(f.id, Some(path)).await?,
            PublishedEntry::File(_)
        ));
    }
    revoke_layer(f).await?;
    f.publisher.publish(f.id, None).await?;
    let after = f.status().await?;
    assert_ne!(after.current_snapshot, before.current_snapshot);
    assert_eq!(after.inputs, before.inputs);
    for path in &files {
        assert!(matches!(
            f.volume().open_published(f.id, Some(path)).await,
            Err(StoreError::NotFound)
        ));
    }
    assert_eq!(
        fs::read(arch_tree(f)?.join(IMAGE).join(IMAGE_PATH))?,
        b"initial image"
    );
    f.publisher.publish(f.id, None).await?;
    assert_eq!(f.status().await?.current_snapshot, after.current_snapshot);
    c.fixture.close().await;
    Ok(())
}

fn rpm(name: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    rpm::PackageBuilder::new(name, "1.9", "MIT", "noarch", "Yocto test package")
        .using_config(
            rpm::BuildConfig::v4()
                .source_date(1_700_000_000)
                .compression(rpm::CompressionType::None),
        )
        .with_file_contents("payload", rpm::FileOptions::new("/usr/share/fixture/data"))?
        .build()?
        .write(&mut bytes)?;
    Ok(bytes)
}

#[tokio::test]
async fn yocto_rpm_feed_indexes_the_signed_copy_by_header_identity() -> Result<()> {
    match Command::new("createrepo_c").arg("--version").output() {
        Ok(output) => ensure!(output.status.success(), "createrepo_c --version failed"),
        Err(err)
            if err.kind() == ErrorKind::NotFound
                && std::env::var_os("OBSR_REQUIRE_CREATEREPO_C").is_none() =>
        {
            eprintln!("skipping: createrepo_c not found (OBSR_REQUIRE_CREATEREPO_C is unset)");
            return Ok(());
        }
        Err(err) => return Err(err).context("run createrepo_c --version"),
    }
    let mut c = Composition::start_with_feed(
        "scarthgap",
        &[(IMAGE, IMAGE)],
        Some(YoctoFeed {
            enabled: true,
            format: YoctoFeedFormat::Rpm,
        }),
    )
    .await?;
    let f = &c.fixture;
    let runtime = rpm("runtime")?;
    let debug = rpm("runtime-dbg")?;
    let source = rpm("runtime-src")?;
    let plan = c
        .install(
            1,
            &[Unit {
                target: Some(IMAGE),
                name: IMAGE,
                outcome: Outcome::Succeeded(&[
                    Artifact::bytes(IMAGE_PATH, b"image"),
                    Artifact::bytes("rpm/noarch/runtime-1.9-1.noarch.rpm", &runtime),
                    Artifact::bytes("rpm/noarch/symbols.rpm", &debug),
                    Artifact::bytes("rpm/noarch/source.rpm", &source),
                ]),
            }],
        )
        .await?;
    f.with_tool("createrepo_c").publish(f.id, None).await?;
    let tree = arch_tree(f)?;
    let dir = tree.join("feed/noarch");
    let basename = "runtime-1.9-1.noarch.rpm";
    verify_manifest(f, &tree, &plan, "rpm", 1, &[("noarch", basename)], &[IMAGE])?;
    let signed = fs::read(dir.join(basename))?;
    verify_rpm(&signed, f.signer.public_key())?;
    assert_eq!(
        fs::read(c.view(IMAGE).join("rpm/noarch").join(basename))?,
        runtime
    );
    assert_ne!(signed, runtime);
    for excluded in ["symbols.rpm", "source.rpm"] {
        assert!(!dir.join(excluded).try_exists()?);
    }

    verify_metadata(&dir)?;
    let repomd = fs::read_to_string(dir.join("repodata/repomd.xml"))?;
    let repomd = Document::parse(&repomd)?;
    let primary = repomd
        .descendants()
        .find(|node| node.has_tag_name("data") && node.attribute("type") == Some("primary"))
        .context("primary RPM metadata")?;
    let href = primary
        .children()
        .find_map(|node| node.attribute("href"))
        .context("primary metadata location")?;
    let mut xml = String::new();
    GzDecoder::new(fs::File::open(dir.join(href))?).read_to_string(&mut xml)?;
    let xml = Document::parse(&xml)?;
    let mut packages = xml
        .descendants()
        .filter(|node| node.has_tag_name("package"));
    let record = packages.next().context("runtime package record")?;
    assert!(packages.next().is_none());
    let name = record
        .children()
        .find(|node| node.has_tag_name("name"))
        .and_then(|node| node.text());
    assert_eq!(name, Some("runtime"));
    let location = record.children().find_map(|node| node.attribute("href"));
    assert_eq!(location, Some(basename));
    let checksum = record
        .children()
        .find(|node| node.has_tag_name("checksum"))
        .and_then(|node| node.text());
    assert_eq!(checksum, Some(file_digest(&dir.join(basename))?.as_str()));

    c.set_feed(YoctoFeed {
        enabled: true,
        format: YoctoFeedFormat::Ipk,
    })
    .await?;
    let data = ipk(DEPENDENCY, "1.0-r0", "all", b"package")?;
    install_ipk_round(&c, 2, b"ipk image", &[], Some(&data)).await?;
    let f = &c.fixture;
    f.signer.set_fault(Fault::BadSignature);
    let rejected = f.publisher.publish(f.id, None).await;
    f.signer.set_fault(Fault::None);
    assert!(rejected.is_err(), "published an unverified IPK signature");
    assert_eq!(arch_tree(f)?, tree);
    verify_metadata(&dir)?;

    f.publisher.publish(f.id, None).await?;
    let switched = arch_tree(f)?;
    verify_ipk(f, &switched, "all", DEPENDENCY, "1.0-r0", COMMON_IPK, &data)?;
    assert!(!switched.join("feed/noarch").try_exists()?);
    assert_eq!(manifest(&switched)?["feed"]["format"], "ipk");
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn yocto_ipk_feed_flattens_hierarchical_deploy_paths() -> Result<()> {
    let c = Composition::start_with_feed(
        "scarthgap",
        &[(IMAGE, IMAGE)],
        Some(YoctoFeed {
            enabled: true,
            format: YoctoFeedFormat::Ipk,
        }),
    )
    .await?;
    let f = &c.fixture;
    let runtime = ipk("runtime", "1.9-r0", "core2-64", b"runtime package")?;
    let common = ipk(DEPENDENCY, "1.0-r0", "all", b"runtime data")?;
    let packages = [Artifact::bytes(
        "ipk/core2-64/r/runtime/runtime_1.9-r0_core2-64.ipk",
        &runtime,
    )];
    let plan = install_ipk_round(&c, 1, b"image", &packages, Some(&common)).await?;
    f.publisher.publish(f.id, None).await?;

    let tree = arch_tree(f)?;
    verify_ipk(f, &tree, "core2-64", "runtime", "1.9-r0", OLD_IPK, &runtime)?;
    verify_manifest(
        f,
        &tree,
        &plan,
        "ipk",
        1,
        &[("core2-64", OLD_IPK), ("all", COMMON_IPK)],
        &[IMAGE, DEPENDENCY],
    )?;
    assert!(!tree.join("feed/core2-64/r").try_exists()?);
    c.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn yocto_ipk_feed_keeps_previous_snapshot_when_deploy_paths_collide() -> Result<()> {
    let c = Composition::start_with_feed(
        "kirkstone",
        &[(IMAGE, IMAGE)],
        Some(YoctoFeed {
            enabled: true,
            format: YoctoFeedFormat::Ipk,
        }),
    )
    .await?;
    let f = &c.fixture;
    let old = ipk("runtime", "1.9-r0", "core2-64", b"published runtime")?;
    let common = ipk(DEPENDENCY, "1.0-r0", "all", b"runtime data")?;
    let old_packages = [Artifact::bytes(
        "ipk/core2-64/r/runtime/runtime_1.9-r0_core2-64.ipk",
        &old,
    )];
    install_ipk_round(&c, 1, b"published image", &old_packages, Some(&common)).await?;
    f.publisher.publish(f.id, None).await?;
    let current = arch_tree(f)?;
    let published = f.status().await?;

    let new = ipk("runtime", "1.10-r0", "core2-64", b"new runtime")?;
    let conflict = ipk("runtime", "1.10-r0", "core2-64", b"different runtime")?;
    c.install(
        2,
        &[
            Unit {
                target: Some(IMAGE),
                name: IMAGE,
                outcome: Outcome::Succeeded(&[
                    Artifact::bytes(IMAGE_PATH, b"rejected image"),
                    Artifact::bytes("ipk/core2-64/r/runtime/runtime_1.10-r0_core2-64.ipk", &new),
                ]),
            },
            Unit {
                target: None,
                name: DEPENDENCY,
                outcome: Outcome::Succeeded(&[Artifact::bytes(
                    "ipk/core2-64/runtime_1.10-r0_core2-64.ipk",
                    &conflict,
                )]),
            },
        ],
    )
    .await?;
    let error = f
        .publisher
        .publish(f.id, None)
        .await
        .expect_err("different artifacts with the same public path must not publish");
    assert!(
        format!("{error:#}").contains("conflicting feed artifacts at"),
        "{error:#}"
    );
    let rejected = f.status().await?;
    assert_eq!(rejected.state, PublishState::Failed);
    assert_eq!(rejected.current_snapshot, published.current_snapshot);
    assert_eq!(rejected.inputs, published.inputs);
    assert_eq!(arch_tree(f)?, current);
    verify_ipk(f, &current, "core2-64", "runtime", "1.9-r0", OLD_IPK, &old)?;
    assert!(!current.join("feed/core2-64").join(NEW_IPK).try_exists()?);
    assert_eq!(
        fs::read(current.join(IMAGE).join(IMAGE_PATH))?,
        b"published image"
    );
    c.fixture.close().await;
    Ok(())
}
