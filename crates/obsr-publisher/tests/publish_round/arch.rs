use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use lzma_rust2::{XzOptions, XzWriter};
use md5::Md5;
use obsr_db::publish::{PublishInputs, PublishState, PublishedRepo};
use obsr_db::search::query::{Details, PgSearch};
use obsr_db::source::projects::ProjectViewer;
use obsr_model::search::{Page, Predicate, Resource};
use obsr_model::types::RepoStateCode;
use obsr_storage_client::sign::proto::SignatureType;
use obsr_storage_client::sign::testing::{Fault, TestSigner};
use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use pgp::types::KeyDetails as _;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tar::{Archive, Builder, EntryType, Header};

use crate::common::{ARM, Fixture, PACKAGE, PROJECT, X86, publication_checkpoint};
use crate::unsupported_policy::{record_withdrawal, set_policy, update_checkpoint, withdrawals};

const ARCH: [&str; 3] = ["arch", "arch", "arch"];
const REPO_NAME: &str = "Test_Core";
const SIGNED_AT: u32 = 1_700_000_011;
const CORE: &str = "renamed-core-2-1-x86_64.pkg.tar.gz";
const DEVEL: &str = "tool-devel-2-1-x86_64.pkg.tar.xz";
const DOC: &str = "tool-doc-2-1-any.pkg.tar.zst";
const FLAVOR: &str = "obsr-repostore-fixture:flavor";

struct SignedPackage {
    filename: &'static str,
    bytes: Vec<u8>,
    signature_name: String,
    signature: Vec<u8>,
}

impl SignedPackage {
    async fn new(f: &Fixture, filename: &'static str, bytes: Vec<u8>) -> Result<Self> {
        let client = f.signer.client();
        let signature = client
            .prepare(PROJECT, SignatureType::Binary, Some(SIGNED_AT))
            .await?
            .digest(&bytes)?
            .sign(&client)
            .await?
            .to_binary()?;
        Ok(Self {
            filename,
            bytes,
            signature_name: format!("{filename}.sig"),
            signature,
        })
    }

    fn results(&self) -> [(&str, &[u8]); 2] {
        [
            (self.filename, &self.bytes),
            (&self.signature_name, &self.signature),
        ]
    }

    fn assert_served(&self, dir: &Path, key: &SignedPublicKey) -> Result<()> {
        let bytes = fs::read(dir.join(self.filename))?;
        assert_eq!(
            bytes, self.bytes,
            "served compressed package {}",
            self.filename
        );
        let signature = fs::read(dir.join(&self.signature_name))?;
        assert_eq!(
            signature, self.signature,
            "served sidecar for {}",
            self.filename
        );
        DetachedSignature::from_bytes(signature.as_slice())?.verify(&key.primary_key, &bytes)?;
        Ok(())
    }

    fn assert_absent(&self, dir: &Path) -> Result<()> {
        for (file, _) in self.results() {
            assert!(
                !dir.join(file).try_exists()?,
                "withdrawn package group leaked {file}"
            );
        }
        Ok(())
    }
}

fn package_tar(name: &str, arch: &str, contents: &[u8]) -> Result<Vec<u8>> {
    let info = format!(
        "pkgname = {name}\npkgbase = tool\npkgver = 2-1\npkgdesc = a tool fixture\n\
         url = https://example.invalid/tool\nbuilddate = 1700000000\n\
         packager = OBSR Tests\nsize = 1234\narch = {arch}\nlicense = MIT\n\
         depend = libc>=1\noptdepend = viewer: opens docs\n"
    );
    let mut tar = Builder::new(Vec::new());
    for (path, kind, data) in [
        (".PKGINFO", EntryType::Regular, info.as_bytes()),
        (".BUILDINFO", EntryType::Regular, b"format = 2\n"),
        (".INSTALL", EntryType::Regular, b""),
        ("usr", EntryType::Directory, b""),
        ("usr/bin", EntryType::Directory, b""),
        ("usr/bin/tool", EntryType::Regular, contents),
    ] {
        let mut header = Header::new_ustar();
        header.set_entry_type(kind);
        header.set_mode(0o755);
        header.set_size(data.len().try_into()?);
        tar.append_data(&mut header, path, data)?;
    }
    Ok(tar.into_inner()?)
}

fn gzip(contents: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(contents)?;
    Ok(encoder.finish()?)
}

fn core(contents: &[u8]) -> Result<Vec<u8>> {
    gzip(&package_tar("tool-core", X86, contents)?)
}

type Index = BTreeMap<String, String>;

fn read_index(bytes: &[u8]) -> Result<Index> {
    let mut entries = BTreeMap::new();
    for member in Archive::new(GzDecoder::new(bytes)).entries()? {
        let mut member = member?;
        let path = member.path()?.into_owned();
        let mut text = String::new();
        member.read_to_string(&mut text)?;
        assert!(
            entries
                .insert(
                    path.to_str().context("index path is UTF-8")?.to_owned(),
                    text
                )
                .is_none(),
            "duplicate index member {path:?}"
        );
    }
    Ok(entries)
}

fn field<'a>(desc: &'a str, name: &str) -> Result<&'a str> {
    desc.split("\n\n")
        .filter_map(|block| block.split_once('\n'))
        .find_map(|(marker, value)| {
            (marker.strip_prefix('%')?.strip_suffix('%')? == name).then_some(value.trim_end())
        })
        .with_context(|| format!("missing %{name}% in {desc:?}"))
}

// Verify using the independently trusted key, not just the key distributed with the index.
fn indexes(dir: &Path, trusted: &SignedPublicKey) -> Result<(Index, Index)> {
    let (served, _) =
        SignedPublicKey::from_string(&fs::read_to_string(dir.join(format!("{REPO_NAME}.key")))?)?;
    assert_eq!(
        served.primary_key.fingerprint(),
        trusted.primary_key.fingerprint()
    );
    let read = |suffix| -> Result<(Index, u32)> {
        let long = dir.join(format!("{REPO_NAME}.{suffix}.tar.gz"));
        let long_sig = dir.join(format!("{REPO_NAME}.{suffix}.tar.gz.sig"));
        for (file, alias) in [
            (&long, dir.join(format!("{REPO_NAME}.{suffix}"))),
            (&long_sig, dir.join(format!("{REPO_NAME}.{suffix}.sig"))),
        ] {
            let file = fs::metadata(file)?;
            let alias = fs::symlink_metadata(alias)?;
            assert_eq!(
                (file.dev(), file.ino()),
                (alias.dev(), alias.ino()),
                "not a hard link"
            );
        }
        let compressed = fs::read(long)?;
        let sig = fs::read(long_sig)?;
        let sig = DetachedSignature::from_bytes(sig.as_slice())?;
        sig.verify(&trusted.primary_key, &compressed)?;
        Ok((
            read_index(&compressed)?,
            sig.signature.created().context("signature time")?.as_secs(),
        ))
    };
    let (db, db_time) = read("db")?;
    let (files, files_time) = read("files")?;
    assert_eq!(
        db_time, files_time,
        "the same round must pin one signature time"
    );
    Ok((db, files))
}

fn public_key(f: &Fixture) -> Result<SignedPublicKey> {
    Ok(SignedPublicKey::from_string(f.signer.public_key())?.0)
}

fn assert_empty(dir: &Path, key: &SignedPublicKey) -> Result<()> {
    let (db, files) = indexes(dir, key)?;
    assert!(
        db.is_empty() && files.is_empty(),
        "nonempty indices in {dir:?}"
    );
    Ok(())
}

#[tokio::test]
async fn arch_indexes_authenticate_split_packages_and_an_empty_participant() -> Result<()> {
    let f = Fixture::start().await?;
    let core = SignedPackage::new(&f, CORE, core(b"tool")?).await?;
    let mut xz = XzWriter::new(Vec::new(), XzOptions::with_preset(0))?;
    xz.write_all(&package_tar("tool-devel", X86, b"development tool")?)?;
    let devel = SignedPackage::new(&f, DEVEL, xz.finish()?).await?;
    let doc = SignedPackage::new(
        &f,
        DOC,
        compress_to_vec(
            package_tar("tool-doc", "any", b"documentation")?.as_slice(),
            CompressionLevel::Fastest,
        ),
    )
    .await?;
    let results = [core.results(), devel.results(), doc.results()].concat();
    let x86 = f.replace(X86, 1, &results, RepoStateCode::Finished).await?;
    let arm = f.replace(ARM, 1, &[], RepoStateCode::Finished).await?;
    let policy = set_policy(&f, ARCH, &[X86, ARM]).await?;
    f.publisher.publish(f.id, None).await?;

    let row = f.status().await?;
    assert_eq!(row.state, PublishState::Published);
    assert_eq!(
        row.inputs,
        PublishInputs::from([(f.target(X86)?.arch, x86), (f.target(ARM)?.arch, arm)])
    );
    assert_eq!(row.policy_digest.as_ref(), Some(&policy));
    assert!(!row.served_empty);
    let binaries = PgSearch::search(
        &mut *f.db().pool().acquire().await?,
        ProjectViewer::Anonymous,
        Resource::PublishedBinary,
        &Predicate::All,
        Page::default(),
    )
    .await?;
    let projected: BTreeSet<_> = binaries
        .rows
        .iter()
        .filter_map(|row| match &row.details {
            Details::Published {
                filename,
                arch: Some(arch),
                version: Some(version),
                versrel: Some(versrel),
                ..
            } => Some((
                row.name.as_str(),
                filename.as_str(),
                arch.as_str(),
                version.as_str(),
                versrel.as_str(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        projected,
        BTreeSet::from([
            (
                "tool-core",
                concat!("x86_64/", "renamed-core-2-1-x86_64.pkg.tar.gz"),
                X86,
                "2",
                "2-1"
            ),
            (
                "tool-devel",
                concat!("x86_64/", "tool-devel-2-1-x86_64.pkg.tar.xz"),
                X86,
                "2",
                "2-1"
            ),
            (
                "tool-doc",
                concat!("x86_64/", "tool-doc-2-1-any.pkg.tar.zst"),
                "any",
                "2",
                "2-1"
            ),
        ])
    );
    let tree = f.current()?.join("tree");
    assert!(
        !tree.join("any").try_exists()?,
        "`any` packages belong to their build architecture"
    );
    assert!(
        !tree.join("repodata").try_exists()?,
        "Arch must not be passed to createrepo"
    );
    let key = public_key(&f)?;
    assert_empty(&tree.join(ARM), &key)?;
    let dir = tree.join(X86);
    let (mut db, mut files) = indexes(&dir, &key)?;
    for (package, name, arch) in [
        (&core, "tool-core", X86),
        (&devel, "tool-devel", X86),
        (&doc, "tool-doc", "any"),
    ] {
        package.assert_served(&dir, &key)?;
        let path = format!("{name}-2-1/desc");
        let desc = db
            .remove(&path)
            .with_context(|| format!("missing {path}"))?;
        assert_eq!(files.remove(&path).as_deref(), Some(desc.as_str()));
        assert_eq!(field(&desc, "FILENAME")?, package.filename);
        assert_eq!(field(&desc, "NAME")?, name);
        assert_eq!(field(&desc, "VERSION")?, "2-1");
        assert_eq!(field(&desc, "ARCH")?, arch);
        assert_eq!(
            field(&desc, "CSIZE")?.parse::<usize>()?,
            package.bytes.len()
        );
        assert_eq!(field(&desc, "ISIZE")?, "1234");
        assert_eq!(
            field(&desc, "SHA256SUM")?,
            hex::encode(Sha256::digest(&package.bytes))
        );
        assert_eq!(
            field(&desc, "MD5SUM")?,
            hex::encode(Md5::digest(&package.bytes))
        );
        assert_eq!(field(&desc, "DEPENDS")?, "libc>=1");
        assert_eq!(field(&desc, "OPTDEPENDS")?, "viewer: opens docs");
        let embedded = field(&desc, "PGPSIG")?;
        assert!(
            !embedded.contains('\n'),
            "pacman expects single-line base64"
        );
        assert_eq!(STANDARD.decode(embedded)?, package.signature);

        let listing = files
            .remove(&format!("{name}-2-1/files"))
            .context("files index member")?;
        assert_eq!(field(&listing, "FILES")?, "usr/\nusr/bin/\nusr/bin/tool");
    }
    assert!(
        db.is_empty() && files.is_empty(),
        "unexpected index records"
    );

    // A policy filter matching only a sidecar basename excludes the whole pair.
    let (mut check, _) = publication_checkpoint(&f, ARCH).await?;
    let policy = &mut check["publication_policy"];
    policy["architectures"][X86]["publishfilter"] =
        json!([br"^tool-doc-2-1-any\.pkg\.tar\.zst\.sig$".as_slice()]);
    policy.sort_all_objects();
    check["policy_digest"] = json!(hex::encode(Sha256::digest(serde_json::to_vec(policy)?)));
    for arch in [X86, ARM] {
        update_checkpoint(&f, arch, |state| {
            let checkpoint = state.lastcheck.as_mut().expect("fixture checkpoint");
            checkpoint["publication_policy"] = check["publication_policy"].clone();
            checkpoint["policy_digest"] = check["policy_digest"].clone();
        })
        .await?;
    }
    f.publisher.publish(f.id, Some(row.generation)).await?;
    let dir = f.current()?.join("tree").join(X86);
    doc.assert_absent(&dir)?;
    core.assert_served(&dir, &key)?;
    devel.assert_served(&dir, &key)?;
    let (db, files) = indexes(&dir, &key)?;
    assert!(!db.contains_key("tool-doc-2-1/desc"));
    assert!(!files.contains_key("tool-doc-2-1/files"));
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn arch_carries_sealed_pairs_and_withdraws_them_without_finished_inputs() -> Result<()> {
    let f = Fixture::start().await?;
    let first = SignedPackage::new(&f, CORE, core(b"previous contents")?).await?;
    let arm_pkg = SignedPackage::new(
        &f,
        "tool-doc-2-1-any.pkg.tar.gz",
        gzip(&package_tar("tool-doc", "any", b"arm build")?)?,
    )
    .await?;
    let flavor = SignedPackage::new(
        &f,
        "tool-extra-2-1-x86_64.pkg.tar.gz",
        gzip(&package_tar("tool-extra", X86, b"another source producer")?)?,
    )
    .await?;
    f.replace_packages(
        X86,
        1,
        &[(PACKAGE, &first.results()), (FLAVOR, &flavor.results())],
        RepoStateCode::Finished,
    )
    .await?;
    let arm = f
        .replace(ARM, 1, &arm_pkg.results(), RepoStateCode::Finished)
        .await?;
    let policy = set_policy(&f, ARCH, &[X86, ARM]).await?;
    f.publisher.publish(f.id, None).await?;
    let old = f.current()?.join("tree");

    // Carry must use the prior sealed tree, never the mutable package view.
    fs::remove_dir_all(f.build(ARM))?;
    update_checkpoint(&f, ARM, |state| state.state = RepoStateCode::Broken).await?;
    let second = SignedPackage::new(&f, CORE, core(b"new contents at the same filename")?).await?;
    let x86 = f
        .replace_packages(
            X86,
            2,
            &[(PACKAGE, &second.results()), (FLAVOR, &flavor.results())],
            RepoStateCode::Finished,
        )
        .await?;
    assert_eq!(set_policy(&f, ARCH, &[X86, ARM]).await?, policy);
    f.publisher.publish(f.id, None).await?;
    let carried = f.status().await?;
    assert_eq!(
        carried.inputs,
        PublishInputs::from([(f.target(X86)?.arch, x86), (f.target(ARM)?.arch, arm)])
    );
    assert_eq!(carried.policy_digest.as_ref(), Some(&policy));
    let key = public_key(&f)?;
    let tree = f.current()?.join("tree");
    first.assert_served(&old.join(X86), &key)?;
    second.assert_served(&tree.join(X86), &key)?;
    arm_pkg.assert_served(&tree.join(ARM), &key)?;
    let (db, _) = indexes(&tree.join(ARM), &key)?;
    assert_eq!(
        db.keys().map(String::as_str).collect::<Vec<_>>(),
        ["tool-doc-2-1/desc"]
    );

    // Keep the inputs and policy that were actually served even though the
    // scheduler no longer has a Finished checkpoint voting for Arch.
    fs::remove_dir_all(f.build(X86))?;
    update_checkpoint(&f, X86, |state| state.state = RepoStateCode::Broken).await?;
    let package = PACKAGE.parse()?;
    record_withdrawal(&f, &f.target(X86)?, Some(&package)).await?;
    f.publisher.publish(f.id, Some(carried.generation)).await?;
    let after = f.status().await?;
    assert_eq!(after.inputs, carried.inputs);
    assert_eq!(after.policy_digest, carried.policy_digest);
    assert!(!after.served_empty);
    let tree = f.current()?.join("tree");
    second.assert_absent(&tree.join(X86))?;
    flavor.assert_served(&tree.join(X86), &key)?;
    let (db, _) = indexes(&tree.join(X86), &key)?;
    assert_eq!(
        db.keys().map(String::as_str).collect::<Vec<_>>(),
        ["tool-extra-2-1/desc"]
    );
    arm_pkg.assert_served(&tree.join(ARM), &key)?;

    record_withdrawal(&f, &f.target(X86)?, None).await?;
    record_withdrawal(&f, &f.target(ARM)?, None).await?;
    f.publisher.publish(f.id, Some(after.generation)).await?;
    let empty = f.status().await?;
    assert_eq!(empty.state, PublishState::Published);
    assert_eq!(empty.inputs, carried.inputs);
    assert_eq!(empty.policy_digest, carried.policy_digest);
    assert!(empty.served_empty);
    let tree = f.current()?.join("tree");
    arm_pkg.assert_absent(&tree.join(ARM))?;
    flavor.assert_absent(&tree.join(X86))?;
    for arch in [X86, ARM] {
        assert_empty(&tree.join(arch), &key)?;
    }
    let withdrawals = withdrawals(&f).await?;
    assert_eq!(withdrawals.len(), 3);
    assert!(
        withdrawals.iter().all(|w| w.applied),
        "withdrawal switch must settle both scopes"
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn renamed_debug_packages_require_sourceaccess_on_fresh_and_sealed_inputs() -> Result<()> {
    let f = Fixture::start().await?;
    let normal = SignedPackage::new(&f, CORE, core(b"executable")?).await?;
    let debug = SignedPackage::new(
        &f,
        "symbols-2-1-x86_64.pkg.tar.gz",
        gzip(&package_tar("tool-debug", X86, b"debug symbols")?)?,
    )
    .await?;
    let results = [normal.results(), debug.results()].concat();
    // The importer demotes the debug header to Other, not its ordinary sibling.
    let publish_inputs = async |version| {
        f.replace_classified(
            X86,
            version,
            &[(PACKAGE, &results)],
            RepoStateCode::Finished,
            &[debug.filename],
        )
        .await?;
        f.replace(ARM, version, &[], RepoStateCode::Finished)
            .await?;
        set_policy(&f, ARCH, &[X86, ARM]).await?;
        f.publisher.publish(f.id, None).await
    };
    publish_inputs(1).await?;
    let key = public_key(&f)?;
    let initial = f.current()?.join("tree").join(X86);
    debug.assert_served(&initial, &key)?;
    assert!(
        indexes(&initial, &key)?
            .0
            .contains_key("tool-debug-2-1/desc")
    );

    let assert_filtered = || -> Result<()> {
        let dir = f.current()?.join("tree").join(X86);
        normal.assert_served(&dir, &key)?;
        debug.assert_absent(&dir)?;
        let (db, files) = indexes(&dir, &key)?;
        assert!(db.contains_key("tool-core-2-1/desc"));
        assert!(files.contains_key("tool-core-2-1/files"));
        assert!(!db.contains_key("tool-debug-2-1/desc"));
        assert!(!files.contains_key("tool-debug-2-1/desc"));
        assert!(!files.contains_key("tool-debug-2-1/files"));
        Ok(())
    };
    // Carry both pairs while allowed, then tighten live permissions while
    // neither architecture can vote. Only the sealed manifest is available.
    fs::remove_dir_all(f.build(X86))?;
    update_checkpoint(&f, X86, |state| state.state = RepoStateCode::Broken).await?;
    let arm = SignedPackage::new(
        &f,
        "manual-2-1-any.pkg.tar.gz",
        gzip(&package_tar("manual", "any", b"manual")?)?,
    )
    .await?;
    f.replace(ARM, 2, &arm.results(), RepoStateCode::Finished)
        .await?;
    set_policy(&f, ARCH, &[X86, ARM]).await?;
    f.publisher.publish(f.id, None).await?;
    arm.assert_served(&f.current()?.join("tree").join(ARM), &key)?;
    debug.assert_served(&f.current()?.join("tree").join(X86), &key)?;
    super::disable_sourceaccess(&f).await?;
    update_checkpoint(&f, ARM, |state| state.state = RepoStateCode::Broken).await?;
    record_withdrawal(&f, &f.target(ARM)?, None).await?;
    f.publisher.publish(f.id, None).await?;
    assert_filtered()?;

    publish_inputs(3).await?;
    assert_filtered()?;
    f.close().await;
    Ok(())
}

async fn assert_failed_switch(f: &Fixture, good: &PublishedRepo, current: &Path) -> Result<()> {
    f.publisher
        .publish(f.id, Some(good.generation))
        .await
        .expect_err("invalid Arch input cannot switch");
    let failed = f.status().await?;
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(failed.current_snapshot, good.current_snapshot);
    assert_eq!(failed.inputs, good.inputs);
    assert_eq!(failed.policy_digest, good.policy_digest);
    assert_eq!(f.current()?, current);
    assert_eq!(
        f.snapshots().await?.iter().filter(|s| !s.staged).count(),
        1,
        "a failed round sealed a partial Arch snapshot"
    );
    Ok(())
}

#[tokio::test]
async fn arch_rejects_bad_groups_and_bad_indexes_without_replacing_the_last_good_tree() -> Result<()>
{
    let f = Fixture::start().await?;
    let first = SignedPackage::new(&f, CORE, core(b"good package")?).await?;
    f.replace(X86, 1, &first.results(), RepoStateCode::Finished)
        .await?;
    // Both architectures are configured, but only one has a scheduler checkpoint.
    set_policy(&f, ARCH, &[X86]).await?;
    f.publisher.publish(f.id, None).await?;
    let good = f.status().await?;
    let current = f.current()?;

    let second = SignedPackage::new(&f, CORE, core(b"a different valid package")?).await?;
    let mut truncated = core(b"unreadable at EOF")?;
    truncated.truncate(truncated.len() - 4);
    let truncated = SignedPackage::new(&f, CORE, truncated).await?;
    let collision = SignedPackage::new(
        &f,
        "alias-2-1-x86_64.pkg.tar.gz",
        core(b"same index identity under another filename")?,
    )
    .await?;
    let both = [second.results(), collision.results()].concat();
    let missing = [second.results()[0]];
    let forged = [second.results()[0], first.results()[1]];
    let orphan = [
        second.results()[0],
        second.results()[1],
        collision.results()[1],
    ];
    let mut oversized_signature = second.signature.clone();
    oversized_signature.resize(16 * 1024 + 1, 0);
    let oversized = [
        second.results()[0],
        (
            second.signature_name.as_str(),
            oversized_signature.as_slice(),
        ),
    ];
    let valid = second.results();
    let truncated = truncated.results();
    for (version, files, fault) in [
        (2, missing.as_slice(), Fault::None),
        (3, forged.as_slice(), Fault::None),
        (4, orphan.as_slice(), Fault::None),
        (5, &truncated, Fault::None),
        (6, &both, Fault::None),
        (7, &oversized, Fault::None),
        (8, &valid, Fault::None),
        (9, &valid, Fault::BadSignature),
    ] {
        f.replace(X86, version, files, RepoStateCode::Finished)
            .await?;
        set_policy(&f, ARCH, &[X86]).await?;
        if version == 8 {
            // An indexed result must not be accepted from a different attempt's view.
            let marker = f.build(X86).join(".job");
            let original = fs::read_to_string(&marker)?;
            let (job, _) = original.split_once('/').context("fixture job marker")?;
            fs::write(marker, format!("{job}/2"))?;
        }
        f.signer.set_fault(fault);
        assert_failed_switch(&f, &good, &current).await?;
    }
    f.signer.set_fault(Fault::None);
    f.publisher.publish(f.id, Some(good.generation)).await?;
    let key = public_key(&f)?;
    first.assert_served(&current.join("tree").join(X86), &key)?;
    second.assert_served(&f.current()?.join("tree").join(X86), &key)?;
    indexes(&f.current()?.join("tree").join(X86), &key)?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn arch_key_rotation_requires_resigning_packages_before_switching() -> Result<()> {
    let mut f = Fixture::start().await?;
    let old = SignedPackage::new(&f, CORE, core(b"identical compressed package")?).await?;
    let key_a = public_key(&f)?;
    f.replace(X86, 1, &old.results(), RepoStateCode::Finished)
        .await?;
    let policy_a = set_policy(&f, ARCH, &[X86]).await?;
    f.publisher.publish(f.id, None).await?;
    let good = f.status().await?;
    let current = f.current()?;

    f.replace_signer(TestSigner::with_seed_and_key_id(1_600_000_001, 2).await?)
        .await?;
    let policy_b = set_policy(&f, ARCH, &[X86]).await?;
    assert_ne!(policy_a, policy_b);
    assert_failed_switch(&f, &good, &current).await?;
    let resigned = SignedPackage::new(&f, CORE, old.bytes.clone()).await?;
    let generation = f
        .replace(X86, 2, &resigned.results(), RepoStateCode::Finished)
        .await?;
    set_policy(&f, ARCH, &[X86]).await?;

    #[cfg(feature = "testing")]
    {
        // Interrupt after the PG switch but before flipping `current`.
        use obsr_publisher::testing;

        let session = obsr_db::advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?;
        let pending = testing::begin(&f.publisher, f.id, Some(good.generation))
            .await?
            .context("resigned package not yet published")?;
        let _current = testing::stage(&f.area, f.db(), f.id, pending)
            .await?
            .meta(&f.tool)
            .await?
            .sign(&f.signer.client())
            .await?
            .seal()
            .await?
            .switch(f.db())
            .await?;
        drop(session);
        assert_eq!(
            f.current()?,
            current,
            "switch committed only the PG pointer"
        );
        let committed = f.status().await?;
        testing::recover(&f.publisher, f.id).await?;
        assert_eq!(
            f.status().await?,
            committed,
            "pointer recovery must not republish"
        );
    }
    f.publisher.publish(f.id, Some(good.generation)).await?;
    let key_b = public_key(&f)?;
    let row = f.status().await?;
    assert_eq!(row.inputs[&f.target(X86)?.arch], generation);
    assert_eq!(row.policy_digest.as_ref(), Some(&policy_b));
    let dir = f.current()?.join("tree").join(X86);
    let (db, _) = indexes(&dir, &key_b)?;
    assert_eq!(
        STANDARD.decode(field(&db["tool-core-2-1/desc"], "PGPSIG")?)?,
        resigned.signature
    );
    resigned.assert_served(&dir, &key_b)?;
    old.assert_served(&current.join("tree").join(X86), &key_a)?;
    f.close().await;
    Ok(())
}
