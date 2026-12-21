use std::fs;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::bufread::GzDecoder;
use flate2::write::GzEncoder;
use obsr_db::publish::{PublishInputs, PublishState, PublishedRepo};
use obsr_db::search::query::{Details, PgSearch};
use obsr_db::source::projects::ProjectViewer;
use obsr_filestore::{PublishedEntry, StoreError};
use obsr_model::search::{Page, Predicate, Resource};
use obsr_model::types::RepoStateCode;
use obsr_storage_client::sign::apk::ApkPublicKey;
use obsr_storage_client::sign::proto::{ApkV2Purpose, SignatureType};
use obsr_storage_client::sign::testing::{Fault, TestSigner};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use tar::{Archive, Builder, EntryType, Header};

use crate::common::{ARM, Fixture, PACKAGE, PROJECT, REPO, X86};
use crate::unsupported_policy::{record_withdrawal, set_policy, update_checkpoint, withdrawals};

const APK: [&str; 3] = ["apk", "apk", "apk"];
const I586: &str = "i586";
const APK_X86: &str = "x86";
const INDEX: &str = "APKINDEX.tar.gz";
const FLAVOR: &str = "obsr-repostore-fixture:flavor";
pub(super) const UPSTREAM_NAME: &str = "alpine-keys-2.5-r0.apk";
// Same upstream package pinned by the signing integration test (official Alpine v3.22, MIT).
pub(super) const UPSTREAM_APK: &[u8] =
    include_bytes!("../../../obsr-repostore/tests/data/alpine-keys-2.5-r0.apk");

fn one_member(path: &str, contents: &[u8], end_of_tar: bool) -> Result<Vec<u8>> {
    let mut tar = Builder::new(Vec::new());
    let mut header = Header::new_ustar();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(contents.len().try_into()?);
    tar.append_data(&mut header, path, contents)?;
    let mut tar = tar.into_inner()?;
    if !end_of_tar {
        // APK signature and control segments continue the same logical tar stream.
        tar.truncate(tar.len() - 1024);
    }
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(&tar)?;
    Ok(gzip.finish()?)
}

fn split_member(bytes: &[u8]) -> Result<(Vec<u8>, &[u8])> {
    let mut gzip = GzDecoder::new(bytes);
    let mut member = Vec::new();
    gzip.read_to_end(&mut member)?;
    Ok((member, gzip.into_inner()))
}

async fn apk_key(signer: &TestSigner) -> Result<ApkPublicKey> {
    let prepared = signer
        .client()
        .prepare(PROJECT, SignatureType::Binary, None)
        .await?;
    Ok(ApkPublicKey::from_armored(
        prepared.armored_public_key(),
        prepared.fingerprint(),
    )?)
}

async fn signed_package(signer: &TestSigner, control: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let client = signer.client();
    let prepared = client.prepare(PROJECT, SignatureType::Binary, None).await?;
    let key = ApkPublicKey::from_armored(prepared.armored_public_key(), prepared.fingerprint())?;
    let signature = client
        .sign_apk_v2_digest(
            PROJECT,
            &prepared,
            ApkV2Purpose::Package,
            Sha256::digest(control).into(),
        )
        .await?;
    let mut signed = key.signature_member(&signature)?;
    signed.extend_from_slice(control);
    signed.extend_from_slice(data);
    Ok(signed)
}

struct Package {
    filename: String,
    bytes: Vec<u8>,
    identity: String,
}

impl Package {
    async fn new(signer: &TestSigner, name: &str, arch: &str, contents: &[u8]) -> Result<Self> {
        let data = one_member("usr/share/demo", contents, true)?;
        let hash = hex::encode(Sha256::digest(&data));
        let metadata = format!(
            "pkgname = {name}\npkgver = 2.1-r3\narch = {arch}\nsize = 4096\n\
             pkgdesc = APK publisher fixture\nurl = https://example.invalid/apk\n\
             license = MIT\norigin = demo\nmaintainer = OBSR Tests <tests@example.invalid>\n\
             builddate = 1700000000\ncommit = 0123456789abcdef\nprovider_priority = 7\n\
             depend = musl>=1\ndepend = !demo-obsolete\nprovides = cmd:demo=2.1-r3\n\
             provides = so:libdemo.so.1\ninstall_if = demo=2.1-r3\ninstall_if = demo-fonts\n\
             datahash = {hash}\n"
        );
        let control = one_member(".PKGINFO", metadata.as_bytes(), false)?;
        Ok(Self {
            filename: format!("{name}-2.1-r3.apk"),
            bytes: signed_package(signer, &control, &data).await?,
            identity: format!("Q1{}", STANDARD.encode(Sha1::digest(&control))),
        })
    }

    fn result(&self) -> (&str, &[u8]) {
        (&self.filename, &self.bytes)
    }

    fn assert_in(&self, dir: &Path) -> Result<()> {
        assert_eq!(fs::read(dir.join(&self.filename))?, self.bytes);
        Ok(())
    }
}

fn signature_and_payload<'a>(
    bytes: &'a [u8],
    trusted: &ApkPublicKey,
) -> Result<(Vec<u8>, &'a [u8])> {
    let (signature_tar, payload) = split_member(bytes)?;
    let mut tar = Archive::new(signature_tar.as_slice());
    let mut entries = tar.entries()?;
    let mut entry = entries.next().context("missing RSA256 member")??;
    assert_eq!(entry.path()?.as_os_str(), trusted.signature_name());
    assert!(entry.header().entry_type().is_file());
    let mut signature = Vec::new();
    entry.read_to_end(&mut signature)?;
    assert!(
        entries.next().is_none(),
        "unexpected second signature entry"
    );
    Ok((signature, payload))
}

fn unpack_index(index: &[u8], trusted: &ApkPublicKey) -> Result<String> {
    let (signature, payload) = signature_and_payload(index, trusted)?;
    trusted.verify(&Sha256::digest(payload).into(), &signature)?;
    let (tar, trailing) = split_member(payload)?;
    assert!(trailing.is_empty(), "unsigned bytes follow APKINDEX");
    let mut index = None;
    for entry in Archive::new(tar.as_slice()).entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        match path.to_str() {
            Some("APKINDEX") => {
                assert!(index.is_none(), "duplicate APKINDEX");
                let mut text = String::new();
                entry.read_to_string(&mut text)?;
                index = Some(text);
            }
            Some("DESCRIPTION") => {}
            _ => bail!("unexpected APK index entry: {path:?}"),
        }
    }
    index.context("APKINDEX tar entry")
}

async fn download(f: &Fixture, path: &str) -> Result<Vec<u8>> {
    let PublishedEntry::File(file) = f
        .volume()
        .open_published(f.id, Some(&path.parse()?))
        .await?
    else {
        bail!("{path} was not served as a file");
    };
    let mut bytes = Vec::new();
    file.into_file().read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_index(dir: &Path, key: &ApkPublicKey) -> Result<String> {
    assert_eq!(fs::read_to_string(dir.join(key.key_name()))?, key.to_pem()?);
    assert!(!dir.join("APKINDEX.tar.gz.sig").try_exists()?);
    unpack_index(&fs::read(dir.join(INDEX))?, key)
}

#[tokio::test]
async fn apk_indexes_publish_signed_native_records_and_empty_architectures() -> Result<()> {
    let f = Fixture::start_with_arches(&[I586, ARM]).await?;
    let key = apk_key(&f.signer).await?;
    let demo = Package::new(&f.signer, "demo", APK_X86, b"application").await?;
    let docs = Package::new(&f.signer, "demo-doc", "noarch", b"documentation").await?;
    let x86 = f
        .replace(
            I586,
            1,
            &[docs.result(), demo.result()],
            RepoStateCode::Finished,
        )
        .await?;
    let arm = f.replace(ARM, 1, &[], RepoStateCode::Finished).await?;
    let policy = set_policy(&f, APK, &[I586, ARM]).await?;
    f.publisher.publish(f.id, None).await?;

    let row = f.status().await?;
    assert_eq!(row.state, PublishState::Published);
    assert_eq!(
        row.inputs,
        PublishInputs::from([(f.target(I586)?.arch, x86), (f.target(ARM)?.arch, arm)])
    );
    assert_eq!(row.policy_digest.as_ref(), Some(&policy));
    assert!(!row.served_empty, "the x86 bucket contains two APKs");
    let tree = f.current()?.join("tree");
    for absent in [I586, "noarch", "repodata", "Release"] {
        assert!(!tree.join(absent).try_exists()?, "unexpected {absent}");
    }
    assert_eq!(read_index(&tree.join(ARM), &key)?, "");

    for package in [&demo, &docs] {
        let path = format!("{APK_X86}/{}", package.filename);
        assert_eq!(download(&f, &path).await?, package.bytes);
    }
    assert_eq!(
        download(&f, &format!("{APK_X86}/{}", key.key_name())).await?,
        key.to_pem()?.as_bytes(),
    );
    let index = download(&f, &format!("{APK_X86}/{INDEX}")).await?;
    let record = |name: &str, package: &Package| {
        format!(
            "C:{}\nP:{name}\nV:2.1-r3\nA:x86\nS:{}\nI:4096\nT:APK publisher fixture\n\
             U:https://example.invalid/apk\nL:MIT\no:demo\n\
             m:OBSR Tests <tests@example.invalid>\nt:1700000000\nc:0123456789abcdef\nk:7\n\
             D:musl>=1 !demo-obsolete\np:cmd:demo=2.1-r3 so:libdemo.so.1\ni:demo=2.1-r3 demo-fonts\n\n",
            package.identity,
            package.bytes.len()
        )
    };
    // Filename sorting puts `demo-2…` ahead of `demo-doc…`, despite import order.
    assert_eq!(
        unpack_index(&index, &key)?,
        record("demo", &demo) + &record("demo-doc", &docs)
    );

    let mut conn = f.db().pool().acquire().await?;
    let binaries = PgSearch::search(
        &mut conn,
        ProjectViewer::Anonymous,
        Resource::PublishedBinary,
        &Predicate::All,
        Page::default(),
    )
    .await?;
    assert_eq!(binaries.matches, 2);
    for (name, package) in [("demo", &demo), ("demo-doc", &docs)] {
        let hit = binaries
            .rows
            .iter()
            .find(|r| r.name == name)
            .context(name)?;
        let Details::Published {
            filename,
            package: producer,
            arch,
            version,
            versrel,
            ..
        } = &hit.details
        else {
            bail!("expected APK binary details: {hit:?}");
        };
        assert_eq!(filename, &format!("{APK_X86}/{}", package.filename));
        assert_eq!(producer.as_deref(), Some(PACKAGE));
        assert_eq!(arch.as_deref(), Some(APK_X86));
        assert_eq!(version.as_deref(), Some("2.1"));
        assert_eq!(versrel.as_deref(), Some("2.1-r3"));
    }
    let repositories = PgSearch::search(
        &mut conn,
        ProjectViewer::Anonymous,
        Resource::PublishedRepoInfo,
        &Predicate::All,
        Page::default(),
    )
    .await?;
    assert_eq!(repositories.matches, 2, "one index per architecture");
    for arch in [APK_X86, ARM] {
        let path = format!("{arch}/{INDEX}");
        assert!(
            repositories.rows.iter().any(|hit| {
                hit.name == REPO
                    && matches!(
                        &hit.details,
                        Details::Published { filename, arch: Some(actual), .. }
                            if actual == arch && filename == &path
                    )
            }),
            "missing repoinfo for {arch}"
        );
    }
    drop(conn);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn apk_carries_and_withdraws_sealed_packages_then_republishes() -> Result<()> {
    let f = Fixture::start().await?;
    let key = apk_key(&f.signer).await?;
    let initial = Package::new(&f.signer, "demo", X86, b"old contents").await?;
    let updated = Package::new(&f.signer, "demo", X86, b"rebuilt contents").await?;
    let extra = Package::new(&f.signer, "extra", "noarch", b"extra producer").await?;
    let manual = Package::new(&f.signer, "manual", "noarch", b"ARM package").await?;
    f.replace_packages(
        X86,
        1,
        &[(PACKAGE, &[initial.result()]), (FLAVOR, &[extra.result()])],
        RepoStateCode::Finished,
    )
    .await?;
    let arm = f
        .replace(ARM, 1, &[manual.result()], RepoStateCode::Finished)
        .await?;
    let policy = set_policy(&f, APK, &[X86, ARM]).await?;
    f.publisher.publish(f.id, None).await?;
    let old = f.current()?.join("tree");
    let old_x86 = fs::read(old.join(X86).join(INDEX))?;

    fs::remove_dir_all(f.build(ARM))?;
    update_checkpoint(&f, ARM, |state| state.state = RepoStateCode::Broken).await?;
    let x86 = f
        .replace_packages(
            X86,
            2,
            &[(PACKAGE, &[updated.result()]), (FLAVOR, &[extra.result()])],
            RepoStateCode::Finished,
        )
        .await?;
    assert_eq!(set_policy(&f, APK, &[X86, ARM]).await?, policy);
    f.publisher.publish(f.id, None).await?;
    let carried = f.status().await?;
    assert_eq!(
        carried.inputs,
        PublishInputs::from([(f.target(X86)?.arch, x86), (f.target(ARM)?.arch, arm)])
    );
    assert_eq!(carried.policy_digest.as_ref(), Some(&policy));
    let tree = f.current()?.join("tree");
    initial.assert_in(&old.join(X86))?;
    assert_eq!(fs::read(old.join(X86).join(INDEX))?, old_x86);
    updated.assert_in(&tree.join(X86))?;
    manual.assert_in(&tree.join(ARM))?;
    assert!(read_index(&tree.join(X86), &key)?.contains(&updated.identity));
    assert!(read_index(&tree.join(ARM), &key)?.contains("P:manual\n"));

    fs::remove_dir_all(f.build(X86))?;
    update_checkpoint(&f, X86, |state| state.state = RepoStateCode::Broken).await?;
    record_withdrawal(&f, &f.target(X86)?, Some(&PACKAGE.parse()?)).await?;
    f.publisher.publish(f.id, Some(carried.generation)).await?;
    let removed = f.status().await?;
    assert_eq!(removed.inputs, carried.inputs);
    assert_eq!(removed.policy_digest, carried.policy_digest);
    let tree = f.current()?.join("tree");
    assert!(!tree.join(X86).join(&updated.filename).try_exists()?);
    extra.assert_in(&tree.join(X86))?;
    manual.assert_in(&tree.join(ARM))?;
    let index = read_index(&tree.join(X86), &key)?;
    assert!(index.contains("P:extra\n"));
    assert!(!index.contains("P:demo\n"));

    for arch in [X86, ARM] {
        record_withdrawal(&f, &f.target(arch)?, None).await?;
    }
    f.publisher.publish(f.id, Some(removed.generation)).await?;
    let empty = f.status().await?;
    assert_eq!(empty.state, PublishState::Published);
    assert_eq!(empty.inputs, carried.inputs);
    assert_eq!(empty.policy_digest, carried.policy_digest);
    assert!(empty.served_empty);
    let empty_tree = f.current()?.join("tree");
    for (arch, package) in [(X86, &extra), (ARM, &manual)] {
        assert_eq!(read_index(&empty_tree.join(arch), &key)?, "");
        assert!(!empty_tree.join(arch).join(&package.filename).try_exists()?);
    }
    let withdrawals = withdrawals(&f).await?;
    assert_eq!(withdrawals.len(), 3);
    assert!(withdrawals.iter().all(|row| row.applied));

    let fence = f.unpublish(false).await?;
    f.publisher.publish(f.id, Some(empty.generation)).await?;
    assert!(matches!(
        f.volume().open_published(f.id, None).await,
        Err(StoreError::NotFound)
    ));
    f.replace(X86, 3, &[updated.result()], RepoStateCode::Finished)
        .await?;
    f.replace(ARM, 3, &[], RepoStateCode::Finished).await?;
    set_policy(&f, APK, &[X86, ARM]).await?;
    f.publisher.publish(f.id, Some(fence)).await?;
    let restored = f.status().await?;
    assert_eq!(restored.state, PublishState::Published);
    assert!(!restored.served_empty);
    assert_eq!(
        download(&f, &format!("{X86}/{}", updated.filename)).await?,
        updated.bytes
    );
    f.close().await;
    Ok(())
}

async fn assert_failed_switch(f: &Fixture, before: &PublishedRepo, snapshot: &Path) -> Result<()> {
    f.publisher
        .publish(f.id, Some(before.generation))
        .await
        .expect_err("invalid APK input must not switch the repository");
    let failed = f.status().await?;
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(failed.current_snapshot, before.current_snapshot);
    assert_eq!(failed.inputs, before.inputs);
    assert_eq!(failed.policy_digest, before.policy_digest);
    assert_eq!(f.current()?, snapshot);
    assert_eq!(
        f.snapshots()
            .await?
            .iter()
            .filter(|entry| !entry.staged)
            .count(),
        1,
        "a rejected APK round sealed an extra snapshot"
    );
    Ok(())
}

#[tokio::test]
async fn apk_rejects_wrong_keys_architectures_tampering_and_conflicting_paths() -> Result<()> {
    let mut f = Fixture::start().await?;
    let key = apk_key(&f.signer).await?;
    let good = Package::new(&f.signer, "demo", X86, b"served content").await?;
    f.replace(X86, 1, &[good.result()], RepoStateCode::Finished)
        .await?;
    set_policy(&f, APK, &[X86]).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let snapshot = f.current()?;
    let index_path = format!("{X86}/{INDEX}");
    let index = download(&f, &index_path).await?;

    let other_signer = TestSigner::with_seed_and_key_id(1_600_000_001, 2).await?;
    let wrong_key = Package::new(&other_signer, "demo", X86, b"foreign key").await?;
    let wrong_arch = Package::new(&f.signer, "demo", ARM, b"foreign architecture").await?;
    let replacement = Package::new(&f.signer, "demo", X86, b"different content").await?;
    let (_, payload) = split_member(&good.bytes)?;
    let (_, data) = split_member(payload)?;
    let (mut signature, _) = signature_and_payload(&good.bytes, &key)?;
    signature[0] ^= 1;
    let bad_signature = [key.signature_member(&signature)?.as_slice(), payload].concat();
    let other_data = one_member("usr/share/demo", b"tampered but valid gzip/tar", true)?;
    let bad_data = [
        &good.bytes[..good.bytes.len() - data.len()],
        other_data.as_slice(),
    ]
    .concat();

    for (version, files, fault) in [
        (2, vec![wrong_key.result()], Fault::None),
        (3, vec![wrong_arch.result()], Fault::None),
        (
            4,
            vec![(&*good.filename, bad_signature.as_slice())],
            Fault::None,
        ),
        (5, vec![(&*good.filename, bad_data.as_slice())], Fault::None),
        (
            6,
            vec![("wrong-name-2.1-r3.apk", &*good.bytes)],
            Fault::None,
        ),
        (7, vec![replacement.result()], Fault::BadSignature),
    ] {
        f.replace(X86, version, &files, RepoStateCode::Finished)
            .await?;
        set_policy(&f, APK, &[X86]).await?;
        f.signer.set_fault(fault);
        assert_failed_switch(&f, &before, &snapshot).await?;
    }
    f.signer.set_fault(Fault::None);
    f.replace_packages(
        X86,
        8,
        &[
            (PACKAGE, &[good.result()]),
            (FLAVOR, &[replacement.result()]),
        ],
        RepoStateCode::Finished,
    )
    .await?;
    set_policy(&f, APK, &[X86]).await?;
    assert_failed_switch(&f, &before, &snapshot).await?;
    good.assert_in(&snapshot.join("tree").join(X86))?;
    assert_eq!(download(&f, &index_path).await?, index);
    assert!(unpack_index(&index, &key)?.contains(&good.identity));

    // Switching the active key does not authorize reuse of packages signed
    // before the rotation. Once signed by the new key, the same path can advance.
    let rotated = apk_key(&other_signer).await?;
    f.replace_signer(other_signer).await?;
    f.replace_packages(
        X86,
        9,
        &[(PACKAGE, &[good.result()]), (FLAVOR, &[])],
        RepoStateCode::Finished,
    )
    .await?;
    let policy = set_policy(&f, APK, &[X86]).await?;
    assert_failed_switch(&f, &before, &snapshot).await?;
    f.replace(X86, 10, &[wrong_key.result()], RepoStateCode::Finished)
        .await?;
    set_policy(&f, APK, &[X86]).await?;
    f.publisher.publish(f.id, Some(before.generation)).await?;
    assert_eq!(f.status().await?.policy_digest.as_ref(), Some(&policy));
    assert!(
        unpack_index(&download(&f, &index_path).await?, &rotated)?.contains(&wrong_key.identity)
    );
    wrong_key.assert_in(&f.current()?.join("tree").join(X86))?;
    f.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires Docker with Alpine 3.22"]
async fn apk_native_verifies_installs_and_rejects_corrupt_publications() -> Result<()> {
    let f = Fixture::start().await?;
    let key = apk_key(&f.signer).await?;
    let other_key = apk_key(&TestSigner::with_seed(1_600_000_001).await?).await?;
    let (_, payload) = split_member(UPSTREAM_APK)?;
    let (_, data) = split_member(payload)?;
    let control = &payload[..payload.len() - data.len()];
    let signed = signed_package(&f.signer, control, data).await?;
    f.replace(X86, 1, &[(UPSTREAM_NAME, &signed)], RepoStateCode::Finished)
        .await?;
    set_policy(&f, APK, &[X86]).await?;
    f.publisher.publish(f.id, None).await?;
    let index = download(&f, &format!("{X86}/{INDEX}")).await?;
    let package = download(&f, &format!("{X86}/{UPSTREAM_NAME}")).await?;
    let text = unpack_index(&index, &key)?;
    // bs_mkapkrepo output for the original fixed package, with only its
    // compressed size adjusted for re-signing with the project key.
    assert_eq!(
        text,
        format!(
            "C:Q1sXXkgUTrrQPWuhHUWyWq/C3jEME=\nP:alpine-keys\nV:2.5-r0\nA:x86_64\n\
             S:{}\nI:14212\nT:Public keys for Alpine Linux packages\nU:https://alpinelinux.org\n\
             L:MIT\no:alpine-keys\nm:Natanael Copa <ncopa@alpinelinux.org>\nt:1723638620\n\
             c:6d473fb38effb2389f567b29fb7eb27039b3a279\n\n",
            package.len()
        )
    );
    assert_eq!(
        download(&f, &format!("{X86}/{}", key.key_name())).await?,
        key.to_pem()?.as_bytes()
    );

    let dir = tempfile::tempdir()?;
    let parent = dir.path();
    fs::write(parent.join("trusted.pem"), key.to_pem()?)?;
    fs::write(parent.join("unrelated.pem"), other_key.to_pem()?)?;
    let (mut signature, body) = signature_and_payload(&index, &key)?;
    let signature_prefix = &index[..index.len() - body.len()];
    let altered = text.replace("P:alpine-keys\n", "P:alpine-test\n");
    let altered_body = one_member("APKINDEX", altered.as_bytes(), false)?;
    let bad_index = [signature_prefix, altered_body.as_slice()].concat();
    signature[0] ^= 1;
    let bad_signature = [key.signature_member(&signature)?.as_slice(), body].concat();
    let mut bad_package = package.clone();
    let data_crc = bad_package.len() - 8;
    bad_package[data_crc] ^= 1;
    for (name, index, package) in [
        ("good", index.as_slice(), package.as_slice()),
        ("bad-index", &bad_index, &package),
        ("bad-signature", &bad_signature, &package),
        ("bad-package", &index, &bad_package),
    ] {
        let repo = parent.join(name).join(X86);
        fs::create_dir_all(&repo)?;
        fs::write(repo.join(INDEX), index)?;
        fs::write(repo.join(UPSTREAM_NAME), package)?;
    }
    let result = Command::new("docker")
        .args(["run", "--rm", "--network", "none", "-v"])
        .arg(format!("{}:/fixture:ro", parent.display()))
        .args([
            "alpine:3.22",
            "sh",
            "-euc",
            r#"
key=$1
package=$2
setup() {
    root=/tmp/$1
    arch=$2
    repo=/fixture/$3
    mkdir -p "$root/etc/apk/keys"
    cp "/fixture/$4.pem" "$root/etc/apk/keys/$key"
    apk --root "$root" --arch "$arch" --repositories-file /dev/null \
        --no-cache --no-network add --initdb
}
native() {
    apk --root "$root" --arch "$arch" --repositories-file /dev/null \
        --no-cache --no-network --repository "$repo" "$@"
}
rejects() {
    if "$@"; then
        echo "unexpected success: $* ($repo, $arch)" >&2
        exit 1
    fi
}
setup good x86_64 good trusted
native update
native verify "$repo/$arch/$package"
native add alpine-keys
native info --installed alpine-keys
setup wrong-key x86_64 good unrelated
rejects native verify "$repo/$arch/$package"
rejects native add alpine-keys
setup wrong-arch aarch64 good trusted
rejects native add alpine-keys
for scenario in bad-index bad-signature; do
    setup "$scenario" x86_64 "$scenario" trusted
    rejects native add alpine-keys
done
setup bad-package x86_64 bad-package trusted
native update
rejects native verify "$repo/$arch/$package"
rejects native add alpine-keys
"#,
            "apk-fixture",
            key.key_name(),
            UPSTREAM_NAME,
        ])
        .output()
        .context("run isolated Alpine client")?;
    ensure!(
        result.status.success(),
        "native apk client rejected the fixture scenario:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    f.close().await;
    Ok(())
}
