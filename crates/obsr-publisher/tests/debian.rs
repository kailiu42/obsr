//! APT publication through the real scheduler checkpoints, PostgreSQL and volume.

pub mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::Path;

use anyhow::{Context, Result};
use flate2::read::MultiGzDecoder;
use md5::Md5;
use obsr_db::advisory;
use obsr_db::publish::{
    PgPublishWithdrawals, PublishInputs, PublishState, PublishWithdrawalRepository as _,
    PublishedRepo,
};
use obsr_db::search::query::{Details, PgSearch};
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageMetaSpec, PackageRepository as _, PgPackages};
use obsr_db::source::projects::ProjectViewer;
use obsr_model::search::{Page, Predicate, Resource};
use obsr_model::types::{FlagKind, FlagState, MultibuildName, RepoStateCode, Sha256};
use obsr_publisher::{Publisher, testing};
use obsr_storage_client::sign::testing::{Fault, TestSigner};
use pgp::composed::{
    CleartextSignedMessage, Deserializable as _, DetachedSignature, SignedPublicKey,
};
use serde_json::json;
use sha1::Sha1;
use sha2::Digest as _;
use tar::{Builder, EntryType, Header};

use common::{ARM, Fixture, PACKAGE, X86, publication_checkpoint};

const DEBIAN: [&str; 3] = ["dsc", "deb", "debian"];
const AMD: (&str, &[u8]) = (
    "hello_2.10-3_amd64.deb",
    include_bytes!("fixtures/debian/hello_2.10-3_amd64.deb"),
);
const ARM64: (&str, &[u8]) = (
    "hello_2.10-3_arm64.deb",
    include_bytes!("fixtures/debian/hello_2.10-3_arm64.deb"),
);
const DSC: (&str, &[u8]) = (
    "hello_2.10-3.dsc",
    include_bytes!("fixtures/debian/hello_2.10-3.dsc"),
);
const DEBIAN_TAR: (&str, &[u8]) = (
    "hello_2.10-3.debian.tar.xz",
    include_bytes!("fixtures/debian/hello_2.10-3.debian.tar.xz"),
);
const ORIG: (&str, &[u8]) = (
    "hello_2.10.orig.tar.gz",
    include_bytes!("fixtures/debian/hello_2.10.orig.tar.gz"),
);
const ORIG_SIG: (&str, &[u8]) = (
    "hello_2.10.orig.tar.gz.asc",
    include_bytes!("fixtures/debian/hello_2.10.orig.tar.gz.asc"),
);
const SOURCE: [(&str, &[u8]); 4] = [DSC, DEBIAN_TAR, ORIG, ORIG_SIG];
const ALL: &str = "hello-extra_2.10-3_all.deb";
const AMD_PATH: &str = "amd64/hello_2.10-3_amd64.deb";
const ARM_PATH: &str = "arm64/hello_2.10-3_arm64.deb";
const ALL_PATH: &str = "all/hello-extra_2.10-3_all.deb";
const CONTROL: &str = "\
Package: hello-extra
Version: 1:2.10-3
Architecture: all
Maintainer: OBSR <test@example.invalid>
Depends: hello (>= 2.10-3) | hello:amd64
Multi-Arch: foreign
Description: extra hello data
 .
 Second paragraph.
Filename: unrelated.deb
Size: 0
SHA256: not-the-file-hash
";

async fn checkpoint(f: &Fixture, filter: Option<&str>) -> Result<Sha256> {
    let (mut check, mut digest) = publication_checkpoint(f, DEBIAN).await?;
    if let Some(filter) = filter {
        let policy = &mut check["publication_policy"];
        for arch in [X86, ARM] {
            policy["architectures"][arch]["publishfilter"] = json!([filter.as_bytes()]);
        }
        policy.sort_all_objects();
        digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(policy)?)).parse()?;
        check["policy_digest"] = json!(&digest);
    }
    sqlx::query("UPDATE prpa_state SET lastcheck = lastcheck || $2 WHERE repository_id = $1")
        .bind(f.id)
        .bind(&check)
        .execute(f.db().pool())
        .await?;
    Ok(digest)
}

async fn withdraw(f: &Fixture, arch: &str, package: Option<&MultibuildName>) -> Result<()> {
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    PgPublishWithdrawals
        .withdraw(&mut tx, &f.target(arch)?, package.map(std::slice::from_ref))
        .await?;
    tx.commit().await?;
    Ok(())
}

fn deb(control: &str) -> Result<Vec<u8>> {
    let mut header = Header::new_ustar();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(control.len().try_into()?);
    let mut archive = Builder::new(Vec::new());
    archive.append_data(&mut header, "./control", control.as_bytes())?;
    let control = archive.into_inner()?;
    let mut out = b"!<arch>\n".to_vec();
    for (name, bytes) in [
        ("debian-binary", b"2.0\n".as_slice()),
        ("control.tar", control.as_slice()),
        ("data.tar", &[0; 1024]),
    ] {
        writeln!(
            out,
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`",
            0,
            0,
            0,
            "100644",
            bytes.len()
        )?;
        out.extend_from_slice(bytes);
        if bytes.len() % 2 != 0 {
            out.push(b'\n');
        }
    }
    Ok(out)
}

fn field<'a>(record: &'a str, name: &str) -> Option<&'a str> {
    record.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim_start())
    })
}

fn checksum_rows<'a>(record: &'a str, section: &str) -> Result<BTreeMap<&'a str, (&'a str, u64)>> {
    let start = record
        .lines()
        .position(|line| line.strip_suffix(':') == Some(section))
        .with_context(|| format!("missing {section} checksum section"))?;
    let mut rows = BTreeMap::new();
    for line in record
        .lines()
        .skip(start + 1)
        .take_while(|l| l.starts_with(' '))
    {
        let mut columns = line.split_ascii_whitespace();
        let (Some(digest), Some(size), Some(path), None) = (
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
        ) else {
            anyhow::bail!("invalid {section} row: {line}");
        };
        assert!(
            rows.insert(path, (digest, size.parse()?)).is_none(),
            "duplicate {section} checksum for {path}"
        );
    }
    Ok(rows)
}

fn verify_checksums<const N: usize>(
    record: &str,
    sections: [&str; 3],
    files: [(&str, &[u8]); N],
) -> Result<()> {
    for (position, section) in sections.into_iter().enumerate() {
        let rows = checksum_rows(record, section)?;
        assert_eq!(rows.len(), files.len(), "{section}");
        for (path, bytes) in files {
            let actual = match position {
                0 => hex::encode(Md5::digest(bytes)),
                1 => hex::encode(Sha1::digest(bytes)),
                _ => hex::encode(sha2::Sha256::digest(bytes)),
            };
            assert_eq!(
                rows.get(path),
                Some(&(actual.as_str(), bytes.len() as u64)),
                "{section}: {path}"
            );
        }
    }
    Ok(())
}

fn verify_release(tree: &Path, public_key: &str) -> Result<String> {
    let release = fs::read_to_string(tree.join("Release"))?;
    let armor = fs::read_to_string(tree.join("Release.key"))?;
    let (expected, _) = SignedPublicKey::from_string(public_key)?;
    let (key, _) = SignedPublicKey::from_string(&armor)?;
    assert_eq!(
        key.primary_key, expected.primary_key,
        "served the wrong key"
    );
    let (sig, _) = DetachedSignature::from_string(&fs::read_to_string(tree.join("Release.gpg"))?)?;
    sig.verify(&key.primary_key, release.as_bytes())?;
    let (clear, _) =
        CleartextSignedMessage::from_string(&fs::read_to_string(tree.join("InRelease"))?)?;
    clear.verify(&key.primary_key)?;
    assert_eq!(clear.signed_text().replace("\r\n", "\n"), release);

    let [packages, packages_gz, sources, sources_gz] =
        ["Packages", "Packages.gz", "Sources", "Sources.gz"].map(|name| tree.join(name));
    let files = [
        ("Packages", fs::read(packages)?),
        ("Packages.gz", fs::read(&packages_gz)?),
        ("Sources", fs::read(sources)?),
        ("Sources.gz", fs::read(&sources_gz)?),
    ];
    verify_checksums(
        &release,
        ["MD5Sum", "SHA1", "SHA256"],
        files
            .each_ref()
            .map(|(name, bytes)| (*name, bytes.as_slice())),
    )?;
    for (path, expected) in [(&packages_gz, &files[0].1), (&sources_gz, &files[2].1)] {
        let mut decoded = Vec::new();
        MultiGzDecoder::new(File::open(path)?).read_to_end(&mut decoded)?;
        assert_eq!(&decoded, expected, "compressed view differs: {path:?}");
    }
    Ok(release)
}

fn assert_packages(tree: &Path, expected: &[(&str, &[u8])]) -> Result<()> {
    let index = fs::read_to_string(tree.join("Packages"))?;
    let mut records = BTreeMap::new();
    for record in index
        .split("\n\n")
        .filter(|paragraph| !paragraph.trim().is_empty())
    {
        let filename = field(record, "Filename").context("missing Filename in Packages")?;
        let filename = filename.strip_prefix("./").unwrap_or(filename);
        assert!(
            records.insert(filename, record).is_none(),
            "duplicate package filename: {filename}"
        );
    }
    assert_eq!(
        records.keys().copied().collect::<BTreeSet<_>>(),
        expected.iter().map(|(path, _)| *path).collect(),
        "indexed the wrong set of binary packages"
    );
    for &(path, bytes) in expected {
        let record = records[path];
        let (arch, basename) = path
            .split_once('/')
            .context("invalid expected binary path")?;
        let (name, _) = basename
            .split_once('_')
            .context("invalid expected binary name")?;
        assert_eq!(fs::read(tree.join(path))?, bytes, "{path}");
        assert_eq!(field(record, "Package"), Some(name), "{path}");
        assert_eq!(field(record, "Architecture"), Some(arch), "{path}");
        assert_eq!(
            field(record, "Size"),
            Some(bytes.len().to_string().as_str()),
            "{path}"
        );
        let digest = hex::encode(sha2::Sha256::digest(bytes));
        assert_eq!(field(record, "SHA256"), Some(digest.as_str()), "{path}");
    }
    Ok(())
}

fn assert_source(tree: &Path) -> Result<()> {
    let sources = fs::read_to_string(tree.join("Sources"))?;
    assert_eq!(
        sources
            .split("\n\n")
            .filter(|paragraph| !paragraph.trim().is_empty())
            .count(),
        1,
        "multiple origins must produce one source paragraph"
    );
    assert_eq!(field(&sources, "Package"), Some("hello"));
    assert_eq!(field(&sources, "Version"), Some("2.10-3"));
    assert_eq!(field(&sources, "Directory"), Some("src"));
    assert_eq!(field(&sources, "Source"), None);
    verify_checksums(
        &sources,
        ["Files", "Checksums-Sha1", "Checksums-Sha256"],
        SOURCE,
    )?;
    for (name, bytes) in SOURCE {
        assert_eq!(fs::read(tree.join("src").join(name))?, bytes, "{name}");
    }
    Ok(())
}

fn assert_no_source(tree: &Path) -> Result<()> {
    assert!(fs::read(tree.join("Sources"))?.is_empty());
    for (name, _) in SOURCE {
        assert!(!tree.join("src").join(name).try_exists()?, "leaked {name}");
    }
    Ok(())
}

async fn assert_preserved(f: &Fixture, row: &PublishedRepo, snapshot: &Path) -> Result<()> {
    let failed = f.status().await?;
    assert_eq!(failed.state, PublishState::Failed);
    assert_eq!(failed.current_snapshot, row.current_snapshot);
    assert_eq!(failed.inputs, row.inputs);
    assert_eq!(failed.policy_digest, row.policy_digest);
    assert_eq!(f.current()?, snapshot);
    assert_eq!(
        f.snapshots().await?.iter().filter(|s| !s.staged).count(),
        1,
        "failed publication sealed a second snapshot"
    );
    Ok(())
}

#[tokio::test]
async fn published_version_order_survives_carrying_a_debian_build() -> Result<()> {
    let f = Fixture::start().await?;
    let make = |version: &str| deb(&CONTROL.replace("1:2.10-3", version));
    let old = make("2-9")?;
    f.replace(
        X86,
        1,
        &[("hello-extra_2-9_all.deb", &old)],
        RepoStateCode::Finished,
    )
    .await?;
    checkpoint(&f, None).await?;
    f.publisher.publish(f.id, None).await?;

    let latest = make("10-1")?;
    let prerelease = make("10~rc1-99")?;
    f.replace(X86, 2, &[], RepoStateCode::Building).await?;
    f.replace(
        ARM,
        2,
        &[
            ("hello-extra_10-1_all.deb", &latest),
            ("hello-extra_10~rc1-99_all.deb", &prerelease),
        ],
        RepoStateCode::Finished,
    )
    .await?;
    checkpoint(&f, None).await?;
    f.publisher.publish(f.id, None).await?;
    let page = PgSearch::search(
        &mut *f.db().pool().acquire().await?,
        ProjectViewer::Anonymous,
        Resource::PublishedBinary,
        &Predicate::All,
        Page::default(),
    )
    .await?;
    let versions: Vec<_> = page
        .rows
        .iter()
        .filter_map(|row| match &row.details {
            Details::Published {
                version, versrel, ..
            } => version.as_deref().zip(versrel.as_deref()),
            _ => None,
        })
        .collect();
    assert_eq!(
        versions,
        [("10", "10-1"), ("10~rc1", "10~rc1-99"), ("2", "2-9")]
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn flat_indices_use_archive_fields_and_deduplicate_shared_outputs() -> Result<()> {
    let f = Fixture::start().await?;
    let publisher = f.with_tool("/bin/false");
    let all = deb(CONTROL)?;
    let extras = [
        ("hello_2.10-3_amd64.changes", b"build record".as_slice()),
        ("unused.orig.tar.gz", ORIG.1),
        ("unrelated.asc", ORIG_SIG.1),
    ];
    let mut inputs = PublishInputs::new();
    for (arch, native) in [(X86, AMD), (ARM, ARM64)] {
        let outputs = [native, (ALL, &all)]
            .into_iter()
            .chain(SOURCE)
            .chain(extras)
            .collect::<Vec<_>>();
        let generation = f
            .replace(arch, 1, &outputs, RepoStateCode::Finished)
            .await?;
        inputs.insert(f.target(arch)?.arch, generation);
    }
    let digest = checkpoint(&f, None).await?;
    publisher.publish(f.id, None).await?;
    let published = f.status().await?;
    assert_eq!(published.inputs, inputs);
    assert_eq!(published.policy_digest, Some(digest));
    let tree = f.current()?.join("tree");
    let release = verify_release(&tree, f.signer.public_key())?;
    for (name, value) in [
        ("Archive", "standard"),
        ("Codename", "standard"),
        ("Origin", "obs://private/Test:Core/standard"),
        ("Label", "Test:Core"),
    ] {
        assert_eq!(field(&release, name), Some(value));
    }
    let architectures = field(&release, "Architectures")
        .context("missing Release Architectures")?
        .split_whitespace()
        .collect::<BTreeSet<_>>();
    assert_eq!(architectures, BTreeSet::from(["all", "amd64", "arm64"]));
    assert!(
        field(&release, "Date").is_some_and(|date| date.ends_with(" UTC")
            || date.ends_with(" +0000")
            || date.ends_with(" GMT"))
    );
    assert_packages(
        &tree,
        &[(AMD_PATH, AMD.1), (ARM_PATH, ARM64.1), (ALL_PATH, &all)],
    )?;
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
                version: Some(version),
                versrel: Some(versrel),
                ..
            } => Some((filename.as_str(), version.as_str(), versrel.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        projected,
        BTreeSet::from([
            (AMD_PATH, "2.10", "2.10-3"),
            (ARM_PATH, "2.10", "2.10-3"),
            (ALL_PATH, "2.10", "2.10-3"),
        ])
    );
    let packages = fs::read_to_string(tree.join("Packages"))?;
    for expected in [
        "Version: 1:2.10-3\n",
        "Depends: hello (>= 2.10-3) | hello:amd64\n",
        "Multi-Arch: foreign\n",
        "Description: extra hello data\n .\n Second paragraph.\n",
    ] {
        assert!(packages.contains(expected), "missing {expected:?}");
    }
    assert!(!packages.contains("unrelated.deb"));
    assert!(!packages.contains("not-the-file-hash"));
    assert_source(&tree)?;
    for file in [
        "amd64/hello_2.10-3_amd64.changes",
        "src/unused.orig.tar.gz",
        "src/unrelated.asc",
        "repodata",
    ] {
        assert!(!tree.join(file).try_exists()?, "unexpected {file}");
    }
    // While ARM is rebuilding, the old ARM group's all/ and src/ files
    // must still participate in destination conflicts and in the new index.
    let changed = deb(&CONTROL.replace("extra hello data", "new build output"))?;
    f.replace(ARM, 2, &[(ALL, &changed)], RepoStateCode::Building)
        .await?;
    f.replace(X86, 2, &[(ALL, &changed)], RepoStateCode::Finished)
        .await?;
    checkpoint(&f, None).await?;
    let previous = f.current()?;
    let err = publisher
        .publish(f.id, None)
        .await
        .expect_err("conflicting all/ package");
    assert!(
        format!("{err:#}").contains("conflicting repository destination"),
        "{err:#}"
    );
    assert_preserved(&f, &published, &previous).await?;

    f.replace(X86, 3, &[AMD], RepoStateCode::Finished).await?;
    checkpoint(&f, None).await?;
    publisher.publish(f.id, None).await?;
    let carried = f.current()?.join("tree");
    assert_ne!(carried, tree);
    assert_eq!(
        f.status().await?.inputs[&f.target(ARM)?.arch],
        inputs[&f.target(ARM)?.arch]
    );
    assert_packages(
        &carried,
        &[(AMD_PATH, AMD.1), (ARM_PATH, ARM64.1), (ALL_PATH, &all)],
    )?;
    assert_source(&carried)?;
    verify_release(&carried, f.signer.public_key())?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn missing_corrupt_or_mislabeled_debian_results_cannot_replace_a_good_tree() -> Result<()> {
    const FLAVOR: &str = "obsr-repostore-fixture:references";
    let f = Fixture::start().await?;
    f.replace(X86, 1, &[AMD], RepoStateCode::Finished).await?;
    checkpoint(&f, None).await?;
    f.publisher.publish(f.id, None).await?;
    let previous = f.current()?;
    let before = f.status().await?;

    let mut corrupt = ORIG_SIG.1.to_vec();
    corrupt[0] ^= 1;
    let weak_digest_mismatch = std::str::from_utf8(DSC.1)?
        .split_once("\n\n")
        .context("missing cleartext header")?
        .1
        .split_once("\n-----BEGIN PGP SIGNATURE-----")
        .context("missing cleartext footer")?
        .0
        .replace(
            "e6074bb23a0f184e00fdfb5c546b3bc2",
            "00000000000000000000000000000000",
        );
    let good_limit = "x".repeat(256 * 1024);
    let oversized = deb(&format!("{CONTROL}X-Note: {good_limit}x\n"))?;
    let broken_paragraph = deb(&format!("{CONTROL}\nPackage: injected\n"))?;
    for (version, reason, files, other) in [
        (
            2,
            "missing referenced signature",
            &[DSC, DEBIAN_TAR, ORIG][..],
            &[][..],
        ),
        (
            3,
            "signature exists only under a different producer",
            &[DSC, DEBIAN_TAR, ORIG],
            &[ORIG_SIG],
        ),
        (
            4,
            "signature changed despite the build manifest agreeing",
            &[DSC, DEBIAN_TAR, ORIG, (ORIG_SIG.0, &corrupt)],
            &[],
        ),
        (
            5,
            "declared MD5 does not match",
            &[
                (DSC.0, weak_digest_mismatch.as_bytes()),
                DEBIAN_TAR,
                ORIG,
                ORIG_SIG,
            ],
            &[],
        ),
        (
            6,
            "header architecture differs from filename",
            &[(AMD.0, ARM64.1)],
            &[],
        ),
        (
            7,
            "oversized control field",
            &[(ALL, oversized.as_slice())],
            &[],
        ),
        (
            8,
            "second control paragraph",
            &[(ALL, broken_paragraph.as_slice())],
            &[],
        ),
        (
            9,
            "header package name differs from filename",
            &[("not-hello_2.10-3_amd64.deb", AMD.1)],
            &[],
        ),
    ] {
        f.replace_packages(
            X86,
            version,
            &[(PACKAGE, files), (FLAVOR, other)],
            RepoStateCode::Finished,
        )
        .await?;
        checkpoint(&f, None).await?;
        f.publisher.publish(f.id, None).await.expect_err(reason);
        assert_preserved(&f, &before, &previous).await?;
    }

    let at_limit = deb(&format!("{CONTROL}X-Note: {good_limit}\n"))?;
    f.replace(X86, 10, &[(ALL, &at_limit)], RepoStateCode::Finished)
        .await?;
    checkpoint(&f, None).await?;
    f.publisher.publish(f.id, None).await?;
    let tree = f.current()?.join("tree");
    let packages = fs::read_to_string(tree.join("Packages"))?;
    assert_eq!(field(&packages, "X-Note"), Some(good_limit.as_str()));
    assert_packages(&tree, &[(ALL_PATH, &at_limit)])?;
    let old_tree = previous.join("tree");
    assert_packages(&old_tree, &[(AMD_PATH, AMD.1)])?;
    verify_release(&old_tree, f.signer.public_key())?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn renamed_binary_is_filtered_by_build_name_and_rechecked_after_linking() -> Result<()> {
    let f = Fixture::start().await?;
    let renamed = ("build-output.deb", AMD.1);
    f.replace(X86, 1, &[AMD, renamed], RepoStateCode::Finished)
        .await?;
    checkpoint(&f, Some(r"^build-output\.deb$")).await?;
    f.publisher.publish(f.id, None).await?;
    let previous = f.current()?;
    assert_packages(&previous.join("tree"), &[(AMD_PATH, AMD.1)])?;
    let before = f.status().await?;

    // This fixture deliberately indexes the producer's name and version
    // rather than the hello control identity. A digest match isn't enough.
    f.replace(X86, 2, &[renamed], RepoStateCode::Finished)
        .await?;
    checkpoint(&f, None).await?;
    let err = f
        .publisher
        .publish(f.id, None)
        .await
        .expect_err("incorrect imported header");
    assert!(
        format!("{err:#}").contains("invalid Debian identity"),
        "{err:#}"
    );
    assert_preserved(&f, &before, &previous).await?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn reference_filter_and_live_sourceaccess_remove_the_entire_source_group() -> Result<()> {
    const DEBUG: &str = "hello-dbgsym_2.10-3_amd64.deb";
    const DDEB: &str = "hello-symbols_2.10-3_amd64.ddeb";
    let f = Fixture::start().await?;
    let debug_control = CONTROL
        .replace("Package: hello-extra", "Package: hello-dbgsym")
        .replace("Architecture: all", "Architecture: amd64");
    let debug = deb(&debug_control)?;
    let ddeb = deb(&debug_control.replace("hello-dbgsym", "hello-symbols"))?;
    let files = [
        AMD,
        (DEBUG, debug.as_slice()),
        (DDEB, ddeb.as_slice()),
        DSC,
        DEBIAN_TAR,
        ORIG,
        ORIG_SIG,
    ];
    f.replace(X86, 1, &files, RepoStateCode::Finished).await?;
    checkpoint(&f, None).await?;
    f.publisher.publish(f.id, None).await?;
    let tree = f.current()?.join("tree");
    assert_source(&tree)?;
    assert_packages(&tree, &[(AMD_PATH, AMD.1)])?;
    assert_eq!(fs::read(tree.join("amd64").join(DEBUG))?, debug);
    assert_eq!(fs::read(tree.join("amd64").join(DDEB))?, ddeb);

    checkpoint(&f, Some(r"\.orig\.tar\.gz\.asc$")).await?;
    f.publisher.publish(f.id, None).await?;
    let tree = f.current()?.join("tree");
    assert_no_source(&tree)?;
    assert_packages(&tree, &[(AMD_PATH, AMD.1)])?;
    assert!(tree.join("amd64").join(DEBUG).is_file());

    let mut protected_files = files.to_vec();
    protected_files.push(("debug.ddeb", b"not visible"));
    f.replace(X86, 2, &protected_files, RepoStateCode::Finished)
        .await?;
    checkpoint(&f, None).await?;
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
    // The scheduler's lastcheck still permits source results; live metadata does not.
    f.publisher.publish(f.id, None).await?;
    let tree = f.current()?.join("tree");
    assert_no_source(&tree)?;
    assert_packages(&tree, &[(AMD_PATH, AMD.1)])?;
    assert!(!tree.join("amd64").join(DEBUG).try_exists()?);
    assert!(!tree.join("amd64").join(DDEB).try_exists()?);
    assert!(!tree.join("amd64/debug.ddeb").try_exists()?);
    verify_release(&tree, f.signer.public_key())?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn withdrawal_without_completion_tickets_retains_shared_origins_then_signs_empty_indices()
-> Result<()> {
    let f = Fixture::start().await?;
    let all = deb(CONTROL)?;
    for (arch, native) in [(X86, AMD), (ARM, ARM64)] {
        let [dsc, debian, orig, sig] = SOURCE;
        f.replace(
            arch,
            1,
            &[native, (ALL, &all), dsc, debian, orig, sig],
            RepoStateCode::Finished,
        )
        .await?;
    }
    checkpoint(&f, None).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let mut previous = f.current()?;

    // Neither scheduler now has a completed input. The new build bytes must
    // not be picked up by a withdrawal from the old immutable snapshot.
    let unpublished = deb(&CONTROL.replace("extra hello data", "new build output"))?;
    for arch in [X86, ARM] {
        f.replace(arch, 2, &[(ALL, &unpublished)], RepoStateCode::Building)
            .await?;
    }
    let package = PACKAGE.parse()?;
    let mut fence = Some(before.generation);
    for (arch, scope) in [(X86, Some(&package)), (ARM, None)] {
        withdraw(&f, arch, scope).await?;
        f.publisher.publish(f.id, fence).await?;
        let after = f.status().await?;
        assert_eq!(after.state, PublishState::Published);
        assert_eq!(after.inputs, before.inputs);
        assert_eq!(after.policy_digest, before.policy_digest);
        assert_eq!(after.served_empty, arch == ARM);
        let current = f.current()?;
        assert_ne!(previous, current);
        let tree = current.join("tree");
        assert!(!tree.join(AMD_PATH).try_exists()?);
        if arch == X86 {
            assert_packages(&tree, &[(ARM_PATH, ARM64.1), (ALL_PATH, &all)])?;
            assert_source(&tree)?;
        } else {
            assert_packages(&tree, &[])?;
            assert_no_source(&tree)?;
            assert!(!tree.join(ARM_PATH).try_exists()?);
            assert!(!tree.join(ALL_PATH).try_exists()?);
        }
        verify_release(&tree, f.signer.public_key())?;
        let mut conn = f.db().pool().acquire().await?;
        let rows = PgPublishWithdrawals.list(&mut conn, f.id, None).await?;
        assert_eq!(rows.len(), if arch == X86 { 1 } else { 2 });
        assert!(rows.iter().all(|row| row.applied));
        previous = current;
        fence = Some(after.generation);
    }

    f.unpublish(false).await?;
    testing::recover(&f.publisher, f.id).await?;
    assert!(!f.root().join("current").is_symlink());
    assert!(f.status().await?.current_snapshot.is_none());
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn second_signature_failure_and_stale_key_preserve_current_until_replacement_is_signed()
-> Result<()> {
    let mut f = Fixture::start().await?;
    let old = deb(CONTROL)?;
    let new = deb(&CONTROL.replace("extra hello data", "new build output"))?;
    assert!(
        old.len() == new.len() && old != new,
        "test needs a same-size replacement"
    );
    let old_key = f.signer.public_key().to_owned();
    f.replace(X86, 1, &[(ALL, &old)], RepoStateCode::Finished)
        .await?;
    let old_policy = checkpoint(&f, None).await?;
    f.publisher.publish(f.id, None).await?;
    let before = f.status().await?;
    let previous = f.current()?;

    f.replace(X86, 2, &[(ALL, &new)], RepoStateCode::Finished)
        .await?;
    checkpoint(&f, None).await?;
    f.signer.set_fault(Fault::CleartextBackendError);
    let err = f
        .publisher
        .publish(f.id, None)
        .await
        .expect_err("detached Release signature cannot substitute for InRelease");
    assert!(
        format!("{err:#}").contains("injected cleartext signing backend failure"),
        "{err:#}"
    );
    assert_preserved(&f, &before, &previous).await?;

    f.replace_signer(TestSigner::with_seed_and_key_id(1_600_000_001, 2).await?)
        .await?;
    f.publisher
        .publish(f.id, None)
        .await
        .expect_err("rotated key must not satisfy the old scheduler checkpoint");
    assert_preserved(&f, &before, &previous).await?;

    f.replace(X86, 3, &[(ALL, &new)], RepoStateCode::Building)
        .await?;
    withdraw(&f, X86, Some(&PACKAGE.parse()?)).await?;
    f.publisher
        .publish(f.id, None)
        .await
        .expect_err("rotated key cannot authenticate the sealed snapshot for withdrawal");
    assert_preserved(&f, &before, &previous).await?;
    let mut conn = f.db().pool().acquire().await?;
    let rows = PgPublishWithdrawals.list(&mut conn, f.id, None).await?;
    assert!(matches!(rows.as_slice(), [row] if !row.applied));
    drop(conn);

    let generation = f
        .replace(X86, 4, &[(ALL, &new)], RepoStateCode::Finished)
        .await?;
    let new_policy = checkpoint(&f, None).await?;
    assert_ne!(new_policy, old_policy);
    assert_ne!(f.signer.public_key(), old_key);
    f.publisher.publish(f.id, None).await?;

    let after = f.status().await?;
    assert_eq!(after.inputs[&f.target(X86)?.arch], generation);
    assert_eq!(after.policy_digest, Some(new_policy));
    let tree = f.current()?.join("tree");
    assert_packages(&tree, &[(ALL_PATH, &new)])?;
    verify_release(&tree, f.signer.public_key())?;
    let old_tree = previous.join("tree");
    assert_packages(&old_tree, &[(ALL_PATH, &old)])?;
    verify_release(&old_tree, &old_key)?;
    f.close().await;
    Ok(())
}
