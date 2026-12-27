use std::{
    error::Error,
    fs::{self, OpenOptions, TryLockError},
    io::Read as _,
    os::unix::fs::{MetadataExt as _, symlink},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};

use obsr_filestore::{
    ObjectReader, PrpLock, PublishArea, PublishedEntry, PublishedFormat, PublishedKind,
    PublishedPath, SnapshotEntry, SnapshotName, StoreError, Volume, VolumeIdentity, VolumeOptions,
    VolumePath,
};
use obsr_model::types::{Arch, Attempt, JobId, MultibuildName};
use proptest::{arbitrary::any, prop_assert, prop_assert_eq, proptest};
use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const REPO: i64 = 41;
const FIRST: &str = "1-0123456789abcdef";
const SECOND: &str = "2-fedcba9876543210";

async fn initialize() -> TestResult<(TempDir, Volume, PublishArea)> {
    let root = TempDir::new()?;
    let volume = open_repo(&root).await?;
    let area = PublishArea::open(root.path())?;
    Ok((root, volume, area))
}

async fn open_repo(root: &TempDir) -> Result<Volume, StoreError> {
    Volume::open(
        root.path(),
        VolumeIdentity::new("repo", "shared-shard"),
        VolumeOptions::default(),
    )
    .await
}

async fn download(volume: &Volume, path: &str) -> TestResult<ObjectReader> {
    let path = path.parse::<VolumePath>()?;
    match volume.open_published(REPO, Some(&path)).await? {
        PublishedEntry::File(file) => Ok(file),
        PublishedEntry::Directory(_) => Err("expected a regular published object".into()),
    }
}

proptest! {
    #[test]
    fn snapshot_names_round_trip(generation in 1..=i64::MAX, nonce in any::<u64>()) {
        let text = format!("{generation}-{nonce:016x}");
        let snapshot: SnapshotName = text.parse().expect("canonical generated snapshot name");
        prop_assert_eq!(snapshot.generation(), generation);
        prop_assert_eq!(snapshot.to_string(), text);
    }

    #[test]
    fn snapshot_names_do_not_admit_a_path_component(
        name in "[a-zA-Z0-9._-]*",
        separator in "/{1,4}",
        remainder in "[a-zA-Z0-9._-]*",
    ) {
        let candidate = format!("{name}{separator}{remainder}");
        prop_assert!(candidate.parse::<SnapshotName>().is_err());
    }

    #[test]
    fn downloads_reject_non_normal_components(
        parent in "[a-z0-9]{1,20}",
        child in "[a-z0-9]{1,20}",
        invalid in proptest::sample::select(vec![".", "..", "", "\0"]),
    ) {
        let candidate = format!("{parent}/{invalid}/{child}");
        prop_assert!(candidate.parse::<VolumePath>().is_err());
    }
}

#[test]
fn snapshot_names_reject_noncanonical_generations_and_nonces() -> TestResult {
    for invalid in [
        "",
        "00-0123456789abcdef",
        "0-0123456789abcdef",
        "+2-0123456789abcdef",
        "-2-0123456789abcdef",
        ".2-0123456789abcdef.tmp",
        "9223372036854775808-0123456789abcdef",
        "1-0123456789abcde",
        "1-0123456789abcdef0",
        "1-0123456789abcdeF",
        "1-0123456789abcdeg",
        "1-0123456789abcdef\n",
    ] {
        assert!(invalid.parse::<SnapshotName>().is_err(), "{invalid:?}");
    }
    let generated = SnapshotName::new(i64::MAX)?;
    assert_eq!(generated.generation(), i64::MAX);
    assert_eq!(generated.as_str().parse::<SnapshotName>()?, generated);
    Ok(())
}

#[tokio::test]
async fn publisher_verifies_repo_marker_without_taking_the_primary_lock() -> TestResult {
    let root = TempDir::new()?;
    assert!(matches!(
        PublishArea::open(root.path()),
        Err(StoreError::InvalidIdentity)
    ));
    assert!(fs::read_dir(root.path())?.next().is_none());

    let primary = open_repo(&root).await?;
    let area = PublishArea::open(root.path())?;
    assert_eq!(area.shard_name(), "shared-shard");
    assert!(area.existing_repository(REPO)?.is_none());
    assert!(area.repositories()?.is_empty());
    assert!(!root.path().join("published").exists());
    assert!(matches!(open_repo(&root).await, Err(StoreError::Locked)));
    drop(primary);

    fs::write(
        root.path().join(".obsr-volume"),
        b"obsr-volume-v1\nsource\nshared-shard\n",
    )?;
    assert!(matches!(
        PublishArea::open(root.path()),
        Err(StoreError::InvalidIdentity)
    ));
    fs::write(
        root.path().join(".obsr-volume"),
        b"obsr-volume-v1\nrepo\nshard\nextra\n",
    )?;
    assert!(matches!(
        PublishArea::open(root.path()),
        Err(StoreError::InvalidIdentity)
    ));
    fs::rename(root.path().join(".obsr-volume"), root.path().join("marker"))?;
    symlink("marker", root.path().join(".obsr-volume"))?;
    assert!(matches!(
        PublishArea::open(root.path()),
        Err(StoreError::UnexpectedEntry)
    ));
    Ok(())
}

#[test]
fn artifact_paths_keep_formats_and_metadata_namespaces_separate() -> TestResult {
    use PublishedFormat::{Apk, Arch as Pacman, Debian, RpmMd};
    use PublishedKind::{Package, Signature, SourceOrDebug};

    let arch: Arch = "i586".parse()?;
    for (format, filename, path, kind) in [
        (RpmMd, "foo.noarch.rpm", "noarch/foo.noarch.rpm", Package),
        (RpmMd, "foo.src.rpm", "src/foo.src.rpm", SourceOrDebug),
        (Debian, "foo_1_all.deb", "all/foo_1_all.deb", Package),
        (
            Debian,
            "foo-dbgsym_1_amd64.ddeb",
            "amd64/foo-dbgsym_1_amd64.ddeb",
            SourceOrDebug,
        ),
        (
            Debian,
            "foo_1.orig.tar.xz",
            "src/foo_1.orig.tar.xz",
            SourceOrDebug,
        ),
        (
            Debian,
            "foo_1.orig-lib.tar.xz.asc",
            "src/foo_1.orig-lib.tar.xz.asc",
            SourceOrDebug,
        ),
        (
            Pacman,
            "foo-1-1-any.pkg.tar.zst",
            "i686/foo-1-1-any.pkg.tar.zst",
            Package,
        ),
        (
            Pacman,
            "foo-1-1-any.pkg.tar.zst.sig",
            "i686/foo-1-1-any.pkg.tar.zst.sig",
            Signature,
        ),
        (Apk, "foo-1-r0.apk", "x86/foo-1-r0.apk", Package),
        (
            Apk,
            "foo-dbg-1-r0.apk",
            "x86/foo-dbg-1-r0.apk",
            SourceOrDebug,
        ),
    ] {
        let artifact = PublishedPath::artifact(format, filename, &arch)?;
        assert_eq!(artifact.as_str(), path);
        assert_eq!(artifact.kind(), kind, "{filename}");
    }

    for (format, filename) in [
        (RpmMd, "foo.repodata.rpm"),
        (RpmMd, "foo..rpm"),
        (RpmMd, "../foo.noarch.rpm"),
        (RpmMd, "foo\\bar.noarch.rpm"),
        (RpmMd, "foo\nbar.noarch.rpm"),
        (RpmMd, "foo_1_all.deb"),
        (Debian, "build-output.deb"),
        (Debian, "foo_1.deb"),
        (Debian, "foo_1_src.deb"),
        (Debian, "foo_1_amd64.changes"),
        (Debian, "Release.gpg"),
        (Debian, "foo_1_amd64.deb.asc"),
        (Debian, "foo_1.debian.tar.xz.asc"),
        (Debian, "foo_1.orig.tar.zst.asc"),
        (Pacman, "standard.db.tar.gz.sig"),
        (Pacman, "foo-1-1-any.pkg.tar.lz4"),
        (Pacman, "foo-1-r0.apk"),
        (Apk, "APKINDEX.tar.gz"),
        (Apk, "foo-1-r0.apk.sig"),
    ] {
        assert!(
            matches!(
                PublishedPath::artifact(format, filename, &arch),
                Err(StoreError::InvalidPath)
            ),
            "{filename}"
        );
    }
    Ok(())
}

#[test]
fn yocto_paths_preserve_deployment_directories_and_reject_unsafe_names() -> TestResult {
    let arch: Arch = "x86_64".parse()?;
    let unit: MultibuildName = "core-image-minimal:sdk".parse()?;
    let relative = "images/qemux86-64/core-image-minimal.wic.zst";
    let path = PublishedPath::yocto(&arch, &unit, relative)?;
    assert_eq!(
        path.as_str(),
        "x86_64/core-image-minimal:sdk/images/qemux86-64/core-image-minimal.wic.zst"
    );
    assert_eq!(path.filename(), "core-image-minimal.wic.zst");
    assert_eq!(path.format(), PublishedFormat::Yocto);
    assert_eq!(path.kind(), PublishedKind::YoctoArtifact);
    assert_eq!(
        PublishedPath::yocto(&arch, &unit, "sdk.sh")?.as_str(),
        "x86_64/core-image-minimal:sdk/sdk.sh"
    );

    for invalid in [
        "",
        "/images/disk.wic.zst",
        "images/./disk.wic.zst",
        "images/../disk.wic.zst",
        "images//disk.wic.zst",
        "images/",
        "images/disk\nname",
        "images/disk\0name",
        "images/disk name",
        r"images/disk\name",
        ".job",
        ".success-job",
        ".success-transfer/file",
        "logfile",
        "meta/file",
        &"x".repeat(256),
        &format!("{}x", "x/".repeat(32)),
        &format!("{}xx", format!("{}/", "x".repeat(255)).repeat(4)),
    ] {
        assert!(
            matches!(
                PublishedPath::yocto(&arch, &unit, invalid),
                Err(StoreError::InvalidPath)
            ),
            "{invalid:?}"
        );
    }
    for reserved in [
        "feed",
        "build-manifest.json",
        "sha256sums",
        "sha256sums.asc",
    ] {
        let unit = reserved.parse()?;
        assert!(PublishedPath::yocto_unit_reserved(&unit), "{reserved}");
        assert!(matches!(
            PublishedPath::yocto(&arch, &unit, relative),
            Err(StoreError::InvalidPath)
        ));
    }
    Ok(())
}

#[test]
fn yocto_feed_paths_are_scoped_by_build_and_package_architecture() -> TestResult {
    let arch = "x86_64".parse()?;
    for (relative, kind) in [
        ("demo-1.0-r0.core2_64.rpm", PublishedKind::Package),
        ("demo_1.0-r0_core2-64.ipk", PublishedKind::Package),
        ("Packages", PublishedKind::YoctoArtifact),
        ("Packages.gz", PublishedKind::YoctoArtifact),
        ("Packages.sig", PublishedKind::Signature),
        ("repodata/repomd.xml", PublishedKind::YoctoArtifact),
        ("repodata/repomd.xml.asc", PublishedKind::Signature),
        ("repodata/repomd.xml.key", PublishedKind::YoctoArtifact),
        (
            "repodata/updates/123abc-primary.xml.gz",
            PublishedKind::YoctoArtifact,
        ),
    ] {
        let path = PublishedPath::yocto_feed(&arch, "core2-64", relative)?;
        assert_eq!(path.as_str(), format!("x86_64/feed/core2-64/{relative}"));
        assert_eq!(path.filename(), relative.rsplit('/').next().unwrap());
        assert_eq!(path.format(), PublishedFormat::Yocto);
        assert_eq!(path.kind(), kind);
    }

    for package_arch in [
        "",
        ".",
        "..",
        "../all",
        "core2/64",
        r"core2\64",
        "core2\n64",
        "core2%2f64",
        ".temp",
        &"x".repeat(256),
    ] {
        assert!(
            matches!(
                PublishedPath::yocto_feed(&arch, package_arch, "Packages"),
                Err(StoreError::InvalidPath)
            ),
            "{package_arch:?}"
        );
    }
    for relative in [
        "",
        "/Packages",
        "Packages/",
        "Packages.asc",
        "sample.deb",
        ".rpm",
        "repomd.xml",
        "nested/demo.ipk",
        "repodata",
        "repodata/",
        "repodata//primary.xml.gz",
        "repodata/./repomd.xml",
        "repodata/../Packages",
        "repodata/.private/data.xml",
        "repodata/a\nb.xml",
        "repodata/a\0b.xml",
        "repodata/%2e%2e/Packages",
        r"repodata\repomd.xml",
        &format!("repodata/{}x", "x/".repeat(31)),
        &format!("repodata/{}x", format!("{}/", "x".repeat(255)).repeat(4)),
    ] {
        assert!(
            matches!(
                PublishedPath::yocto_feed(&arch, "all", relative),
                Err(StoreError::InvalidPath)
            ),
            "{relative:?}"
        );
    }
    Ok(())
}

#[test]
fn debian_binary_remaps_preserve_suffixes_and_debug_classification() -> TestResult {
    use PublishedFormat::Debian;
    use PublishedKind::{Package, SourceOrDebug};

    let arch = "x86_64".parse()?;
    assert_eq!(
        PublishedPath::classify(Debian, "build-output.deb"),
        Some(Package)
    );
    assert_eq!(
        PublishedPath::classify(Debian, "build-output-dbgsym.deb"),
        Some(SourceOrDebug)
    );

    let path = PublishedPath::debian_binary("debug.ddeb", "hello-dbgsym_2.10-3_amd64.ddeb", &arch)?;
    assert_eq!(path.as_str(), "amd64/hello-dbgsym_2.10-3_amd64.ddeb");
    assert_eq!(path.kind(), SourceOrDebug);

    for (original, canonical) in [
        ("../build-output.deb", "hello_2.10-3_amd64.deb"),
        ("build\\output.deb", "hello_2.10-3_amd64.deb"),
        ("build\noutput.deb", "hello_2.10-3_amd64.deb"),
        (".build-output.deb", "hello_2.10-3_amd64.deb"),
        ("build-output.dsc", "hello_2.10-3_amd64.deb"),
        ("build-output.deb", "../hello_2.10-3_amd64.deb"),
        ("build-output.deb", "hello_2.10-3.deb"),
        ("build-output.deb", "hello_2.10-3_amd64.ddeb"),
        ("build-output.ddeb", "hello-dbgsym_2.10-3_amd64.deb"),
        ("build-output-dbgsym.deb", "hello_2.10-3_amd64.deb"),
    ] {
        assert!(
            matches!(
                PublishedPath::debian_binary(original, canonical, &arch),
                Err(StoreError::InvalidPath)
            ),
            "{original:?} -> {canonical:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn remapped_debian_binary_uses_build_name_only_for_build_io() -> TestResult {
    let (root, _volume, area) = initialize().await?;
    let arch = "x86_64".parse()?;
    let package = "hello".parse()?;
    let build = root.path().join("build/41/x86_64/hello");
    const ORIGINAL: &str = "build-output.deb";
    const CANONICAL: &str = "hello_2.10-3_amd64.deb";
    fs::create_dir_all(&build)?;
    fs::write(build.join(".success-job"), b"601/3")?;
    fs::write(build.join(ORIGINAL), b"deb")?;
    fs::write(build.join(CANONICAL), b"bad")?;
    let reader = area.build_package(REPO, &arch, &package)?;
    assert!(reader.matches_job(JobId::new(601), Attempt::new(3))?);
    let path = PublishedPath::debian_binary(ORIGINAL, CANONICAL, &arch)?;
    assert_eq!(path.filename(), CANONICAL);
    assert_eq!(path.as_str(), "amd64/hello_2.10-3_amd64.deb");
    let inode = fs::metadata(build.join(ORIGINAL))?.ino();
    assert_eq!(reader.open_artifact(&path)?.metadata()?.ino(), inode);

    let repo = area.repository(REPO)?;
    let stage = repo.stage(&FIRST.parse()?)?;
    assert_eq!(
        stage.link_build(&reader, &path, 3)?.metadata()?.ino(),
        inode
    );
    stage.write_manifest(b"manifest")?;
    let sealed = stage.seal()?;
    fs::remove_file(build.join(ORIGINAL))?;
    let mut bytes = Vec::new();
    sealed.open_artifact(&path)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"deb");

    let next = repo.stage(&SECOND.parse()?)?;
    assert_eq!(
        next.link_snapshot(&sealed, &path, 3)?.metadata()?.ino(),
        inode
    );
    assert_eq!(
        fs::metadata(next.tree_path().join(path.as_str()))?.ino(),
        inode
    );
    Ok(())
}

#[tokio::test]
async fn debian_header_reader_accepts_only_safe_regular_binaries_in_the_pinned_build() -> TestResult
{
    let (root, _volume, area) = initialize().await?;
    let arch = "x86_64".parse()?;
    let package = "hello".parse()?;
    let build = root.path().join("build/41/x86_64/hello");
    let old = build.with_file_name("old");
    fs::create_dir_all(&build)?;
    fs::write(build.join(".success-job"), b"601/3")?;
    fs::write(build.join("debug.ddeb"), b"old")?;
    fs::write(build.join("hello.dsc"), b"source")?;
    symlink("debug.ddeb", build.join("link.ddeb"))?;
    let reader = area.build_package(REPO, &arch, &package)?;
    assert!(reader.matches_job(JobId::new(601), Attempt::new(3))?);

    fs::rename(&build, &old)?;
    fs::create_dir(&build)?;
    fs::write(build.join("debug.ddeb"), b"new")?;
    let mut bytes = Vec::new();
    reader
        .open_debian_binary("debug.ddeb")?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"old");
    assert!(matches!(
        reader.open_debian_binary("link.ddeb"),
        Err(StoreError::UnexpectedEntry)
    ));
    for invalid in ["hello.dsc", "../hello/debug.ddeb", ".debug.ddeb"] {
        assert!(
            matches!(
                reader.open_debian_binary(invalid),
                Err(StoreError::InvalidPath)
            ),
            "{invalid}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn build_reader_only_uses_legacy_marker_when_success_marker_is_absent() -> TestResult {
    let (root, _volume, area) = initialize().await?;
    let arch = "x86_64".parse()?;
    let package = "package".parse()?;
    let dir = root.path().join("build/41/x86_64/package");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(".job"), b"601/3")?;
    let reader = area.build_package(REPO, &arch, &package)?;
    let job = JobId::new(601);
    let attempt = Attempt::new(3);
    assert!(reader.matches_job(job, attempt)?);

    let success = dir.join(".success-job");
    for bad in [b"601/".as_slice(), b"601/3\n"] {
        fs::write(&success, bad)?;
        assert!(!reader.matches_job(job, attempt)?, "{bad:?}");
    }
    fs::remove_file(&success)?;
    symlink(".job", &success)?;
    assert!(matches!(
        reader.matches_job(job, attempt),
        Err(StoreError::UnexpectedEntry)
    ));
    fs::remove_file(&success)?;
    let transfer = dir.join(".success-transfer");
    let marker = br#"{"transfer_id":71,"attempt":2,"generation":5}"#;
    fs::write(&transfer, marker)?;
    assert_eq!(
        reader.transfer_marker()?.as_deref(),
        Some(marker.as_slice())
    );
    assert!(!reader.matches_job(job, attempt)?);
    fs::remove_file(&transfer)?;
    symlink(".job", &transfer)?;
    assert!(matches!(
        reader.transfer_marker(),
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(!reader.matches_job(job, attempt)?);
    Ok(())
}

#[tokio::test]
async fn build_reader_links_the_attempt_it_checked_even_after_a_view_exchange() -> TestResult {
    let (root, volume, area) = initialize().await?;
    let arch: Arch = "x86_64".parse()?;
    let package: MultibuildName = "package".parse()?;
    let dir = root.path().join("build/41/x86_64/package");
    let old_dir = dir.with_file_name("old");
    let name = "package-1-1.x86_64.rpm";
    let dest = PublishedPath::artifact(PublishedFormat::RpmMd, name, &arch)?;
    let job = JobId::new(601);
    let attempt = Attempt::new(3);

    assert!(matches!(
        area.build_package(REPO, &arch, &package),
        Err(StoreError::NotFound)
    ));
    assert!(
        !root.path().join("build").exists(),
        "publisher writes only to published/"
    );
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(".success-job"), b"601/3")?;
    fs::write(dir.join(".job"), b"601/4")?;
    fs::write(dir.join(name), b"old")?;
    let reader = area.build_package(REPO, &arch, &package)?;
    assert!(reader.matches_job(job, attempt)?);
    assert!(!reader.matches_job(job, Attempt::new(4))?);

    fs::rename(&dir, &old_dir)?;
    fs::create_dir(&dir)?;
    fs::write(dir.join(".job"), b"601/5")?;
    fs::write(dir.join(".success-job"), b"601/5")?;
    fs::write(dir.join(name), b"new")?;
    assert!(
        !area
            .build_package(REPO, &arch, &package)?
            .matches_job(job, attempt)?
    );
    let mut inspected = Vec::new();
    reader.open_artifact(&dest)?.read_to_end(&mut inspected)?;
    assert_eq!(inspected, b"old");

    let repo = area.repository(REPO)?;
    let snapshot = FIRST.parse()?;
    let stage = repo.stage(&snapshot)?;
    assert!(matches!(
        repo.stage(&snapshot),
        Err(StoreError::AlreadyExists)
    ));
    assert!(matches!(
        stage.link_build(&reader, &dest, 4),
        Err(StoreError::UnexpectedEntry)
    ));
    let link = PublishedPath::artifact(PublishedFormat::RpmMd, "link.x86_64.rpm", &arch)?;
    symlink(name, old_dir.join(link.filename()))?;
    assert!(matches!(
        reader.open_artifact(&link),
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(matches!(
        stage.link_build(&reader, &link, 3),
        Err(StoreError::UnexpectedEntry)
    ));
    let mut pinned = stage.link_build(&reader, &dest, 3)?;
    assert_eq!(
        pinned.metadata()?.ino(),
        fs::metadata(old_dir.join(name))?.ino()
    );
    assert!(matches!(
        stage.link_build(&reader, &dest, 3),
        Err(StoreError::AlreadyExists)
    ));
    stage.write_manifest(b"manifest")?;
    assert!(matches!(
        volume.open_published(REPO, None).await,
        Err(StoreError::NotFound)
    ));
    let sealed = stage.seal()?;
    assert_eq!(sealed.read_manifest()?, b"manifest");
    assert!(matches!(
        volume.open_published(REPO, None).await,
        Err(StoreError::NotFound)
    ));
    repo.lock().await?.set_current(Some(&snapshot))?;
    let downloaded = download(&volume, dest.as_str()).await?;
    assert_eq!(fs::metadata(old_dir.join(name))?.ino(), downloaded.ino());
    assert_ne!(fs::metadata(dir.join(name))?.ino(), downloaded.ino());
    fs::remove_dir_all(old_dir)?;
    let mut bytes = Vec::new();
    downloaded.into_file().read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"old");
    let mut verified = String::new();
    pinned.read_to_string(&mut verified)?;
    assert_eq!(verified, "old");
    assert_eq!(fs::read(dir.join(name))?, b"new");
    Ok(())
}

#[tokio::test]
async fn build_link_rejects_other_volumes_and_symlinked_destinations() -> TestResult {
    let (root, _volume, area) = initialize().await?;
    let (other, _other_volume, other_area) = initialize().await?;
    let arch = "x86_64".parse()?;
    let package = "package".parse()?;
    let path = PublishedPath::artifact(PublishedFormat::Apk, "package-1-r0.apk", &arch)?;
    for root in [&root, &other] {
        let build = root.path().join("build/41/x86_64/package");
        fs::create_dir_all(&build)?;
        fs::write(build.join(".success-job"), b"601/3")?;
        fs::write(build.join(path.filename()), b"apk")?;
    }
    let unrelated = other_area.build_package(REPO, &arch, &package)?;
    let reopened = PublishArea::open(root.path())?;
    let local = reopened.build_package(REPO, &arch, &package)?;
    let repo = area.repository(REPO)?;
    let stage = repo.stage(&FIRST.parse()?)?;
    assert!(matches!(
        stage.link_build(&unrelated, &path, 3),
        Err(StoreError::CrossDevice)
    ));

    let destination_dir = stage.tree_path().join("x86_64");
    symlink(other.path(), &destination_dir)?;
    assert!(matches!(
        stage.link_build(&local, &path, 3),
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(!other.path().join(path.filename()).exists());
    fs::remove_file(destination_dir)?;
    stage.link_build(&local, &path, 3)?;
    assert_eq!(fs::read(stage.tree_path().join(path.as_str()))?, b"apk");
    Ok(())
}

#[tokio::test]
async fn yocto_sparse_artifacts_are_pinned_and_carried_without_copying() -> TestResult {
    let (root, volume, area) = initialize().await?;
    let arch = "x86_64".parse()?;
    let unit = "core-image-minimal".parse()?;
    let relative = "images/qemux86-64/rootfs.wic.zst";
    let path = PublishedPath::yocto(&arch, &unit, relative)?;
    let build = root.path().join("build/41/x86_64/core-image-minimal");
    fs::create_dir_all(build.join("images/qemux86-64"))?;
    fs::write(build.join(".success-job"), b"601/3")?;
    let artifact = build.join(relative);
    let size = u64::from(u32::MAX) + 1;
    fs::File::create(&artifact)?.set_len(size)?;
    let ino = fs::metadata(&artifact)?.ino();
    let reader = area.build_package(REPO, &arch, &unit)?;
    assert!(reader.matches_job(JobId::new(601), Attempt::new(3))?);
    assert_eq!(reader.open_artifact(&path)?.metadata()?.ino(), ino);

    let repo = area.repository(REPO)?;
    let first = repo.stage(&FIRST.parse()?)?;
    assert!(matches!(
        first.link_build(&reader, &path, size - 1),
        Err(StoreError::UnexpectedEntry)
    ));
    let file = first.link_build(&reader, &path, size)?;
    assert_eq!(file.metadata()?.ino(), ino);
    assert_eq!(file.metadata()?.len(), size);
    assert_eq!(
        fs::metadata(first.tree_path().join(path.as_str()))?.ino(),
        ino
    );
    first.write_manifest(b"first")?;
    let sealed = first.seal()?;
    assert_eq!(sealed.open_artifact(&path)?.metadata()?.ino(), ino);
    fs::remove_file(&artifact)?;

    let next = SECOND.parse()?;
    let second = repo.stage(&next)?;
    assert!(matches!(
        second.link_snapshot(&sealed, &path, size - 1),
        Err(StoreError::UnexpectedEntry)
    ));
    assert_eq!(
        second
            .link_snapshot(&sealed, &path, size)?
            .metadata()?
            .ino(),
        ino
    );
    second.write_manifest(b"second")?;
    second.seal()?;
    repo.lock().await?.set_current(Some(&next))?;
    let downloaded = download(&volume, path.as_str()).await?;
    assert_eq!(downloaded.ino(), ino);
    assert_eq!(downloaded.len(), size);
    Ok(())
}

#[tokio::test]
async fn nested_yocto_artifact_access_never_follows_parent_symlinks() -> TestResult {
    let (root, _volume, area) = initialize().await?;
    let arch = "x86_64".parse()?;
    let unit = "core-image-minimal".parse()?;
    let path = PublishedPath::yocto(&arch, &unit, "images/qemux86-64/disk.wic.zst")?;
    let build = root.path().join("build/41/x86_64/core-image-minimal");
    fs::create_dir_all(build.join("deploy/qemux86-64"))?;
    fs::write(build.join("deploy/qemux86-64/disk.wic.zst"), b"disk")?;
    fs::write(build.join(".success-job"), b"601/3")?;
    symlink("deploy", build.join("images"))?;
    let reader = area.build_package(REPO, &arch, &unit)?;
    assert!(reader.matches_job(JobId::new(601), Attempt::new(3))?);
    let repo = area.repository(REPO)?;
    let first = repo.stage(&FIRST.parse()?)?;
    assert!(matches!(
        reader.open_artifact(&path),
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(matches!(
        first.link_build(&reader, &path, 4),
        Err(StoreError::UnexpectedEntry)
    ));
    fs::remove_file(build.join("images"))?;
    fs::rename(build.join("deploy"), build.join("images"))?;

    let outside = root.path().join("not-served");
    fs::create_dir_all(outside.join("qemux86-64"))?;
    let staged_unit = first.tree_path().join("x86_64/core-image-minimal");
    fs::create_dir_all(&staged_unit)?;
    symlink(&outside, staged_unit.join("images"))?;
    assert!(matches!(
        first.link_build(&reader, &path, 4),
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(!outside.join("qemux86-64/disk.wic.zst").exists());
    fs::remove_file(staged_unit.join("images"))?;
    first.link_build(&reader, &path, 4)?;
    first.write_manifest(b"first")?;
    let sealed = first.seal()?;

    let sealed_unit = sealed.tree_path().join("x86_64/core-image-minimal");
    fs::rename(sealed_unit.join("images"), sealed_unit.join("deploy"))?;
    symlink("deploy", sealed_unit.join("images"))?;
    let second = repo.stage(&SECOND.parse()?)?;
    assert!(matches!(
        sealed.open_artifact(&path),
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(matches!(
        second.link_snapshot(&sealed, &path, 4),
        Err(StoreError::UnexpectedEntry)
    ));
    Ok(())
}

#[tokio::test]
async fn yocto_feed_links_confined_build_packages_into_the_served_tree() -> TestResult {
    let (root, volume, area) = initialize().await?;
    let arch = "x86_64".parse()?;
    let unit = "core-image-minimal".parse()?;
    let filename = "demo-1.0-r0.core2_64.rpm";
    let relative = format!("rpm/core2_64/{filename}");
    let feed = PublishedPath::yocto_feed(&arch, "core2_64", filename)?;
    let signed = PublishedPath::yocto_feed(&arch, "core2_64", "repodata/repomd.xml.asc")?;
    let build = root.path().join("build/41/x86_64/core-image-minimal");
    fs::create_dir_all(build.join("deploy/core2_64"))?;
    fs::write(build.join(".job"), b"601/3/1")?;
    fs::write(build.join("deploy/core2_64").join(filename), b"rpm")?;
    symlink("deploy", build.join("rpm"))?;

    let reader = area.build_package(REPO, &arch, &unit)?;
    assert!(reader.matches_yocto_job(JobId::new(601), Attempt::new(3))?);
    let repo = area.repository(REPO)?;
    let name = FIRST.parse()?;
    let stage = repo.stage(&name)?;
    assert!(matches!(
        reader.open_yocto_artifact(".job"),
        Err(StoreError::InvalidPath)
    ));
    assert!(matches!(
        reader.open_yocto_artifact(&relative),
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(matches!(
        stage.link_yocto_feed(&reader, &relative, &feed, 3),
        Err(StoreError::UnexpectedEntry)
    ));
    fs::remove_file(build.join("rpm"))?;
    fs::rename(build.join("deploy"), build.join("rpm"))?;
    let inode = reader.open_yocto_artifact(&relative)?.metadata()?.ino();
    assert!(matches!(
        stage.link_build(&reader, &feed, 3),
        Err(StoreError::InvalidPath)
    ));
    assert!(matches!(
        stage.link_yocto_feed(&reader, &relative, &feed, 4),
        Err(StoreError::UnexpectedEntry)
    ));

    let arch_root = stage.tree_path().join("x86_64");
    let outside = root.path().join("not-served");
    fs::create_dir_all(&arch_root)?;
    fs::create_dir(&outside)?;
    symlink(&outside, arch_root.join("feed"))?;
    assert!(matches!(
        stage.link_yocto_feed(&reader, &relative, &feed, 3),
        Err(StoreError::UnexpectedEntry)
    ));
    assert!(fs::read_dir(&outside)?.next().is_none());
    fs::remove_file(arch_root.join("feed"))?;
    assert_eq!(
        stage
            .link_yocto_feed(&reader, &relative, &feed, 3)?
            .metadata()?
            .ino(),
        inode
    );
    let metadata = stage.tree_path().join(signed.as_str());
    fs::create_dir(metadata.parent().ok_or("expected a metadata directory")?)?;
    fs::write(metadata, b"signature")?;
    stage.write_manifest(b"not for downloads")?;
    stage.seal()?;
    repo.lock().await?.set_current(Some(&name))?;

    let directory = "x86_64/feed/core2_64".parse()?;
    let PublishedEntry::Directory(entries) = volume.open_published(REPO, Some(&directory)).await?
    else {
        return Err("expected the feed directory".into());
    };
    assert!(matches!(&entries[..], [package, repodata]
            if package.name == filename && !package.directory && package.size == 3
                && repodata.name == "repodata" && repodata.directory));
    assert_eq!(download(&volume, feed.as_str()).await?.ino(), inode);
    assert_eq!(download(&volume, signed.as_str()).await?.len(), 9);
    Ok(())
}

#[tokio::test]
async fn stage_and_seal_wait_for_a_held_publisher_lock() -> TestResult {
    fn assert_waits_for_lock<T: Send + 'static>(
        guard: PrpLock,
        operation: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
    ) -> TestResult<T> {
        let (status_tx, status_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            status_tx.send(()).expect("signal worker start");
            let result = operation();
            status_tx.send(()).expect("signal operation completion");
            result
        });
        let worker_timeout = Duration::from_secs(10);
        status_rx.recv_timeout(worker_timeout)?;
        assert_eq!(
            status_rx.recv_timeout(Duration::from_millis(200)),
            Err(RecvTimeoutError::Timeout),
            "operation should wait for the publisher lock"
        );
        drop(guard);
        status_rx.recv_timeout(worker_timeout)?;
        Ok(worker
            .join()
            .expect("publisher operation worker panicked")?)
    }

    let (_root, _volume, area) = initialize().await?;
    let repo = area.repository(REPO)?;
    let name = FIRST.parse()?;
    let stage_repo = repo.clone();
    let stage = assert_waits_for_lock(repo.lock().await?, move || stage_repo.stage(&name))?;
    stage.write_manifest(b"manifest")?;
    assert_waits_for_lock(repo.lock().await?, move || stage.seal())?;
    Ok(())
}

#[tokio::test]
async fn sealing_never_overwrites_existing_snapshots_or_follows_tree_links() -> TestResult {
    let (root, _volume, area) = initialize().await?;
    let repo = area.repository(REPO)?;
    let first = FIRST.parse()?;
    let stage = repo.stage(&first)?;
    stage.write_manifest(b"original")?;
    stage.seal()?;
    let collision = repo.stage(&first)?;
    collision.write_manifest(b"replacement")?;
    assert!(matches!(collision.seal(), Err(StoreError::AlreadyExists)));
    assert_eq!(repo.snapshot(&first)?.read_manifest()?, b"original");

    let second = SECOND.parse()?;
    let stage = repo.stage(&second)?;
    stage.write_manifest(b"second")?;
    symlink(root.path(), stage.tree_path().join("link"))?;
    assert!(matches!(stage.seal(), Err(StoreError::UnexpectedEntry)));
    assert!(matches!(repo.snapshot(&second), Err(StoreError::NotFound)));
    Ok(())
}

#[tokio::test]
async fn download_confines_current_and_every_tree_component() -> TestResult {
    let (root, volume, area) = initialize().await?;
    let repo = area.repository(REPO)?;
    let first: SnapshotName = FIRST.parse()?;
    let stage = repo.stage(&first)?;
    stage.write_manifest(b"private")?;
    fs::create_dir(stage.tree_path().join("repodata"))?;
    fs::write(stage.tree_path().join("repodata/repomd.xml"), b"metadata")?;
    fs::write(stage.tree_path().join("repo.repo"), b"config")?;
    let sealed = stage.seal()?;

    let prp = root.path().join("published/41");
    symlink(format!("../41/{first}"), prp.join("current"))?;
    symlink(SECOND, prp.join(".current.tmp"))?;
    assert!(matches!(
        volume.open_published(REPO, None).await,
        Err(StoreError::InvalidPath)
    ));
    repo.lock().await?.set_current(Some(&first))?;
    assert_eq!(fs::read_link(prp.join("current"))?.to_str(), Some(FIRST));

    // Even if a sealed tree is corrupted on disk, links never expose other files.
    symlink("repodata", sealed.tree_path().join("alias"))?;
    symlink("../manifest.json", sealed.tree_path().join("secret"))?;
    for name in ["secret", "alias/repomd.xml"] {
        let path = name.parse()?;
        assert!(matches!(
            volume.open_published(REPO, Some(&path)).await,
            Err(StoreError::UnexpectedEntry)
        ));
    }
    let manifest = "manifest.json".parse()?;
    assert!(matches!(
        volume.open_published(REPO, Some(&manifest)).await,
        Err(StoreError::NotFound)
    ));
    let PublishedEntry::Directory(entries) = volume.open_published(REPO, None).await? else {
        return Err("expected the root directory listing".into());
    };
    let entries: Vec<_> = entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.directory, entry.size))
        .collect();
    assert_eq!(entries, [("repo.repo", false, 6), ("repodata", true, 0)]);
    assert_eq!(download(&volume, "repodata/repomd.xml").await?.len(), 8);

    fs::remove_file(prp.join("current"))?;
    let outside = root.path().join("outside");
    fs::create_dir(&outside)?;
    symlink(&outside, prp.join(SECOND))?;
    symlink(SECOND, prp.join("current"))?;
    assert!(matches!(
        volume.open_published(REPO, None).await,
        Err(StoreError::UnexpectedEntry)
    ));
    repo.lock().await?.set_current(None)?;
    assert!(matches!(
        volume.open_published(REPO, None).await,
        Err(StoreError::NotFound)
    ));
    Ok(())
}

#[tokio::test]
async fn carried_files_keep_the_same_inode_after_flip_and_collection() -> TestResult {
    let (root, volume, area) = initialize().await?;
    let repo = area.repository(REPO)?;
    let first: SnapshotName = FIRST.parse()?;
    let second: SnapshotName = SECOND.parse()?;
    let arch = "i586".parse()?;
    let package = "package".parse()?;
    let archive = "package-1-1-i686.pkg.tar.zst";
    let signature = "package-1-1-i686.pkg.tar.zst.sig";
    let artifacts = [archive, signature]
        .map(|name| PublishedPath::artifact(PublishedFormat::Arch, name, &arch));
    let [archive_path, signature_path] = artifacts;
    let paths = [archive_path?, signature_path?];
    let build = root.path().join("build/41/i586/package");
    fs::create_dir_all(&build)?;
    fs::write(build.join(".success-job"), b"601/3")?;
    fs::write(build.join(archive), b"package bytes")?;
    fs::write(build.join(signature), b"signature bytes")?;
    let reader = area.build_package(REPO, &arch, &package)?;
    assert!(reader.matches_job(JobId::new(601), Attempt::new(3))?);

    let stage = repo.stage(&first)?;
    stage.write_manifest(b"first")?;
    for (path, bytes) in paths
        .iter()
        .zip([b"package bytes".as_slice(), b"signature bytes"])
    {
        stage.link_build(&reader, path, bytes.len() as u64)?;
    }
    let source = stage.seal()?;
    repo.lock().await?.set_current(Some(&first))?;
    let old_archive = download(&volume, paths[0].as_str()).await?;
    let old_signature = download(&volume, paths[1].as_str()).await?;

    let stage = repo.stage(&second)?;
    stage.link_snapshot(&source, &paths[0], old_archive.len())?;
    stage.link_snapshot(&source, &paths[1], old_signature.len())?;
    stage.write_manifest(b"second")?;
    stage.seal()?;

    let guard = repo.lock().await?;
    guard.set_current(Some(&second))?;
    guard.trash(&SnapshotEntry {
        name: first.clone(),
        staged: false,
    })?;
    guard.reap_trash()?;
    assert!(matches!(repo.snapshot(&first), Err(StoreError::NotFound)));
    for ((path, before), expected) in paths
        .iter()
        .zip([old_archive, old_signature])
        .zip(["package bytes", "signature bytes"])
    {
        let after = download(&volume, path.as_str()).await?;
        assert_eq!(
            (before.ino(), before.len(), before.mtime()),
            (after.ino(), after.len(), after.mtime())
        );
        let mut contents = String::new();
        before.into_file().read_to_string(&mut contents)?;
        assert_eq!(contents, expected);
    }
    Ok(())
}

#[tokio::test]
async fn gc_retires_without_letting_stale_handles_mutate_a_new_repository() -> TestResult {
    let (root, _volume, area) = initialize().await?;
    let repo = area.repository(REPO)?;
    let other_repo = area.repository(2)?;
    let stage = repo.stage(&FIRST.parse()?)?;
    stage.write_manifest(b"old")?;
    let prp = root.path().join("published/41");

    let guard = repo.lock().await?;
    let independently_opened_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(prp.join(".lock"))?;
    assert!(matches!(
        independently_opened_lock.try_lock(),
        Err(TryLockError::WouldBlock)
    ));
    let other_guard = other_repo.lock().await?;
    assert_eq!(area.repositories()?, [2, REPO]);
    assert!(!guard.remove_if_empty()?, "retains staged directories");

    assert!(guard.read_gc()?.is_none());
    guard.write_gc(b"old journal")?;
    fs::write(prp.join(".gc.tmp"), b"interrupted journal")?;
    assert_eq!(guard.read_gc()?.as_deref(), Some(b"old journal".as_slice()));
    guard.write_gc(b"durable journal")?;
    assert_eq!(
        guard.read_gc()?.as_deref(),
        Some(b"durable journal".as_slice())
    );

    let snapshots = guard.snapshots()?;
    assert_eq!(
        snapshots,
        [SnapshotEntry {
            name: FIRST.parse()?,
            staged: true,
        }]
    );
    guard.trash(&snapshots[0])?;
    assert!(prp.join(format!(".trash/.{FIRST}.tmp")).is_dir());
    assert!(!guard.remove_if_empty()?, "retains trash until reaped");
    guard.reap_trash()?;
    fs::create_dir(prp.join("keep"))?;
    assert!(!guard.remove_if_empty()?, "preserves unknown directories");
    fs::remove_dir(prp.join("keep"))?;
    assert!(guard.remove_if_empty()?);
    drop(guard);
    drop(other_guard);

    assert!(area.existing_repository(REPO)?.is_none());
    let fresh = area.repository(REPO)?;
    assert!(matches!(repo.lock().await, Err(StoreError::NotFound)));
    assert!(matches!(stage.seal(), Err(StoreError::NotFound)));
    assert!(fresh.lock().await?.snapshots()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn primary_gc_paths_cannot_address_the_publisher_namespace() -> TestResult {
    let (root, volume, area) = initialize().await?;
    let repo = area.repository(REPO)?;
    let first = FIRST.parse()?;
    let stage = repo.stage(&first)?;
    stage.write_manifest(b"manifest")?;
    fs::write(stage.tree_path().join("repo.repo"), b"preserved")?;
    stage.seal()?;
    repo.lock().await?.set_current(Some(&first))?;
    for prohibited in ["published", "published/41", "published/41/current"] {
        assert!(matches!(
            prohibited.parse::<VolumePath>(),
            Err(StoreError::InvalidPath)
        ));
    }

    // Reopening the primary volume clears its private staging, not publisher state.
    drop(volume);
    let reopened = open_repo(&root).await?;
    assert_eq!(download(&reopened, "repo.repo").await?.len(), 9);
    assert_eq!(area.repositories()?, [REPO]);

    // Complete a retirement interrupted after the directory rename.
    let retired = root.path().join("published/.retired-43-0123456789abcdef");
    fs::create_dir(&retired)?;
    fs::write(retired.join(".lock"), b"")?;
    assert_eq!(area.repositories()?, [REPO]);
    assert!(!retired.exists());
    Ok(())
}
