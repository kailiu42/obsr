use std::path::Path;

use anyhow::{Context, Result, ensure};
use obsr_storage_client::sign::{SignClient, proto::SignatureType};
use testcontainers_modules::testcontainers::{
    GenericImage, ImageExt, core::ExecCommand, runners::AsyncRunner as _,
};
use tokio::fs;

use super::{Fixture, PROJECT};

macro_rules! archive {
    ($name:literal) => {
        (
            $name,
            include_bytes!(concat!(
                "../../../obsr-publisher/tests/fixtures/debian/",
                $name
            )),
        )
    };
}

const HELLO: (&str, &[u8]) = archive!("hello_2.10-3_amd64.deb");
const HELLO_PATH: &str = "amd64/hello_2.10-3_amd64.deb";
const HELLO_SHA256: &str = "2e6e2f1a0007dc43bc91c273fd36e91e40a4f1c2765a03eca68b70a42103878a";
const WITH_DEBUG: [(&str, &[u8]); 2] = [HELLO, ("debug.ddeb", b"opaque debug artifact")];
const ARCHIVES: [(&str, &[u8]); 5] = [
    HELLO,
    archive!("hello_2.10-3.dsc"),
    archive!("hello_2.10-3.debian.tar.xz"),
    archive!("hello_2.10.orig.tar.gz"),
    archive!("hello_2.10.orig.tar.gz.asc"),
];
const ALT_PROJECT: &str = "Test:AlternateSigning";
const CANONICAL_TEXT: &[u8] =
    b"Published repository \t\r\n- an escaped line\t \r\n-----BEGIN PGP SIGNATURE----- \r\n";
const DEBIAN: (&str, &str) = (
    "debian",
    "bookworm-backports@sha256:e44a7016050c3235be0896ba60a44e42fc828dfa4692e196c228939736903079",
);

#[tokio::test]
async fn debian_clients_authenticate_the_published_binary_and_complete_source_group() -> Result<()>
{
    let fixture = Fixture::start().await?;
    let signer = fixture.signer("debian", [0x41; 32]).await?;
    let key = signer.admin.create_key(PROJECT, None).await?;
    fixture.create_project(ALT_PROJECT).await?;
    let alternate = signer.admin.create_key(ALT_PROJECT, None).await?;

    fixture.publish_debian(&signer.client, &ARCHIVES).await?;
    let staging = tempfile::tempdir()?;
    let repo = staging.path().join("repo");
    fs::create_dir(&repo).await?;
    for name in [
        "Release",
        "InRelease",
        "Release.gpg",
        "Release.key",
        "Packages",
        "Packages.gz",
        "Sources",
        "Sources.gz",
    ] {
        fs::write(repo.join(name), fixture.published_bytes(name).await?).await?;
    }
    for dir in ["amd64", "src"] {
        fs::create_dir(repo.join(dir)).await?;
    }
    for (name, original) in ARCHIVES {
        let dir = if name.ends_with(".deb") {
            "amd64"
        } else {
            "src"
        };
        let path = format!("{dir}/{name}");
        let served = fixture.published_bytes(&path).await?;
        assert!(served.as_ref() == original, "publishing changed {path}");
        fs::write(repo.join(path), served).await?;
    }
    signer_assets(
        staging.path(),
        &signer.client,
        &fs::read(repo.join("Release")).await?,
    )
    .await?;
    fs::write(staging.path().join("trusted.asc"), key.public_key).await?;
    fs::write(staging.path().join("alternate.asc"), alternate.public_key).await?;
    signer.stop().await?;
    fixture.close().await?;

    // Copies the public route's bytes into an isolated external client. The
    // trust root above came from CreateKey, not the downloadable Release.key.
    let (image, version) = DEBIAN;
    let container = GenericImage::new(image, version)
        .with_entrypoint("/bin/sleep")
        .with_cmd(["infinity"])
        .with_copy_to("/tmp/obsr-apt", staging.path())
        .start()
        .await
        .with_context(|| format!("start {image}:{version}"))?;
    let mut result = container
        .exec(ExecCommand::new([
            "/bin/sh",
            "-eu",
            "/tmp/obsr-apt/verify.sh",
            "/tmp/obsr-apt",
            &key.fingerprint,
            &alternate.fingerprint,
        ]))
        .await?;
    let stdout = result.stdout_to_vec().await?;
    let stderr = result.stderr_to_vec().await?;
    let code = result.exit_code().await?;
    ensure!(
        code == Some(0),
        "APT verification in {image}:{version} exited {code:?}\n{}\n{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    Ok(())
}

#[tokio::test]
async fn renamed_debian_build_output_is_served_under_its_canonical_filename() -> Result<()> {
    for alias in ["build-output.deb", "my_build_output.deb"] {
        assert_renamed_binary(alias).await?;
    }
    Ok(())
}

async fn assert_renamed_binary(alias: &str) -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = fixture.signer("debian", [0x41; 32]).await?;
    signer.admin.create_key(PROJECT, None).await?;

    fixture
        .publish_debian(&signer.client, &[(alias, HELLO.1)])
        .await?;
    assert_published_hello(&fixture).await?;
    fixture
        .assert_not_published(&format!("amd64/{alias}"))
        .await?;

    signer.stop().await?;
    fixture.close().await
}

#[tokio::test]
async fn disabling_debian_source_access_keeps_regular_binary_published() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = fixture.signer("debian", [0x41; 32]).await?;
    signer.admin.create_key(PROJECT, None).await?;

    fixture
        .publish_debian_without_source_access(&signer.client, &WITH_DEBUG)
        .await?;
    assert_published_hello(&fixture).await?;
    fixture.assert_not_published("amd64/debug.ddeb").await?;

    signer.stop().await?;
    fixture.close().await
}

#[tokio::test]
async fn debian_publish_filter_matches_debug_basename_without_blocking_regular_binary() -> Result<()>
{
    let fixture = Fixture::start().await?;
    let signer = fixture.signer("debian", [0x41; 32]).await?;
    signer.admin.create_key(PROJECT, None).await?;

    fixture
        .publish_debian_with_filter(&signer.client, &WITH_DEBUG, r"^debug\.ddeb$")
        .await?;
    assert_published_hello(&fixture).await?;
    fixture.assert_not_published("amd64/debug.ddeb").await?;

    signer.stop().await?;
    fixture.close().await
}

async fn assert_published_hello(fixture: &Fixture) -> Result<()> {
    let packages = fixture.published_bytes("Packages").await?;
    let package = str::from_utf8(&packages)?.trim_end();
    assert!(
        !package.contains("\n\n"),
        "expected only the hello stanza in Packages: {package}"
    );
    for field in [
        "Package: hello",
        &format!("Filename: {HELLO_PATH}"),
        &format!("SHA256: {HELLO_SHA256}"),
        &format!("Size: {}", HELLO.1.len()),
    ] {
        assert!(
            package.lines().any(|line| line == field),
            "missing {field:?} in Packages: {package}"
        );
    }
    let served = fixture.published_bytes(HELLO_PATH).await?;
    assert!(
        served.as_ref() == HELLO.1,
        "publishing changed {HELLO_PATH}"
    );
    Ok(())
}

async fn signer_assets(staging: &Path, client: &SignClient, release: &[u8]) -> Result<()> {
    let mut release_reader = release;
    let detached = client
        .prepare(ALT_PROJECT, SignatureType::Binary, None)
        .await?
        .digest_reader(&mut release_reader)?
        .sign(client)
        .await?
        .to_armored()?;
    fs::write(staging.join("alternate.gpg"), detached).await?;
    fs::write(
        staging.join("alternate.inrelease"),
        clearsign(client, ALT_PROJECT, release).await?,
    )
    .await?;
    fs::write(staging.join("canonical.txt"), CANONICAL_TEXT).await?;
    fs::write(
        staging.join("canonical.asc"),
        clearsign(client, PROJECT, CANONICAL_TEXT).await?,
    )
    .await?;
    fs::write(staging.join("verify.sh"), include_bytes!("verify_apt.sh")).await?;
    Ok(())
}

async fn clearsign(client: &SignClient, project: &str, mut text: &[u8]) -> Result<Vec<u8>> {
    let mut reader = text;
    let signed = client
        .prepare(project, SignatureType::Text, None)
        .await?
        .digest_cleartext_reader(&mut reader)?
        .sign(client)
        .await?;
    let mut armor = Vec::new();
    signed.write_cleartext(&mut text, &mut armor)?;
    Ok(armor)
}
