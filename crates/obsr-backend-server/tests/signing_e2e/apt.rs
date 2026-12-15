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

const ARCHIVES: [(&str, &[u8]); 5] = [
    archive!("hello_2.10-3_amd64.deb"),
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
