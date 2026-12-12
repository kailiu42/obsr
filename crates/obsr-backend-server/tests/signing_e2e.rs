//! Compatibility checks for the production signing service and repository executor.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use obsr_storage_client::sign::{PublicKeyInfo, proto::SignatureType};
use testcontainers_modules::testcontainers::{
    CopyTargetOptions, GenericImage, ImageExt, core::ExecCommand, runners::AsyncRunner as _,
};
use tokio::{fs, try_join};
use tonic::Code;

#[path = "signing_e2e/fixture.rs"]
mod fixture;

use fixture::{Fixture, PROJECT};

const RPMS: [(&str, &[u8]); 2] = [
    (
        "fixture-1.rpm",
        include_bytes!("../../obsr-repostore/tests/data/fixture-1.rpm"),
    ),
    (
        "fixture-2.rpm",
        include_bytes!("../../obsr-repostore/tests/data/fixture-2.rpm"),
    ),
];
const REPOMD: &[u8] = b"<repomd xmlns=\"http://linux.duke.edu/metadata/repo\"/>\n";
const CLEARTEXT: &str = "Published repository\n- package list\n";

const LEAP: (&str, &str) = (
    "registry.opensuse.org/opensuse/leap",
    "15.6@sha256:e4d84bbc5e0fa0df64381e95ad7ea8e3867cc34f3b1d174e9948d0f559d223e2",
);
const FEDORA: (&str, &str) = (
    "registry.fedoraproject.org/fedora",
    "45@sha256:880882b72a8a2cb0ea385a00e5082b19b3310777157c335e3817c31ac9ae76e3",
);

#[tokio::test]
async fn signs_rpms_and_openpgp_messages_for_external_consumers() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = fixture.signer("correct", [0x41; 32]).await?;
    let rejected = signer
        .client
        .create_key(PROJECT, None)
        .await
        .err()
        .context("signing-only account must not be allowed to create keys")?;
    assert_eq!(rejected.code(), Code::PermissionDenied);
    let key = signer.admin.create_key(PROJECT, None).await?;
    let rejected = signer
        .admin
        .prepare(PROJECT, SignatureType::Binary, None)
        .await
        .err()
        .context("key-admin account must not be allowed to request signatures")?;
    assert_eq!(rejected.code(), Code::PermissionDenied);
    assert_eq!(
        PublicKeyInfo::from_armored(&key.public_key)?.keysize,
        4096,
        "CreateKey must generate an RSA 4096-bit project key",
    );

    let job = fixture.queue(&RPMS).await?;
    let state = fixture
        .run_executor(&signer.client, job, "succeeded")
        .await?;
    assert_eq!(state.job_state, "finished", "signed job must be importable");
    assert_eq!(state.fingerprint.as_deref(), Some(key.fingerprint.as_str()));

    let detached = signer
        .client
        .prepare(PROJECT, SignatureType::Binary, None)
        .await?
        .digest(REPOMD)?
        .sign(&signer.client)
        .await?
        .to_armored()?;
    let cleartext = signer
        .client
        .prepare(PROJECT, SignatureType::Text, None)
        .await?
        .digest_cleartext(CLEARTEXT)?
        .sign(&signer.client)
        .await?
        .cleartext(CLEARTEXT)?;

    let verifier_dir = tempfile::tempdir()?;
    let root = verifier_dir.path();
    fs::write(root.join("project.asc"), key.public_key).await?;
    fs::write(root.join("repomd.xml"), REPOMD).await?;
    fs::write(root.join("repomd.xml.asc"), detached).await?;
    fs::write(root.join("cleartext.asc"), cleartext).await?;
    let signed = fixture.sealed_files(job)?;
    try_join!(
        verify_in_container(LEAP, root, &signed, &key.fingerprint),
        verify_in_container(FEDORA, root, &signed, &key.fingerprint),
    )?;
    signer.stop().await?;
    fixture.close().await
}

#[tokio::test]
async fn wrong_kek_keeps_sealed_rpms_unchanged_and_leaves_the_claim_unsettled() -> Result<()> {
    let fixture = Fixture::start().await?;
    let signer = fixture.signer("correct", [0x41; 32]).await?;
    let key = signer.admin.create_key(PROJECT, None).await?;
    let _ = signer
        .client
        .prepare(PROJECT, SignatureType::Binary, None)
        .await?
        .digest(REPOMD)?
        .sign(&signer.client)
        .await?;
    signer.stop().await?;

    let signer = fixture.signer("wrong", [0x42; 32]).await?;
    let prepared = signer
        .client
        .prepare(PROJECT, SignatureType::Binary, None)
        .await?;
    assert_eq!(prepared.fingerprint(), key.fingerprint);
    let result = prepared.digest(REPOMD)?.sign(&signer.client).await;
    let Err(error) = result else {
        panic!("a signer restarted with another KEK signed using the persisted envelope");
    };
    assert_eq!(
        error.code(),
        Code::Internal,
        "the persisted key resolves but its private material must remain unavailable: {error}"
    );

    let job = fixture.queue(&RPMS).await?;
    let state = fixture.run_executor(&signer.client, job, "running").await?;
    assert_eq!(
        state.task_state, "running",
        "transient failure must leave the claim for reaping"
    );
    assert_eq!(
        state.job_state, "signing",
        "an unsigned job must not be importable"
    );
    assert_eq!(
        state.fingerprint, None,
        "the task must not record successful signing"
    );
    let sealed = fixture.sealed_files(job)?;
    for (name, original) in RPMS {
        let bytes = fs::read(sealed.join(name)).await?;
        assert!(
            bytes.as_slice() == original,
            "{name} was modified despite the wrong KEK"
        );
    }
    signer.stop().await?;
    fixture.close().await
}

// rpm -K also accepts unsigned packages when their digests match. With an
// empty keyring the signed packages must fail, then pass after importing the
// one certificate generated by CreateKey.
const VERIFY: &str = r#"
export LC_ALL=C
db=/tmp/obsr-rpmdb
rpm --version
rpm --dbpath "$db" --initdb
for file in /tmp/fixture-1.rpm /tmp/fixture-2.rpm; do
    if rpm --dbpath "$db" -Kv "$file"; then
        echo "$file verified before importing the project certificate" >&2
        exit 1
    fi
done
rpm --dbpath "$db" --import /tmp/project.asc
rpm --dbpath "$db" -Kv /tmp/fixture-1.rpm /tmp/fixture-2.rpm

export GNUPGHOME=/tmp/obsr-gnupg
install -d -m 0700 "$GNUPGHOME"
gpg --no-options --batch --import /tmp/project.asc
fingerprint=$1
shift
check_signature() {
    status=$(gpg --no-options --batch --status-fd 1 --verify "$@")
    printf '%s\n' "$status"
    printf '%s\n' "$status" | grep -Fi "[GNUPG:] VALIDSIG $fingerprint "
}
check_signature /tmp/repomd.xml.asc /tmp/repomd.xml
check_signature /tmp/cleartext.asc
"#;

async fn verify_in_container(
    (image, version): (&str, &str),
    assets: &Path,
    signed: &Path,
    fingerprint: &str,
) -> Result<()> {
    let mut request = GenericImage::new(image, version)
        .with_entrypoint("/bin/sleep")
        .with_cmd(["infinity"]);
    for name in [
        "project.asc",
        "repomd.xml",
        "repomd.xml.asc",
        "cleartext.asc",
    ] {
        request = request.with_copy_to(
            CopyTargetOptions::new(format!("/tmp/{name}")),
            assets.join(name),
        );
    }
    for (name, _) in RPMS {
        request = request.with_copy_to(
            CopyTargetOptions::new(format!("/tmp/{name}")),
            signed.join(name),
        );
    }
    let container = request
        .start()
        .await
        .with_context(|| format!("start {image}:{version}"))?;
    let mut result = container
        .exec(ExecCommand::new([
            "/bin/sh",
            "-ec",
            VERIFY,
            "verify-signatures",
            fingerprint,
        ]))
        .await?;
    let stdout = result.stdout_to_vec().await?;
    let stderr = result.stderr_to_vec().await?;
    let code = result.exit_code().await?;
    ensure!(
        code == Some(0),
        "signature verification in {image}:{version} exited {code:?}\n{}\n{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    container.rm().await?;
    Ok(())
}
