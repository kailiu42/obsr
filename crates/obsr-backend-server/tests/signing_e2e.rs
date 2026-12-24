//! Compatibility checks for the signing service, repository executor, and worker gateway.

use std::future::poll_fn;
use std::path::Path;
use std::pin::pin;

use anyhow::{Context, Result, ensure};
use axum::body::to_bytes;
use axum::http::StatusCode;
use metrics_exporter_prometheus::PrometheusBuilder;
use obsr_storage_client::sign::{PublicKeyInfo, SignClient, proto::SignatureType};
use testcontainers_modules::testcontainers::{
    CopyTargetOptions, GenericImage, ImageExt, core::ExecCommand, runners::AsyncRunner as _,
};
use tokio::{fs, try_join};
use tonic::Code;

#[path = "signing_e2e/apt.rs"]
mod apt;
#[path = "support/build.rs"]
mod build_fixture;
#[path = "../src/roles/transfer.rs"]
mod coordinator;
#[path = "signing_e2e/fixture.rs"]
mod fixture;
#[path = "support/server.rs"]
mod fixture_server;
#[path = "signing_e2e/pesign.rs"]
mod pesign;
#[path = "signing_e2e/project_certificate.rs"]
mod project_certificate;
#[path = "support/release_source.rs"]
mod release_source;
#[path = "support/signer.rs"]
mod signer_fixture;
#[path = "support/storage.rs"]
mod storage_fixture;

use fixture::{Fixture, PROJECT};

const RPMS: [(&str, &[u8]); 2] = [
    release_source::RPM,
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
    let state = fixture.run_executor(&signer.client, job).await?;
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
    let signed = fixture.build.sealed_files(job)?;
    try_join!(
        verify_in_container(LEAP, root, &signed, &key.fingerprint),
        verify_in_container(FEDORA, root, &signed, &key.fingerprint),
    )?;
    signer.stop().await?;
    fixture.close().await
}

#[tokio::test]
async fn signer_restart_at_the_same_address_recovers_and_imports_the_deferred_job() -> Result<()> {
    let fixture = Fixture::start().await?;
    let kek = [0x41; 32];
    let (signer, addr) = fixture
        .signing
        .start("initial", kek, ([127, 0, 0, 1], 0).into())
        .await?;
    let key = signer.admin.create_key(PROJECT, None).await?;
    let client = signer.client.clone();
    signer.stop().await?;

    let (name, original) = RPMS[0];
    let job = fixture.queue(&[(name, original)]).await?;
    let file = fixture.build.sealed_files(job)?.join(name);
    let (signer, recovered) = fixture
        .with_executor(&client, async {
            let state = fixture
                .wait_for_state(job, "the outage to defer the signing task", |state| {
                    state.task_state == "pending" && state.deferrals > 0
                })
                .await?;
            assert_eq!((state.attempt, state.deferrals), (1, 1), "{state:?}");
            assert_eq!(state.job_state, "signing");
            assert_eq!(state.fingerprint, None);
            assert!(
                fs::read(&file).await?.as_slice() == original,
                "the outage must not modify the sealed RPM"
            );
            assert_eq!(
                fixture.download(name).await?.status(),
                StatusCode::NOT_FOUND
            );

            let (signer, _) = fixture.signing.start("restarted", kek, addr).await?;
            let ready = signer
                .client
                .prepare(PROJECT, SignatureType::Binary, None)
                .await?;
            assert_eq!(ready.fingerprint(), key.fingerprint);
            // Advance only the database backoff. The original executor and
            // channel stay in use and wait for the real first breaker probe.
            fixture.due(job).await?;
            let recovered = fixture
                .wait_for_state(job, "signing to recover after restart", |state| {
                    state.task_state == "succeeded"
                })
                .await?;
            Ok((signer, recovered))
        })
        .await?;
    assert_eq!(
        (recovered.attempt, recovered.deferrals),
        (2, 1),
        "{recovered:?}"
    );
    assert_eq!(
        recovered.fingerprint.as_deref(),
        Some(key.fingerprint.as_str())
    );
    assert_eq!(recovered.job_state, "finished");
    let signed = fs::read(file).await?;
    assert!(signed.as_slice() != original, "recovery must sign the RPM");

    fixture.import(job).await?;
    let downloaded = fixture.download(name).await?;
    assert_eq!(downloaded.status(), StatusCode::OK);
    let downloaded = to_bytes(downloaded.into_body(), signed.len()).await?;
    assert!(
        downloaded.as_ref() == signed.as_slice(),
        "the repository must serve the signed RPM"
    );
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
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let state = {
        // Observing `running` alone can stop the executor before the RPC
        // fails, turning the claim into a graceful shutdown release.
        let mut run = pin!(fixture.with_executor(
            &signer.client,
            fixture.wait_for_state(job, "the wrong KEK claim to be abandoned", |state| {
                state.task_state == "running"
                    && handle
                        .render()
                        .contains("obsr_repostore_sign_tasks_total{result=\"abandoned\"} 1\n")
            }),
        ));
        poll_fn(|cx| metrics::with_local_recorder(&recorder, || run.as_mut().poll(cx))).await?
    };
    assert_eq!(
        state.task_state, "running",
        "the signer's internal error must leave the claim for reaping"
    );
    assert_eq!((state.attempt, state.deferrals), (1, 0));
    assert_eq!(
        state.job_state, "signing",
        "an unsigned job must not be importable"
    );
    assert_eq!(
        state.fingerprint, None,
        "the task must not record successful signing"
    );
    let sealed = fixture.build.sealed_files(job)?;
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

#[tokio::test]
async fn deleted_project_key_falls_back_on_every_replica_for_queued_jobs() -> Result<()> {
    const PARENT: &str = "Test";

    let fixture = Fixture::start().await?;
    fixture.create_project(PARENT).await?;
    let kek = [0x41; 32];
    let (a, b) = try_join!(fixture.signer("a", kek), fixture.signer("b", kek))?;
    let parent = a.admin.create_key(PARENT, None).await?;
    let child = a.admin.create_key(PROJECT, None).await?;

    let prepare = async |client: &SignClient| {
        client
            .prepare(PROJECT, SignatureType::Binary, None)
            .await?
            .digest(REPOMD)
    };
    // Warm both private-key caches and retain a digest already bound to the child key on each.
    for client in [&a.client, &b.client] {
        let prepared = prepare(client).await?;
        assert_eq!(prepared.fingerprint(), child.fingerprint);
        let _ = prepared.sign(client).await?;
    }
    let a_in_flight = prepare(&a.client).await?;
    let b_in_flight = prepare(&b.client).await?;
    let job = fixture.queue(&RPMS).await?;

    for (replica, client) in [("a", &a.client), ("b", &b.client)] {
        let rejected = client.delete_key(PROJECT).await.err().with_context(|| {
            format!("replica {replica} must not let a signing account delete keys")
        })?;
        assert_eq!(rejected.code(), Code::PermissionDenied, "replica {replica}");
    }

    let retired = b
        .admin
        .delete_key(PROJECT)
        .await?
        .retired
        .context("DeleteKey must report the retired project key")?;
    assert_eq!(retired.fingerprint, child.fingerprint);

    for (replica, client, in_flight) in
        [("a", &a.client, a_in_flight), ("b", &b.client, b_in_flight)]
    {
        assert_eq!(in_flight.fingerprint(), child.fingerprint);
        let rejected =
            in_flight.sign(client).await.err().with_context(|| {
                format!("replica {replica} signed with the retired project key")
            })?;
        assert_eq!(
            rejected.code(),
            Code::FailedPrecondition,
            "replica {replica} must reject the retired key"
        );
        let prepared = prepare(client).await?;
        assert_eq!(
            prepared.fingerprint(),
            parent.fingerprint,
            "replica {replica} must fall back to the parent project key"
        );
        let _ = prepared.sign(client).await?;
    }

    let repeated = a.admin.delete_key(PROJECT).await?;
    assert!(repeated.retired.is_none(), "DeleteKey must be idempotent");

    let state = fixture.run_executor(&a.client, job).await?;
    assert_eq!(
        state.fingerprint.as_deref(),
        Some(parent.fingerprint.as_str())
    );
    assert_eq!(state.job_state, "finished", "signed job must be importable");

    try_join!(a.stop(), b.stop())?;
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
