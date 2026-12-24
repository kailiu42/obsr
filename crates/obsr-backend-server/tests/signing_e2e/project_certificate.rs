use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use obsr_db::pool::Db;
use obsr_db::sign::{PgSigningKeys, PublicSigningKey, SigningKeyRepository};
use obsr_db::testing::TestDb;
use obsr_dispatcher::liveness::RedisLiveness;
use obsr_dispatcher::testing::{
    FakeWorker, JobFixture, Loopback, OTHER_WORKER_BEARER, WORKER_BEARER, gateway, hello,
    rpc_request, settings,
};
use obsr_dispatcher::{Clock, ManualClock};
use obsr_proto::worker::v1::{
    AssignJob, ProjectCertificateGetRequest, Ready, session_request::Message as WorkerMessage,
    session_response::Message as Reply,
};
use obsr_signer::{GlobalKeyMode, Signer};
use obsr_storage_client::sign::proto::{CreateKeyRequest, sign_service_server::SignService as _};
use sqlx::types::time::OffsetDateTime;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tonic::{Code, Request, Status};
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};

use crate::fixture_server::DEADLINE;
use crate::signer_fixture::SignerFixture;

#[tokio::test]
async fn serves_backfilled_certificate_to_the_same_assigned_worker() -> Result<()> {
    const KEK: [u8; 32] = [42; 32];
    let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let test = TestDb::start().await;
    let db = test.db();
    let jobs = JobFixture::seed(db).await?;
    let job_id = jobs.enqueue("certificate", false).await?;
    let dir = tempfile::tempdir()?;
    let signer_fixture = SignerFixture::new(db, dir.path()).await?;

    // Generate real keys without starting the signer or its backfill loop.
    let signer_settings = signer_fixture.settings("seed", KEK, listen).await?;
    let signer = Signer::from_settings(db.clone(), &signer_settings)?;
    let global = signer
        .generate_global(
            "Global fixture <global@example.test>",
            GlobalKeyMode::IfMissing,
        )
        .await?;
    let global_pem = global
        .ssl_certificate
        .context("generated global certificate")?;
    let created = signer
        .create_key(Request::new(CreateKeyRequest {
            project: "Test".into(),
            expire_days: Some(30),
        }))
        .await?
        .into_inner();
    drop(signer);
    let before = {
        let mut tx = db.pool().begin().await?;
        let before = PgSigningKeys
            .public_key(&mut tx, created.key_id)
            .await?
            .context("generated project key")?;
        // Recreate the pre-upgrade state without changing the public key or its envelope.
        PgSigningKeys
            .extend(&mut tx, before.id, &before.public_key, before.expires_at)
            .await?;
        tx.commit().await?;
        before
    };

    let clock = Arc::new(ManualClock::new(OffsetDateTime::now_utc()));
    let dispatcher = Loopback::start(
        gateway(
            db.clone(),
            None,
            settings(),
            clock.clone(),
            Arc::new(RedisLiveness::new(None)),
            CancellationToken::new(),
        )
        .await?,
    )
    .await?;
    let (worker, job) = timeout(DEADLINE, assign(&dispatcher))
        .await
        .context("dispatcher assigned the job in time")??;
    assert_eq!(job.job_id, job_id.get().cast_unsigned());
    let absent = certificate(&dispatcher, &job, WORKER_BEARER)
        .await
        .expect_err("the global certificate must not mask the missing effective certificate");
    assert_eq!(absent.code(), Code::NotFound);
    assert_eq!(
        absent.message(),
        "effective project signing key has no certificate"
    );

    let (running, _) = signer_fixture.start("backfill", KEK, listen).await?;
    let after = timeout(DEADLINE, wait_for_backfill(db, before.id))
        .await
        .context("signer startup backfill did not complete in time")??;
    // The signer issues certificates in wall time, unlike the fixture clock.
    clock.advance((OffsetDateTime::now_utc() - clock.now()).try_into()?);
    let served = certificate(&dispatcher, &job, WORKER_BEARER).await?;

    let stored = after
        .ssl_certificate
        .context("backfilled certificate PEM")?;
    assert_eq!(
        served,
        stored.as_bytes(),
        "dispatcher must return stored PEM verbatim"
    );
    assert_ne!(
        served,
        global_pem.as_bytes(),
        "no fallback to the global key"
    );
    assert_eq!(after.public_key, before.public_key);
    assert_eq!(after.fingerprint, before.fingerprint);
    assert_eq!(after.expires_at, before.expires_at);

    let original = before
        .ssl_certificate
        .context("original project certificate")?;
    let (_, original) = parse_x509_pem(original.as_bytes()).expect("parse original PEM");
    let (_, original) = parse_x509_certificate(&original.contents).expect("parse original DER");
    let (_, backfilled) = parse_x509_pem(&served).expect("parse served PEM");
    let (_, backfilled) = parse_x509_certificate(&backfilled.contents).expect("parse served DER");
    assert_eq!(backfilled.public_key().raw, original.public_key().raw);
    backfilled.verify_signature(Some(original.public_key()))?;
    let expires_at = before.expires_at.context("generated project key expiry")?;
    assert_eq!(
        backfilled.validity().not_after.timestamp(),
        expires_at.unix_timestamp()
    );

    let denied = certificate(&dispatcher, &job, OTHER_WORKER_BEARER)
        .await
        .expect_err("backfill must not authorize another worker");
    assert_eq!(denied.code(), Code::PermissionDenied);

    drop((worker, dispatcher, jobs));
    running.stop().await?;
    signer_fixture.stop().await?;
    test.close().await;
    Ok(())
}

async fn assign(dispatcher: &Loopback) -> Result<(FakeWorker, AssignJob)> {
    let mut worker = FakeWorker::connect(
        &mut dispatcher.client(),
        WORKER_BEARER,
        hello("certificate-worker", 1),
    )
    .await?;
    if !matches!(worker.recv().await?, Some(Reply::Welcome(_))) {
        bail!("expected the gateway to welcome the worker");
    }
    worker
        .send(WorkerMessage::Ready(Ready {
            free_slots: 1,
            free: None,
        }))
        .await?;
    let Some(Reply::AssignJob(job)) = worker.recv().await? else {
        bail!("expected the gateway to assign a job");
    };
    Ok((worker, job))
}

async fn certificate(
    dispatcher: &Loopback,
    job: &AssignJob,
    bearer: &str,
) -> Result<Vec<u8>, Status> {
    let body = ProjectCertificateGetRequest {
        job_id: job.job_id,
        attempt: job.attempt,
    };
    let request = rpc_request(body, bearer, Some(&job.capability_token))
        .expect("valid gRPC metadata fixture");
    dispatcher
        .certificates()
        .get(request)
        .await
        .map(|response| response.into_inner().certificate_pem)
}

async fn wait_for_backfill(db: &Db, key_id: i64) -> Result<PublicSigningKey> {
    loop {
        let key = PgSigningKeys
            .public_key(&mut *db.pool().acquire().await?, key_id)
            .await?
            .context("project key still exists")?;
        if key.ssl_certificate.is_some() {
            return Ok(key);
        }
        sleep(Duration::from_millis(25)).await;
    }
}
