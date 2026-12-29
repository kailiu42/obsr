//! Exercise the production client against loopback mTLS and HTTPS listeners.
//! No executor, VM device, or cluster is needed.

#[allow(
    dead_code,
    reason = "native KVM and PESIGN acceptance use the remaining shared peer helpers"
)]
#[path = "mod.rs"]
mod support;

use std::{fs, time::Duration};

use anyhow::{Context, Result};
use axum::http::Method;
use obsr_proto::capability::{CAPABILITY_METADATA_KEY, CapabilityToken};
use obsr_proto::worker::v1::{
    BeginUploadRequest, CommitResultRequest, CommitResultStatus, Heartbeat, Hello, JobOutcome,
    ProjectCertificateGetRequest, ProjectPublicKeyGetRequest, ResolveInputsRequest, SessionRequest,
    SessionResponse, session_request::Message as FromWorker, session_response::Message as ToWorker,
};
use obsr_storage_client::worker::{DataPlaneError, InputFile};
use tempfile::TempDir;
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::sleep_until,
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Streaming};

use super::{Client, Gateway, job_request};
use crate::config::WorkerConfig;
use support::{
    GatewayServer, ProjectServices, StoreServer, capability,
    idp::{CLIENT_ID, Idp, SECRET},
    storage::PatchFault,
    tls::Pki,
    within, write_private,
};

struct Transport {
    root: TempDir,
    settings: WorkerConfig,
    server: GatewayServer,
    idp: Idp,
    storage: StoreServer,
}

impl Transport {
    async fn start(token_ttl: u64) -> Result<Self> {
        let root = tempfile::tempdir()?;
        let path = root.path();
        let pki = Pki::new();
        let idp = Idp::start(&pki, token_ttl).await;
        let storage = StoreServer::start(&pki, None).await;
        let server = GatewayServer::start_with_project_inputs(
            &pki,
            idp.credentials.clone(),
            &storage,
            ProjectServices {
                certificate: true,
                public_key: true,
            },
        )
        .await;
        fs::write(path.join("ca.pem"), pki.ca)?;
        fs::write(path.join("client.pem"), pki.client_cert)?;
        write_private(&path.join("client.key"), &pki.client_key);
        write_private(&path.join("secret"), SECRET);
        let config_path = path.join("worker.yaml");
        fs::write(
            &config_path,
            format!(
                r#"
worker: {{id: transport-test, pool: integration, hostarch: x86_64}}
gateway:
  url: "{gateway}"
  ca_file: "{path}/ca.pem"
  cert_file: "{path}/client.pem"
  key_file: "{path}/client.key"
oidc:
  issuer: "{issuer}"
  client_id: "{CLIENT_ID}"
  client_secret_file: "{path}/secret"
  ca_file: "{path}/ca.pem"
storage:
  trusted_origins: ["{storage}"]
  ca_file: "{path}/ca.pem"
  retry: {{initial_backoff: 10ms, max_backoff: 40ms}}
build:
  vm_type: kvm
  root_dir: "{path}/roots"
  native_kvm: {{}}
cache:
  dir: "{path}/cache"
"#,
                gateway = server.url,
                issuer = idp.issuer,
                storage = storage.origin,
                path = path.display(),
            ),
        )?;
        let settings = WorkerConfig::load(&config_path)?;
        Ok(Self {
            root,
            settings,
            server,
            idp,
            storage,
        })
    }

    async fn client(&self) -> Result<Gateway> {
        Gateway::new(&self.settings).await
    }
}

async fn open(
    client: &mut Client,
) -> Result<(mpsc::Sender<SessionRequest>, Streaming<SessionResponse>)> {
    let (send, frames) = mpsc::channel(4);
    send.send(SessionRequest {
        message: Some(FromWorker::Hello(Hello {
            worker_id: "transport-test".to_owned(),
            protocol_revision: 1,
            ..Default::default()
        })),
    })
    .await?;
    let response = within(
        "mTLS Session RPC",
        client.session(ReceiverStream::new(frames)),
    )
    .await?;
    Ok((send, response.into_inner()))
}

#[test]
fn capability_is_sent_as_sensitive_job_metadata() -> Result<()> {
    let capability = CapabilityToken::try_from("obsrcap.v1.secret-capability".to_owned())?;
    let request = job_request((), &capability)?;
    let metadata = request
        .metadata()
        .get(CAPABILITY_METADATA_KEY)
        .context("missing job capability")?;
    assert_eq!(metadata.to_str()?, capability.as_str());
    assert!(metadata.is_sensitive());
    assert!(!format!("{request:?}").contains("secret-capability"));
    Ok(())
}

#[tokio::test]
async fn mtls_carries_oidc_authorized_control_and_job_rpcs() -> Result<()> {
    let mut fixture = Transport::start(120).await?;
    let gateway = fixture.client().await?;
    let mut client = gateway.client().await?;
    let (send, mut receive) = open(&mut client).await?;
    let mut peer = fixture.server.accept().await;
    assert_eq!(peer.hello.worker_id, "transport-test");
    assert_eq!(peer.access_generation, 1);
    peer.welcome().await;
    let response = within("Welcome over mTLS", receive.message()).await?;
    assert!(matches!(
        response.and_then(|frame| frame.message),
        Some(ToWorker::Welcome(welcome)) if welcome.session_id == "fixture-session"
    ));

    send.send(SessionRequest {
        message: Some(FromWorker::Heartbeat(Heartbeat::default())),
    })
    .await?;
    assert!(matches!(peer.next().await, FromWorker::Heartbeat(_)));

    let request = ResolveInputsRequest {
        job_id: 31,
        attempt: 1,
    };
    assert_eq!(
        within(
            "ResolveInputs without a capability",
            client.resolve_inputs(request),
        )
        .await
        .expect_err("OIDC is insufficient for job RPCs")
        .code(),
        Code::Unauthenticated
    );
    let cap = CapabilityToken::try_from(capability(request.job_id, 17))?;
    let inputs = within(
        "ResolveInputs with both credentials",
        client.resolve_inputs(job_request(request, &cap)?),
    )
    .await?
    .into_inner();
    assert_eq!(inputs.sources[0].name, support::RECIPE_NAME);
    assert_eq!(fixture.server.resolve_requests(), [(31, 1, 1, 17)]);
    Ok(())
}

#[tokio::test]
async fn untrusted_storage_origin_cannot_receive_a_job_capability() -> Result<()> {
    let fixture = Transport::start(120).await?;
    fixture
        .server
        .use_input_url(format!("{}/untrusted-input", fixture.idp.issuer));
    let mut caller = fixture.client().await?.client().await?;
    let cap = CapabilityToken::try_from(capability(31, 17))?;
    let inputs = within(
        "ResolveInputs for an untrusted storage URL",
        caller.resolve_inputs(job_request(
            ResolveInputsRequest {
                job_id: 31,
                attempt: 1,
            },
            &cap,
        )?),
    )
    .await?
    .into_inner();
    let destination = fixture.root.path().join("recipe");
    let result = within(
        "check trusted origin before attempting download",
        fixture.settings.plane()?.download(
            &InputFile::try_from(&inputs.sources[0])?,
            &cap,
            &destination,
        ),
    )
    .await;
    assert!(matches!(result, Err(DataPlaneError::UntrustedUrl)));
    assert_eq!(fixture.idp.untrusted_gets(), 0);
    assert!(!destination.exists());
    Ok(())
}

#[tokio::test]
async fn staged_upload_resumes_and_commits_using_the_renewed_capability() -> Result<()> {
    const JOB: u64 = 31;
    const LEASE: u64 = 17;
    const ATTEMPT: u32 = 2;
    const NAME: &str = "logfile";
    const CONTENT: &[u8] = b"the accepted result contains the entire immutable logfile\n";

    let fixture = Transport::start(120).await?;
    let plane = fixture.settings.plane()?;
    let mut caller = fixture.client().await?.client().await?;
    let original = CapabilityToken::try_from(capability(JOB, LEASE))?;
    let renewed = CapabilityToken::try_from(capability(JOB, LEASE + 1))?;
    let begin = within(
        "BeginUpload over mTLS",
        caller.begin_upload(job_request(
            BeginUploadRequest {
                job_id: JOB,
                attempt: ATTEMPT,
            },
            &original,
        )?),
    )
    .await?
    .into_inner();
    let target = plane.upload_target(&begin)?;

    let (cap, current) = watch::channel(original);
    let (entered, interrupted) = oneshot::channel();
    let (release, released) = oneshot::channel();
    fixture.storage.patch_faults([
        PatchFault::Disconnect(5),
        PatchFault::OffsetMismatch(3),
        PatchFault::Unauthorized {
            entered,
            release: released,
        },
    ]);
    let source = fixture.root.path().join(NAME);
    fs::write(&source, CONTENT)?;
    let upload = plane.upload_file(&target, NAME, &current, &source);
    let renew = async {
        interrupted
            .await
            .context("upload never tried to authenticate the next chunk")?;
        fixture.storage.require_lease(LEASE + 1);
        cap.send(renewed.clone())?;
        release
            .send(())
            .map_err(|()| anyhow::anyhow!("upload no longer awaits renewal"))
    };
    let (file, ()) = within("resume upload across transport and lease faults", async {
        tokio::try_join!(async { upload.await.map_err(anyhow::Error::from) }, renew)
    })
    .await?;

    let seen = fixture.storage.take_seen();
    assert!(
        seen.iter()
            .any(|request| request.method == Method::HEAD && request.lease == LEASE)
    );
    let offsets: Vec<_> = seen
        .iter()
        .filter(|request| request.name == NAME && request.method == Method::PATCH)
        .map(|request| (request.offset, request.lease))
        .collect();
    assert!(
        offsets.starts_with(&[
            (Some(0), LEASE),
            (Some(5), LEASE),
            (Some(8), LEASE),
            (Some(8), LEASE + 1),
        ]),
        "wrong resume offsets or credentials: {offsets:?}"
    );
    assert_eq!(fixture.storage.staged(JOB, ATTEMPT, NAME), CONTENT);
    let commit = within(
        "CommitResult authenticates the renewed lease and validates staged bytes",
        caller.commit_result(job_request(
            CommitResultRequest {
                job_id: JOB,
                attempt: ATTEMPT,
                lease_id: LEASE + 1,
                outcome: JobOutcome::Succeeded.into(),
                files: vec![(&file).into()],
                ..Default::default()
            },
            &renewed,
        )?),
    )
    .await?
    .into_inner();
    assert_eq!(commit.status(), CommitResultStatus::Accepted);
    Ok(())
}

#[tokio::test]
async fn session_requires_both_server_trust_and_a_client_identity() -> Result<()> {
    let mut fixture = Transport::start(120).await?;
    let unrelated = Pki::new();
    let ca = fixture.root.path().join("unrelated-ca.pem");
    fs::write(&ca, unrelated.ca)?;
    let real_ca = fixture.settings.gateway.ca_file.replace(ca);

    let mut client = fixture.client().await?.client().await?;
    assert!(
        open(&mut client).await.is_err(),
        "accepted an untrusted peer"
    );
    fixture.settings.gateway.ca_file = real_ca;

    let cert = fixture.settings.gateway.cert_file.take();
    let key = fixture.settings.gateway.key_file.take();
    let mut client = fixture.client().await?.client().await?;
    assert!(
        open(&mut client).await.is_err(),
        "accepted a missing client identity"
    );

    fixture.settings.gateway.cert_file = cert;
    fixture.settings.gateway.key_file = key;
    let mut client = fixture.client().await?.client().await?;
    let (_send, _receive) = open(&mut client).await?;
    assert_eq!(fixture.server.accept().await.access_generation, 3);
    Ok(())
}

#[tokio::test]
async fn project_inputs_use_attempt_credentials_and_return_exact_bytes() -> Result<()> {
    let fixture = Transport::start(120).await?;
    let client = fixture.client().await?;
    let cert = include_bytes!("../fixtures/project-certificate.pem");
    let key = support::project_public_key_armor();
    fixture.server.project_certificate(cert.to_vec());
    fixture.server.project_public_key(key.to_vec());
    let cap = CapabilityToken::try_from(capability(7, 42))?;

    let certificate = within(
        "project certificate RPC",
        client.project_certificate_client().await?.get(job_request(
            ProjectCertificateGetRequest {
                job_id: 7,
                attempt: 1,
            },
            &cap,
        )?),
    )
    .await?
    .into_inner();
    assert_eq!(&certificate.certificate_pem, cert);
    let public_key = within(
        "project public key RPC",
        client.project_public_key_client().await?.get(job_request(
            ProjectPublicKeyGetRequest {
                job_id: 7,
                attempt: 1,
            },
            &cap,
        )?),
    )
    .await?
    .into_inner();
    assert_eq!(public_key.public_key_armored, key);
    assert_eq!(fixture.server.certificate_requests(), [(7, 1, 1, 42)]);
    assert_eq!(fixture.server.public_key_requests(), [(7, 1, 1, 42)]);
    Ok(())
}

#[tokio::test]
async fn failed_early_refresh_keeps_a_valid_token_without_leaking_the_error_body() -> Result<()> {
    // A 61-second token has a 60-second early refresh margin.
    let mut fixture = Transport::start(61).await?;
    let gateway = fixture.client().await?;
    let (mut client, expires) = gateway.session_client().await?;
    let (_send, _receive) = open(&mut client).await?;
    let generation = fixture.server.accept().await.access_generation;

    fixture.idp.credentials.interrupt();
    sleep_until(expires - Duration::from_secs(60)).await;
    let (mut client, fallback_expires) = gateway.session_client().await?;
    assert_eq!(fallback_expires, expires);
    assert_eq!(fixture.idp.credentials.failures(), 1);
    let (_send, _receive) = open(&mut client).await?;
    assert_eq!(fixture.server.accept().await.access_generation, generation);

    let fresh = fixture.client().await?;
    let error = fresh
        .client()
        .await
        .err()
        .context("IdP failed without a cached token")?;
    let details = format!("{error:#}");
    assert!(details.contains("503"), "{details}");
    assert!(!details.contains("never-log-this-body"));
    assert!(!details.contains(SECRET));
    Ok(())
}

#[tokio::test]
async fn oidc_refresh_reads_the_replaced_secret_and_authorizes_a_new_session() -> Result<()> {
    const REPLACEMENT: &str = "rotated-test-secret";
    let mut fixture = Transport::start(61).await?;
    let gateway = fixture.client().await?;
    let (mut client, expires) = gateway.session_client().await?;
    let (_send, _receive) = open(&mut client).await?;
    let first = fixture.server.accept().await.access_generation;

    let replacement = fixture.root.path().join("replacement-secret");
    write_private(&replacement, REPLACEMENT);
    fs::rename(replacement, &fixture.settings.oidc.client_secret_file)?;
    fixture.idp.credentials.rotate(REPLACEMENT);
    sleep_until(expires - Duration::from_secs(60)).await;

    let (mut client, renewed_expiry) = gateway.session_client().await?;
    assert!(renewed_expiry > expires);
    let (_send, _receive) = open(&mut client).await?;
    assert!(fixture.server.accept().await.access_generation > first);
    Ok(())
}
