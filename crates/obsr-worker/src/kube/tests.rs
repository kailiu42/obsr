use std::{
    collections::BTreeMap,
    io::{self, Write as _},
    net::{SocketAddr, UdpSocket},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router, body,
    extract::{Request, State},
    http::header,
    response::{IntoResponse, Response},
    serve::Listener,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::{Digest as _, Md5};
use obsr_proto::{
    capability::{CAPABILITY_METADATA_KEY, CapabilityToken},
    worker::v1::{
        BeginUploadRequest, BeginUploadResponse, CancelMode, CommitResultRequest,
        CommitResultResponse, JobOutcome, ResolveInputsRequest, ResolveInputsResponse,
        ResourceGrant, ResultFile, SessionRequest, SessionResponse, SourceInput, StreamLogRequest,
        StreamLogResponse,
        worker_gateway_server::{WorkerGateway, WorkerGatewayServer},
    },
};
use obsr_scratch::protocol::{Id, Release, Reserve};
use prost::Message as _;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{
    Request as RpcRequest, Response as RpcResponse, Status, Streaming,
    transport::{Identity, Server, ServerTlsConfig},
};

use super::*;
use crate::{Runtime, cache::BinaryCache, config::WorkerConfig, gateway::Gateway, resources, slot};

const JOBS: &str = "/apis/batch/v1/namespaces/obsr-scratch-builds/jobs";
const PODS: &str = "/api/v1/namespaces/obsr-scratch-builds/pods";
const CONFIGMAPS: &str = "/api/v1/namespaces/obsr-scratch-builds/configmaps";
const SECRETS: &str = "/api/v1/namespaces/obsr-scratch-builds/secrets";
const TOKEN: &str = "fixture-projected-identity";
const ACCESS: &str = "fixture-access";
const CAPABILITY: &str = "obsrcap.fixture.lease";
const SECRET: &str = "fixture-secret";
const SLOT: u32 = 2;
const JOB_ID: u64 = 41;
const ATTEMPT: u32 = 2;
const FIRST_JOB: &str = "obsrb-29-2-0";
const BUILDINFO: &[u8] = br#"<buildinfo project="home:test" repository="standard" package="demo">
    <arch>x86_64</arch><file>demo.spec</file><config>Type: spec</config>
    <srcmd5>0123456789abcdef0123456789abcdef</srcmd5>
</buildinfo>"#;
const LIVE_LOG: &[u8] = b"build running\n";
const FINAL_LOG: &[u8] = b"final build bytes \xff\n";
const BOOT_ID: &str = "80feef34-b19d-4f4a-a8f5-aa9e49485ea8";
const DISK: u64 = 1 << 30;
const MEMORY: u64 = 512 << 20;

#[tokio::test]
async fn native_preflight_requires_reservation_and_erases_its_scratch() -> Result<()> {
    let api = Api::start().await?;
    let root = tempfile::tempdir()?;
    let config = api.config(root.path())?;
    let cfg = config.kubernetes.as_ref().context("Kubernetes settings")?;
    let controller = api.controller(cfg, root.path()).await?;
    timeout(Duration::from_secs(3), controller.preflight()).await??;
    let state = api.state.lock().expect("fake API state");
    assert_eq!(state.pod_polls[PREFLIGHT_JOB], 2);
    let scratch = state.scratch.as_ref().context("preflight reservation")?;
    assert_eq!(scratch.release_count, 1);
    assert!(scratch.revoked && !state.jobs.contains_key(PREFLIGHT_JOB));
    assert!(scratch::Attempt::load(&controller.root.join(".scratch-preflight"))?.is_none());
    Ok(())
}

#[tokio::test]
async fn restart_preserves_matching_reservation_and_refuses_unrecorded_owned_jobs() -> Result<()> {
    let api = Api::start().await?;
    let root = tempfile::tempdir()?;
    let config = api.config(root.path())?;
    let cfg = config.kubernetes.as_ref().context("Kubernetes settings")?;
    let initial = api.controller(cfg, root.path()).await?;
    const ORPHAN: &str = "obsrb-29-2-1";
    const FOREIGN: &str = "obsrb-2a-1-0";
    let mut assignment = assignment();
    initial.initialize(SLOT, &assignment)?;
    let mut progress = state::Progress::default();
    progress.started = true;
    progress.deadline = state::now() + 300;
    progress.save(&initial.slot_root(SLOT))?;
    seed_job(&api, &initial, progress.deadline, true).await?;
    assignment.lease_id = 11;
    initial.persist_lease(SLOT, assignment.lease_id)?;
    api.put(ORPHAN, "controller", "orphan-uid");
    api.put(FOREIGN, "another-controller", "foreign-uid");
    drop(initial);

    let restarted = api.controller(cfg, root.path()).await?;
    assert!(restarted.recover().await.is_err());
    {
        let mut state = api.state.lock().expect("fake API state");
        assert!(state.jobs.contains_key(FIRST_JOB));
        assert!(state.jobs.contains_key(FOREIGN));
        assert!(
            state.jobs.remove(ORPHAN).is_some(),
            "controller deleted an orphan without reservation evidence"
        );
    }
    assert_eq!(
        restarted.recover().await?,
        vec![(SLOT, assignment.clone(), true)],
        "restart did not restore the active slot, lease, and started state"
    );

    let runtime = runtime(config, restarted).await?;
    let (events, mut received) = mpsc::unbounded_channel();
    let recovered = slot::recover(runtime, SLOT, assignment, events);
    recovered.stop(CancelMode::Discard);
    let event = timeout(Duration::from_secs(3), received.recv())
        .await?
        .context("recovered slot closed before reporting cancellation")?;
    let slot::Event::Finished(slot, result) = event else {
        bail!("cancellation did not finish the slot without draining");
    };
    assert_eq!(
        (slot, result.job_id, result.attempt),
        (SLOT, JOB_ID, ATTEMPT)
    );
    assert_eq!(result.outcome(), JobOutcome::Failed);
    assert!(
        !result.committed,
        "a discarded Job attempted to publish results"
    );
    let state = api.state.lock().expect("fake API state");
    assert!(
        !state.jobs.contains_key(FIRST_JOB),
        "discard left the recovered Job running"
    );
    assert!(
        state.jobs.contains_key(FOREIGN),
        "discard touched an unrelated Job"
    );
    Ok(())
}

pub(super) fn native_config() -> Value {
    json!({
        "runtime":"obsr-scratch-userns",
        "profile_digest":format!("sha256:{}", "0".repeat(64)),
        "node_name":"native-node",
        "node_uid":"80feef34-b19d-4f4a-a8f5-aa9e49485ea7",
        "broker_url":"https://10.0.0.1:9443",
        "ca":"/ca.crt", "identity":"/identity.pem",
        "cpu_request_millis":500, "cpu_limit_millis":1000, "memory_bytes":536870912,
        "input_bytes":1073741824, "output_bytes":1073741824, "preflight_bytes":1073741824,
        "geometry":{"1073741824":{"length":1107296256,"free_blocks":200000,"inodes":65536,"journal_blocks":16384}}
    })
}

fn assignment() -> AssignJob {
    AssignJob {
        job_id: JOB_ID,
        attempt: ATTEMPT,
        lease_id: 10,
        grant: Some(ResourceGrant {
            charged: Some(ResourceVector {
                cpu_millis: 500,
                memory_bytes: MEMORY,
                disk_bytes: DISK,
            }),
            jobs: 1,
            cpu_limit_millis: 1000,
        }),
        ..Default::default()
    }
}

async fn seed_job(api: &Api, controller: &Controller, deadline: u64, released: bool) -> Result<()> {
    let mut attempt =
        controller
            .cfg
            .native
            .plan(&controller.cfg, FIRST_JOB.into(), Some(DISK), deadline);
    let id = Id::new_random();
    attempt.id = Some(id);
    let object = controller
        .create(
            "jobs",
            FIRST_JOB,
            &manifest::native_job(&controller.cfg, &job_spec(), &id.to_string()),
        )
        .await?;
    let release = Release {
        job_uid: uid(&object)?.to_owned(),
        pod_uid: "native-pod".into(),
        attempt_nonce: attempt.request.attempt_nonce,
        evidence_revision: Id::new_random(),
    };
    attempt.job_uid = Some(release.job_uid.clone());
    attempt.release = released.then(|| release.clone());
    attempt.save(&controller.slot_root(SLOT))?;
    api.state.lock().expect("fake API state").scratch = Some(ScratchState {
        request: attempt.request,
        id,
        accept_revoke: true,
        revoked: false,
        reserve_count: 0,
        release: Some(release),
        release_count: 0,
        released,
    });
    Ok(())
}

fn job_spec() -> manifest::JobSpec<'static> {
    manifest::JobSpec {
        name: FIRST_JOB,
        charged_cpu_millis: 500,
        cpu_limit_millis: 1000,
        memory_bytes: MEMORY,
        disk_bytes: DISK,
        deadline_seconds: 300,
    }
}

#[tokio::test]
async fn existing_job_without_scratch_intent_is_not_replaced_or_run() -> Result<()> {
    let execution = ExecutionFixture::start(Scenario::FetchInfra).await?;
    execution.api.put(FIRST_JOB, "controller", "unrecorded-uid");
    execution.report(JobOutcome::Badhost).await?;
    let cluster = execution.api.state.lock().expect("fake API state");
    assert!(cluster.jobs.contains_key(FIRST_JOB));
    assert!(cluster.scratch.is_none());
    assert!(cluster.created.is_empty());
    assert!(cluster.pod_polls.is_empty());
    Ok(())
}

#[tokio::test]
async fn scratch_discard_recovers_lost_reserve_and_retains_job_until_revoke_ack() -> Result<()> {
    let api = Api::start().await?;
    let root = tempfile::tempdir()?;
    let config = api.config(root.path())?;
    let configured = config.kubernetes.as_ref().context("Kubernetes settings")?;
    let controller = api.controller(configured, root.path()).await?;
    let mut intent = controller.cfg.native.plan(
        &controller.cfg,
        FIRST_JOB.to_owned(),
        Some(DISK),
        state::now() + 300,
    );
    let id = Id::new_random();
    api.state.lock().expect("fake API state").scratch = Some(ScratchState {
        request: intent.request.clone(),
        id,
        accept_revoke: false,
        revoked: false,
        reserve_count: 0,
        release: None,
        release_count: 0,
        released: false,
    });
    let assignment = assignment();
    controller.initialize(SLOT, &assignment)?;
    let path = controller.slot_root(SLOT);
    intent.save(&path)?;
    let runtime = runtime(config, controller).await?;
    let (job, cancel) = slot::Job::kube_fixture(
        Arc::clone(&runtime),
        SLOT,
        assignment,
        CapabilityToken::try_from(CAPABILITY.to_owned())?,
    );
    cancel.send_replace(CancelMode::Discard);
    let controller = runtime.kube.as_ref().context("controller")?;
    let (events, mut event) = mpsc::unbounded_channel();
    assert!(matches!(
        timeout(
            Duration::from_secs(3),
            controller.execute(&job, BUILDINFO, &events)
        )
        .await?,
        Completion::Discard
    ));
    let slot::Event::Drain(drain) = event.try_recv()? else {
        bail!("incomplete Kubernetes cleanup did not request a host drain");
    };
    assert_eq!(
        drain,
        slot::HostDrain {
            reason: "kube_cleanup",
            slot: SLOT,
            job_id: JOB_ID,
            attempt: ATTEMPT,
        }
    );
    let recovered = scratch::Attempt::load(&path)?.context("lost reply erased intent")?;
    assert_eq!(recovered.request, intent.request);
    assert_eq!(recovered.id, Some(id));
    assert!(controller.forget(SLOT).is_err());

    // Simulate a separately resumed cancellation after Kubernetes had created
    // the authorized Job, but before the controller's revoke was acknowledged.
    intent.id = Some(id);
    let object = controller
        .create(
            "jobs",
            FIRST_JOB,
            &manifest::native_job(&controller.cfg, &job_spec(), &id.to_string()),
        )
        .await?;
    intent.job_uid = Some(uid(&object)?.to_owned());
    intent.save(&path)?;
    assert!(matches!(
        timeout(
            Duration::from_secs(3),
            controller.execute(&job, BUILDINFO, &events)
        )
        .await?,
        Completion::Discard
    ));
    assert!(
        api.state
            .lock()
            .expect("fake API state")
            .jobs
            .contains_key(FIRST_JOB)
    );
    {
        let mut cluster = api.state.lock().expect("fake API state");
        let node = cluster.scratch.as_mut().context("fixture reservation")?;
        assert_eq!(
            node.reserve_count, 1,
            "restart changed the persisted reservation"
        );
        node.accept_revoke = true;
    }
    assert!(matches!(
        timeout(
            Duration::from_secs(3),
            controller.execute(&job, BUILDINFO, &events)
        )
        .await?,
        Completion::Discard
    ));
    assert!(
        !api.state
            .lock()
            .expect("fake API state")
            .jobs
            .contains_key(FIRST_JOB)
    );
    assert!(scratch::Attempt::load(&path)?.is_none());
    controller.forget(SLOT)?;
    Ok(())
}

#[tokio::test]
async fn revoked_scratch_rejects_late_success_and_recovery_cannot_publish_it() -> Result<()> {
    check_native_terminal(
        Scenario::ScratchLateSuccess,
        Some("kube_native_scratch_evidence"),
    )
    .await
}

#[tokio::test]
async fn native_sandbox_rejection_quarantines_but_recipe_failure_does_not() -> Result<()> {
    check_native_terminal(Scenario::NativeSandbox, Some("kube_native_preflight")).await?;
    check_native_terminal(Scenario::NativeRecipe, None).await
}

#[tokio::test]
async fn first_release_quarantines_only_confirmed_geometry_mismatch() -> Result<()> {
    check_native_terminal(
        Scenario::ScratchGeometry,
        Some("kube_native_scratch_geometry"),
    )
    .await?;
    check_native_terminal(Scenario::ScratchUnavailable, None).await?;
    check_native_terminal(Scenario::ScratchReleaseUnavailable, None).await
}

async fn check_native_terminal(scenario: Scenario, drain_reason: Option<&str>) -> Result<()> {
    let api = Api::start().await?;
    let root = tempfile::tempdir()?;
    let mut config = api.config(root.path())?;
    config.worker.hostarch = "x86_64".into();
    let controller = api
        .controller(config.kubernetes.as_ref().context("settings")?, root.path())
        .await?;
    let assignment = assignment();
    controller.initialize(SLOT, &assignment)?;
    let path = controller.slot_root(SLOT);
    let now = state::now();
    let mut progress = state::Progress::default();
    progress.began = now;
    progress.deadline = now + 300;
    let before_first_release = matches!(
        scenario,
        Scenario::ScratchGeometry
            | Scenario::ScratchUnavailable
            | Scenario::ScratchReleaseUnavailable
    );
    progress.started = !before_first_release;
    progress.last_log = now;
    progress.save(&path)?;
    seed_job(&api, &controller, progress.deadline, !before_first_release).await?;
    api.state.lock().expect("fake API state").scenario = Some(scenario);
    let runtime = runtime(config, controller).await?;
    let (job, _cancel) = slot::Job::kube_fixture(
        Arc::clone(&runtime),
        SLOT,
        assignment.clone(),
        CapabilityToken::try_from(CAPABILITY.to_owned())?,
    );
    let controller = runtime.kube.as_ref().context("controller")?;
    let (events, mut received) = mpsc::unbounded_channel();
    let run = || controller.execute_with_clock(&job, BUILDINFO, &events, || now, Duration::ZERO);
    let outcome = timeout(Duration::from_secs(3), run()).await?;
    let quarantine = drain_reason.is_some();
    assert_eq!(
        controller.native_quarantined(),
        quarantine,
        "{}",
        String::from_utf8_lossy(&fs::read(path.join(".build.log"))?)
    );
    if let Some(reason) = drain_reason {
        let slot::Event::Drain(drain) = received.try_recv()? else {
            bail!("native quarantine did not request a host drain");
        };
        assert_eq!(
            (drain.reason, drain.slot, drain.job_id, drain.attempt),
            (reason, SLOT, JOB_ID, ATTEMPT)
        );
    } else {
        assert!(!matches!(received.try_recv(), Ok(slot::Event::Drain(_))));
    }
    assert!(state::read_optional(&path, state::NATIVE_RESULT)?.is_none());
    if before_first_release {
        assert_eq!(
            api.state
                .lock()
                .expect("fake API state")
                .scratch
                .as_ref()
                .context("scratch fixture")?
                .release_count,
            u32::from(matches!(scenario, Scenario::ScratchReleaseUnavailable)),
        );
        assert_eq!(
            controller.initialize(SLOT + 1, &assignment).is_err(),
            quarantine
        );
    }
    match scenario {
        Scenario::ScratchReleaseUnavailable => {
            assert!(matches!(outcome, Completion::Discard));
            assert!(state::read_optional(&path, state::DISCARD)?.is_some());
        }
        Scenario::ScratchLateSuccess => {
            assert!(matches!(outcome, Completion::Discard));
            assert!(state::read_optional(&path, state::DISCARD)?.is_some());
            assert!(matches!(
                timeout(Duration::from_secs(3), run()).await?,
                Completion::Discard
            ));
            assert_eq!(
                api.state.lock().expect("fake API state").pod_polls[FIRST_JOB],
                2,
                "recovery must not read the late result again"
            );
        }
        Scenario::NativeRecipe
        | Scenario::NativeSandbox
        | Scenario::ScratchGeometry
        | Scenario::ScratchUnavailable => {
            let Completion::Report(report) = outcome else {
                bail!("expected terminal report")
            };
            let expected = if matches!(scenario, Scenario::NativeRecipe) {
                JobOutcome::Failed
            } else {
                JobOutcome::Badhost
            };
            assert_eq!(report.outcome, expected as i32);
        }
        _ => unreachable!("native terminal fixture only"),
    }
    Ok(())
}

#[tokio::test]
async fn all_native_recipe_formats_reach_the_reserved_pod() -> Result<()> {
    for (recipe, config, artifact) in [
        ("demo.spec", "Type: spec", "demo-1-1.x86_64.rpm"),
        ("demo.dsc", "Type: deb", "demo_1-1_amd64.deb"),
        ("PKGBUILD", "Type: arch", "demo-1-1-x86_64.pkg.tar.zst"),
        (
            "APKBUILD",
            "Type: apk\nBinarytype: apk\nRepotype: apk",
            "demo-1-r0.apk",
        ),
    ] {
        let execution = ExecutionFixture::start(Scenario::NativeSuccess(artifact)).await?;
        let source = SourceInput {
            name: recipe.into(),
            md5: "0".repeat(32),
            sha256: "0".repeat(64),
            size: 1,
            url: "https://storage.example.invalid/source".into(),
        };
        let revision = Md5::digest(format!("{}  {recipe}\n", source.md5).as_bytes());
        let buildinfo = std::str::from_utf8(BUILDINFO)?
            .replace("demo.spec", recipe)
            .replace("Type: spec", config)
            .replace("0123456789abcdef0123456789abcdef", &hex::encode(revision));
        state::atomic(
            &execution.job.root,
            "inputs.pb",
            &ResolveInputsResponse {
                sources: vec![source],
                binaries: Vec::new(),
            }
            .encode_to_vec(),
        )?;
        let Completion::Report(report) = execution.execute_buildinfo(buildinfo.as_bytes()).await?
        else {
            bail!("expected native recipe report for {recipe}");
        };
        assert_eq!(report.outcome, JobOutcome::Succeeded as i32, "{recipe}");
        assert_eq!(report.files[0].name, artifact);
        assert!(crate::pod::metadata_paths(&execution.job.root).contains_key("_buildenv"));
        assert!(scratch::Attempt::load(&execution.job.root)?.is_none());
        assert_eq!(
            state::read_optional(&execution.job.root, state::NATIVE_RESULT)?,
            Some(report.encode_to_vec()),
        );
        execution.assert_not_rebuilt(1);
    }
    Ok(())
}

#[tokio::test]
async fn pinned_node_pressure_reports_badhost_without_replacement() -> Result<()> {
    let execution = ExecutionFixture::start(Scenario::NodePressure).await?;
    execution.report(JobOutcome::Badhost).await?;
    execution.assert_not_rebuilt(1);
    Ok(())
}

#[tokio::test]
async fn image_pull_waits_five_minutes_without_replacing_the_pinned_node() -> Result<()> {
    let execution = ExecutionFixture::start(Scenario::ImagePull).await?;
    execution.report(JobOutcome::Badhost).await?;
    execution.assert_not_rebuilt(3);
    Ok(())
}

#[tokio::test]
async fn workload_disk_eviction_reports_disk_telemetry_without_rebuilding() -> Result<()> {
    let execution = ExecutionFixture::start(Scenario::DiskLimit).await?;
    let report = execution.report(JobOutcome::Failed).await?;
    assert_eq!(
        report.telemetry.and_then(|sample| sample.disk_evictions),
        Some(1)
    );
    execution.assert_not_rebuilt(1);
    Ok(())
}

#[tokio::test]
async fn fetch_infrastructure_failure_reports_badhost_without_rebuilding() -> Result<()> {
    let execution = ExecutionFixture::start(Scenario::FetchInfra).await?;
    execution.report(JobOutcome::Badhost).await?;
    execution.assert_not_rebuilt(1);
    Ok(())
}

#[tokio::test]
async fn transfer_infrastructure_failure_preserves_final_build_bytes_without_refetch() -> Result<()>
{
    let execution = ExecutionFixture::start(Scenario::TransferInfra).await?;
    execution.report(JobOutcome::Badhost).await?;
    execution.assert_not_rebuilt(5);
    let archived = fs::read(execution.job.root.join(".build.log"))?;
    assert!(
        archived.starts_with(&[LIVE_LOG, FINAL_LOG].concat()),
        "final build bytes were lost: {archived:?}"
    );
    assert_eq!(
        archived
            .windows(FINAL_LOG.len())
            .filter(|bytes| *bytes == FINAL_LOG)
            .count(),
        1
    );

    execution.report(JobOutcome::Badhost).await?;
    assert_eq!(
        fs::read(execution.job.root.join(".build.log"))?,
        archived,
        "resuming a terminal attempt changed the archived log"
    );
    let state = execution.api.state.lock().expect("fake API state");
    assert_eq!(
        state.build_log_requests,
        [(1, true), (2, false)],
        "follow while building, snapshot at the first transfer poll, and never refetch"
    );
    Ok(())
}

#[tokio::test]
async fn node_loss_during_transfer_does_not_start_another_upload_attempt() -> Result<()> {
    let execution = ExecutionFixture::start(Scenario::TransferNodeLoss).await?;
    execution.report(JobOutcome::Badhost).await?;
    execution.assert_not_rebuilt(5);
    Ok(())
}

#[tokio::test]
async fn fenced_transfer_discards_without_leaving_a_publishable_report() -> Result<()> {
    let execution = ExecutionFixture::start(Scenario::TransferFenced).await?;
    assert!(matches!(execution.execute().await?, Completion::Discard));
    assert!(state::read_optional(&execution.job.root, "result.pb")?.is_none());
    execution.assert_not_rebuilt(5);
    Ok(())
}

async fn runtime(config: WorkerConfig, controller: Controller) -> Result<Arc<Runtime>> {
    Ok(Arc::new(Runtime {
        yocto: None,
        plane: config.plane()?,
        gateway: Gateway::new(&config).await?,
        cache: BinaryCache::open(&config.cache).await?,
        resources: resources::Resources::fixture(
            ResourceVector::default(),
            ResourceVector::default(),
        ),
        cgroups: None,
        native_kvm: None,
        ready: watch::channel(false).0,
        kube: Some(controller),
        config,
    }))
}

struct ExecutionFixture {
    api: Api,
    job: slot::Job,
    _root: TempDir,
    _cancel: watch::Sender<CancelMode>,
}

impl ExecutionFixture {
    async fn start(scenario: Scenario) -> Result<Self> {
        let api = Api::start().await?;
        api.state.lock().expect("fake API state").scenario = Some(scenario);
        let root = tempfile::tempdir()?;
        let config = api.config(root.path())?;
        let cfg = config.kubernetes.as_ref().context("Kubernetes settings")?;
        let controller = api.controller(cfg, root.path()).await?;
        let assignment = assignment();
        controller.initialize(SLOT, &assignment)?;
        if matches!(
            scenario,
            Scenario::TransferInfra
                | Scenario::TransferNodeLoss
                | Scenario::TransferFenced
                | Scenario::NativeSuccess(_)
        ) {
            let mut progress = state::Progress::default();
            progress.began = api.state.lock().expect("fake API state").now;
            progress.deadline = progress.began + 900;
            progress.last_log = progress.began;
            progress.save(&controller.slot_root(SLOT))?;
            seed_job(&api, &controller, progress.deadline, true).await?;
        }
        let runtime = runtime(config, controller).await?;
        let cap = CapabilityToken::try_from(CAPABILITY.to_owned())?;
        let (job, cancel) = slot::Job::kube_fixture(runtime, SLOT, assignment, cap);
        Ok(Self {
            api,
            job,
            _root: root,
            _cancel: cancel,
        })
    }

    async fn execute(&self) -> Result<Completion> {
        self.execute_buildinfo(BUILDINFO).await
    }

    async fn execute_buildinfo(&self, buildinfo: &[u8]) -> Result<Completion> {
        let controller = self
            .job
            .runtime
            .kube
            .as_ref()
            .context("Kubernetes controller")?;
        let (events, _received) = mpsc::unbounded_channel();
        timeout(
            Duration::from_secs(3),
            controller.execute_with_clock(
                &self.job,
                buildinfo,
                &events,
                || self.api.state.lock().expect("fake API state").now,
                Duration::ZERO,
            ),
        )
        .await
        .context("Kubernetes fixture did not finish")
    }

    async fn report(&self, expected: JobOutcome) -> Result<Report> {
        let Completion::Report(report) = self.execute().await? else {
            bail!("expected a report with {expected:?}");
        };
        assert_eq!(JobOutcome::try_from(report.outcome)?, expected);
        assert!(
            report.files.is_empty(),
            "failed attempt has publishable artifacts"
        );
        assert_eq!(
            fs::read(self.job.root.join("result.pb"))?,
            report.encode_to_vec(),
            "terminal disposition was not persisted"
        );
        Ok(report)
    }

    fn assert_not_rebuilt(&self, expected_polls: usize) {
        let state = self.api.state.lock().expect("fake API state");
        assert_eq!(
            state.created.len(),
            1,
            "terminal attempt scheduled another Job"
        );
        assert_eq!(state.created[0], FIRST_JOB);
        assert!(state.jobs.is_empty(), "terminal Job was left behind");
        assert_eq!(
            state.pod_polls.get(FIRST_JOB),
            Some(&expected_polls),
            "test did not observe the terminal Pod snapshot"
        );
    }
}

#[derive(Clone, Copy)]
enum Scenario {
    NodePressure,
    ImagePull,
    DiskLimit,
    FetchInfra,
    TransferInfra,
    TransferNodeLoss,
    TransferFenced,
    ScratchLateSuccess,
    NativeSandbox,
    NativeRecipe,
    NativeSuccess(&'static str),
    ScratchGeometry,
    ScratchUnavailable,
    ScratchReleaseUnavailable,
}

#[derive(Default)]
struct Cluster {
    jobs: BTreeMap<String, Value>,
    companions: BTreeMap<String, Value>,
    created: Vec<String>,
    pod_polls: BTreeMap<String, usize>,
    build_log_requests: Vec<(usize, bool)>,
    scenario: Option<Scenario>,
    now: u64,
    scratch: Option<ScratchState>,
}

struct ScratchState {
    request: Reserve,
    id: Id,
    accept_revoke: bool,
    revoked: bool,
    reserve_count: u32,
    release: Option<Release>,
    release_count: u32,
    released: bool,
}

impl ScratchState {
    fn evidence(&self, release: &Release) -> Value {
        let evidence: Vec<_> = ["D", "I", "A"].into_iter().enumerate().map(|(idx, role)| json!({
            "reservationID":self.id, "attemptNonce":self.request.attempt_nonce,
            "jobUID":release.job_uid, "podUID":release.pod_uid, "nodeUID":self.request.node_uid,
            "bootID":BOOT_ID, "profileDigest":self.request.profile_digest, "role":role,
            "lvUUID":format!("AIx2a{idx}-kK2J-CrCi-OvCQ-LNWJ-C2Ru-C8Of5O"),
            "fsUUID":format!("80feef34-b19d-4f4a-a8f5-aa9e49485ea{idx}"),
            "length":"1107296256", "bytes":self.request.d, "blockSize":"4096",
            "freeBlocks":"200000", "inodes":"65536", "journalBlocks":"16384",
            "mountMode":"userns-idmapped-ext4", "mountID":(202+idx).to_string(),
            "major":"253", "minor":(11+idx).to_string(),
            "readOnly":role=="I" && self.request.job_name != PREFLIGHT_JOB,
            "expiry":self.request.expiry,
        })).collect();
        json!({
            "status": if self.released { "ReleasedForRun" } else { "Published" },
            "jobUID":release.job_uid, "podUID":release.pod_uid,
            "evidenceRevision":release.evidence_revision,"consumed":self.released,"evidence":evidence
        })
    }
}

struct Api {
    state: Arc<Mutex<Cluster>>,
    account: TempDir,
    address: SocketAddr,
    gateway: SocketAddr,
    task: JoinHandle<()>,
    gateway_task: JoinHandle<()>,
}

impl Api {
    async fn start() -> Result<Self> {
        // Route lookup chooses an assigned non-loopback address without sending any traffic.
        // The projected-account client intentionally rejects loopback service addresses.
        let route = UdpSocket::bind("0.0.0.0:0")?;
        route
            .connect("192.0.2.1:9")
            .context("find local Kubernetes fixture address")?;
        let tcp = TcpListener::bind((route.local_addr()?.ip(), 0)).await?;
        let address = tcp.local_addr()?;
        let account = tempfile::tempdir()?;
        let mut ca = CertificateParams::default();
        ca.distinguished_name
            .push(DnType::CommonName, "OBSR Kubernetes test CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate()?;
        fs::write(
            account.path().join("ca.crt"),
            ca.self_signed(&ca_key)?.pem(),
        )?;
        fs::write(account.path().join("namespace"), "controller-system\n")?;
        fs::write(account.path().join("token"), TOKEN)?;
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec![address.ip().to_string()])?
            .signed_by(&key, &Issuer::new(ca, ca_key))?;
        #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        // Tonic also needs an explicit process default when both providers are enabled.
        let _ = provider.clone().install_default();
        let tls = ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
        let listener = Https {
            tcp,
            tls: TlsAcceptor::from(Arc::new(tls)),
        };
        let grpc = TcpListener::bind((address.ip(), 0)).await?;
        let gateway = grpc.local_addr()?;
        let grpc_tls =
            ServerTlsConfig::new().identity(Identity::from_pem(cert.pem(), key.serialize_pem()));
        let mut server = Server::builder().tls_config(grpc_tls)?;
        let gateway_task = tokio::spawn(async move {
            server
                .add_service(WorkerGatewayServer::new(ExecutionGateway))
                .serve_with_incoming(TcpListenerStream::new(grpc))
                .await
                .expect("serve fake worker gateway");
        });
        fs::OpenOptions::new()
            .mode(0o600)
            .write(true)
            .create_new(true)
            .open(account.path().join("secret"))?
            .write_all(SECRET.as_bytes())?;
        let state = Arc::new(Mutex::new(Cluster {
            now: state::now(),
            ..Default::default()
        }));
        let issuer = format!("https://{address}/issuer");
        let app = Router::new()
            .route(
                "/issuer/.well-known/openid-configuration",
                axum::routing::get(move || async move {
                    Json(json!({"token_endpoint": format!("{issuer}/token"), "issuer": issuer}))
                }),
            )
            .route("/issuer/token", axum::routing::post(oidc_token))
            .fallback(request)
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve fake Kubernetes API");
        });
        Ok(Self {
            state,
            account,
            address,
            gateway,
            task,
            gateway_task,
        })
    }

    fn config(&self, root: &Path) -> Result<WorkerConfig> {
        let ca = self.account.path().join("ca.crt");
        Ok(serde_json::from_value(json!({
            "worker": {"id": "test-controller", "pool": "test", "hostarch": "x86_64"},
            "gateway": {"url": format!("https://{}", self.gateway), "ca_file": ca},
            "oidc": {
                "issuer": format!("https://{}/issuer", self.address),
                "client_id": "test",
                "client_secret_file": self.account.path().join("secret"),
                "ca_file": ca
            },
            "storage": {"trusted_origins": ["https://storage.example.invalid"], "ca_file": ca},
            "build": {"root_dir": root, "vm_type": "kube"},
            "cache": {"dir": root.join("cache")},
            "kubernetes": {
                "namespace": scratch::NAMESPACE,
                "owner": "controller",
                "image": format!("registry.example.invalid/worker@sha256:{}", "1".repeat(64)),
                "apparmor_profile": "obsr-pod-build",
                "storage_ip": "192.0.2.10",
                "storage_hostname": "storage.example.invalid",
                "node_selector": {"obsr.io.node-restriction.kubernetes.io/build": "true"},
                "native": native_config()
            }
        }))?)
    }

    async fn controller(&self, cfg: &Kubernetes, root: &Path) -> Result<Controller> {
        let client = Client::from_projected_account(self.address, self.account.path(), |ns| {
            ns != cfg.namespace
        })
        .await?;
        let roots =
            reqwest::Certificate::from_pem_bundle(&fs::read(self.account.path().join("ca.crt"))?)?;
        let broker = scratch::Scratch::fixture(
            reqwest::Client::builder()
                .no_proxy()
                .tls_certs_only(roots)
                .build()?,
            Url::parse(&format!("https://{}", self.address))?,
        );
        Controller::with_broker(cfg, root.to_owned(), client, broker).await
    }

    fn put(&self, name: &str, owner: &str, uid: &str) {
        self.state.lock().expect("fake API state").jobs.insert(
            name.to_owned(),
            json!({"metadata": {"name": name, "labels": {(OWNER): owner}, "uid": uid}}),
        );
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        self.task.abort();
        self.gateway_task.abort();
    }
}

async fn oidc_token(headers: axum::http::HeaderMap, form: String) -> Response {
    let expected = format!("Basic {}", STANDARD.encode(format!("test:{SECRET}")));
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some(expected.as_str())
        || !url::form_urlencoded::parse(form.as_bytes())
            .any(|(key, value)| key == "grant_type" && value == "client_credentials")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({"access_token": ACCESS, "token_type": "Bearer", "expires_in": 120})).into_response()
}

struct ExecutionGateway;

impl ExecutionGateway {
    fn authorized<T>(request: &RpcRequest<T>, job: u64, attempt: u32) -> bool {
        let metadata = request.metadata();
        (job, attempt) == (JOB_ID, ATTEMPT)
            && metadata
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                == Some(ACCESS)
            && metadata
                .get(CAPABILITY_METADATA_KEY)
                .and_then(|value| value.to_str().ok())
                == Some(CAPABILITY)
    }
}

#[tonic::async_trait]
impl WorkerGateway for ExecutionGateway {
    type SessionStream = ReceiverStream<Result<SessionResponse, Status>>;

    async fn session(
        &self,
        _: RpcRequest<Streaming<SessionRequest>>,
    ) -> Result<RpcResponse<Self::SessionStream>, Status> {
        Err(Status::unimplemented(
            "controller does not initiate sessions directly",
        ))
    }

    async fn stream_log(
        &self,
        _: RpcRequest<Streaming<StreamLogRequest>>,
    ) -> Result<RpcResponse<StreamLogResponse>, Status> {
        Err(Status::unimplemented(
            "controller does not stream logs directly",
        ))
    }

    async fn resolve_inputs(
        &self,
        request: RpcRequest<ResolveInputsRequest>,
    ) -> Result<RpcResponse<ResolveInputsResponse>, Status> {
        if !Self::authorized(
            &request,
            request.get_ref().job_id,
            request.get_ref().attempt,
        ) {
            return Err(Status::unauthenticated("unexpected input request identity"));
        }
        Ok(RpcResponse::new(ResolveInputsResponse::default()))
    }

    async fn begin_upload(
        &self,
        request: RpcRequest<BeginUploadRequest>,
    ) -> Result<RpcResponse<BeginUploadResponse>, Status> {
        if !Self::authorized(
            &request,
            request.get_ref().job_id,
            request.get_ref().attempt,
        ) {
            return Err(Status::unauthenticated(
                "unexpected upload request identity",
            ));
        }
        Ok(RpcResponse::new(BeginUploadResponse {
            upload_url: "https://storage.example.invalid/upload".to_owned(),
            expires_at: state::now() + 120,
            max_chunk_bytes: 4096,
        }))
    }

    async fn commit_result(
        &self,
        _: RpcRequest<CommitResultRequest>,
    ) -> Result<RpcResponse<CommitResultResponse>, Status> {
        Err(Status::unimplemented(
            "controller does not publish results directly",
        ))
    }
}

struct Https {
    tcp: TcpListener,
    tls: TlsAcceptor,
}

impl Listener for Https {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, address) = Listener::accept(&mut self.tcp).await;
            if let Ok(Ok(stream)) = timeout(Duration::from_secs(1), self.tls.accept(tcp)).await {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

async fn request(State(state): State<Arc<Mutex<Cluster>>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    if path.starts_with("/v1/reservations") {
        let bytes = match body::to_bytes(body, 16 * 1024).await {
            Ok(bytes) => bytes,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        let mut cluster = state.lock().expect("fake API state");
        if parts.headers.contains_key(header::AUTHORIZATION) {
            return StatusCode::FORBIDDEN.into_response();
        }
        if parts.method == Method::POST && path == "/v1/reservations" && cluster.scratch.is_none() {
            let Ok(request) = serde_json::from_slice(&bytes) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            cluster.scratch = Some(ScratchState {
                request,
                id: Id::new_random(),
                accept_revoke: true,
                revoked: false,
                reserve_count: 0,
                release: None,
                release_count: 0,
                released: false,
            });
        }
        let empty = cluster
            .scratch
            .as_ref()
            .is_none_or(|node| !cluster.jobs.contains_key(&node.request.job_name));
        let scenario = cluster.scenario;
        let Some(node) = &mut cluster.scratch else {
            return StatusCode::NOT_FOUND.into_response();
        };
        return match (parts.method, path) {
            (Method::POST, "/v1/reservations")
                if serde_json::from_slice::<Reserve>(&bytes)
                    .is_ok_and(|body| body == node.request) =>
            {
                node.reserve_count += 1;
                Json(json!({"reservationID":node.id})).into_response()
            }
            (Method::DELETE, path) if path == format!("/v1/reservations/{}", node.id) => {
                if node.accept_revoke {
                    node.revoked = true;
                    StatusCode::NO_CONTENT.into_response()
                } else {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"code":"unavailable"})),
                    )
                        .into_response()
                }
            }
            (Method::GET, path)
                if path == format!("/v1/reservations/{}", node.id) && node.revoked && empty =>
            {
                Json(json!({"status":"Erased","jobUID":null,"podUID":null,
                    "evidenceRevision":null,"consumed":false,"evidence":[]}))
                .into_response()
            }
            (Method::GET, path) if path == format!("/v1/reservations/{}", node.id) && node.revoked => {
                Json(json!({"status":"Revoking","jobUID":format!("{FIRST_JOB}-uid"),"podUID":"native-pod",
                    "evidenceRevision":null,"consumed":true,"evidence":[]}))
                .into_response()
            }
            (Method::GET, path) if path == format!("/v1/reservations/{}", node.id) && node.release.is_some() => {
                if matches!(scenario, Some(Scenario::ScratchUnavailable)) {
                    return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"code":"unavailable"}))).into_response();
                }
                let mut evidence = node.evidence(node.release.as_ref().expect("release fixture"));
                if matches!(scenario, Some(Scenario::ScratchGeometry)) {
                    evidence["evidence"][0]["length"] = json!("1107292160");
                }
                Json(evidence).into_response()
            }
            (Method::PUT, path) if path == format!("/v1/reservations/{}/job", node.id) => {
                let Ok(body) = serde_json::from_slice::<Value>(&bytes) else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                let Some(job_uid) = body["jobUID"].as_str() else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                let release = node.release.get_or_insert_with(|| Release {
                    job_uid: job_uid.into(),
                    pod_uid: "native-pod".into(),
                    attempt_nonce: node.request.attempt_nonce,
                    evidence_revision: Id::new_random(),
                });
                if release.job_uid != job_uid {
                    return StatusCode::CONFLICT.into_response();
                }
                StatusCode::NO_CONTENT.into_response()
            }
            (Method::POST, path) if path == format!("/v1/reservations/{}/release", node.id) => {
                node.release_count += 1;
                if serde_json::from_slice::<Release>(&bytes).ok().as_ref() != node.release.as_ref() {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                if matches!(scenario, Some(Scenario::ScratchReleaseUnavailable)) {
                    return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"code":"unavailable"}))).into_response();
                }
                node.released = true;
                StatusCode::NO_CONTENT.into_response()
            }
            _ => StatusCode::BAD_REQUEST.into_response(),
        };
    }
    if parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        != Some(TOKEN)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let body = if matches!(parts.method, Method::POST | Method::DELETE | Method::PATCH) {
        let Ok(bytes) = body::to_bytes(body, 256 * 1024).await else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Ok(json) = serde_json::from_slice(&bytes) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        json
    } else {
        Value::Null
    };
    let mut cluster = state.lock().expect("fake API state");
    let selector = parts.uri.query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == "labelSelector")
            .map(|(_, selector)| selector)
    });
    match (parts.method, parts.uri.path()) {
        (Method::GET, "/version") => Json(json!({"major": "1", "minor": "36+"})).into_response(),
        (Method::GET, JOBS) => {
            if selector.as_deref() != Some("obsr.build/owner=controller") {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let owned: Vec<_> = cluster
                .jobs
                .values()
                .filter(|job| job["metadata"]["labels"][OWNER] == "controller")
                .collect();
            Json(json!({"kind": "JobList", "items": owned})).into_response()
        }
        (Method::POST, JOBS) if parts.uri.query() == Some("dryRun=All") => {
            let requested = &body["spec"]["template"]["spec"]["volumes"][0]["csi"]["volumeAttributes"]
                ["reservationID"];
            if cluster
                .scratch
                .as_ref()
                .is_none_or(|node| *requested != node.id.to_string())
            {
                StatusCode::FORBIDDEN.into_response()
            } else {
                Json(body).into_response()
            }
        }
        (Method::POST, JOBS) => {
            let Some(name) = body["metadata"]["name"].as_str() else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            if cluster.jobs.contains_key(name) {
                return StatusCode::CONFLICT.into_response();
            }
            let name = name.to_owned();
            let mut body = body;
            cluster.created.push(name.clone());
            body["metadata"]["uid"] = json!(format!("{name}-uid"));
            let response = Json(&body).into_response();
            cluster.jobs.insert(name, body);
            response
        }
        (Method::GET, PODS) => {
            let Some(job) = selector
                .as_deref()
                .and_then(|selector| selector.strip_prefix("batch.kubernetes.io/job-name="))
                .and_then(|selector| selector.strip_suffix(",obsr.build/owner=controller"))
            else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            cluster.pod(job)
        }
        (Method::GET, "/api/v1/nodes/native-node") => Json(json!({
            "metadata":{"name":"native-node","uid":"80feef34-b19d-4f4a-a8f5-aa9e49485ea7"},
            "status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"bootID":BOOT_ID}}
        }))
        .into_response(),
        (Method::GET, path) if path.starts_with(PODS) && path.ends_with("/log") => {
            let Some(pod) = path
                .strip_prefix(PODS)
                .and_then(|path| path.strip_prefix('/'))
                .and_then(|path| path.strip_suffix("/log"))
            else {
                return StatusCode::NOT_FOUND.into_response();
            };
            cluster.logs(pod, parts.uri.query().unwrap_or_default())
        }
        (method, path) if path.starts_with(CONFIGMAPS) || path.starts_with(SECRETS) => {
            cluster.companion(method, path, body)
        }
        (method, path) => {
            let Some(job) = path
                .strip_prefix(JOBS)
                .and_then(|path| path.strip_prefix('/'))
            else {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            };
            let Some(existing) = cluster.jobs.get(job) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            match method {
                Method::GET => Json(existing).into_response(),
                Method::DELETE
                    if body["propagationPolicy"] == "Foreground"
                        && body["preconditions"]["uid"] == existing["metadata"]["uid"]
                        && cluster.scratch.as_ref().is_none_or(|node| node.revoked) =>
                {
                    cluster.jobs.remove(job);
                    for collection in [CONFIGMAPS, SECRETS] {
                        cluster.companions.remove(&format!("{collection}/{job}"));
                    }
                    Json(json!({"status": "Success"})).into_response()
                }
                Method::DELETE => StatusCode::CONFLICT.into_response(),
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            }
        }
    }
}

impl Cluster {
    fn pod(&mut self, job: &str) -> Response {
        let Some(object) = self.jobs.get(job) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let uid = &object["metadata"]["uid"];
        let Some(scratch) = &mut self.scratch else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let poll = self.pod_polls.entry(job.to_owned()).or_default();
        *poll += 1;
        let result = |status| {
            Json(json!({"kind": "PodList", "items": [{
                "metadata": {"name": job, "uid":"native-pod", "ownerReferences": [{"kind": "Job", "uid": uid}]},
                "spec": {"nodeName": "native-node", "runtimeClassName":"obsr-scratch-userns"},
                "status": status
            }]}))
            .into_response()
        };
        if job == PREFLIGHT_JOB {
            return result(
                json!({"phase": if scratch.released { "Succeeded" } else { "Pending" }}),
            );
        }
        let companions_ready = [CONFIGMAPS, SECRETS].into_iter().all(|collection| {
            self.companions
                .get(&format!("{collection}/{job}"))
                .is_some_and(|companion| companion["metadata"]["ownerReferences"][0]["uid"] == *uid)
        });
        if !companions_ready {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let Some(scenario) = self.scenario else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let status = match scenario {
            Scenario::NodePressure => node_pressure(),
            Scenario::DiskLimit => json!({
                "phase": "Failed", "reason": "Evicted",
                "message": "Container build exceeded its local ephemeral storage limit \"4Gi\"."
            }),
            Scenario::ImagePull => {
                // The controller sees elapsed times of 0, 299, and 300 seconds
                // before it can fail the pinned attempt.
                self.now += match *poll {
                    1 => 299,
                    2 => 1,
                    _ => 0,
                };
                json!({
                    "phase": "Pending",
                    "initContainerStatuses": [{"name": "fetch", "state": {
                        "waiting": {"reason": "ImagePullBackOff"}
                    }}]
                })
            }
            Scenario::FetchInfra => json!({
                "phase": "Failed", "initContainerStatuses": [terminated("fetch", 72)]
            }),
            Scenario::ScratchLateSuccess if *poll == 1 => json!({
                "phase":"Running", "initContainerStatuses":[terminated("build", 0)],
                "containerStatuses":[{"name":"transfer","state":{"running":{}}}]
            }),
            Scenario::ScratchLateSuccess | Scenario::NativeRecipe | Scenario::NativeSuccess(_) => {
                json!({
                    "phase":"Succeeded", "initContainerStatuses":[terminated("build", 0)],
                    "containerStatuses":[terminated("transfer", 0)]
                })
            }
            Scenario::NativeSandbox => json!({
                "phase":"Failed", "initContainerStatuses":[terminated("build", crate::pod::NATIVE_PREFLIGHT_EXIT_CODE)]
            }),
            Scenario::ScratchGeometry
            | Scenario::ScratchUnavailable
            | Scenario::ScratchReleaseUnavailable => json!({"phase":"Pending"}),
            _ if *poll == 1 => json!({
                "phase": "Pending", "initContainerStatuses": [{"name": "build", "state": {"running": {}}}]
            }),
            _ if *poll <= 4 => json!({
                "phase": "Running", "initContainerStatuses": [terminated("build", 0)],
                "containerStatuses": [{"name": "transfer", "state": {"running": {}}}]
            }),
            Scenario::TransferNodeLoss => node_pressure(),
            Scenario::TransferInfra | Scenario::TransferFenced => json!({
                "phase": "Failed", "initContainerStatuses": [terminated("build", 0)],
                "containerStatuses": [terminated("transfer", if matches!(scenario, Scenario::TransferInfra) { 72 } else { 73 })]
            }),
        };
        if matches!(scenario, Scenario::ScratchLateSuccess) && *poll == 2 {
            scratch.revoked = true;
        }
        result(status)
    }

    fn companion(&mut self, method: Method, path: &str, mut body: Value) -> Response {
        match method {
            Method::POST if [CONFIGMAPS, SECRETS].contains(&path) => {
                let Some(name) = body["metadata"]["name"].as_str() else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                let path = format!("{path}/{name}");
                if self.companions.contains_key(&path) {
                    return StatusCode::CONFLICT.into_response();
                }
                body["metadata"]["resourceVersion"] = json!("1");
                let response = Json(&body).into_response();
                self.companions.insert(path, body);
                response
            }
            Method::GET => self.companions.get(path).map_or_else(
                || StatusCode::NOT_FOUND.into_response(),
                |body| Json(body).into_response(),
            ),
            Method::PATCH => {
                let Some(existing) = self.companions.get_mut(path) else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                if body["metadata"]["resourceVersion"] != existing["metadata"]["resourceVersion"] {
                    return StatusCode::CONFLICT.into_response();
                }
                existing["data"] = body["data"].take();
                Json(existing).into_response()
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    }

    fn logs(&mut self, pod: &str, query: &str) -> Response {
        let mut container = None;
        let mut follow = None;
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "container" => container = Some(value),
                "follow" => follow = value.parse::<bool>().ok(),
                _ => {}
            }
        }
        if container.as_deref() == Some("transfer") {
            let report = match self.scenario {
                Some(Scenario::NativeRecipe) => Report::failure(JobOutcome::Failed),
                Some(Scenario::NativeSuccess(artifact)) => Report {
                    outcome: JobOutcome::Succeeded as i32,
                    files: vec![ResultFile {
                        name: artifact.into(),
                        sha256: "0".repeat(64),
                        md5: "0".repeat(32),
                        size: 1,
                    }],
                    telemetry: None,
                },
                _ => return StatusCode::BAD_REQUEST.into_response(),
            };
            return format!(
                "OBSR_WORKER_RESULT_V1 {}\n",
                STANDARD.encode(report.encode_to_vec())
            )
            .into_response();
        }
        let (Some("build"), Some(follow)) = (container.as_deref(), follow) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Some(&poll) = self.pod_polls.get(pod) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        self.build_log_requests.push((poll, follow));
        if !matches!(
            self.scenario,
            Some(
                Scenario::TransferInfra
                    | Scenario::TransferFenced
                    | Scenario::TransferNodeLoss
                    | Scenario::ScratchLateSuccess
                    | Scenario::NativeSandbox
                    | Scenario::NativeRecipe
                    | Scenario::NativeSuccess(_)
            )
        ) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let mut frames = format!("OBSR_WORKER_LOG_V1 0 {}\n", STANDARD.encode(LIVE_LOG));
        if !follow {
            use std::fmt::Write as _;
            writeln!(
                frames,
                "OBSR_WORKER_LOG_V1 {} {}",
                LIVE_LOG.len(),
                STANDARD.encode(FINAL_LOG)
            )
            .expect("write log frame");
        }
        frames.into_response()
    }
}

fn node_pressure() -> Value {
    json!({
        "phase": "Failed", "reason": "Evicted",
        "message": "The node was low on resource: ephemeral-storage."
    })
}

fn terminated(name: &str, code: i32) -> Value {
    json!({
        "name": name,
        "state": {"terminated": {
            "exitCode": code,
            "reason": if code == 0 { "Completed" } else { "Error" }
        }}
    })
}
