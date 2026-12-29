#![cfg(feature = "testing")]

use std::{sync::Arc, time::Duration};

use anyhow::Context;
use obsr_buildrecipe::prjconf::{BuildConfigContext, ConfigLayer, concat_configs_for_arches};
use obsr_db::build::binaries::{
    BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository, FullChange,
    FullEntry, PgBinaries,
};
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, CancelMode, JobLease, NewBuildJob, PgBuildJobs,
};
use obsr_db::build::{Target, resolve_target};
use obsr_db::pool::Db;
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::revisions::{
    NewRevision, PgSources, PseudoEntry, SourceRepository, TreeEntry,
};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_dispatcher::ManualClock;
use obsr_dispatcher::testing::{
    FakeWorker, FaultLiveness, JobFixture, Loopback, WORKER_BEARER, gateway, hello, rpc_request,
    settings,
};
use obsr_model::types::{Attempt, IsolationPolicy, JobId, Producer, Prpa, ResourcePolicy, Rev};
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::recipe_check::RecipeCheckFormat;
use obsr_proto::worker::v1::worker_gateway_client::WorkerGatewayClient;
use obsr_proto::worker::v1::{
    AssignJob, BeginUploadRequest, BinaryInput, ExecutionClass, Hello, Ready, ResolveInputsRequest,
    ResourceVector, SourceInput, session_request, session_response,
};
use obsr_proto::{PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION};
use obsr_storage_client::v1::MAX_UPLOAD_CHUNK_BYTES;
use time::OffsetDateTime;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tonic::transport::Channel;

const TREE: &str = "0123456789abcdef0123456789abcdef";
const PIN: &str = "5d41402abc4b2a76b9719d911017c592";
const CURRENT: &str = "fedcba9876543210fedcba9876543210";
const OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PIN_SHA: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const CURRENT_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[tokio::test]
async fn resolves_pinned_and_current_inputs_through_their_external_shards() -> anyhow::Result<()> {
    resolve_fixture("", "rpm", false).await
}

#[tokio::test]
async fn resolves_the_pinned_service_output_from_its_source_project_not_head() -> anyhow::Result<()>
{
    resolve_fixture("", "rpm", true).await
}

#[tokio::test]
async fn resolves_inputs_from_the_same_macro_config_sent_to_workers() -> anyhow::Result<()> {
    let context = BuildConfigContext {
        project: "Source:Upstream",
        repository: "standard",
        instance_name: "",
        vendor_project: "Source:Upstream",
        download_url: None,
    };
    for (config, suffix) in [
        ("%define recipe deb\nType: %{recipe}\n", "deb"),
        (
            "%if 0%{?_obs_feature_exclude_cpu_constraints}\nType: spec\n%endif\n",
            "rpm",
        ),
    ] {
        let text = concat_configs_for_arches(
            &context,
            &[ConfigLayer {
                project: context.project,
                repository: context.repository,
                config,
            }],
            [b"x86_64".as_slice()],
        );
        resolve_fixture(&format!("<config>{text}</config>"), suffix, false).await?;
    }
    Ok(())
}

#[tokio::test]
async fn resolves_only_the_configured_format_and_pinned_producer() -> anyhow::Result<()> {
    resolve_fixture("<config>Type: dsc</config>", "deb", false).await?;
    resolve_fixture("<config>Preinstall: pacman</config>", "pkg.tar.zst", false).await
}

#[tokio::test]
async fn resolves_exact_apk_inputs_or_rejects_a_stale_pin() -> anyhow::Result<()> {
    resolve_fixture(
        "<config>Preinstall: apk-tools\nRepotype: apk</config>",
        "apk",
        false,
    )
    .await
}

#[tokio::test]
async fn startup_rpms_require_exact_objects_before_and_after_offer() -> anyhow::Result<()> {
    const TAR_RPM: &str = "obs-service-tar#1.rpm";
    const XZ_RPM: &str = "xz-5.4-1.x86_64.rpm";
    const PRODUCER: &str = "tar-producer:flavor";

    let db = TestDb::start().await;
    let jobs = JobFixture::seed(db.db()).await?;
    store_source(db.db(), false).await?;
    let near = repository(db.db(), "Repo:Near", "https://near.test/cache/near/").await?;
    let far = repository(db.db(), "Repo:Far", "https://far.test/cache/far/").await?;
    let tar = |sha256| file("obs-service-tar", TAR_RPM, PIN, sha256);
    index(db.db(), &near, PRODUCER, &[tar(PIN_SHA)?], true).await?;
    // The right bytes in another repository or under the wrong object name
    // in the pinned repository cannot satisfy the startup dependency.
    index(
        db.db(),
        &far,
        "wrong-object",
        &[file("obs-service-tar", "other-tar.rpm", PIN, PIN_SHA)?],
        false,
    )
    .await?;
    let mut xz = file("xz", XZ_RPM, CURRENT, CURRENT_SHA)?;
    let BinaryKind::Package(header) = &mut xz.kind else {
        anyhow::bail!("expected the xz package header");
    };
    header.arch = "x86_64".parse()?;
    index(db.db(), &far, "xz-producer", &[xz], true).await?;
    let buildinfo = format!(
        r#"<buildinfo project="Source:Upstream" repository="standard" package="demo:feature">
            <arch>x86_64</arch>
            <srcmd5>{TREE}</srcmd5>
            <file>demo.spec</file>
            <check>0</check>
            <path project="Repo:Near" repository="standard"/>
            <path project="Repo:Far" repository="standard"/>
            <bdep name="obs-service-tar" preinstall="1" arch="noarch"
                project="Repo:Far" repository="standard" repoarch="x86_64"
                package="tar-header-source" binary="{TAR_RPM}" hdrmd5="{PIN}"
                annotation="obsr-buildtime-rpm-sha256:{PIN_SHA}"/>
            <bdep name="xz" vminstall="1" arch="x86_64"
                project="Repo:Far" repository="standard" repoarch="x86_64"
                package="xz-header-source" binary="{XZ_RPM}" hdrmd5="{CURRENT}"
                annotation="obsr-buildtime-rpm-sha256:{CURRENT_SHA}"/>
            <bdep name="container:image" annotation="container-metadata"/>
        </buildinfo>"#
    );
    let job_id = enqueue_buildinfo(db.db(), &jobs, &buildinfo).await?;
    let loopback = Loopback::start(
        gateway(
            db.db().clone(),
            None,
            settings(),
            Arc::new(ManualClock::new(OffsetDateTime::now_utc())),
            Arc::new(FaultLiveness::new()),
            CancellationToken::new(),
        )
        .await?,
    )
    .await?;
    let mut client = loopback.client();
    let cap = RecipeCheckFormat::Rpm.capability();
    let missing_worker = ready_worker(&mut client, "missing-rpm-worker", &[cap]).await?;
    let attempt = released_claim(db.db(), job_id, 0)
        .await
        .context("dispatcher did not release the claim with a missing startup RPM")?;
    drop(missing_worker);

    index(db.db(), &far, PRODUCER, &[tar(CURRENT_SHA)?], true).await?;
    let stale_worker = ready_worker(&mut client, "stale-rpm-worker", &[cap]).await?;
    released_claim(db.db(), job_id, attempt)
        .await
        .context("dispatcher did not release the claim with a replaced startup RPM")?;
    drop(stale_worker);

    index(db.db(), &far, PRODUCER, &[tar(PIN_SHA)?], true).await?;
    let mut worker = ready_worker(&mut client, "exact-rpm-worker", &[cap]).await?;
    let Some(session_response::Message::AssignJob(assigned)) =
        timeout(Duration::from_secs(5), worker.recv()).await??
    else {
        anyhow::bail!("expected the job with the exact RPM to be assigned");
    };
    assert_eq!(assigned.job_id, u64::try_from(job_id.get())?);
    let native: BuildInfo = xml::from_str(std::str::from_utf8(&assigned.buildinfo)?)?;
    let mut expected_offer: BuildInfo = xml::from_str(&buildinfo)?;
    // Keep all worker-visible metadata, including the startup flags, target
    // and package architectures, and the unrelated container annotation.
    expected_offer.build_dependencies[0].annotation = None;
    expected_offer.build_dependencies[1].annotation = None;
    assert_eq!(native, expected_offer);
    {
        let mut conn = db.db().pool().acquire().await?;
        let queued = PgBuildJobs
            .dispatch_inputs(&mut conn, job_id)
            .await?
            .context("fixture job is missing")?;
        assert_eq!(queued.buildinfo, buildinfo);
    }

    let request = || {
        rpc_request(
            ResolveInputsRequest {
                job_id: assigned.job_id,
                attempt: assigned.attempt,
            },
            WORKER_BEARER,
            Some(assigned.capability_token.as_str()),
        )
    };
    let resolved = client.resolve_inputs(request()?).await?.into_inner();
    assert_eq!(
        resolved.binaries,
        [
            BinaryInput {
                project: "Repo:Far".into(),
                repository: "standard".into(),
                arch: "x86_64".into(),
                package: PRODUCER.into(),
                name: "obs-service-tar".into(),
                filename: TAR_RPM.into(),
                hdrmd5: PIN.into(),
                sha256: PIN_SHA.into(),
                size: 5,
                url: concat!(
                    "https://far.test/cache/far/v1/worker/repo/Repo:Far/standard/x86_64/",
                    "tar-producer:flavor/obs-service-tar%231.rpm"
                )
                .into(),
            },
            BinaryInput {
                project: "Repo:Far".into(),
                repository: "standard".into(),
                arch: "x86_64".into(),
                package: "xz-producer".into(),
                name: "xz".into(),
                filename: XZ_RPM.into(),
                hdrmd5: CURRENT.into(),
                sha256: CURRENT_SHA.into(),
                size: 5,
                url: concat!(
                    "https://far.test/cache/far/v1/worker/repo/Repo:Far/standard/x86_64/",
                    "xz-producer/xz-5.4-1.x86_64.rpm"
                )
                .into(),
            },
        ]
    );

    // The catalog now points to different bytes at the same filename and
    // with the same hdrmd5. The in-flight attempt must not accept them.
    index(db.db(), &far, PRODUCER, &[tar(CURRENT_SHA)?], true).await?;
    let error = client
        .resolve_inputs(request()?)
        .await
        .expect_err("replacement does not match the full RPM pin");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    assert!(error.message().contains(TAR_RPM));
    assert!(error.message().contains(PIN_SHA));
    assert!(error.message().contains(CURRENT_SHA));

    index(db.db(), &far, PRODUCER, &[], false).await?;
    let error = client
        .resolve_inputs(request()?)
        .await
        .expect_err("a different repository or object cannot satisfy the missing pin");
    assert_eq!(error.code(), tonic::Code::NotFound);
    assert!(error.message().contains("obs-service-tar"));
    assert!(error.message().contains(PIN_SHA));

    drop((worker, loopback, jobs));
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn deb_bootstrap_is_bound_at_offer_and_resolve_inputs() -> anyhow::Result<()> {
    const BOOT: &str = "kernel-obs-build";
    const FILE: &str = "kernel-obs-build_1-1_amd64.deb";
    const PRODUCER: &str = "boot-producer:flavor";
    let db = TestDb::start().await;
    let jobs = JobFixture::seed(db.db()).await?;
    store_source(db.db(), false).await?;
    let repo = repository(db.db(), "Repo:Far", "https://far.test/cache/far/").await?;
    let binary = |sha256| -> anyhow::Result<BinaryFile> {
        let mut binary = file(BOOT, FILE, PIN, sha256)?;
        let BinaryKind::Package(header) = &mut binary.kind else {
            anyhow::bail!("expected a boot package");
        };
        header.arch = "amd64".parse()?;
        Ok(binary)
    };
    // The expected bytes under a different producer cannot satisfy the pin.
    index(db.db(), &repo, "wrong-producer", &[binary(PIN_SHA)?], true).await?;
    let buildinfo = format!(
        r#"<buildinfo project="Source:Upstream" repository="standard" package="demo:feature">
            <arch>x86_64</arch>
            <srcmd5>{TREE}</srcmd5>
            <file>demo.dsc</file>
            <config>Type: dsc
VMinstall: {BOOT}</config>
            <path project="Repo:Far" repository="standard"/>
            <bdep name="{BOOT}" vminstall="1" arch="amd64" repoarch="x86_64"
                project="Repo:Far" repository="standard" package="{PRODUCER}"
                version="1" release="1"
                binary="{FILE}" hdrmd5="{PIN}" annotation="obsr-bootstrap-sha256:{PIN_SHA}"/>
            <bdep name="container:image" annotation="unrelated"/>
        </buildinfo>"#
    );
    let job_id = enqueue_buildinfo(db.db(), &jobs, &buildinfo).await?;
    let loopback = Loopback::start(
        gateway(
            db.db().clone(),
            None,
            settings(),
            Arc::new(ManualClock::new(OffsetDateTime::now_utc())),
            Arc::new(FaultLiveness::new()),
            CancellationToken::new(),
        )
        .await?,
    )
    .await?;
    let mut client = loopback.client();
    let profile = |id| Hello {
        protocol_revision: PROJECT_BOOT_PROTOCOL_REVISION,
        execution_class: ExecutionClass::Kvm.into(),
        capacity: Some(ResourceVector {
            cpu_millis: 16_000,
            memory_bytes: 64 << 30,
            disk_bytes: 128 << 30,
        }),
        capabilities: vec!["native-kvm-deb-v1".into()],
        ..hello(id, 1)
    };
    let wrong_producer = ready_profile(&mut client, profile("wrong-producer-worker")).await?;
    let rejected = released_claim(db.db(), job_id, 0)
        .await
        .context("offer accepted the boot input from the wrong producer")?;
    drop(wrong_producer);

    let mut wrong_version = binary(PIN_SHA)?;
    let BinaryKind::Package(header) = &mut wrong_version.kind else {
        anyhow::bail!("expected a boot package");
    };
    header.version = "2".into();
    index(db.db(), &repo, PRODUCER, &[wrong_version], true).await?;
    let invalid = ready_profile(&mut client, profile("wrong-boot-version-worker")).await?;
    released_claim(db.db(), job_id, rejected)
        .await
        .context("offer accepted the wrong indexed version despite identical other pins")?;
    drop(invalid);

    index(db.db(), &repo, PRODUCER, &[binary(PIN_SHA)?], true).await?;
    let mut worker = ready_profile(&mut client, profile("exact-boot-worker")).await?;
    let Some(session_response::Message::AssignJob(assigned)) =
        timeout(Duration::from_secs(5), worker.recv()).await??
    else {
        anyhow::bail!("expected the job with the exact boot input to be assigned");
    };
    assert_eq!(assigned.job_id, u64::try_from(job_id.get())?);
    let offer: BuildInfo = xml::from_str(std::str::from_utf8(&assigned.buildinfo)?)?;
    let mut expected_offer: BuildInfo = xml::from_str(&buildinfo)?;
    expected_offer.build_dependencies[0].annotation = None;
    assert_eq!(offer, expected_offer);
    {
        let mut conn = db.db().pool().acquire().await?;
        let queued = PgBuildJobs
            .dispatch_inputs(&mut conn, job_id)
            .await?
            .context("fixture job is missing")?;
        assert_eq!(queued.buildinfo, buildinfo);
    }

    let request = || {
        rpc_request(
            ResolveInputsRequest {
                job_id: assigned.job_id,
                attempt: assigned.attempt,
            },
            WORKER_BEARER,
            Some(assigned.capability_token.as_str()),
        )
    };
    let resolved = client.resolve_inputs(request()?).await?.into_inner();
    assert_eq!(
        resolved.binaries,
        [BinaryInput {
            project: "Repo:Far".into(),
            repository: "standard".into(),
            arch: "x86_64".into(),
            package: PRODUCER.into(),
            name: BOOT.into(),
            filename: FILE.into(),
            hdrmd5: PIN.into(),
            sha256: PIN_SHA.into(),
            size: 5,
            url: concat!(
                "https://far.test/cache/far/v1/worker/repo/Repo:Far/standard/x86_64/",
                "boot-producer:flavor/kernel-obs-build_1-1_amd64.deb"
            )
            .into(),
        }]
    );

    index(db.db(), &repo, PRODUCER, &[binary(CURRENT_SHA)?], true).await?;
    let error = client
        .resolve_inputs(request()?)
        .await
        .expect_err("the changed bytes have the same filename and header");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    assert!(error.message().contains(PIN_SHA));

    // Model a live attempt handed off from a dispatcher that assigned the
    // legacy XML without enforcing the native boot contract.
    let mut legacy = expected_offer;
    legacy.config = Some("Type: dsc".into());
    legacy.build_dependencies.remove(0);
    sqlx::query("UPDATE build_jobs SET buildinfo = $1 WHERE id = $2")
        .bind(xml::to_string(&legacy)?)
        .bind(job_id.get())
        .execute(db.db().pool())
        .await?;
    let error = client
        .resolve_inputs(request()?)
        .await
        .expect_err("the KVM grant requires a boot pin even on undeclared legacy XML");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    assert!(error.message().contains(BOOT));

    drop((worker, loopback, jobs));
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn deb_kernel_rebuild_binds_expanded_dependencies() -> anyhow::Result<()> {
    const BOOT: &str = "kernel-obs-build";
    const META: &str = "kernel-meta";
    const META_FILE: &str = "kernel-meta_1-1_all.deb";
    const IMAGE: &str = "kernel-image";
    const IMAGE_FILE: &str = "kernel-image_1-1_amd64.deb";
    const META_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn digests(inputs: &[BinaryInput]) -> Vec<(&str, &str)> {
        inputs
            .iter()
            .map(|input| (input.name.as_str(), input.sha256.as_str()))
            .collect()
    }

    let db = TestDb::start().await;
    let jobs = JobFixture::seed(db.db()).await?;
    jobs.set_policy(&ResourcePolicy {
        isolation_policy: Some(IsolationPolicy::Any),
        ..ResourcePolicy::default()
    })
    .await?;
    store_package_source(db.db(), BOOT, "kernel-obs-build.dsc", false).await?;
    let repo = repository(db.db(), "Repo:Far", "https://far.test/cache/far/").await?;
    let mut meta = file(META, META_FILE, CURRENT, META_SHA)?;
    let BinaryKind::Package(header) = &mut meta.kind else {
        anyhow::bail!("expected a kernel metapackage");
    };
    header.arch = "all".parse()?;
    header.deps.requires.push(IMAGE.into());
    index(db.db(), &repo, META, &[meta], true).await?;
    let image = |sha256| -> anyhow::Result<BinaryFile> {
        let mut binary = file(IMAGE, IMAGE_FILE, PIN, sha256)?;
        let BinaryKind::Package(header) = &mut binary.kind else {
            anyhow::bail!("expected a kernel image package");
        };
        header.arch = "amd64".parse()?;
        Ok(binary)
    };
    index(db.db(), &repo, IMAGE, &[image(PIN_SHA)?], true).await?;

    // The fixture enqueues a non-SCC job from a Debian solve whose recipe
    // depends on the metapackage and whose expansion brings in the image.
    let solved = |image_sha| {
        format!(
            r#"<buildinfo project="Source:Upstream" repository="standard" package="{BOOT}">
            <arch>x86_64</arch>
            <srcmd5>{TREE}</srcmd5>
            <file>kernel-obs-build.dsc</file>
            <config>Type: dsc</config>
            <path project="Repo:Far" repository="standard"/>
            <bdep name="{META}" arch="all" repoarch="x86_64" project="Repo:Far"
                repository="standard" package="{META}" version="1" release="1"
                binary="{META_FILE}" hdrmd5="{CURRENT}" annotation="obsr-rebuild-sha256:{META_SHA}"/>
            <bdep name="{IMAGE}" arch="amd64" repoarch="x86_64" project="Repo:Far"
                repository="standard" package="{IMAGE}" version="1" release="1"
                binary="{IMAGE_FILE}" hdrmd5="{PIN}" annotation="obsr-rebuild-sha256:{image_sha}"/>
        </buildinfo>"#
        )
    };
    let buildinfo = solved(PIN_SHA);
    let job_id = enqueue_buildinfo(db.db(), &jobs, &buildinfo).await?;
    index(db.db(), &repo, IMAGE, &[image(CURRENT_SHA)?], true).await?;

    let loopback = Loopback::start(
        gateway(
            db.db().clone(),
            None,
            settings(),
            Arc::new(ManualClock::new(OffsetDateTime::now_utc())),
            Arc::new(FaultLiveness::new()),
            CancellationToken::new(),
        )
        .await?,
    )
    .await?;
    let mut client = loopback.client();
    let profile = |id| Hello {
        sandbox: "podman".into(),
        protocol_revision: RESOURCE_PROTOCOL_REVISION,
        execution_class: ExecutionClass::Container.into(),
        ..hello(id, 1)
    };
    let mut stale = ready_profile(&mut client, profile("stale-kernel-rebuild")).await?;
    released_claim(db.db(), job_id, 0)
        .await
        .context("dispatcher did not release the claim with a replaced kernel image")?;
    assert!(
        timeout(Duration::from_millis(100), stale.recv())
            .await
            .is_err(),
        "stale kernel rebuild was offered"
    );
    drop(stale);

    index(db.db(), &repo, IMAGE, &[image(PIN_SHA)?], true).await?;
    let mut worker = ready_profile(&mut client, profile("exact-kernel-rebuild")).await?;
    let Some(session_response::Message::AssignJob(assigned)) =
        timeout(Duration::from_secs(5), worker.recv()).await??
    else {
        anyhow::bail!("expected the kernel rebuild with its original image");
    };
    assert_eq!(assigned.job_id, u64::try_from(job_id.get())?);
    let offer: BuildInfo = xml::from_str(std::str::from_utf8(&assigned.buildinfo)?)?;
    let mut expected_offer: BuildInfo = xml::from_str(&buildinfo)?;
    for dep in &mut expected_offer.build_dependencies {
        dep.annotation = None;
    }
    assert_eq!(offer, expected_offer);
    {
        let mut conn = db.db().pool().acquire().await?;
        let queued = PgBuildJobs
            .dispatch_inputs(&mut conn, job_id)
            .await?
            .context("fixture job is missing")?;
        assert_eq!(queued.buildinfo, buildinfo);
    }

    let request = |assignment: &AssignJob| {
        rpc_request(
            ResolveInputsRequest {
                job_id: assignment.job_id,
                attempt: assignment.attempt,
            },
            WORKER_BEARER,
            Some(assignment.capability_token.as_str()),
        )
    };
    let resolved = client
        .resolve_inputs(request(&assigned)?)
        .await?
        .into_inner();
    assert_eq!(
        digests(&resolved.binaries),
        [(META, META_SHA), (IMAGE, PIN_SHA)]
    );

    index(db.db(), &repo, IMAGE, &[image(CURRENT_SHA)?], true).await?;
    let error = client
        .resolve_inputs(request(&assigned)?)
        .await
        .expect_err("the image changed without any header, version, or filename change");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    assert!(error.message().contains(IMAGE_FILE));
    assert!(error.message().contains(PIN_SHA));

    // Retire the stale attempt and simulate a fresh scheduler solve.
    let lease = JobLease::from_wire(assigned.job_id, assigned.attempt, assigned.lease_id)?;
    let mut tx = db.db().pool().begin().await?;
    PgBuildJobs
        .cancel(&mut tx, &jobs.epoch, lease.job, CancelMode::Discard)
        .await?;
    PgBuildJobs.release(&mut tx, lease).await?;
    tx.commit().await?;
    drop(worker);
    let fresh = enqueue_buildinfo(db.db(), &jobs, &solved(CURRENT_SHA)).await?;
    let mut worker = ready_profile(&mut client, profile("fresh-kernel-rebuild")).await?;
    let Some(session_response::Message::AssignJob(assigned)) =
        timeout(Duration::from_secs(5), worker.recv()).await??
    else {
        anyhow::bail!("expected the newly solved kernel rebuild");
    };
    assert_eq!(assigned.job_id, u64::try_from(fresh.get())?);
    let resolved = client
        .resolve_inputs(request(&assigned)?)
        .await?
        .into_inner();
    assert_eq!(
        digests(&resolved.binaries),
        [(META, META_SHA), (IMAGE, CURRENT_SHA)]
    );

    drop((worker, loopback, jobs));
    db.close().await;
    Ok(())
}

async fn released_claim(db: &Db, job: JobId, after: u32) -> anyhow::Result<u32> {
    timeout(Duration::from_secs(5), async {
        loop {
            let mut conn = db.pool().acquire().await?;
            let inputs = PgBuildJobs
                .dispatch_inputs(&mut conn, job)
                .await?
                .context("fixture job is missing")?;
            drop(conn);
            let attempt = inputs.job.attempt.get();
            if inputs.state == BuildJobState::Scheduled && attempt > after {
                assert_eq!(inputs.lease_id, None);
                return Ok(attempt);
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await?
}

async fn ready_worker(
    client: &mut WorkerGatewayClient<Channel>,
    worker_id: &str,
    capabilities: &[&str],
) -> anyhow::Result<FakeWorker> {
    let mut profile = hello(worker_id, 1);
    if !capabilities.is_empty() {
        profile.protocol_revision = RESOURCE_PROTOCOL_REVISION;
        profile.execution_class = ExecutionClass::Kvm.into();
    }
    profile
        .capabilities
        .extend(capabilities.iter().map(ToString::to_string));
    ready_profile(client, profile).await
}

async fn ready_profile(
    client: &mut WorkerGatewayClient<Channel>,
    profile: Hello,
) -> anyhow::Result<FakeWorker> {
    let mut worker = FakeWorker::connect(client, WORKER_BEARER, profile).await?;
    assert!(matches!(
        timeout(Duration::from_secs(5), worker.recv()).await??,
        Some(session_response::Message::Welcome(_))
    ));
    worker
        .send(session_request::Message::Ready(Ready {
            free_slots: 1,
            free: None,
        }))
        .await?;
    Ok(worker)
}

async fn resolve_fixture(
    config: &str,
    suffix: &str,
    inherited_service: bool,
) -> anyhow::Result<()> {
    let db = TestDb::start().await;
    let jobs = JobFixture::seed(db.db()).await?;
    jobs.set_policy(&ResourcePolicy {
        isolation_policy: Some(IsolationPolicy::Any),
        ..ResourcePolicy::default()
    })
    .await?;
    update_job_shard(db.db()).await?;
    let source_file = store_source(db.db(), inherited_service).await?;
    let near = repository(db.db(), "Repo:Near", "https://near.test/cache/near/").await?;
    let far = repository(db.db(), "Repo:Far", "https://far.test/cache/far/").await?;
    index(
        db.db(),
        &near,
        "a-unselected",
        &[
            file("stale", &format!("stale-old.{suffix}"), OLD, PIN_SHA)?,
            // Same header pin in a different format must not win via path order.
            file(
                "pinned",
                if suffix == "rpm" {
                    "other.deb"
                } else {
                    "other.rpm"
                },
                PIN,
                CURRENT_SHA,
            )?,
        ],
        false,
    )
    .await?;
    index(
        db.db(),
        &near,
        "z-current",
        &[
            file(
                "pinned",
                &format!("pinned-current.{suffix}"),
                CURRENT,
                CURRENT_SHA,
            )?,
            file(
                "stale",
                &format!("stale-current.{suffix}"),
                CURRENT,
                CURRENT_SHA,
            )?,
            file("explicit", &format!("explicit-near.{suffix}"), PIN, PIN_SHA)?,
        ],
        true,
    )
    .await?;
    index(
        db.db(),
        &far,
        "selected",
        &[
            file(
                "pinned",
                &format!("pinned-current.{suffix}"),
                CURRENT,
                CURRENT_SHA,
            )?,
            file("explicit", &format!("other.{suffix}"), PIN, CURRENT_SHA)?,
        ],
        true,
    )
    .await?;
    index(
        db.db(),
        &far,
        "producer:flavor",
        &[
            file("pinned", &format!("pinned#1.{suffix}"), PIN, PIN_SHA)?,
            file("explicit", &format!("explicit-far.{suffix}"), PIN, PIN_SHA)?,
        ],
        false,
    )
    .await?;
    let upload = BinaryFile {
        origin: BinaryOrigin::Upload,
        ..file("uploaded", &format!("upload#1.{suffix}"), PIN, PIN_SHA)?
    };
    index(db.db(), &near, "_volatile", &[upload], true).await?;
    let job_id = enqueue(db.db(), &jobs, config, suffix, inherited_service).await?;

    let now = OffsetDateTime::now_utc();
    let loopback = Loopback::start(
        gateway(
            db.db().clone(),
            None,
            settings(),
            Arc::new(ManualClock::new(now)),
            Arc::new(FaultLiveness::new()),
            CancellationToken::new(),
        )
        .await?,
    )
    .await?;
    let mut client = loopback.client();
    let mut worker = ready_profile(
        &mut client,
        Hello {
            sandbox: "podman".into(),
            protocol_revision: RESOURCE_PROTOCOL_REVISION,
            execution_class: ExecutionClass::Container.into(),
            ..hello("input-worker", 1)
        },
    )
    .await?;
    let Some(session_response::Message::AssignJob(assigned)) =
        timeout(Duration::from_secs(5), worker.recv()).await??
    else {
        anyhow::bail!("expected the fixture job to be assigned");
    };
    assert_eq!(assigned.job_id, u64::try_from(job_id.get())?);
    let token = Some(assigned.capability_token.as_str());
    let request = || {
        rpc_request(
            ResolveInputsRequest {
                job_id: assigned.job_id,
                attempt: assigned.attempt,
            },
            WORKER_BEARER,
            token,
        )
    };
    let (stale_pin, stale_sha) = if suffix == "apk" {
        let error = client
            .resolve_inputs(request()?)
            .await
            .expect_err("stale APK pin");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        index(
            db.db(),
            &near,
            "z-current",
            &[file("stale", "stale-current.apk", PIN, PIN_SHA)?],
            true,
        )
        .await?;
        (PIN, PIN_SHA)
    } else {
        (CURRENT, CURRENT_SHA)
    };
    let resolved = client.resolve_inputs(request()?).await?.into_inner();
    assert_eq!(
        resolved.sources,
        [SourceInput {
            name: source_file.into(),
            md5: PIN.into(),
            sha256: PIN_SHA.into(),
            size: 5,
            url: format!(
                "https://sources.test/by-project/v1/worker/src/Source:Upstream/demo/{TREE}/{}",
                source_file.replace('#', "%23")
            ),
        }]
    );
    let [pinned, stale, explicit, uploaded] = resolved.binaries.as_slice() else {
        anyhow::bail!("expected one input per supported build dependency");
    };
    assert_eq!(
        (
            pinned.name.as_str(),
            pinned.hdrmd5.as_str(),
            pinned.sha256.as_str()
        ),
        ("pinned", PIN, PIN_SHA)
    );
    assert_eq!(pinned.size, 5);
    assert_eq!(pinned.filename, format!("pinned#1.{suffix}"));
    assert_eq!(
        pinned.url,
        format!(
            "https://far.test/cache/far/v1/worker/repo/Repo:Far/standard/x86_64/producer:flavor/pinned%231.{suffix}"
        )
    );

    assert_eq!(
        (
            stale.name.as_str(),
            stale.hdrmd5.as_str(),
            stale.sha256.as_str()
        ),
        ("stale", stale_pin, stale_sha)
    );
    assert_eq!(
        stale.url,
        format!(
            "https://near.test/cache/near/v1/worker/repo/Repo:Near/standard/x86_64/z-current/stale-current.{suffix}"
        )
    );

    assert_eq!(explicit.project, "Repo:Far");
    assert_eq!(explicit.repository, "standard");
    assert_eq!(explicit.arch, "x86_64");
    assert_eq!(explicit.package, "producer:flavor");
    assert_eq!(explicit.filename, format!("explicit-far.{suffix}"));
    assert_eq!(explicit.sha256, PIN_SHA);

    assert_eq!(uploaded.name, "uploaded");
    assert_eq!(uploaded.package, "_volatile");
    assert_eq!(
        uploaded.url,
        format!(
            "https://near.test/cache/near/v1/worker/repo/Repo:Near/standard/x86_64/_volatile/upload%231.{suffix}"
        )
    );

    // Upload always targets the scheduled job's shard, never an input shard.
    let upload = client
        .begin_upload(rpc_request(
            BeginUploadRequest {
                job_id: assigned.job_id,
                attempt: assigned.attempt,
            },
            WORKER_BEARER,
            token,
        )?)
        .await?
        .into_inner();
    assert_eq!(
        upload.upload_url,
        format!(
            "https://jobs.test/storage/v1/worker/incoming/{}/{}",
            assigned.job_id, assigned.attempt
        )
    );
    assert_eq!(upload.expires_at, assigned.lease_expires_at + 60);
    assert_eq!(upload.max_chunk_bytes as usize, MAX_UPLOAD_CHUNK_BYTES);
    drop(worker);
    drop(loopback);
    drop(jobs);
    db.close().await;
    Ok(())
}

async fn update_job_shard(db: &Db) -> anyhow::Result<()> {
    let mut tx = db.pool().begin().await?;
    PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Repo,
                name: "repository",
                internal_url: "http://job-storage",
                external_url: "https://jobs.test/storage/",
                default: ShardDefault::Keep,
            },
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn store_source(db: &Db, inherited_service: bool) -> anyhow::Result<&'static str> {
    let source_file = if inherited_service {
        "_service:generate:demo#1.spec"
    } else {
        "demo#1.spec"
    };
    store_package_source(db, "demo", source_file, inherited_service).await?;
    Ok(source_file)
}

async fn store_package_source(
    db: &Db,
    package: &str,
    source_file: &str,
    inherited_service: bool,
) -> anyhow::Result<()> {
    let mut tx = db.pool().begin().await?;
    PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Src,
                name: "upstream",
                internal_url: "http://src-storage",
                external_url: "https://sources.test/by-project/",
                default: ShardDefault::Promote,
            },
        )
        .await?;
    let project = PgProjects
        .create(&mut tx, &"Source:Upstream".parse()?)
        .await?;
    let package = PgPackages
        .create(&mut tx, project.id, &package.parse()?)
        .await?;
    let marker = if inherited_service {
        // Advance the source package before assignment. This newer marked
        // tree has no generated recipe and is not the worker input.
        let actor = "source-user".parse()?;
        for (rev, source, mark) in [(1, OLD, TREE), (2, CURRENT, PIN)] {
            let source = source.parse()?;
            PgSources
                .put_tree(
                    &mut tx,
                    package.id,
                    &source,
                    &[TreeEntry::Pseudo {
                        kind: PseudoEntry::Service,
                        md5: mark.parse()?,
                    }],
                )
                .await?;
            PgSources
                .insert_revision(
                    &mut tx,
                    package.id,
                    NewRevision {
                        rev: Rev::new(rev),
                        vrev: None,
                        srcmd5: &source,
                        version: None,
                        user_login: &actor,
                        comment: None,
                        request_id: None,
                    },
                    None,
                )
                .await?;
        }
        PseudoEntry::LService
    } else {
        PseudoEntry::Link
    };
    PgSources
        .put_tree(
            &mut tx,
            package.id,
            &TREE.parse()?,
            &[
                TreeEntry::Pseudo {
                    kind: marker,
                    md5: if inherited_service { OLD } else { CURRENT }.parse()?,
                },
                TreeEntry::File {
                    name: source_file.parse()?,
                    md5: PIN.parse()?,
                    sha256: PIN_SHA.parse()?,
                    size: 5,
                },
            ],
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn repository(db: &Db, project: &str, external_url: &str) -> anyhow::Result<Target> {
    let mut tx = db.pool().begin().await?;
    let prpa: Prpa = format!("{project}/standard/x86_64").parse()?;
    PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Repo,
                name: if project == "Repo:Near" {
                    "near"
                } else {
                    "far"
                },
                internal_url: "http://repo-storage",
                external_url,
                default: ShardDefault::Promote,
            },
        )
        .await?;
    let row = PgProjects.create(&mut tx, prpa.project()).await?;
    PgProjects
        .replace_meta(
            &mut tx,
            row.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: prpa.repository().clone(),
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: Vec::new(),
                        architectures: vec![prpa.arch().clone()],
                    }],
                    ..ProjectMetaChildren::default()
                },
                ..ProjectMetaSpec::default()
            },
        )
        .await?;
    let target = resolve_target(&mut tx, &prpa)
        .await?
        .context("fixture repository not found")?;
    tx.commit().await?;
    Ok(target)
}

fn file(name: &str, filename: &str, hdrmd5: &str, sha256: &str) -> anyhow::Result<BinaryFile> {
    Ok(BinaryFile {
        filename: filename.parse()?,
        kind: BinaryKind::Package(Box::new(BinaryPackage {
            name: name.into(),
            epoch: 0,
            version: "1".into(),
            release: "1".into(),
            arch: "noarch".parse()?,
            hdrmd5: hdrmd5.parse()?,
            deps: BinaryDeps::default(),
        })),
        sha256: sha256.parse()?,
        size: 5,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin: BinaryOrigin::Job {
            id: JobId::new(1),
            attempt: Attempt::new(1),
        },
    })
}

async fn index(
    db: &Db,
    target: &Target,
    package: &str,
    files: &[BinaryFile],
    select: bool,
) -> anyhow::Result<()> {
    let mut tx = db.pool().begin().await?;
    let package: Producer = package.parse()?;
    let generation = PgBinaries
        .replace_package_results(&mut tx, target, &package, files, None)
        .await?;
    if select {
        let mut entries = Vec::new();
        for binary in PgBinaries.list_package(&mut tx, target, &package).await? {
            let BinaryKind::Package(header) = binary.file.kind else {
                anyhow::bail!("fixture only indexes installable package files");
            };
            let (_, suffix) = binary
                .file
                .filename
                .as_str()
                .split_once('.')
                .context("missing suffix")?;
            entries.push(FullChange::Select(FullEntry {
                name: format!("{}.{suffix}", header.name).parse()?,
                binary_id: binary.id,
            }));
        }
        PgBinaries
            .update_full_entries(&mut tx, target, &entries, generation)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn enqueue(
    db: &Db,
    jobs: &JobFixture,
    config: &str,
    suffix: &str,
    inherited_service: bool,
) -> anyhow::Result<JobId> {
    let pin = if suffix == "rpm" {
        r#"package="header-source" binary="explicit-far.rpm""#
    } else {
        r#"package="producer:flavor""#
    };
    let (project, source_project) = if inherited_service {
        ("Test", "<project>Source:Upstream</project>")
    } else {
        ("Source:Upstream", "")
    };
    let buildinfo = format!(
        r#"<buildinfo project="{project}" repository="standard" package="demo:feature">
            {source_project}
            <arch>x86_64</arch>
            {config}
            <srcmd5>{TREE}</srcmd5>
            <path project="_obsrepositories" repository=""/>
            <path project="Repo:Near" repository="standard"/>
            <path project="Repo:Far" repository="standard"/>
            <bdep name="pinned" hdrmd5="{PIN}"/>
            <bdep name="stale" hdrmd5="{PIN}"/>
            <bdep name="explicit" project="Repo:Far" repository="standard" repoarch="x86_64" {pin} hdrmd5="{PIN}"/>
            <bdep name="uploaded" binary="upload#1.{suffix}" hdrmd5="{PIN}"/>
            <bdep name="additional-source" repoarch="src"/>
            <bdep name="container:image"/>
        </buildinfo>"#
    );
    enqueue_buildinfo(db, jobs, &buildinfo).await
}

async fn enqueue_buildinfo(db: &Db, jobs: &JobFixture, buildinfo: &str) -> anyhow::Result<JobId> {
    let info: BuildInfo = xml::from_str(buildinfo)?;
    let package = info.package.context("fixture buildinfo needs a package")?;
    let mut tx = db.pool().begin().await?;
    let id = PgBuildJobs
        .create(
            &mut tx,
            &jobs.epoch,
            NewBuildJob {
                recipe_type: None,
                recipe_max_jobs: None,
                target: &jobs.target,
                package_name: &package,
                job_name: "input-resolution",
                srcmd5: &TREE.parse()?,
                verifymd5: None,
                rev: None,
                versrel: "1-1",
                bcnt: 1,
                reason: None,
                buildinfo,
                meta: "abc\n",
                meta_md5: &"900150983cd24fb0d6963f7d28e17f72".parse()?,
                sign: false,
                dispatch_score: 0.0,
            },
        )
        .await?;
    tx.commit().await?;
    Ok(id)
}
