//! Run the same Yocto build contract on Podman and KVM without external services.
//!
//! Compile with `cargo test -p obsr-worker --lib --no-run`. Run
//! the resulting test binary directly as the rootless Podman user in a fresh
//! cgroup v2, e.g. `systemd-run --user --wait --pipe -p Delegate=yes TEST_BINARY
//! --ignored yocto::real_tests`. Do not run Cargo in the delegated cgroup:
//! the test process must be able to move itself out of its root. Set `TMPDIR`
//! to a directory on local ext4/XFS (not a tmpfs `/tmp`). Set
//! `OBSR_YOCTO_HOST_SENTINEL=present` and
//! `HTTPS_PROXY=http://127.0.0.1:1` in that process to test environment stripping.
//! `OBSR_YOCTO_EXECUTOR_DIR/<release>/bitbake` must contain the extracted BitBake
//! snapshot (`commit` and `source/`). `YOCTO_TEST_MIRROR` must contain the pinned
//! uninative archive for both releases from the image's `tests/seed-uninative.sh`.
//! Load both OCI images beforehand and set `OBSR_YOCTO_{KIRKSTONE,SCARTHGAP}_IMAGE`
//! and the corresponding `_DIGEST` to each manifest's `oci.image` and `oci.digest`.
//! The same fixture directory must contain `<release>/manifest.json` and the
//! three guest artifacts. `OBSR_YOCTO_VIRTIOFSD` overrides the host daemon path.
//! An absent prerequisite fails the explicitly selected test; it never passes by
//! skipping a release, replacing Podman, or using the host network for downloads.

use std::{env, fs, path::Path, time::Duration};

use anyhow::{Context as _, Result, ensure};
use obsr_proto::{
    capability::CapabilityToken,
    worker::v1::{
        CancelMode, JobOutcome, JobProgress, ResourceGrant, ResourceVector, YoctoBitbakeSnapshot,
        YoctoExecution, YoctoInputKind, YoctoInputRef, YoctoLayerSnapshot, YoctoMode, YoctoRelease,
        YoctoTask, yocto_unit_result::Status,
    },
};
use tempfile::TempDir;
use tokio::{io::AsyncReadExt as _, sync::watch, time};

use super::{
    Backend, Channels, Kvm, Mount, Podman, Release, Run, RunResult, cache, request, results,
    virtiofsd, workspace,
};
use crate::{cgroup::Cgroups, executor::VmType, slot::test_progress};

#[path = "real_tests_cache.rs"]
mod cache_fixture;
use cache_fixture::CacheFixture;

const JOB_TIMEOUT: Duration = Duration::from_secs(300);
const KILL_GRACE: Duration = Duration::from_secs(2);
const LOG_LIMIT: u64 = 8 * 1024 * 1024;
const MEMORY_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
const DISK_LIMIT: u64 = 2 * 1024 * 1024 * 1024;
const CACHE_LIMIT: u64 = 64 * 1024 * 1024;
const SLOT: u32 = 381;
// The fixture runs deployment, shell and Python tasks only. Keep OE's classes
// and host tools without parsing (or building) an unrelated toolchain per job.
const FIXTURE_CONF: &str = concat!(
    "BBMASK += \"/opt/obsr/oe-core/meta/recipes-\"\n",
    "ASSUME_PROVIDED += \"quilt-native patch-replacement-native ",
    "virtual/x86_64-oe-linux-binutils virtual/fakeroot-native ",
    "opkg-utils-native xz-native rpm-native dwarfsrcfiles-native zstd-native\"\n",
);

#[tokio::test]
#[ignore = "requires delegated cgroups, rootless Podman, KVM and both pinned Yocto executor fixtures"]
async fn podman_and_kvm_cold_warm_isolation_and_cancel_recovery() -> Result<()> {
    ensure!(env::var("OBSR_YOCTO_HOST_SENTINEL")? == "present");
    ensure!(env::var("HTTPS_PROXY")? == "http://127.0.0.1:1");
    let snapshots = fs::canonicalize(env::var("OBSR_YOCTO_EXECUTOR_DIR")?)?;
    let mirrors = fs::canonicalize(env::var("YOCTO_TEST_MIRROR")?)?;
    let scratch = tempfile::tempdir()?;
    let virtiofsd = env::var_os("OBSR_YOCTO_VIRTIOFSD").map_or_else(virtiofsd, Into::into);
    Kvm::probe(&virtiofsd).await?;
    for (release, name, version, checksum) in [
        (
            YoctoRelease::Kirkstone,
            "kirkstone",
            "4.7",
            "5800d4e9a129d1be09cf548918d25f74e91a7c1193ae5239d5b0c9246c486d2c",
        ),
        (
            YoctoRelease::Scarthgap,
            "scarthgap",
            "5.1",
            "2b63a078c26535e0786e87f81ae69509df30f4dce40693004c527bd5e4ab2b85",
        ),
    ] {
        let bitbake = snapshots.join(name).join("bitbake");
        let object = format!("uninative/{checksum}/x86_64-nativesdk-libc-{version}.tar.xz");
        let seed = fs::read(mirrors.join(&object))
            .with_context(|| format!("reading the seeded {name} {object}"))?;
        let worker = format!("yocto-acceptance-{name}-{}", std::process::id());
        let prefix = format!("OBSR_YOCTO_{}", name.to_ascii_uppercase());
        let digest = env::var(format!("{prefix}_DIGEST"))?;
        let image = env::var(format!("{prefix}_IMAGE"))?;
        let hooks = tempfile::tempdir_in(scratch.path())?;
        let podman = Backend::Podman(Podman::preflight(&image, &digest, hooks.path()).await?);
        let kvm = Backend::Kvm(Kvm::load(
            &snapshots.join(name).join("manifest.json"),
            &digest,
            Release::from_wire(release as i32).context("missing test release")?,
            virtiofsd.clone(),
        )?);
        let mut reference_manifest = None;
        for (vm, backend, name) in [
            (VmType::Kvm, &kvm, format!("{name}-kvm")),
            (VmType::Podman, &podman, format!("{name}-podman")),
        ] {
            let groups =
                Cgroups::setup_yocto(vm).context("run the test in a fresh delegated cgroup")?;
            let root = scratch.path().join(&name);
            workspace::create(&root)?;
            let cache = CacheFixture::start(&object, seed.clone()).await?;
            let cap = watch::channel(CapabilityToken::try_from(cache_fixture::TOKEN.to_owned())?);
            let layer = root.join("layer");
            prepare_layer(&layer)?;
            let daemon_cache = root.join("daemon-cache");
            workspace::create(&daemon_cache)?;
            let task = YoctoTask {
                schema_version: 1,
                plan_id: 1,
                mode: YoctoMode::Batch as i32,
                layers: vec![YoctoLayerSnapshot {
                    project: "Test:Layer".into(),
                    commit: "a".repeat(40),
                    snapshot_id: 1,
                    mount: "test".into(),
                    storage_url: cache.origin.clone(),
                    ..YoctoLayerSnapshot::default()
                }],
                inputs: vec![YoctoInputRef {
                    domain: 1,
                    kind: YoctoInputKind::Download as i32,
                    path: object.clone(),
                    sha256: checksum.into(),
                }],
                execution: Some(YoctoExecution {
                    release: release as i32,
                    executor_image: digest.clone(),
                    context_digest: "b".repeat(64),
                    bitbake: Some(YoctoBitbakeSnapshot {
                        project: "Test:BitBake".into(),
                        commit: fs::read_to_string(bitbake.join("commit"))?.trim().into(),
                        snapshot_id: 1,
                        storage_url: cache.origin.clone(),
                    }),
                    machine: "qemux86-64".into(),
                    distro: "nodistro".into(),
                    local_conf: FIXTURE_CONF.into(),
                    domain_chain: vec![1],
                    ..YoctoExecution::default()
                }),
                ..YoctoTask::default()
            };
            let manifest = Suite {
                worker: &worker,
                backend,
                groups: &groups,
                bitbake: &bitbake,
                layer: &layer,
                daemon_cache: &daemon_cache,
                cache: &cache,
                cap: &cap.1,
            }
            .exercise(&root, task)
            .await
            .with_context(|| format!("{name} worker acceptance"))?;
            if let Some(expected) = &reference_manifest {
                ensure!(
                    &manifest == expected,
                    "KVM and Podman returned different artifact manifests"
                );
            } else {
                reference_manifest = Some(manifest);
            }
        }
    }
    Ok(())
}

fn prepare_layer(layer: &Path) -> Result<()> {
    fs::create_dir_all(layer.join("conf"))?;
    fs::create_dir_all(layer.join("recipes-test/leaf"))?;
    fs::write(
        layer.join("conf/layer.conf"),
        include_str!("../../../../images/yocto-executor/tests/meta-obsr-test/conf/layer.conf"),
    )?;
    fs::write(
        layer.join("recipes-test/leaf/obsr-deploy.bb"),
        include_str!(
            "../../../../images/yocto-executor/tests/meta-obsr-test/recipes-test/leaf/obsr-deploy.bb"
        ),
    )?;
    fs::write(
        layer.join("recipes-test/leaf/obsr-worker-probe.bb"),
        include_str!("../../tests/fixtures/yocto-worker-probe.bb"),
    )?;
    Ok(())
}

struct Suite<'a> {
    worker: &'a str,
    backend: &'a Backend,
    groups: &'a Cgroups,
    bitbake: &'a Path,
    layer: &'a Path,
    daemon_cache: &'a Path,
    cache: &'a CacheFixture,
    cap: &'a watch::Receiver<CapabilityToken>,
}

impl Suite<'_> {
    async fn exercise(
        &self,
        root: &Path,
        mut task: YoctoTask,
    ) -> Result<Vec<obsr_proto::worker::v1::YoctoBuildArtifact>> {
        targets(
            &mut task,
            &[("obsr-deploy", "deploy"), ("obsr-worker-probe", "probe")],
        );
        let (cold, run, progress) = self.run(root, &task, false).await?;
        let expected = collected_deploy(&task, &cold, &run).await?;
        let log = build_log(&cold)?;
        ensure!(
            log.contains("do_deploy: Succeeded") && !log.contains("do_deploy_setscene: Succeeded"),
            "cold attempt did not execute the deployment task locally:\n{log}"
        );
        let (hits, queries) = check_sstate_progress(&progress, &log).context("cold progress")?;
        ensure!(
            hits == 0 && queries > 0,
            "cold attempt should measure misses but no hits, got ({hits}, {queries})"
        );
        cache::writeback(
            &self.cache.client,
            self.cap,
            &task,
            &cold.path().join("work"),
            &cold.path().join("spool"),
            &mut Default::default(),
            CACHE_LIMIT,
        )
        .await?;
        ensure!(
            self.cache.deploy_archives() > 0,
            "worker did not write back a deployment archive"
        );
        workspace::cleanup(cold.path())?;

        targets(&mut task, &[("obsr-worker-probe", "wait")]);
        let (cancelled, run, _) = self.run(root, &task, true).await?;
        ensure!(
            run.cancelled && run.outcome == JobOutcome::Failed && run.stdout.is_empty(),
            "running attempt did not terminate as a cancelled job"
        );
        workspace::cleanup(cancelled.path())?;

        targets(&mut task, &[("obsr-deploy", "deploy")]);
        let (warm, run, progress) = self.run(root, &task, false).await?;
        let restored = collected_deploy(&task, &warm, &run).await?;
        ensure!(
            restored == expected,
            "restored artifact manifest differs from cold build"
        );
        let log = build_log(&warm)?;
        ensure!(
            self.cache.deploy_hits() > 0 && log.contains("do_deploy_setscene: Succeeded"),
            "warm attempt did not restore deployment through the worker's sstate relay:\n{log}"
        );
        // Cold queries must not carry over: compare only to this attempt's native summary.
        let (hits, queries) = check_sstate_progress(&progress, &log).context("warm progress")?;
        ensure!(
            hits > 0,
            "warm attempt should measure restored sstate, got ({hits}, {queries})"
        );
        ensure!(
            self.cache.download_reads() == 1,
            "fresh attempts failed to reuse the host download blob"
        );
        workspace::cleanup(warm.path())?;
        self.check_policy(root, task).await?;
        Ok(expected)
    }

    async fn check_policy(&self, root: &Path, mut task: YoctoTask) -> Result<()> {
        let probe = "obsr-worker-probe";
        targets(
            &mut task,
            &[("obsr-deploy", "deploy"), (probe, "check_workflow")],
        );
        let (enabled, run, _) = self.run(root, &task, false).await?;
        let result = collect_attempt(&task, &enabled, &run).await?;
        let signature = result
            .output
            .units
            .iter()
            .find(|unit| unit.unit == probe)
            .and_then(|unit| match unit.status.as_ref()? {
                Status::Failed(failed)
                    if failed
                        .details
                        .as_deref()
                        .is_some_and(|s| s.starts_with("do_check failed")) =>
                {
                    failed.actual_signature.clone()
                }
                _ => None,
            })
            .with_context(|| {
                format!(
                    "enabled check did not fail:\n{}",
                    build_log(&enabled).unwrap_or_default()
                )
            })?;
        workspace::cleanup(enabled.path())?;

        task.schema_version = 2;
        task.check_disabled_units.push(probe.into());
        let (disabled, run, _) = self.run(root, &task, false).await?;
        let result = collect_attempt(&task, &disabled, &run).await?;
        ensure!(
            result.outcome == JobOutcome::Succeeded
                && result.output.units.iter().any(|unit| unit.unit == probe
                    && matches!(unit.status.as_ref(), Some(Status::Succeeded(ok))
                        if ok.actual_signature == signature)),
            "disabled check failed or changed the actual signature:\n{}",
            build_log(&disabled)?
        );
        let log = fs::read_to_string(disabled.path().join("work/logs/obsr-worker-probe.log"))?;
        ensure!(log.contains("[do_check] skipped_by_policy"), "{log}");
        ensure!(
            build_log(&disabled)?.contains("do_deploy_setscene: Succeeded"),
            "v2 attempt did not reuse the native deployment cache"
        );
        workspace::cleanup(disabled.path())?;
        Ok(())
    }

    async fn run(
        &self,
        root: &Path,
        task: &YoctoTask,
        cancel: bool,
    ) -> Result<(TempDir, RunResult, Vec<JobProgress>)> {
        let dir = tempfile::tempdir_in(root)?;
        fs::File::create_new(dir.path().join(".obsr-yocto"))?;
        fs::File::create_new(dir.path().join(".build.log"))?;
        let work = dir.path().join("work");
        let sockets = dir.path().join("sockets");
        let spool = dir.path().join("spool");
        let downloads = dir.path().join("downloads");
        workspace::create(&work)?;
        let context = task.execution.as_ref().context("missing test execution")?;
        cache::downloads(
            &self.cache.client,
            self.cap,
            task,
            self.daemon_cache,
            &downloads,
            CACHE_LIMIT,
        )
        .await?;
        let relays = cache::relays(
            self.cache.client.clone(),
            self.cap.clone(),
            task,
            &sockets,
            &spool,
            CACHE_LIMIT,
        )?;
        let bitbake = dir.path().join("bitbake");
        fs::create_dir_all(bitbake.join("source"))?;
        fs::copy(self.bitbake.join("commit"), bitbake.join("commit"))?;
        let mounts = [
            mount(&work, "/obsr/work", false),
            mount(&sockets, "/obsr/sockets", true),
            mount(&downloads, "/obsr/downloads", true),
            mount(&bitbake, "/obsr/bitbake", true),
            mount(&self.bitbake.join("source"), "/obsr/bitbake/source", true),
            mount(self.layer, "/obsr/layers/test", true),
        ];
        let grant = ResourceGrant {
            charged: Some(ResourceVector {
                cpu_millis: 8000,
                memory_bytes: MEMORY_LIMIT,
                disk_bytes: DISK_LIMIT,
            }),
            jobs: 8,
            cpu_limit_millis: 8000,
        };
        // This fixture serves cache objects, not hash equivalence or PR
        // databases. Keep the runner's local defaults for those two services.
        let channels = self.backend.channels()?;
        let mut json: serde_json::Value = serde_json::from_slice(&request(
            task,
            context,
            grant.jobs,
            channels.as_ref().map(Channels::cache_ports),
        )?)?;
        let services = json["cache"]
            .as_object_mut()
            .context("missing worker cache request")?;
        ensure!(services.remove("hashserv").is_some());
        ensure!(services.remove("prserv").is_some());
        let request = serde_json::to_vec(&json)?;
        let (stop, receiver) = watch::channel(CancelMode::Unspecified);
        let listener = cache::bind(&sockets, "progress")?;
        let memory = MEMORY_LIMIT
            + if channels.is_some() {
                super::KVM_MEMORY_OVERHEAD
            } else {
                0
            };
        let group = self
            .groups
            .create_yocto(SLOT, grant.cpu_limit_millis, memory)?;
        let run = self.backend.run(
            Run {
                worker: self.worker,
                slot: SLOT,
                root: dir.path(),
                workspace: dir.path(),
                mounts: &mounts,
                request: &request,
                grant: &grant,
                group: &group,
                build_timeout: JOB_TIMEOUT,
                kill_grace: KILL_GRACE,
                reserve_bytes: 0,
                reserve_inodes: 1,
                log_limit: LOG_LIMIT,
            },
            channels.as_ref(),
            receiver,
        );
        let mut observed = Vec::new();
        let (result, ready) = {
            tokio::pin!(run);
            if cancel {
                let ready = async {
                    let found = time::timeout(JOB_TIMEOUT, async {
                        while let Ok((mut stream, _)) = listener.accept().await {
                            let mut value = [0; 12];
                            if stream.read_exact(&mut value).await.is_ok()
                                && &value == b"cancel-ready"
                            {
                                return true;
                            }
                        }
                        false
                    })
                    .await
                    .unwrap_or(false);
                    stop.send_replace(CancelMode::Kill);
                    found
                };
                tokio::select! {
                    result = &mut run => (result, false),
                    ready = ready => (run.await, ready),
                }
            } else {
                let (progress, _lease, _cancel, mut updates) = test_progress(&task.units);
                let relay = super::report_progress(listener, &task.units, progress);
                tokio::pin!(relay);
                let mut relay_running = true;
                let result = loop {
                    tokio::select! {
                        biased;
                        Some(update) = updates.recv() => observed.push(update.body),
                        result = &mut run => break result,
                        () = &mut relay, if relay_running => relay_running = false,
                    }
                };
                (result, true)
            }
        };
        let cleanup = group.cleanup(KILL_GRACE).await;
        drop(relays);
        cleanup?;
        ensure!(
            self.groups.job(SLOT)?.is_none(),
            "attempt cgroup still exists"
        );
        ensure!(
            ready,
            "cancellation did not reach the running BitBake task:\n{}",
            build_log(&dir)?
        );
        let result = result.with_context(|| {
            format!("executor failed:\n{}", build_log(&dir).unwrap_or_default())
        })?;
        Ok((dir, result, observed))
    }
}

fn targets(task: &mut YoctoTask, pairs: &[(&str, &str)]) {
    task.units = pairs.iter().map(|(pn, _)| (*pn).into()).collect();
    task.execution.as_mut().expect("test context").targets = pairs
        .iter()
        .map(|(pn, target)| format!("{pn}:{target}"))
        .collect();
}

fn mount(src: &Path, dst: &str, readonly: bool) -> Mount {
    Mount {
        source: src.to_owned(),
        destination: dst.into(),
        readonly,
    }
}

fn build_log(dir: &TempDir) -> Result<String> {
    let bytes = fs::read(dir.path().join(".build.log"))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn native_sstate_totals(log: &str) -> Result<(u64, u64)> {
    let (mut hits, mut queries) = (0, 0);
    let mut measured = false;
    for line in log.lines() {
        let Some((_, summary)) = line.split_once("Sstate summary:") else {
            continue;
        };
        let mut fields = summary.split_ascii_whitespace();
        let mut count = |label| -> Result<u64> {
            ensure!(fields.next() == Some(label), "missing {label} in {line}");
            fields
                .next()
                .and_then(|value| value.parse().ok())
                .with_context(|| format!("invalid {label} count in {line}"))
        };
        queries += count("Wanted")?;
        hits += count("Local")? + count("Mirrors")?;
        measured = true;
    }
    ensure!(measured, "missing native BitBake sstate summary:\n{log}");
    Ok((hits, queries))
}

fn check_sstate_progress(progress: &[JobProgress], log: &str) -> Result<(u64, u64)> {
    let expected = native_sstate_totals(log)?;
    let mut measured = None;
    for update in progress {
        match (update.sstate_hits, update.sstate_queries) {
            (Some(hits), Some(queries)) => {
                ensure!(hits <= queries, "sstate hits exceed queries: {update:?}");
                if let Some((previous_hits, previous_queries)) = measured {
                    ensure!(
                        hits >= previous_hits && queries >= previous_queries,
                        "sstate totals regressed from ({previous_hits}, {previous_queries}): {update:?}"
                    );
                }
                measured = Some((hits, queries));
            }
            (None, None) => {
                ensure!(measured.is_none(), "measured sstate totals disappeared");
            }
            _ => anyhow::bail!("partial sstate counters: {update:?}"),
        }
    }
    ensure!(
        measured == Some(expected),
        "native sstate counts {expected:?} did not match progress before backend exit: {progress:?}\n{log}"
    );
    Ok(expected)
}

async fn collected_deploy(
    task: &YoctoTask,
    dir: &TempDir,
    run: &RunResult,
) -> Result<Vec<obsr_proto::worker::v1::YoctoBuildArtifact>> {
    ensure!(
        !run.cancelled && run.outcome == JobOutcome::Succeeded,
        "build failed ({:?}, {:?}):\n{}",
        run.outcome,
        run.telemetry,
        build_log(dir)?
    );
    let result = collect_attempt(task, dir, run).await?;
    ensure!(
        result.outcome == JobOutcome::Succeeded,
        "failed build units:\n{}",
        build_log(dir)?
    );
    ensure!(result.files.len() == 1);
    let (name, path) = result
        .files
        .first_key_value()
        .context("missing deployment artifact")?;
    ensure!(
        name.ends_with("/obsr-contract.txt") || name == "obsr-contract.txt",
        "unexpected artifact {name}"
    );
    ensure!(fs::read(path)? == b"deploy payload\n");
    Ok(result.output.artifacts)
}

async fn collect_attempt(
    task: &YoctoTask,
    dir: &TempDir,
    run: &RunResult,
) -> Result<results::Collected> {
    results::collect(
        task,
        &dir.path().join("work"),
        dir.path(),
        &run.stdout,
        LOG_LIMIT,
        LOG_LIMIT,
        DISK_LIMIT,
    )
    .await
}
