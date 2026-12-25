// SPDX-License-Identifier: GPL-2.0-or-later

// Compile the existing TLS harness in this module so the native-only setup
// can reuse its private storage, TLS, IdP, and worker process helpers.
include!("mod.rs");

use anyhow::{Context as _, Result, ensure};
use obsr_proto::worker::v1::{
    BinaryInput, ExecutionClass, JobOutcome, session_response::Message as ToWorker,
};
use obsr_proto::{PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION};

use crate::fixture::{
    ARCH, DISK, IMAGE, LOCK, MEMORY, docker, has_log_line, log_tail, mount_readonly,
};

const PROJECT_CERTIFICATE: &[u8] = include_bytes!("../fixtures/project-certificate.pem");
const CERTIFICATE_SPEC: &str = include_str!("../fixtures/native-project-certificate.spec");
const PACKAGE: &str = "obsr-native-project-certificate";
const SPEC: &str = "obsr-native-project-certificate.spec";
const PROJECT: &str = "openSUSE:Leap:16.0";
const REPOSITORY: &str = "standard";
const CERT_CHECKED: &str = "obsr-native-project-certificate-verified";
const MIB: u64 = 1024 * 1024;

pub(super) async fn check_native_project_certificate() -> Result<()> {
    const JOB: u64 = 41;
    const LEASE: u64 = 11;
    static RECIPE: OnceLock<String> = OnceLock::new();
    static SOURCES: OnceLock<[(&str, &[u8]); 1]> = OnceLock::new();

    let sources = SOURCES.get_or_init(|| {
        let recipe = RECIPE
            .get_or_init(|| CERTIFICATE_SPEC.replace("@SHA256@", &hex_sha256(PROJECT_CERTIFICATE)));
        [(SPEC, recipe.as_bytes())]
    });
    let revision = source_revision(sources);
    let (binaries, dependencies) = native_rpms()?;
    let buildinfo = format!(
        r#"<buildinfo project="{PROJECT}" package="{PACKAGE}" repository="{REPOSITORY}">
  <arch>{ARCH}</arch>
  <srcmd5>{revision}</srcmd5>
  <verifymd5>{revision}</verifymd5>
  <file>{SPEC}</file>
  <config>Type: spec</config>
{dependencies}</buildinfo>"#
    );
    let mut worker = native_worker(ReplayInputs { sources, binaries }).await?;
    worker
        .gateway
        .project_certificate(PROJECT_CERTIFICATE.to_vec());
    let mut session = worker.connect().await;
    ensure!(
        session.hello.protocol_revision == PROJECT_BOOT_PROTOCOL_REVISION
            && session.hello.execution_class() == ExecutionClass::Kvm
            && session
                .hello
                .capabilities
                .iter()
                .any(|c| c == "native-kvm-rpm-v1"),
        "worker did not advertise its probed native KVM runner: {:?}",
        session.hello
    );
    session.welcome_revision(RESOURCE_PROTOCOL_REVISION).await;
    ensure!(
        session.ready().await.free_slots == 1,
        "native worker was not ready"
    );
    session
        .send(ToWorker::AssignJob(assignment(JOB, LEASE, 540, buildinfo)))
        .await;
    ensure!(
        session.started(JOB).await.attempt == 1,
        "wrong native attempt"
    );
    let finished = session.finished_within(JOB, Duration::from_secs(510)).await;
    ensure!(
        finished.outcome() == JobOutcome::Succeeded && finished.committed,
        "native attempt did not succeed and commit: {finished:?}\n{}\n{}",
        worker.output(),
        log_tail(&worker.gateway.live_log(JOB))
    );
    ensure!(
        worker.gateway.certificate_requests() == [(JOB, 1, session.access_generation, LEASE)],
        "expected exactly one certificate lookup with this attempt's TLS and lease credentials"
    );

    worker.gateway.check_publication(JOB, 1, |calls| {
        let commit = calls[0];
        assert_eq!(commit.request.outcome(), JobOutcome::Succeeded);
        let (log, _) = replay::verified_upload(&worker, commit, "logfile");
        assert!(
            has_log_line(&log, CERT_CHECKED),
            "guest did not verify the certificate in its RPM source directory:\n{}",
            log_tail(&log)
        );
        for artifact in [
            format!("{PACKAGE}-1-1.{ARCH}.rpm"),
            format!("{PACKAGE}-1-1.src.rpm"),
        ] {
            let (bytes, _) = replay::verified_upload(&worker, commit, &artifact);
            assert!(!bytes.is_empty(), "native result {artifact} is empty");
        }
        let (meta, _) = replay::verified_upload(&worker, commit, "meta");
        assert_eq!(
            std::str::from_utf8(&meta)
                .expect("native meta is UTF-8")
                .lines()
                .next(),
            Some(format!("{revision}  {PACKAGE}").as_str()),
            "synthetic certificate must not alter the OBS source revision"
        );
    });
    worker.terminate();
    ensure!(
        worker.exited().await.success(),
        "native worker failed to stop: {}",
        worker.output()
    );
    Ok(())
}

async fn native_worker(replay: ReplayInputs) -> Result<Worker> {
    let pki = Pki::new();
    let storage = StoreServer::start(&pki, Some(replay)).await;
    let idp = Idp::start(&pki, 600).await;
    let gateway =
        GatewayServer::start_with_project_certificate(&pki, idp.credentials.clone(), &storage)
            .await;
    let root = tempfile::tempdir()?;
    let ca = root.path().join("ca.pem");
    let cert = root.path().join("client.pem");
    let key = root.path().join("client.key");
    let secret = root.path().join("secret");
    fs::write(&ca, pki.ca)?;
    fs::write(&cert, pki.client_cert)?;
    write_private(&key, &pki.client_key);
    write_private(&secret, SECRET);

    let mut native_overrides = String::new();
    if let Some(runner) = std::env::var_os("OBSR_NATIVE_KVM_RUNNER") {
        let runner = PathBuf::from(runner);
        writeln!(&mut native_overrides, "    runner: {runner:?}")?;
    }
    match (
        std::env::var_os("OBSR_NATIVE_KVM_FALLBACK_KERNEL"),
        std::env::var_os("OBSR_NATIVE_KVM_FALLBACK_INITRD"),
    ) {
        (Some(kernel), Some(initrd)) => {
            let kernel = PathBuf::from(kernel);
            let initrd = PathBuf::from(initrd);
            writeln!(&mut native_overrides, "    fallback_kernel: {kernel:?}")?;
            writeln!(&mut native_overrides, "    fallback_initrd: {initrd:?}")?;
        }
        (None, None) => {}
        _ => anyhow::bail!(
            "set both OBSR_NATIVE_KVM_FALLBACK_KERNEL and OBSR_NATIVE_KVM_FALLBACK_INITRD or omit both"
        ),
    }
    // The legacy executable intentionally cannot build, so a route regression
    // cannot accidentally satisfy the native acceptance test.
    fs::write(
        root.path().join("worker.yaml"),
        format!(
            r#"
capacity: {{cpu_millis: 2000, memory: 3328, disk: 2816}}
worker:
  id: integration-worker
  pool: integration
  hostarch: {ARCH}
  slots: 1
  jobs: 2
  shutdown_grace: 3s
gateway:
  url: "{gateway_url}"
  ca_file: "{ca}"
  cert_file: "{cert}"
  key_file: "{key}"
oidc:
  issuer: "{issuer}"
  client_id: "{CLIENT_ID}"
  client_secret_file: "{secret}"
  ca_file: "{ca}"
storage:
  trusted_origins: ["{origin}"]
  ca_file: "{ca}"
build:
  obs_build: /usr/bin/false
  root_dir: "{roots}"
  vm_type: kvm
  timeout: 4m
  logidlelimit: 90s
  logsizelimit: 8388608
  kill_grace: 3s
  vm: {{memory: {memory}, disk: {disk}, swap: 128, overhead: 256}}
  native_kvm:
    policy: pinned-only
{native_overrides}    input_mib: 1024
    output_mib: 32
    filesystem_mib: 272
    guest_reserved_mib: 128
    max_output_files: 32
cache:
  dir: "{cache}"
  size: 536870912
telemetry:
  listen: "127.0.0.1:0"
"#,
            gateway_url = gateway.url,
            issuer = idp.issuer,
            origin = storage.origin,
            ca = ca.display(),
            cert = cert.display(),
            key = key.display(),
            secret = secret.display(),
            roots = root.path().join("roots").display(),
            cache = root.path().join("cache").display(),
            memory = MEMORY / MIB,
            disk = DISK / MIB,
        ),
    )?;
    let child = Worker::spawn(root.path(), None);
    Ok(Worker {
        child,
        root,
        replay_group: None,
        gateway,
        storage,
        idp,
    })
}

fn native_rpms() -> Result<(Vec<storage::LockedBinary>, String)> {
    let cache = fs::canonicalize(
        std::env::var_os("OBSR_LEAP_PATCH_FIXTURE").context("set OBSR_LEAP_PATCH_FIXTURE")?,
    )?;
    let mut container = docker();
    mount_readonly(&mut container, &cache, "/rpms")?;
    container.args([
        "--entrypoint",
        "/usr/bin/rpm",
        IMAGE,
        "-qp",
        "--nodigest",
        "--nosignature",
        "--qf",
        "%|SIGMD5?{%{SIGMD5}}:{%{SHA256HEADER}}|\n",
    ]);
    let mut rpms = Vec::new();
    for line in LOCK.lines() {
        let mut columns = line.split_ascii_whitespace();
        let [
            Some(sha256),
            Some(name),
            Some(epoch),
            Some(version),
            Some(release),
            Some(arch),
            None,
        ] = std::array::from_fn(|_| columns.next())
        else {
            anyhow::bail!("malformed Leap RPM lock row: {line}");
        };
        if arch == "src" {
            continue;
        }
        let filename = format!("{name}-{version}-{release}.{arch}.rpm");
        container.arg(format!("/rpms/{filename}"));
        rpms.push((sha256, name, epoch, version, release, arch, filename));
    }
    // The whole-file SHA-256 pins come from the checked-in lock; RPM supplies
    // just the separate OBS header identifiers needed in buildinfo.
    let headers = container
        .output()
        .context("query locked Leap RPM headers")?;
    ensure!(
        headers.status.success(),
        "could not query locked Leap RPM headers: {}",
        String::from_utf8_lossy(&headers.stderr)
    );
    let headers = std::str::from_utf8(&headers.stdout)?;
    ensure!(
        headers.lines().count() == rpms.len(),
        "RPM header count differs from lock"
    );

    let mut dependencies = String::new();
    let mut binaries = Vec::with_capacity(rpms.len());
    for ((sha256, name, epoch, version, release, arch, filename), header) in
        rpms.into_iter().zip(headers.lines())
    {
        ensure!(
            matches!(header.len(), 32 | 64) && header.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid OBS header identifier for {filename}"
        );
        let hdrmd5 = header[..32].to_ascii_lowercase();
        let path = cache.join(&filename);
        let size = path.metadata()?.len();
        let mut digest = [0; 32];
        hex::decode_to_slice(sha256, &mut digest)?;
        write!(
            &mut dependencies,
            r#"  <bdep name="{name}" version="{version}" release="{release}" arch="{arch}" project="{PROJECT}" repository="{REPOSITORY}" repoarch="{ARCH}" package="{name}" binary="{filename}" hdrmd5="{hdrmd5}""#
        )?;
        if epoch != "-" {
            write!(&mut dependencies, r#" epoch="{epoch}""#)?;
        }
        if name == "filesystem" {
            dependencies.push_str(r#" preinstall="1" runscripts="1""#);
        }
        dependencies.push_str("/>\n");
        binaries.push(storage::LockedBinary {
            record: BinaryInput {
                project: PROJECT.into(),
                repository: REPOSITORY.into(),
                arch: ARCH.into(),
                package: name.into(),
                name: name.into(),
                filename,
                hdrmd5,
                sha256: sha256.into(),
                size,
                url: String::new(),
            },
            path,
            sha256: digest,
        });
    }
    Ok((binaries, dependencies))
}
