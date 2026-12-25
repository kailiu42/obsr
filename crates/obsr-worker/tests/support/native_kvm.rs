// SPDX-License-Identifier: GPL-2.0-or-later

// Compile the existing TLS harness in this module so the native-only setup
// can reuse its private storage, TLS, IdP, and worker process helpers.
include!("mod.rs");

use std::io::Read as _;
use std::os::unix::fs::DirBuilderExt as _;

use anyhow::{Context as _, Result, ensure};
use obsr_builder::kvm::BootPlan;
use obsr_proto::RESOURCE_PROTOCOL_REVISION;
use obsr_proto::builder::v1::{Manifest, Outcome};
use obsr_proto::worker::v1::{
    BinaryInput, ExecutionClass, JobOutcome, ResourceGrant, ResourceVector,
    session_response::Message as ToWorker,
};
use prost::Message as _;
use serde_json::Value;

use crate::fixture::{
    ARCH, DISK, IMAGE, LOCK, MEMORY, docker, has_log_line, log_tail, mount_readonly,
};

const PROJECT_CERTIFICATE: &[u8] = include_bytes!("../fixtures/project-certificate.pem");
const CERTIFICATE_SPEC: &str = include_str!("../fixtures/native-project-certificate.spec");
const CERTIFICATE_PACKAGE: &str = "obsr-native-project-certificate";
const CERTIFICATE_FILENAME: &str = "obsr-native-project-certificate.spec";
const COMPARE_PACKAGE: &str = "obsr-kvm-compare";
const COMPARE_FILENAME: &str = "obsr-kvm-compare.spec";
const COMPARE_RECIPE: &[u8] = br#"Name:           obsr-kvm-compare
Version:        1
Release:        1
Summary:        OBSR KVM comparison fixture
License:        GPL-2.0-or-later

%description
Exercises the two local KVM build engines against the same RPM inputs.

%build
if grep -Fxq '0::/build' /proc/self/cgroup; then
    echo obsr-kvm-shadow-only
else
    echo obsr-kvm-primary-only
fi

%install
install -D -m 0644 /dev/null %{buildroot}%{_datadir}/obsr-kvm-compare

%files
%{_datadir}/obsr-kvm-compare
"#;
const PROJECT: &str = "openSUSE:Leap:16.0";
const REPOSITORY: &str = "standard";
const CERT_CHECKED: &str = "obsr-native-project-certificate-verified";
const SHADOW_MARKER: &str = "obsr-kvm-shadow-only";
const PRIMARY_MARKER: &str = "obsr-kvm-primary-only";
const OBS_BUILD: &str = "/usr/bin/build";
const BUILD_CONFIG: &str = "Type: spec";
const MIB: u64 = 1024 * 1024;
const INPUT_MIB: u64 = 1024;
const MAX_OUTPUT_MIB: u64 = 32;
const FILESYSTEM_MIB: u64 = 272;
const GUEST_RESERVED_MIB: u64 = 128;
const HOST_OVERHEAD_MIB: u64 = 256;
const MAX_SHADOW_LOG: u64 = 64 * 1024;
const RPM_MAGIC: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
const LEGACY_BOOT_LOCK: &str = include_str!("../fixtures/legacy-kvm-rpms.lock");

pub(super) async fn check_native_project_certificate(bundle: &BootPlan) -> Result<()> {
    static RECIPE: OnceLock<String> = OnceLock::new();
    static SOURCES: OnceLock<[(&str, &[u8]); 1]> = OnceLock::new();
    let sources = SOURCES.get_or_init(|| {
        let recipe = RECIPE
            .get_or_init(|| CERTIFICATE_SPEC.replace("@SHA256@", &hex_sha256(PROJECT_CERTIFICATE)));
        [(CERTIFICATE_FILENAME, recipe.as_bytes())]
    });
    check_compare(
        bundle,
        CERTIFICATE_PACKAGE,
        41,
        sources,
        Some(PROJECT_CERTIFICATE),
    )
    .await
}

pub(super) async fn check_rpm_compare(bundle: &BootPlan) -> Result<()> {
    check_compare(
        bundle,
        COMPARE_PACKAGE,
        42,
        &[(COMPARE_FILENAME, COMPARE_RECIPE)],
        None,
    )
    .await
}

async fn check_compare(
    bundle: &BootPlan,
    package: &str,
    job: u64,
    sources: &'static [(&'static str, &'static [u8])],
    certificate: Option<&[u8]>,
) -> Result<()> {
    const LEASE: u64 = 11;
    let spec = sources[0].0;
    let revision = source_revision(sources);
    let (binaries, dependencies) = native_rpms()?;
    let buildinfo = format!(
        r#"<buildinfo project="{PROJECT}" package="{package}" repository="{REPOSITORY}">
  <arch>{ARCH}</arch>
  <srcmd5>{revision}</srcmd5>
  <verifymd5>{revision}</verifymd5>
  <file>{spec}</file>
  <config>{BUILD_CONFIG}</config>
{dependencies}</buildinfo>"#
    );
    let grant = ResourceGrant {
        charged: Some(ResourceVector {
            cpu_millis: 1_000,
            memory_bytes: MEMORY,
            disk_bytes: DISK,
        }),
        jobs: 1,
        cpu_limit_millis: 1_000,
    };
    let (mut worker, group) =
        native_worker(bundle, ReplayInputs { sources, binaries }, &grant).await?;
    if let Some(pem) = certificate {
        worker.gateway.project_certificate(pem.to_vec());
    }
    worker.storage.require_lease(LEASE);
    // The signed guest startup probe has its own 30-second deadline.
    let session = tokio::select! {
        session = worker.gateway.accept_within(Duration::from_secs(45)) => session,
        _ = worker.child.wait() => None,
    };
    let mut session =
        session.with_context(|| format!("compare worker did not connect: {}", worker.output()))?;
    ensure!(
        session.hello.execution_class() == ExecutionClass::Kvm
            && !session
                .hello
                .capabilities
                .iter()
                .any(|c| c == "native-kvm-rpm-v1"),
        "an unpromoted compare worker must not advertise native primary: {:?}",
        session.hello
    );
    session.welcome_revision(RESOURCE_PROTOCOL_REVISION).await;
    ensure!(
        session.ready().await.free_slots == 1,
        "compare worker was not ready"
    );
    let mut assign = assignment(job, LEASE, 1_320, buildinfo);
    assign.grant = Some(grant);
    session.send(ToWorker::AssignJob(assign)).await;
    ensure!(session.started(job).await.attempt == 1, "wrong attempt");
    let finished = session
        .finished_within(job, Duration::from_secs(1_260))
        .await;
    let sample = worker.root.path().join("capture/sample");
    ensure!(
        finished.outcome() == JobOutcome::Succeeded && finished.committed,
        "obs-build primary did not succeed and commit: {finished:?}\n{}\n{}\nshadow: {}",
        worker.output(),
        log_tail(&worker.gateway.live_log(job)),
        fs::read_to_string(sample.join("observation.json"))
            .unwrap_or_else(|error| error.to_string()),
    );
    let requests = worker.gateway.certificate_requests();
    if certificate.is_some() {
        ensure!(
            requests == [(job, 1, session.access_generation, LEASE)],
            "expected one project certificate lookup for both builds: {requests:?}"
        );
    } else {
        ensure!(
            requests.is_empty(),
            "unexpected certificate lookup: {requests:?}"
        );
    }
    let (primary_marker, shadow_marker) = if certificate.is_some() {
        (CERT_CHECKED, CERT_CHECKED)
    } else {
        (PRIMARY_MARKER, SHADOW_MARKER)
    };
    let artifacts = [
        format!("{package}-1-1.{ARCH}.rpm"),
        format!("{package}-1-1.src.rpm"),
    ];
    check_shadow(&sample, bundle, job, &group, shadow_marker, &artifacts)
        .with_context(|| worker.output())?;
    assert_eq!(worker.gateway.starts(job), 1);
    assert_eq!(worker.gateway.begin_count(), 1);
    let expected = [
        "_buildenv",
        "_statistics",
        "logfile",
        "meta",
        artifacts[1].as_str(),
        artifacts[0].as_str(),
    ];
    assert_eq!(worker.storage.staged_names(job), expected);
    worker.gateway.check_publication(job, 1, |calls| {
        let commit = calls[0];
        assert_eq!(commit.request.outcome(), JobOutcome::Succeeded);
        assert_eq!(
            (commit.request.attempt, commit.request.lease_id),
            (1, LEASE)
        );
        let mut published: Vec<_> = commit
            .request
            .files
            .iter()
            .map(|file| file.name.as_str())
            .collect();
        published.sort_unstable();
        assert_eq!(published, expected);
        let (log, _) = replay::verified_upload(&worker, commit, "logfile");
        let text = String::from_utf8_lossy(&log);
        assert!(
            text.contains("booting kvm..."),
            "obs-build did not boot KVM:\n{}",
            log_tail(&log)
        );
        assert!(
            text.contains(primary_marker),
            "obs-build recipe output missing:\n{}",
            log_tail(&log)
        );
        assert!(
            !text.contains(SHADOW_MARKER),
            "shadow log was archived by the primary"
        );
        for artifact in &artifacts {
            let (bytes, _) = replay::verified_upload(&worker, commit, artifact);
            assert!(
                bytes.starts_with(&RPM_MAGIC),
                "primary result {artifact} is not an RPM"
            );
        }
        let (meta, _) = replay::verified_upload(&worker, commit, "meta");
        assert_eq!(
            std::str::from_utf8(&meta)
                .expect("meta is UTF-8")
                .lines()
                .next(),
            Some(format!("{revision}  {package}").as_str()),
            "the original OBS source revision must be preserved"
        );
    });
    ensure!(
        !String::from_utf8_lossy(&worker.gateway.live_log(job)).contains(SHADOW_MARKER),
        "shadow log went to the live gateway stream"
    );
    worker.terminate();
    ensure!(
        worker.exited().await.success(),
        "compare worker failed to stop: {}",
        worker.output()
    );
    let cgroup = worker
        .replay_group
        .as_deref()
        .context("missing test cgroup")?;
    for child in fs::read_dir(cgroup)? {
        let child = child?;
        if child.file_type()?.is_dir() {
            fs::remove_dir(child.path())?;
        }
    }
    fs::remove_dir(cgroup)?;
    Ok(())
}

fn check_shadow(
    sample: &Path,
    bundle: &BootPlan,
    job: u64,
    group: &str,
    marker: &str,
    artifacts: &[String; 2],
) -> Result<()> {
    let observation: Value = serde_json::from_reader(
        File::open(sample.join("observation.json"))
            .context("missing private shadow observation")?,
    )?;
    let mut log = Vec::new();
    File::open(sample.join("logfile"))?
        .take(MAX_SHADOW_LOG + 1)
        .read_to_end(&mut log)?;
    ensure!(
        observation["job_id"] == job
            && observation["attempt"] == 1
            && observation["group"] == group
            && observation["outcome"] == Outcome::Success.as_str_name()
            && observation["composition_sha256"]
                == hex::encode(bundle.identity().composition_sha256),
        "shadow observation did not report success for this attempt and signed boot: {observation}\n{}",
        log_tail(&log)
    );
    ensure!(
        log.len() as u64 <= MAX_SHADOW_LOG
            && has_log_line(&log, marker)
            && !has_log_line(&log, PRIMARY_MARKER),
        "unexpected private shadow log:\n{}",
        log_tail(&log)
    );
    let encoded = observation["manifest_protobuf"]
        .as_str()
        .context("successful shadow observation has no manifest")?;
    let manifest = Manifest::decode(hex::decode(encoded)?.as_slice())?;
    ensure!(
        manifest.files.len() == artifacts.len(),
        "shadow manifest contains unexpected files"
    );
    let mut remaining = MAX_OUTPUT_MIB * MIB;
    let mut count = 0;
    for entry in fs::read_dir(sample.join("artifacts"))? {
        let entry = entry?;
        let name = entry.file_name();
        let size = entry.metadata()?.len();
        ensure!(
            artifacts.iter().any(|expected| name == expected.as_str())
                && entry.file_type()?.is_file(),
            "unexpected shadow artifact: {name:?}"
        );
        remaining = remaining
            .checked_sub(size)
            .context("shadow artifacts exceeded their byte budget")?;
        let declared = manifest
            .files
            .iter()
            .find(|file| name == file.relative_name.as_str())
            .with_context(|| format!("shadow artifact not in manifest: {name:?}"))?;
        let bytes = fs::read(entry.path())?;
        ensure!(
            bytes.starts_with(&RPM_MAGIC)
                && bytes.len() as u64 == declared.size_bytes
                && Sha256::digest(&bytes)[..] == declared.sha256,
            "shadow artifact {name:?} is not the verified RPM in the manifest"
        );
        count += 1;
    }
    ensure!(
        count == artifacts.len(),
        "expected a shadow RPM and SRPM, found {count} files"
    );
    Ok(())
}

async fn native_worker(
    bundle: &BootPlan,
    replay: ReplayInputs,
    grant: &ResourceGrant,
) -> Result<(Worker, String)> {
    ensure!(
        rustix::process::geteuid().is_root() && Path::new(OBS_BUILD).is_file(),
        "run as root on a disposable KVM worker with {OBS_BUILD} installed"
    );
    let delegated = fs::canonicalize(
        std::env::var_os("OBSR_NATIVE_KVM_CGROUP").context("set OBSR_NATIVE_KVM_CGROUP")?,
    )?;
    ensure!(
        delegated.join("cgroup.type").is_file(),
        "OBSR_NATIVE_KVM_CGROUP must refer to a dedicated cgroup v2 directory"
    );
    let pki = Pki::new();
    let storage = StoreServer::start(&pki, Some(replay)).await;
    let idp = Idp::start(&pki, 1_800).await;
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
    let config = root.path().join("worker.yaml");
    let capture_dir = root.path().join("capture");
    let evidence_dir = root.path().join("evidence");
    for dir in [&capture_dir, &evidence_dir] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let manifest = hex::encode(bundle.composition_sha256());
    let configuration = hex_sha256(BUILD_CONFIG.as_bytes());
    let quota = hex_sha256(&grant.encode_to_vec());
    fs::write(
        &config,
        format!(
            r#"
capacity: {{cpu_millis: 2000, memory: 6912, disk: 4096}}
worker:
  id: integration-worker
  pool: integration
  hostarch: {ARCH}
  slots: 1
  jobs: 1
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
  obs_build: {OBS_BUILD}
  root_dir: "{roots}"
  vm_type: kvm
  timeout: 20m
  logidlelimit: 5m
  logsizelimit: 8388608
  kill_grace: 3s
  vm: {{memory: {memory}, disk: {disk}, swap: 128, overhead: {HOST_OVERHEAD_MIB}, filesystem: ext4}}
  native_kvm:
    policy: pinned-only
{native_overrides}    input_mib: {INPUT_MIB}
    output_mib: {MAX_OUTPUT_MIB}
    filesystem_mib: {FILESYSTEM_MIB}
    guest_reserved_mib: {GUEST_RESERVED_MIB}
    max_output_files: 2
rollout:
  state_dir: {state_dir:?}
  evidence_dir: {evidence_dir:?}
  capture_dir: {capture_dir:?}
  evidence_ttl_secs: 3600
  kvm_manifest_sha256: "{manifest}"
  groups:
    - pool: integration
      format: rpm
      arch: {ARCH}
      profile: "kvm:{manifest}"
      configuration: "{configuration}"
      baseline: acceptance
      legacy_version: acceptance
      legacy_worker_image: "sha256:{legacy_image}"
      candidate_engine: native
      candidate_version: acceptance
      candidate_worker_image: "sha256:{candidate_image}"
      quota: "{quota}"
  shadow: {{cpu_millis: 1000, memory_bytes: {shadow_memory}, disk_bytes: {shadow_disk}}}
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
            state_dir = root.path().join("state"),
            // Test-local group labels only; the empty evidence directory never permits promotion.
            legacy_image = hex_sha256(b"acceptance:obs-build"),
            candidate_image = hex_sha256(b"acceptance:native"),
            shadow_memory = MEMORY + (GUEST_RESERVED_MIB + HOST_OVERHEAD_MIB) * MIB,
            shadow_disk = DISK + (INPUT_MIB + FILESYSTEM_MIB + 2 * MAX_OUTPUT_MIB + 2) * MIB,
        ),
    )?;
    rollout(&config, &["init"]).await?;
    let status: Value = serde_json::from_slice(&rollout(&config, &["status"]).await?)?;
    let groups = status["groups"]
        .as_object()
        .context("missing rollout groups")?;
    ensure!(groups.len() == 1, "expected one configured rollout group");
    let group = groups.keys().next().context("missing rollout group ID")?;
    rollout(&config, &["compare", group]).await?;

    let replay_group = delegated.join(root.path().file_name().context("unnamed fixture root")?);
    fs::create_dir(&replay_group).context("create delegated cgroup for the compare worker")?;
    let child = Worker::spawn(root.path(), Some(&replay_group));
    Ok((
        Worker {
            child,
            root,
            replay_group: Some(replay_group),
            gateway,
            storage,
            idp,
        },
        group.to_owned(),
    ))
}

async fn rollout(config: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new(env!("CARGO_BIN_EXE_obsr-worker"))
        .args(["rollout", "--config"])
        .arg(config)
        .args(args)
        .output()
        .await?;
    ensure!(
        output.status.success(),
        "rollout {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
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
    for line in LOCK.lines().chain(LEGACY_BOOT_LOCK.lines()) {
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
        // obs-build must boot and initialize the RPM database before installing
        // the normal dependency set. The native replay sees the same directives.
        if name.starts_with("lib")
            || matches!(
                name,
                "bash"
                    | "bash-sh"
                    | "compat-usrmerge-tools"
                    | "coreutils"
                    | "cpio"
                    | "diffutils"
                    | "filesystem"
                    | "findutils"
                    | "gawk"
                    | "glibc"
                    | "grep"
                    | "hostname"
                    | "perl"
                    | "perl-base"
                    | "rpm"
                    | "sed"
                    | "tar"
                    | "util-linux"
            )
        {
            dependencies.push_str(r#" preinstall="1""#);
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
