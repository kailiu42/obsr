// SPDX-License-Identifier: GPL-2.0-or-later

// Reuse the existing TLS harness's private process and fixture storage helpers.
include!("mod.rs");

use std::io::{BufRead as _, BufReader};
use std::process::{Command as HostCommand, Output, Stdio};

use anyhow::{Context as _, Result, ensure};
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::worker::v1::{
    BinaryInput, ExecutionClass, JobOutcome, ResourceGrant, ResourceVector,
    session_response::Message as ToWorker,
};

const JOB: u64 = 41;
const LEASE: u64 = 11;
const ARCH: &str = "x86_64";
const PACKAGE: &str = "obsr-pesign-fixture";
const ORIGINAL_SPEC: &str = "obsr-pesign-fixture.spec";
const FOLLOWUP_SPEC: &str = "pesign-repackage.spec";
const MAIN_RPM: &str = "obsr-pesign-fixture-1-1.x86_64.rpm";
const SOURCE_RPM: &str = "obsr-pesign-fixture-1-1.src.rpm";
const EXEMPT_RPM: &str = "obsr-pesign-fixture-exempt-1-1.noarch.rpm";
const MODULE: &str = "./usr/lib/obsr-pesign-fixture/test.ko";
const EFI: &str = "./usr/lib/obsr-pesign-fixture/test.efi";
const OBS_BUILD: &str = "/usr/bin/build";
const MIB: u64 = 1024 * 1024;
const MEMORY: u64 = 2048;
const DISK: u64 = 4096;
const VM_OVERHEAD: u64 = 256;
// Upstream c99462c BRP output for the options documented in the test.
const RECIPE_SHA256: &str = "a74156b2264873537d4cf20df705806260f819a61e4e8bc5f214899bfcd9934f";
const VERIFIER_SHA256: &str = "486ae4160faa2864919971fd27f7beb2bda3e4fecad439a0019e9e6cf06b4caa";

const SOURCES: &[&str] = &[
    FOLLOWUP_SPEC,
    "pesign-repackage.changes",
    "obsr-pesign-fixture.cpio.rsasign",
    "obsr-pesign-fixture.cpio.rsasign.sig",
    MAIN_RPM,
    SOURCE_RPM,
    EXEMPT_RPM,
];
const RESULTS: &[&str] = &[
    "_buildenv",
    "_statistics",
    "logfile",
    "meta",
    SOURCE_RPM,
    MAIN_RPM,
    EXEMPT_RPM,
];

pub(super) async fn check_pesign_followup() -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "run the replay as root on a disposable obs-build KVM worker"
    );
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .context("open /dev/kvm")?;
    ensure!(
        Path::new(OBS_BUILD).is_file(),
        "install obs-build at {OBS_BUILD}"
    );
    let fixture = fs::canonicalize(
        std::env::var_os("OBSR_PESIGN_KVM_FIXTURE").context("set OBSR_PESIGN_KVM_FIXTURE")?,
    )?;
    let sources = load_sources(&fixture.join("sources"))?;
    let revision = source_revision(sources);
    let (buildinfo, binaries) = buildinfo(&fixture, &revision)?;
    let original_revision = buildinfo.srcmd5.clone();
    let fixture_certificate = fixture.join("project-cert.pem");
    let pem = fs::read(&fixture_certificate).context("read public project certificate")?;
    let verifier = fixture.join("modsign-verify");
    ensure!(
        lower_hex(&digest_file(&verifier)?) == VERIFIER_SHA256,
        "use upstream c99462c modsign-verify"
    );
    let inspection = tempfile::tempdir()?;
    let der = inspection.path().join("project-cert.der");
    checked(
        HostCommand::new("openssl")
            .args(["x509", "-in"])
            .arg(&fixture_certificate)
            .args(["-outform", "DER", "-out"])
            .arg(&der),
    )?;
    let original_rpm = fixture.join("sources").join(MAIN_RPM);
    let unsigned = inspection.path().join("unsigned");
    unpack_payload(&original_rpm, &unsigned)?;
    ensure!(
        module_verify(&verifier, &der, &unsigned.join("test.ko"))?
            .status
            .code()
            == Some(3),
        "the original module must be unsigned"
    );
    ensure!(
        !efi_verify(&fixture_certificate, &unsigned.join("test.efi"))?
            .status
            .success(),
        "the original EFI payload already verifies with the project certificate"
    );

    let mut worker = start_worker(
        ReplayInputs { sources, binaries },
        WorkerSettings {
            build_backend: format!("  obs_build: {OBS_BUILD}\n"),
            disk_capacity: DISK + VM_OVERHEAD,
            memory_capacity: MEMORY + VM_OVERHEAD,
            cache_mib: 1024,
            delegated_cgroup: None,
        },
    )
    .await?;
    worker.gateway.project_certificate(pem);
    worker.storage.require_lease(LEASE);
    let mut session = worker.connect().await;
    ensure!(
        session.hello.execution_class() == ExecutionClass::Kvm
            && session
                .hello
                .capabilities
                .iter()
                .any(|capability| capability == "pesign-followup-v1"),
        "worker must advertise KVM pesign support: {:?}",
        session.hello
    );
    session.welcome_revision(2).await;
    ensure!(session.ready().await.free_slots == 1, "KVM slot not ready");
    let mut assignment = assignment(JOB, LEASE, 1320, xml::to_string(&buildinfo)?);
    assignment.grant = Some(ResourceGrant {
        charged: Some(ResourceVector {
            cpu_millis: 1000,
            memory_bytes: MEMORY * MIB,
            disk_bytes: DISK * MIB,
        }),
        jobs: 1,
        cpu_limit_millis: 1000,
    });
    session.send(ToWorker::AssignJob(assignment)).await;
    assert_eq!(session.started(JOB).await.attempt, 1);
    let finished = session
        .finished_within(JOB, Duration::from_secs(1260))
        .await;
    ensure!(
        finished.outcome() == JobOutcome::Succeeded && finished.committed,
        "pesign follow-up did not succeed and commit: {finished:?}\n{}\n{}",
        worker.output(),
        String::from_utf8_lossy(&worker.gateway.live_log(JOB))
    );
    assert_eq!(worker.gateway.starts(JOB), 1, "expected one leased attempt");
    assert_eq!(
        worker.gateway.certificate_requests(),
        [(JOB, 1, session.access_generation, LEASE)],
        "expected one certificate lookup authenticated by the active lease"
    );
    let mut expected = RESULTS.to_vec();
    expected.sort_unstable();
    assert_eq!(
        worker.storage.staged_names(JOB),
        expected,
        "only final RPMs and result metadata may be uploaded"
    );
    let final_rpm = inspection.path().join(MAIN_RPM);
    worker.gateway.check_publication(JOB, 1, |calls| {
        let commit = calls[0];
        assert_eq!(commit.request.outcome(), JobOutcome::Succeeded);
        assert_eq!(
            (commit.request.attempt, commit.request.lease_id),
            (1, LEASE)
        );
        let mut names: Vec<_> = commit
            .request
            .files
            .iter()
            .map(|file| file.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names, expected,
            "published files differ from uploaded files"
        );
        for name in [SOURCE_RPM, EXEMPT_RPM] {
            let (bytes, _) = replay::verified_upload(&worker, commit, name);
            let original = sources
                .iter()
                .find(|(input, _)| *input == name)
                .expect("original RPM is a fixture source")
                .1;
            assert!(
                bytes.as_slice() == original,
                "unmodified RPM changed: {name}"
            );
        }
        let (bytes, _) = replay::verified_upload(&worker, commit, MAIN_RPM);
        fs::write(&final_rpm, bytes).expect("save uploaded signed binary RPM");

        let (log, _) = replay::verified_upload(&worker, commit, "logfile");
        let log = String::from_utf8_lossy(&log);
        assert!(log.contains("booting kvm..."), "obs-build did not boot KVM");
        assert!(
            log.lines().any(|line| {
                line.contains("rpmbuild ") && line.contains("/SOURCES/pesign-repackage.spec")
            }),
            "obs-build did not run the BRP-generated follow-up recipe"
        );
        let (meta, _) = replay::verified_upload(&worker, commit, "meta");
        assert_eq!(
            std::str::from_utf8(&meta)
                .expect("meta is UTF-8")
                .lines()
                .next(),
            Some(format!("{revision}  {PACKAGE}").as_str()),
            "published meta does not identify the verified follow-up source set"
        );
        let (env, _) = replay::verified_upload(&worker, commit, "_buildenv");
        let published: BuildInfo =
            xml::from_str(std::str::from_utf8(&env).expect("_buildenv is UTF-8"))
                .expect("_buildenv parses as buildinfo");
        assert_eq!(published.srcmd5, original_revision);
        assert_eq!(published.verifymd5, buildinfo.verifymd5);
    });
    worker.terminate();
    ensure!(
        worker.exited().await.success(),
        "worker did not stop: {}",
        worker.output()
    );

    let identity = |path: &Path| {
        checked(
            HostCommand::new("rpm")
                .args([
                    "-qp",
                    "--qf",
                    "%{NAME} %{EPOCH} %{VERSION} %{RELEASE} %{ARCH}\n",
                ])
                .arg(path),
        )
    };
    assert_eq!(
        identity(&original_rpm)?,
        identity(&final_rpm)?,
        "repackaged RPM identity changed"
    );
    let signed = inspection.path().join("signed");
    unpack_payload(&final_rpm, &signed)?;
    let signed_module = signed.join("test.ko");
    require_success(
        module_verify(&verifier, &der, &signed_module)?,
        "verify the uploaded module against the project certificate",
    )?;
    ensure!(
        fs::read(signed_module)?.starts_with(&fs::read(unsigned.join("test.ko"))?),
        "repackaging changed bytes preceding the module signature"
    );
    require_success(
        efi_verify(&fixture_certificate, &signed.join("test.efi"))?,
        "verify the uploaded PE signature against the project certificate",
    )?;
    Ok(())
}

fn load_sources(directory: &Path) -> Result<&'static [(&'static str, &'static [u8])]> {
    // The shared HTTP replay owns static responses for the process lifetime.
    // There is only one replay in this ignored test binary; its RPMs are tiny.
    let mut sources: Vec<(&str, &[u8])> = Vec::with_capacity(SOURCES.len());
    for &name in SOURCES {
        let bytes =
            fs::read(directory.join(name)).with_context(|| format!("read sources/{name}"))?;
        ensure!(!bytes.is_empty(), "empty fixture source {name}");
        if name == FOLLOWUP_SPEC {
            ensure!(
                hex_sha256(&bytes) == RECIPE_SHA256,
                "use the unmodified c99462c BRP recipe with the documented fixture options"
            );
        }
        sources.push((name, Vec::leak(bytes)));
    }
    Ok(Vec::leak(sources))
}

fn buildinfo(fixture: &Path, revision: &str) -> Result<(BuildInfo, Vec<storage::LockedBinary>)> {
    let mut info: BuildInfo = xml::from_str(
        &fs::read_to_string(fixture.join("buildinfo.xml")).context("read fixture buildinfo.xml")?,
    )?;
    ensure!(
        info.package
            .as_ref()
            .is_some_and(|package| package.as_str() == PACKAGE)
            && info.arch.as_ref().is_some_and(|arch| arch.as_str() == ARCH)
            && info
                .srcmd5
                .as_ref()
                .is_some_and(|src| src.as_str() != revision),
        "buildinfo must identify the original x86_64 {PACKAGE} source revision"
    );
    info.file = Some(ORIGINAL_SPEC.into());
    info.followupfile = Some(FOLLOWUP_SPEC.parse()?);
    info.followupsteps = Some(1);
    info.verifymd5 = Some(revision.parse()?);

    let binaries = resolved_binaries(&fixture.join("rpms"), &info)?;
    Ok((info, binaries))
}

fn resolved_binaries(rpms: &Path, info: &BuildInfo) -> Result<Vec<storage::LockedBinary>> {
    let mut binaries = Vec::with_capacity(info.build_dependencies.len());
    for dep in &info.build_dependencies {
        let filename = dep.binary.as_ref().context("missing bdep binary")?.as_str();
        let name = dep.name.as_deref().context("missing bdep name")?;
        let path = rpms.join(filename);
        let sha256 = digest_file(&path)?;
        binaries.push(storage::LockedBinary {
            record: BinaryInput {
                project: dep
                    .project
                    .as_ref()
                    .context("missing bdep project")?
                    .to_string(),
                repository: dep
                    .repository
                    .as_ref()
                    .context("missing bdep repository")?
                    .to_string(),
                arch: dep
                    .repoarch
                    .as_ref()
                    .context("missing bdep repoarch")?
                    .to_string(),
                package: dep
                    .package
                    .as_ref()
                    .context("missing bdep package")?
                    .to_string(),
                name: name.into(),
                filename: filename.into(),
                hdrmd5: dep
                    .hdrmd5
                    .as_ref()
                    .context("missing bdep hdrmd5")?
                    .to_string(),
                sha256: lower_hex(&sha256),
                size: path.metadata()?.len(),
                url: String::new(),
            },
            path,
            sha256,
        });
    }
    ensure!(
        binaries.iter().any(|rpm| {
            rpm.record.name == "pesign-obs-integration"
                && rpm.record.filename
                    == "pesign-obs-integration-10.2+git20250219.c99462c-160000.3.1.x86_64.rpm"
        }),
        "root resolution must use the pinned Leap pesign-obs-integration RPM"
    );
    Ok(binaries)
}

struct WorkerSettings<'a> {
    build_backend: String,
    disk_capacity: u64,
    memory_capacity: u64,
    cache_mib: u64,
    delegated_cgroup: Option<&'a Path>,
}

async fn start_worker(replay: ReplayInputs, settings: WorkerSettings<'_>) -> Result<Worker> {
    let pki = Pki::new();
    let storage = StoreServer::start(&pki, Some(replay)).await;
    let idp = Idp::start(&pki, 1800).await;
    let gateway =
        GatewayServer::start_with_project_certificate(&pki, idp.credentials.clone(), &storage)
            .await;
    let root = tempfile::tempdir()?;
    write_worker_config(
        root.path(),
        &pki,
        &gateway.url,
        &idp.issuer,
        &storage.origin,
        &settings,
    )?;
    let replay_group = if let Some(parent) = settings.delegated_cgroup {
        let group = parent.join(root.path().file_name().context("unnamed fixture root")?);
        fs::create_dir(&group).with_context(|| format!("create {}", group.display()))?;
        Some(group)
    } else {
        None
    };
    let child = Worker::spawn(root.path(), replay_group.as_deref());
    Ok(Worker {
        child,
        root,
        replay_group,
        gateway,
        storage,
        idp,
    })
}

fn write_worker_config(
    root: &Path,
    pki: &Pki,
    gateway_url: &str,
    issuer: &str,
    origin: &str,
    settings: &WorkerSettings<'_>,
) -> Result<PathBuf> {
    let WorkerSettings {
        build_backend,
        disk_capacity,
        memory_capacity,
        cache_mib,
        ..
    } = settings;
    let ca = root.join("ca.pem");
    let cert = root.join("client.pem");
    let key = root.join("client.key");
    let secret = root.join("secret");
    fs::write(&ca, &pki.ca)?;
    fs::write(&cert, &pki.client_cert)?;
    write_private(&key, &pki.client_key);
    write_private(&secret, SECRET);
    let config = root.join("worker.yaml");
    fs::write(
        &config,
        format!(
            r#"
capacity: {{cpu_millis: 1000, memory: {memory_capacity}, disk: {disk_capacity}}}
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
{build_backend}  root_dir: "{roots}"
  vm_type: kvm
  timeout: 20m
  logidlelimit: 5m
  kill_grace: 3s
  vm: {{memory: {MEMORY}, disk: {DISK}, swap: 128, overhead: {VM_OVERHEAD}, filesystem: ext4}}
cache:
  dir: "{cache}"
  size: {cache_bytes}
telemetry:
  listen: "127.0.0.1:0"
"#,
            ca = ca.display(),
            cert = cert.display(),
            key = key.display(),
            secret = secret.display(),
            roots = root.join("roots").display(),
            cache = root.join("cache").display(),
            cache_bytes = cache_mib * MIB,
        ),
    )?;
    Ok(config)
}

fn digest_file(path: &Path) -> Result<[u8; 32]> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hash = Sha256::new();
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            return Ok(hash.finalize().into());
        }
        hash.update(bytes);
        let n = bytes.len();
        reader.consume(n);
    }
}

fn unpack_payload(rpm: &Path, out: &Path) -> Result<()> {
    extract_payload(rpm, out, &[(MODULE, "test.ko"), (EFI, "test.efi")])
}

fn extract_payload(rpm: &Path, out: &Path, members: &[(&str, &str)]) -> Result<()> {
    fs::create_dir(out)?;
    let archive = out.join("payload.cpio");
    let mut extract = HostCommand::new("rpm2cpio");
    extract.arg(rpm).stdout(File::create(&archive)?);
    checked(&mut extract)?;
    for &(member, name) in members {
        let mut cpio = HostCommand::new("cpio");
        cpio.args(["--extract", "--quiet", "--to-stdout", member])
            .stdin(Stdio::from(File::open(&archive)?))
            .stdout(File::create(out.join(name))?);
        checked(&mut cpio)?;
        ensure!(
            out.join(name).metadata()?.len() > 0,
            "missing {member} in {}",
            rpm.display()
        );
    }
    Ok(())
}

fn module_verify(verifier: &Path, der: &Path, module: &Path) -> Result<Output> {
    HostCommand::new("perl")
        .arg(verifier)
        .arg("--certificate")
        .arg(der)
        .arg(module)
        .output()
        .context("run upstream modsign-verify")
}

fn efi_verify(certificate: &Path, efi: &Path) -> Result<Output> {
    HostCommand::new("sbverify")
        .arg("--cert")
        .arg(certificate)
        .arg(efi)
        .output()
        .context("run sbverify (install sbsigntools)")
}

fn checked(command: &mut HostCommand) -> Result<Vec<u8>> {
    let output = command
        .output()
        .with_context(|| format!("run {command:?}"))?;
    require_success(output, &format!("{command:?}"))
}

fn require_success(output: Output, operation: &str) -> Result<Vec<u8>> {
    ensure!(
        output.status.success(),
        "{operation} exited {}:\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    Ok(output.stdout)
}
