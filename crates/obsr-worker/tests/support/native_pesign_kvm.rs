// SPDX-License-Identifier: GPL-2.0-or-later

include!("mod.rs");

#[path = "worker.rs"]
mod worker;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader};
use std::process::{Command as HostCommand, Output, Stdio};

use anyhow::{Context as _, Result, ensure};
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::PROJECT_BOOT_PROTOCOL_REVISION;
use obsr_proto::worker::v1::{
    BinaryInput, ExecutionClass, JobOutcome, ResourceGrant, ResourceVector,
    session_response::Message as ToWorker,
};
use storage::ReplayInputs;
use tls::Pki;
use worker::{MIB, Settings, Worker};

const JOB: u64 = 41;
const LEASE: u64 = 11;
const ARCH: &str = "x86_64";
const PACKAGE: &str = "obsr-pesign-fixture";
const ORIGINAL_SPEC: &str = "obsr-pesign-fixture.spec";
const FOLLOWUP_SPEC: &str = "pesign-repackage.spec";
const MAIN_RPM: &str = "obsr-pesign-fixture-1-1.x86_64.rpm";
const SOURCE_RPM: &str = "obsr-pesign-fixture-1-1.src.rpm";
const REQUEST: &str = "obsr-pesign-fixture.cpio.rsasign";
const SIGNATURE: &str = "obsr-pesign-fixture.cpio.rsasign.sig";
const CHANGES: &str = "pesign-repackage.changes";
const PASS_RPM: &str = "obsr-pesign-fixture-pass-1-1.noarch.rpm";
const MODULE_PATH: &str = "usr/lib/obsr-pesign/fixture.ko";
const EFI_PATH: &str = "usr/lib/obsr-pesign/fixture.efi";
const BOOT_PACKAGE: &str = "kernel-obs-build";
const MEMORY: u64 = 2048;
const DISK: u64 = 4096;
const PESIGN_INTEGRATION_SHA256: &str =
    "70dd3f922ea1ccbda3384e25d0355860ffc46139e7034414de17f9dfeb2ce3ae";
const VERIFIER_SHA256: &str = "486ae4160faa2864919971fd27f7beb2bda3e4fecad439a0019e9e6cf06b4caa";

const ORIGINAL_SOURCES: &[(&str, &[u8])] = &[
    (
        ORIGINAL_SPEC,
        include_bytes!("../../../obsr-compat-qa/fixtures/pesign/obsr-pesign-fixture.spec"),
    ),
    (
        "fixture.c",
        include_bytes!("../../../obsr-compat-qa/fixtures/pesign/fixture.c"),
    ),
    (
        "fixture-efi.c",
        include_bytes!("../../../obsr-compat-qa/fixtures/pesign/fixture-efi.c"),
    ),
    (
        "Kbuild",
        include_bytes!("../../../obsr-compat-qa/fixtures/pesign/Kbuild"),
    ),
    (
        "pass.txt",
        include_bytes!("../../../obsr-compat-qa/fixtures/pesign/pass.txt"),
    ),
];
const FINAL_RPMS: &[&str] = &[MAIN_RPM, PASS_RPM, SOURCE_RPM];
const INTERMEDIATES: &[&str] = &[FOLLOWUP_SPEC, CHANGES, REQUEST];
const DIAGNOSTICS: &[&str] = &["_buildenv", "_statistics", "logfile", "meta"];

pub(super) async fn check_native_input_capability() -> Result<()> {
    let pki = Pki::new();
    let storage = StoreServer::start(&pki, None).await;
    let active_lease = LEASE + 1;
    storage.require_input_capability(JOB, active_lease);
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(pki.ca.as_bytes())?)
        .timeout(DEADLINE)
        .build()?;
    let inputs = storage.inputs();
    for (url, bytes) in [
        (&inputs.sources[0].url, RECIPE),
        (&inputs.binaries[0].url, BINARY),
    ] {
        for (job, lease) in [(JOB + 1, active_lease), (JOB, LEASE)] {
            let response = client
                .get(url.as_str())
                .bearer_auth(capability(job, lease))
                .send()
                .await?;
            assert_eq!(
                response.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "{url} accepted job {job}, lease {lease}"
            );
        }
        let response = client
            .get(url.as_str())
            .bearer_auth(capability(JOB, active_lease))
            .send()
            .await?
            .error_for_status()?;
        assert_eq!(response.bytes().await?.as_ref(), bytes);
    }
    Ok(())
}

pub(super) async fn check_native_pesign() -> Result<()> {
    obsr_builder::kvm::check_host()?;
    let fixture = fs::canonicalize(
        std::env::var_os("OBSR_NATIVE_PESIGN_KVM_FIXTURE")
            .context("set OBSR_NATIVE_PESIGN_KVM_FIXTURE")?,
    )?;
    let signer = std::env::var_os("OBSR_NATIVE_PESIGN_SIGN")
        .context("set OBSR_NATIVE_PESIGN_SIGN to the configured test OBS sign client")?;
    let certificate = fixture.join("project-cert.pem");
    let pem = fs::read(&certificate).context("read the isolated signer's project certificate")?;
    let verifier = fixture.join("modsign-verify");
    ensure!(
        lower_hex(&digest_file(&verifier)?) == VERIFIER_SHA256,
        "use upstream c99462c modsign-verify"
    );
    let scratch = tempfile::tempdir()?;
    let der = scratch.path().join("project-cert.der");
    checked(
        HostCommand::new("openssl")
            .args(["x509", "-in"])
            .arg(&certificate)
            .args(["-outform", "DER", "-out"])
            .arg(&der),
    )?;

    let handoff = StageFixture::load(&fixture, "stage1", false)?;
    let repackage = StageFixture::load(&fixture, "stage2", true)?;
    let revision = source_revision(ORIGINAL_SOURCES);
    let first = handoff.run(&pem, ORIGINAL_SOURCES, &revision).await?;

    let recipe = std::str::from_utf8(&first[FOLLOWUP_SPEC])?;
    let pem_text = std::str::from_utf8(&pem)?;
    assert!(
        recipe.contains(&format!(
            "\ncat >cert.crt <<EOF\n{}\nEOF\n",
            pem_text.trim_end()
        )),
        "Leap BRP must embed the certificate fetched under the first lease"
    );
    assert!(
        std::str::from_utf8(&first[CHANGES])?.contains("- automatically generated"),
        "missing Leap BRP changelog"
    );
    let unsigned_rpm = scratch.path().join(MAIN_RPM);
    fs::write(&unsigned_rpm, &first[MAIN_RPM])?;
    let unsigned = scratch.path().join("unsigned");
    extract_payload(
        &unsigned_rpm,
        &unsigned,
        &[
            ("./usr/lib/obsr-pesign/fixture.ko", "fixture.ko"),
            ("./usr/lib/obsr-pesign/fixture.efi", "fixture.efi"),
        ],
    )?;
    let original_module = unsigned.join("fixture.ko");
    let original_module_bytes = fs::read(&original_module)?;
    assert_eq!(
        module_verify(&verifier, &der, &original_module)?
            .status
            .code(),
        Some(3),
        "Stage1 must publish an unsigned module"
    );
    assert!(
        !efi_verify(&certificate, &unsigned.join("fixture.efi"))?
            .status
            .success(),
        "Stage1 must not publish an EFI image signed by the project certificate"
    );

    let request = scratch.path().join(REQUEST);
    fs::write(&request, &first[REQUEST])?;
    let members = archive_members(&request)?;
    assert_eq!(
        members
            .iter()
            .map(|name| name.trim_start_matches("./"))
            .collect::<Vec<_>>(),
        [EFI_PATH, MODULE_PATH],
        "Stage1 BRP must request exactly the EFI and module signatures"
    );
    assert_eq!(
        archive_member(&request, &members[1])?,
        original_module_bytes,
        "BRP must request a signature for the actual unsigned RPM module"
    );
    assert!(
        !archive_member(&request, &members[0])?.is_empty(),
        "BRP must export the EFI signing attributes"
    );
    // Use the OBS bulk signer on the authenticated Stage1 upload, not a
    // prebuilt request. The worker never has access to signing credentials.
    checked(
        HostCommand::new(signer)
            .args(["-O", "-h", "sha256", "--bulk-cpio"])
            .arg(&request),
    )?;
    assert_eq!(
        fs::read(&request)?,
        first[REQUEST],
        "signer changed the request"
    );
    let signature = scratch.path().join(SIGNATURE);
    assert_eq!(
        archive_members(&signature)?
            .iter()
            .map(|name| name.trim_start_matches("./"))
            .collect::<Vec<_>>(),
        [
            "usr/lib/obsr-pesign/fixture.efi.sig",
            "usr/lib/obsr-pesign/fixture.ko.sig",
        ]
    );

    // The replay serves small immutable source bodies for the test process
    // lifetime. Only verified Stage1 artifacts and the signature enter Stage2.
    let mut sources: Vec<(&'static str, &'static [u8])> = first
        .into_iter()
        .map(|(name, bytes)| {
            let bytes: &'static [u8] = Vec::leak(bytes);
            (name, bytes)
        })
        .collect();
    sources.push((SIGNATURE, Vec::leak(fs::read(&signature)?)));
    let sources: &'static [_] = Vec::leak(sources);
    let final_files = repackage.run(&pem, sources, &revision).await?;
    for name in [SOURCE_RPM, PASS_RPM] {
        let original = sources
            .iter()
            .find(|(input, _)| *input == name)
            .context("missing passthrough RPM in Stage2 sources")?
            .1;
        assert_eq!(
            final_files[name].as_slice(),
            original,
            "repackaging changed passthrough RPM {name}"
        );
    }
    let final_rpm = scratch.path().join("repackaged").join(MAIN_RPM);
    fs::create_dir(final_rpm.parent().context("missing final RPM directory")?)?;
    fs::write(&final_rpm, &final_files[MAIN_RPM])?;
    assert_eq!(rpm_identity(&final_rpm)?, rpm_identity(&unsigned_rpm)?);
    let signed = scratch.path().join("signed");
    extract_payload(
        &final_rpm,
        &signed,
        &[
            ("./usr/lib/obsr-pesign/fixture.ko.xz", "fixture.ko.xz"),
            ("./usr/lib/obsr-pesign/fixture.efi", "fixture.efi"),
        ],
    )?;
    let module = signed.join("fixture.ko");
    fs::write(
        &module,
        checked(
            HostCommand::new("xz")
                .arg("-dc")
                .arg(signed.join("fixture.ko.xz")),
        )?,
    )?;
    require_success(
        module_verify(&verifier, &der, &module)?,
        "verify published compressed kernel module against the project certificate",
    )?;
    assert!(
        fs::read(&module)?.starts_with(&original_module_bytes),
        "repackaging changed the module bytes preceding the signature"
    );
    require_success(
        efi_verify(&certificate, &signed.join("fixture.efi"))?,
        "verify published EFI image against the project certificate",
    )?;
    Ok(())
}

struct StageFixture {
    label: &'static str,
    followup: bool,
    info: BuildInfo,
    binaries: Vec<storage::LockedBinary>,
    boot_sha256: String,
}

impl StageFixture {
    fn load(fixture: &Path, label: &'static str, followup: bool) -> Result<Self> {
        let info_file = format!("{label}-buildinfo.xml");
        let info: BuildInfo = xml::from_str(
            &fs::read_to_string(fixture.join(&info_file))
                .with_context(|| format!("read {info_file}"))?,
        )?;
        ensure!(
            info.package
                .as_ref()
                .is_some_and(|name| name.as_str() == PACKAGE)
                && info.arch.as_ref().is_some_and(|arch| arch.as_str() == ARCH)
                && info
                    .config
                    .as_ref()
                    .is_some_and(|config| !config.trim().is_empty()),
            "{info_file} must resolve {PACKAGE} for {ARCH} with an expanded RPM configuration"
        );
        let binaries = resolved_binaries(&fixture.join("rpms"), &info)
            .with_context(|| format!("load {info_file} resolution"))?;
        ensure!(
            binaries.iter().any(|rpm| {
                rpm.record.name == "pesign-obs-integration"
                    && rpm.record.sha256 == PESIGN_INTEGRATION_SHA256
            }),
            "{info_file} must use the locked Leap pesign-obs-integration RPM"
        );
        let boot_lock = format!("{label}-native_boot.sha256");
        let lock = fs::read_to_string(fixture.join(&boot_lock))
            .with_context(|| format!("read {boot_lock}"))?;
        let boot_sha256 = verify_boot_pins(&info, &binaries, &lock)
            .with_context(|| format!("match {boot_lock} to {info_file}"))?;
        Ok(Self {
            label,
            followup,
            info,
            binaries,
            boot_sha256,
        })
    }

    async fn run(
        self,
        pem: &[u8],
        sources: &'static [(&'static str, &'static [u8])],
        revision: &str,
    ) -> Result<BTreeMap<&'static str, Vec<u8>>> {
        let Self {
            label,
            followup,
            mut info,
            binaries,
            boot_sha256,
        } = self;
        let (attempt, lease) = if followup { (2, LEASE + 1) } else { (1, LEASE) };
        info.file = Some(ORIGINAL_SPEC.into());
        info.srcmd5 = Some(revision.parse()?);
        info.verifymd5 = Some(source_revision(sources).parse()?);
        info.release = Some("1".into());
        info.followupfile = followup.then_some(FOLLOWUP_SPEC.parse()?);
        info.followupsteps = followup.then_some(1);
        let mut worker = Worker::start(
            ReplayInputs { sources, binaries },
            ProjectServices {
                certificate: true,
                public_key: false,
            },
            &Settings {
                memory_mib: MEMORY,
                root_mib: DISK,
                input_mib: 4096,
                output_mib: 128,
                filesystem_mib: 256,
                guest_reserved_mib: 512,
                max_output_files: 16,
                cache_mib: 4096,
            },
        )
        .await?;
        worker.gateway.project_certificate(pem.to_vec());
        worker.storage.require_lease(lease);
        worker.storage.require_input_capability(JOB, lease);
        let mut session = worker.connect().await.context(label)?;
        assert_eq!(session.hello.execution_class(), ExecutionClass::Kvm);
        assert_eq!(
            session.hello.protocol_revision,
            PROJECT_BOOT_PROTOCOL_REVISION
        );
        for capability in ["native-kvm-rpm-v1", "pesign-followup-v1"] {
            assert!(
                session
                    .hello
                    .capabilities
                    .iter()
                    .any(|entry| entry == capability),
                "{label}: missing {capability}: {:?}",
                session.hello
            );
        }
        session
            .welcome_revision(PROJECT_BOOT_PROTOCOL_REVISION)
            .await;
        assert_eq!(session.ready().await.free_slots, 1);
        let mut job = assignment(JOB, lease, 1320, xml::to_string(&info)?);
        job.attempt = attempt;
        job.grant = Some(ResourceGrant {
            charged: Some(ResourceVector {
                cpu_millis: 1000,
                memory_bytes: MEMORY * MIB,
                disk_bytes: DISK * MIB,
            }),
            jobs: 1,
            cpu_limit_millis: 1000,
        });
        session.send(ToWorker::AssignJob(job)).await;
        assert_eq!(session.started(JOB).await.attempt, attempt);
        let finished = session
            .finished_within(JOB, Duration::from_secs(1260))
            .await;
        let daemon_log = worker.output();
        ensure!(
            finished.outcome() == JobOutcome::Succeeded && finished.committed,
            "{label}: native build did not succeed and commit: {finished:?}\n{daemon_log}\n{}",
            String::from_utf8_lossy(&worker.gateway.live_log(JOB))
        );
        assert!(
            daemon_log.lines().any(|line| {
                line.contains("selected native KVM boot inputs")
                    && line.contains("RECIPE_FORMAT_RPM")
                    && line.contains(&boot_sha256)
                    && line.contains("final_initrd")
            }),
            "{label}: no project boot selection for the resolved RPM {boot_sha256}:\n{daemon_log}"
        );
        assert_eq!(worker.gateway.starts(JOB), 1);
        let active_lease = [(JOB, attempt, session.access_generation, lease)];
        assert_eq!(worker.gateway.resolve_requests(), active_lease);
        assert_eq!(worker.gateway.certificate_requests(), active_lease);

        let mut expected = FINAL_RPMS.to_vec();
        if !followup {
            expected.extend_from_slice(INTERMEDIATES);
        }
        let artifacts = expected.len();
        expected.extend_from_slice(DIAGNOSTICS);
        let mut sorted = expected.clone();
        sorted.sort_unstable();
        assert_eq!(worker.storage.staged_names(JOB, attempt), sorted);
        let mut outputs = BTreeMap::new();
        worker.gateway.check_publication(JOB, 1, |calls| {
            let commit = calls[0];
            assert_eq!(commit.request.outcome(), JobOutcome::Succeeded);
            assert_eq!(commit.access_generation, session.access_generation);
            assert_eq!(commit.capability_generation, lease);
            assert_eq!(
                (commit.request.attempt, commit.request.lease_id),
                (attempt, lease)
            );
            let mut names: Vec<_> = commit
                .request
                .files
                .iter()
                .map(|file| file.name.as_str())
                .collect();
            names.sort_unstable();
            assert_eq!(names, sorted, "{label}: unexpected committed files");
            for &name in &expected[..artifacts] {
                let (bytes, _) = replay::verified_upload(&worker.storage, commit, name);
                assert!(!bytes.is_empty(), "{label}: empty {name}");
                if name.ends_with(".rpm") {
                    assert!(bytes.starts_with(b"\xed\xab\xee\xdb"), "not an RPM: {name}");
                }
                outputs.insert(name, bytes);
            }
            let (logfile, _) = replay::verified_upload(&worker.storage, commit, "logfile");
            let logfile = String::from_utf8_lossy(&logfile);
            let marker = if followup {
                "Wrote: /obsr-build/RPMS/x86_64/obsr-pesign-fixture-1-1.x86_64.rpm"
            } else {
                "Creating /obsr-build/OTHER/obsr-pesign-fixture.cpio.rsasign"
            };
            assert!(
                logfile.contains(marker),
                "{label}: missing {marker}:\n{logfile}"
            );
            let (env, _) = replay::verified_upload(&worker.storage, commit, "_buildenv");
            let built: BuildInfo =
                xml::from_str(std::str::from_utf8(&env).expect("UTF-8 _buildenv"))
                    .expect("_buildenv parses as buildinfo");
            assert_eq!(built.srcmd5, info.srcmd5);
            assert_eq!(built.verifymd5, info.verifymd5);
            for name in ["_statistics", "meta"] {
                let (bytes, _) = replay::verified_upload(&worker.storage, commit, name);
                assert!(!bytes.is_empty(), "{label}: missing {name} content");
            }
        });
        worker.stop(session).await.context(label)?;
        Ok(outputs)
    }
}

fn verify_boot_pins(
    info: &BuildInfo,
    binaries: &[storage::LockedBinary],
    lock: &str,
) -> Result<String> {
    let mut pins = BTreeMap::new();
    for line in lock.lines() {
        let mut fields = line.split_ascii_whitespace();
        let sha256 = fields.next().context("missing boot RPM SHA-256")?;
        let filename = fields.next().context("missing boot RPM filename")?;
        ensure!(
            fields.next().is_none() && pins.insert(filename, sha256).is_none(),
            "invalid or duplicate boot RPM pin: {line}"
        );
    }
    let mut kernel = None;
    for (dep, binary) in info.build_dependencies.iter().zip(binaries) {
        if dep.vminstall != Some(true) && dep.preinstall != Some(true) {
            continue;
        }
        let record = &binary.record;
        let pin = pins
            .remove(record.filename.as_str())
            .with_context(|| format!("missing frozen boot pin for {}", record.filename))?;
        ensure!(
            pin == record.sha256,
            "resolved SHA-256 differs from frozen boot pin for {}",
            record.filename
        );
        if record.name == BOOT_PACKAGE && dep.vminstall == Some(true) {
            ensure!(
                dep.arch.as_ref().is_some_and(|arch| arch.as_str() == ARCH)
                    && kernel.replace(pin).is_none(),
                "expected one {ARCH} {BOOT_PACKAGE} in VMinstall"
            );
        }
        ensure!(
            record.name != "obsr-guest-agent" || dep.vminstall != Some(true),
            "use the guest agent embedded in the worker under test"
        );
    }
    ensure!(
        pins.is_empty(),
        "boot lock includes RPMs not tagged in the stage resolution: {pins:?}"
    );
    Ok(kernel
        .context("missing VMinstall: kernel-obs-build")?
        .into())
}

fn archive_members(archive: &Path) -> Result<Vec<String>> {
    let mut names: Vec<_> = String::from_utf8(checked(
        HostCommand::new("cpio")
            .args(["--list", "--quiet", "--file"])
            .arg(archive),
    )?)?
    .lines()
    .map(str::to_owned)
    .collect();
    names.sort_unstable();
    Ok(names)
}

fn archive_member(archive: &Path, name: &str) -> Result<Vec<u8>> {
    checked(
        HostCommand::new("cpio")
            .args(["--extract", "--quiet", "--to-stdout", "--file"])
            .arg(archive)
            .arg(name),
    )
}

fn rpm_identity(rpm: &Path) -> Result<Vec<u8>> {
    checked(
        HostCommand::new("rpm")
            .args([
                "-qp",
                "--qf",
                "%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH}\n",
            ])
            .arg(rpm),
    )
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
