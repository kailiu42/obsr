// SPDX-License-Identifier: GPL-2.0-or-later

include!("mod.rs");

#[path = "worker.rs"]
mod worker;

use std::fs::{self, File};
use std::io::Read as _;
use std::process::Stdio;
use std::sync::OnceLock;

use anyhow::{Context as _, Result, ensure};
use obsr_proto::PROJECT_BOOT_PROTOCOL_REVISION;
use obsr_proto::worker::v1::{
    BinaryInput, ExecutionClass, JobOutcome, ResourceGrant, ResourceVector,
    session_response::Message as ToWorker,
};
use prost::Message as _;
use storage::ReplayInputs;
use tempfile::TempDir;
use worker::{MIB, Settings, Worker};

use crate::fixture::{
    ARCH, DISK, IMAGE, LOCK, MEMORY, docker, has_log_line, install_and_apply, log_tail,
    mount_readonly,
};
use crate::{BOOT_FILENAME, BOOT_NAME, FrozenBoot};

const PROJECT_CERTIFICATE: &[u8] = include_bytes!("../fixtures/project-certificate.pem");
const CERTIFICATE_SPEC: &str = include_str!("../fixtures/native-project-certificate.spec");
const CERTIFICATE_PACKAGE: &str = "obsr-native-project-certificate";
const CERTIFICATE_FILENAME: &str = "obsr-native-project-certificate.spec";
const PUBLIC_KEY_SPEC: &str = include_str!("../fixtures/native-project-public-key.spec");
const PUBLIC_KEY_PACKAGE: &str = "obsr-native-project-public-key";
const PUBLIC_KEY_FILENAME: &str = "obsr-native-project-public-key.spec";
const PATCH_PACKAGE: &str = "patch";
const PATCH_SPEC: &str = "patch.spec";
const PATCH_TESTS: &[&str] = &["# TOTAL: 45", "# FAIL:  0"];
const PROJECT: &str = "openSUSE:Leap:16.0";
const REPOSITORY: &str = "standard";
const CERT_CHECKED: &str = "obsr-native-project-certificate-verified";
const PUBLIC_KEY_CHECKED: &str = "obsr-native-project-public-key-verified";
const BUILD_CONFIG: &str = "Type: spec";
const RPM_MAGIC: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];

pub(super) async fn check_native_project_certificate(boot: &FrozenBoot) -> Result<()> {
    static RECIPE: OnceLock<String> = OnceLock::new();
    static SOURCES: OnceLock<[(&str, &[u8]); 1]> = OnceLock::new();
    let sources = SOURCES.get_or_init(|| {
        let recipe = RECIPE
            .get_or_init(|| CERTIFICATE_SPEC.replace("@SHA256@", &hex_sha256(PROJECT_CERTIFICATE)));
        [(CERTIFICATE_FILENAME, recipe.as_bytes())]
    });
    check_build(
        boot,
        BuildCase {
            package: CERTIFICATE_PACKAGE,
            job: 41,
            spec: CERTIFICATE_FILENAME,
            sources,
            certificate: Some(PROJECT_CERTIFICATE),
            public_key: None,
            version_release: "1-1",
            source_pin: &hex_sha256(sources[0].1),
            recipe_log: &[CERT_CHECKED],
        },
    )
    .await
}

pub(super) async fn check_native_project_public_key(boot: &FrozenBoot) -> Result<()> {
    static RECIPE: OnceLock<String> = OnceLock::new();
    static SOURCES: OnceLock<[SourceView; 1]> = OnceLock::new();
    let key = project_public_key_armor();
    let recipe = RECIPE.get_or_init(|| PUBLIC_KEY_SPEC.replace("@SHA256@", &hex_sha256(key)));
    check_build(
        boot,
        BuildCase {
            package: PUBLIC_KEY_PACKAGE,
            job: 43,
            spec: PUBLIC_KEY_FILENAME,
            sources: SOURCES.get_or_init(|| [(PUBLIC_KEY_FILENAME, recipe.as_bytes())]),
            certificate: None,
            public_key: Some(key),
            version_release: "1-1",
            source_pin: &hex_sha256(recipe.as_bytes()),
            recipe_log: &[PUBLIC_KEY_CHECKED],
        },
    )
    .await
}

pub(super) async fn check_native_rpm(boot: &FrozenBoot) -> Result<()> {
    let (source_pin, version_release, sources) = patch_sources()?;
    check_build(
        boot,
        BuildCase {
            package: PATCH_PACKAGE,
            job: 42,
            spec: PATCH_SPEC,
            sources,
            certificate: None,
            public_key: None,
            version_release: &version_release,
            source_pin,
            recipe_log: PATCH_TESTS,
        },
    )
    .await
}

type SourceView = (&'static str, &'static [u8]);

struct BuildCase<'a> {
    package: &'a str,
    job: u64,
    spec: &'a str,
    sources: &'static [SourceView],
    certificate: Option<&'a [u8]>,
    public_key: Option<&'a [u8]>,
    version_release: &'a str,
    source_pin: &'a str,
    recipe_log: &'a [&'a str],
}

async fn check_build(boot: &FrozenBoot, case: BuildCase<'_>) -> Result<()> {
    const LEASE: u64 = 11;
    let BuildCase {
        package,
        job,
        spec,
        sources,
        certificate,
        public_key,
        version_release,
        source_pin,
        recipe_log,
    } = case;
    let revision = source_revision(sources);
    let (binaries, dependencies) = native_rpms(boot)?;
    let capture = if package == PATCH_PACKAGE {
        std::env::var_os("OBSR_NATIVE_KVM_RAW_CAPTURE")
            .map(tempfile::tempdir_in)
            .transpose()?
    } else {
        None
    };
    if let Some(capture) = &capture {
        let mut inventory = File::create(capture.path().join("input.sha256"))?;
        for (name, bytes) in sources {
            writeln!(inventory, "{}  sources/{name}", hex_sha256(bytes))?;
        }
        for binary in &binaries {
            writeln!(
                inventory,
                "{}  packages/{}",
                binary.record.sha256, binary.record.filename
            )?;
        }
    }
    let buildinfo = format!(
        r#"<buildinfo project="{PROJECT}" package="{package}" repository="{REPOSITORY}">
  <arch>{ARCH}</arch>
  <srcmd5>{revision}</srcmd5>
  <verifymd5>{revision}</verifymd5>
  <file>{spec}</file>
  <config>{BUILD_CONFIG}</config>{debug}
{dependencies}</buildinfo>"#,
        debug = if package == PATCH_PACKAGE {
            "\n  <debuginfo>1</debuginfo>"
        } else {
            ""
        },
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
    let mut worker = Worker::start(
        ReplayInputs { sources, binaries },
        ProjectServices {
            certificate: certificate.is_some(),
            public_key: public_key.is_some(),
        },
        &Settings {
            memory_mib: MEMORY / MIB,
            root_mib: DISK / MIB,
            input_mib: 1024,
            output_mib: 32,
            filesystem_mib: 272,
            guest_reserved_mib: 128,
            max_output_files: 4,
            cache_mib: 512,
        },
    )
    .await?;
    if let Some(pem) = certificate {
        worker.gateway.project_certificate(pem.to_vec());
    }
    if let Some(key) = public_key {
        worker.gateway.project_public_key(key.to_vec());
    }
    worker.storage.require_lease(LEASE);
    worker.storage.require_input_capability(job, LEASE);
    let mut session = worker.connect().await?;
    ensure!(
        session.hello.execution_class() == ExecutionClass::Kvm
            && session.hello.protocol_revision == PROJECT_BOOT_PROTOCOL_REVISION
            && session
                .hello
                .capabilities
                .iter()
                .any(|c| c == "native-kvm-rpm-v1"),
        "worker did not negotiate the native RPM capability: {:?}",
        session.hello
    );
    session
        .welcome_revision(PROJECT_BOOT_PROTOCOL_REVISION)
        .await;
    ensure!(
        session.ready().await.free_slots == 1,
        "native worker was not ready"
    );
    if let Some(capture) = &capture {
        fs::write(capture.path().join("buildinfo.xml"), &buildinfo)?;
        fs::write(
            capture.path().join("source.sha256"),
            format!("{source_pin}\n"),
        )?;
        fs::write(capture.path().join("grant.pb"), grant.encode_to_vec())?;
    }
    let mut assign = assignment(job, LEASE, 1_320, buildinfo);
    assign.grant = Some(grant);
    session.send(ToWorker::AssignJob(assign)).await;
    ensure!(session.started(job).await.attempt == 1, "wrong attempt");
    let finished = session
        .finished_within(job, Duration::from_secs(1_260))
        .await;
    let daemon_log = worker.output();
    ensure!(
        finished.outcome() == JobOutcome::Succeeded && finished.committed,
        "native worker did not succeed and commit: {finished:?}\n{daemon_log}\n{}",
        log_tail(&worker.gateway.live_log(job)),
    );
    let boot_sha256 = hex::encode(boot.sha256);
    ensure!(
        daemon_log.lines().any(|line| {
            line.contains("selected native KVM boot inputs")
                && line.contains("RECIPE_FORMAT_RPM")
                && line.contains(&boot_sha256)
                && line.contains("final_initrd")
                && line.contains("target_project")
                && line.contains("target_repository")
                && line.contains("target_arch")
        }),
        "worker did not boot the pinned project RPM {boot_sha256}:\n{daemon_log}"
    );
    let active_lease = [(job, 1, session.access_generation, LEASE)];
    assert_eq!(worker.gateway.resolve_requests(), active_lease);
    let requests = worker.gateway.certificate_requests();
    if certificate.is_some() {
        ensure!(
            requests == active_lease,
            "expected one project certificate lookup under the active lease: {requests:?}"
        );
    } else {
        ensure!(
            requests.is_empty(),
            "unexpected certificate lookup: {requests:?}"
        );
    }
    let requests = worker.gateway.public_key_requests();
    if public_key.is_some() {
        ensure!(
            requests == active_lease,
            "expected one project public key lookup under the active lease: {requests:?}"
        );
    } else {
        ensure!(
            requests.is_empty(),
            "unexpected public key lookup: {requests:?}"
        );
    }
    let mut artifacts = vec![
        format!("{package}-{version_release}.{ARCH}.rpm"),
        format!("{package}-{version_release}.src.rpm"),
    ];
    if package == PATCH_PACKAGE {
        artifacts.extend([
            format!("{package}-debuginfo-{version_release}.{ARCH}.rpm"),
            format!("{package}-debugsource-{version_release}.{ARCH}.rpm"),
        ]);
    }
    let outputs = capture
        .as_ref()
        .map_or(worker.root.path(), TempDir::path)
        .join("native");
    fs::create_dir(&outputs)?;
    assert_eq!(worker.gateway.starts(job), 1);
    assert_eq!(worker.gateway.begin_count(), 1);
    let mut expected = vec!["_buildenv", "_statistics", "logfile", "meta"];
    expected.extend(artifacts.iter().map(String::as_str));
    expected.sort_unstable();
    assert_eq!(worker.storage.staged_names(job, 1), expected);
    worker.gateway.check_publication(job, 1, |calls| {
        let commit = calls[0];
        assert_eq!(commit.request.outcome(), JobOutcome::Succeeded);
        assert_eq!(commit.access_generation, session.access_generation);
        assert_eq!(commit.capability_generation, LEASE);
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
        let (log, _) = replay::verified_upload(&worker.storage, commit, "logfile");
        assert!(
            recipe_log.iter().all(|marker| has_log_line(&log, marker)),
            "native recipe output missing:\n{}",
            log_tail(&log)
        );
        for name in expected.iter().copied().filter(|name| *name != "logfile") {
            let (bytes, _) = replay::verified_upload(&worker.storage, commit, name);
            if name.ends_with(".rpm") {
                assert!(
                    bytes.starts_with(&RPM_MAGIC),
                    "native result {name} is not an RPM"
                );
            }
            fs::write(outputs.join(name), bytes).expect("save verified upload");
        }
        fs::write(outputs.join("logfile"), log).expect("save verified native log");
        let meta = fs::read_to_string(outputs.join("meta")).expect("read verified metadata");
        assert_eq!(
            meta.lines().next(),
            Some(format!("{revision}  {package}").as_str()),
            "the original OBS source revision must be preserved"
        );
        if capture.is_some() {
            fs::write(
                outputs.join("commit-request.pb"),
                commit.request.encode_to_vec(),
            )
            .expect("save the accepted harness commit request");
        }
    });
    if package == PATCH_PACKAGE {
        install_and_apply(&outputs.join(&artifacts[0]), &outputs.join(&artifacts[1]))?;
    }
    if let Some(capture) = &capture {
        fs::write(capture.path().join("worker.log"), &daemon_log)?;
        fs::write(
            capture.path().join("job-finished.pb"),
            finished.encode_to_vec(),
        )?;
    }
    worker.stop(session).await?;
    if let Some(capture) = capture {
        eprintln!("private KVM harness capture: {}", capture.keep().display());
    }
    Ok(())
}

fn patch_sources() -> Result<(&'static str, String, &'static [SourceView])> {
    static SOURCES: OnceLock<Vec<(String, Vec<u8>)>> = OnceLock::new();
    static VIEWS: OnceLock<Vec<SourceView>> = OnceLock::new();
    let row = LOCK
        .lines()
        .find(|row| row.ends_with(" src"))
        .context("missing locked patch SRPM")?;
    let mut fields = row.split_ascii_whitespace();
    let [
        Some(digest),
        Some(PATCH_PACKAGE),
        _,
        Some(version),
        Some(release),
        Some("src"),
        None,
    ] = std::array::from_fn(|_| fields.next())
    else {
        anyhow::bail!("invalid locked patch SRPM row: {row}");
    };
    let version_release = format!("{version}-{release}");
    if SOURCES.get().is_none() {
        let cache =
            std::env::var_os("OBSR_LEAP_PATCH_FIXTURE").context("set OBSR_LEAP_PATCH_FIXTURE")?;
        let srpm = Path::new(&cache).join(format!("{PATCH_PACKAGE}-{version_release}.src.rpm"));
        let mut hasher = Sha256::new();
        let mut file = File::open(&srpm)?;
        let mut buffer = [0; 8192];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        ensure!(
            hex::encode(hasher.finalize()) == digest,
            "bad digest for {}",
            srpm.display()
        );
        let directory = tempfile::tempdir()?;
        let mut extract = std::process::Command::new("rpm2cpio")
            .arg(&srpm)
            .stdout(Stdio::piped())
            .spawn()
            .context("run rpm2cpio for the locked patch SRPM")?;
        let extracted = std::process::Command::new("cpio")
            .args(["--extract", "--quiet", "--no-absolute-filenames"])
            .stdin(extract.stdout.take().context("rpm2cpio stdout")?)
            .current_dir(directory.path())
            .status();
        let decoded = extract.wait()?;
        ensure!(
            extracted?.success() && decoded.success(),
            "could not extract {}",
            srpm.display()
        );
        let mut sources = Vec::new();
        for entry in fs::read_dir(directory.path())? {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_file(),
                "non-file extracted from {}",
                srpm.display()
            );
            let name = entry
                .file_name()
                .into_string()
                .map_err(|name| anyhow::anyhow!("{name:?}"))?;
            sources.push((name, fs::read(entry.path())?));
        }
        sources.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        ensure!(
            sources.iter().any(|(name, _)| name == PATCH_SPEC),
            "missing {PATCH_SPEC}"
        );
        SOURCES.get_or_init(|| sources);
    }
    let sources = SOURCES.get().context("missing extracted patch sources")?;
    let views = VIEWS.get_or_init(|| {
        sources
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect()
    });
    Ok((digest, version_release, views))
}

fn native_rpms(boot: &FrozenBoot) -> Result<(Vec<storage::LockedBinary>, String)> {
    let cache = fs::canonicalize(
        std::env::var_os("OBSR_LEAP_PATCH_FIXTURE").context("set OBSR_LEAP_PATCH_FIXTURE")?,
    )?;
    let mut container = docker();
    mount_readonly(&mut container, &cache, "/rpms")?;
    mount_readonly(&mut container, &boot.path, "/project-boot.rpm")?;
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
    let boot_sha256 = hex::encode(boot.sha256);
    container.arg("/project-boot.rpm");
    rpms.push((
        boot_sha256.as_str(),
        BOOT_NAME,
        "-",
        "1",
        "1",
        ARCH,
        BOOT_FILENAME.into(),
    ));
    // The whole-file SHA-256 pins come from the lock and test input; RPM supplies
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
        let path = if name == BOOT_NAME {
            boot.path.clone()
        } else {
            cache.join(&filename)
        };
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
        if name == BOOT_NAME {
            dependencies.push_str(r#" vminstall="1""#);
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
