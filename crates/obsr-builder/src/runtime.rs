// SPDX-License-Identifier: GPL-2.0-or-later

//! Runtime for a single disposable OCI container or authenticated KVM guest.

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::Path,
    process::{Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use capctl::{Cap, CapState};
use md5::Md5;
use obsr_proto::builder::{
    MAX_CHUNK_BYTES, PROTOCOL_MINOR, encode_frame,
    v1::{
        Accepted, BuildReport, Envelope, Finished, Heartbeat, IsolationClass, Log, Outcome, Phase,
        PhaseEnded, PhaseStarted, RecipeFormat, SampleKind, StopReason, Stopping, ToolStatus,
        WindowAck, build_spec::Identity, envelope::Body, tool_status, window_ack,
    },
};
use rustix::{
    fs::{Gid, Mode, OFlags, Uid, chown, fcntl_getfl, fcntl_setfl, open, openat, statfs, syncfs},
    io::fcntl_dupfd_cloexec,
    process::{DumpableBehavior, Resource, getrlimit, set_dumpable_behavior},
};
use sha2::{Digest, Sha256};

use crate::{
    core::{Budget, SessionState, TrustedProfile, ValidatedSpec, validate, validate_install_start},
    driver::{Cancellation, envelope, read_frame, write_frame},
    local::{LocalMode, LocalStart, RootStamp},
};

mod alpine;
mod arch;
#[doc(hidden)]
pub mod archive;
mod buildtime;
mod debian;
mod guest;
mod isolation;
mod outputs;
mod pod;
mod pty;
mod rpm;

pub(crate) use alpine::visit_apk;
pub(crate) use arch::open_boot_archive;
pub use buildtime::prepare_obs_build_services;
pub(crate) use debian::{DebianVersion, debian_identity, visit_deb};
pub use guest::run_guest;
pub use outputs::{verify_artifacts, verify_pesign_artifacts};
pub use pod::{POD_PREFLIGHT_EXIT_CODE, PodPreflightError, PodRuntime, run_pod, run_pod_preflight};
pub(crate) use rpm::read_boot_rpm;

/// Exercise the Debian archive reader and bounded unpacker on a disposable root.
///
/// # Errors
/// Rejects malformed packages and invalid or over-budget payloads.
#[doc(hidden)]
pub fn fuzz_debian_archive(
    input: &[u8],
    root: &File,
    limits: archive::ArchiveLimits,
) -> Result<()> {
    debian::verify_archive(input, root, limits)
}

/// Exercise an Arch package's bounded bootstrap extractor on a disposable root.
///
/// # Errors
/// Rejects invalid compression or malformed and over-budget tar members.
#[doc(hidden)]
pub fn fuzz_arch_archive(
    input: &[u8],
    root: &File,
    mut limits: archive::ArchiveLimits,
) -> Result<()> {
    archive::extract_arch_tar(arch::package::open_archive(input)?, root, &mut limits, &[])?;
    Ok(())
}

const BUILD_UID: u32 = 399;
const BUILD_GID: u32 = 399;
const IO_BUFFER: usize = 32 * 1024;
const ROOT_STAMP: &str = ".obsr-installed-root";
const ALPINE_NOFILE: u64 = 1024;

/// Exercise the APK v2 reader and bounded bootstrap extractor.
///
/// # Errors
/// Rejects invalid APK framing, metadata or payload.
#[doc(hidden)]
pub fn fuzz_apk_archive(input: &[u8], root: &File, limits: archive::ArchiveLimits) -> Result<()> {
    alpine::package::fuzz_archive(input, root, limits)
}

/// Exercise the pure APK v2 package metadata parser.
///
/// # Errors
/// Rejects malformed UTF-8 or APK metadata.
#[doc(hidden)]
pub fn fuzz_apk_pkginfo(input: &[u8]) -> Result<()> {
    crate::core::alpine::parse_pkginfo(std::str::from_utf8(input)?).map(|_| ())
}

/// Execute a single framed Start as PID 1 in a disposable OCI container.
///
/// The launcher must supply the read-only object file, private namespaces, a
/// read-only tooling image and a fresh size-capped tmpfs at `root`. It must
/// destroy the whole container if runtime cleanup cannot be confirmed.
///
/// # Errors
/// Returns an error if Start is invalid, the transport breaks or cleanup fails.
pub fn run_once(
    mut input: impl Read + Send + 'static,
    mut output: impl Write,
    objects: &File,
    root: &Path,
    profile: &TrustedProfile,
) -> Result<()> {
    let frame = read_frame(&mut input)?;
    ensure!(
        frame.seq == 1 && frame.minor == PROTOCOL_MINOR,
        "unexpected Start frame"
    );
    let meta = objects.metadata()?;
    ensure!(meta.is_file(), "invalid object table file");
    run_session(
        input,
        frame,
        Outputs {
            control: &mut output,
            data: None,
            control_seq: 0,
        },
        StartContext {
            objects,
            object_bytes: meta.len(),
            root,
            profile,
            cgroup: Some(isolation::CGROUP),
            procfs: "/proc",
            local: None,
            preflight: |budget, arch_install, _: &mut dyn FnMut() -> Result<()>| {
                isolation::preflight(root, Some(objects), budget, None, arch_install)?;
                Ok(guest::ToolLauncher::Direct)
            },
        },
    )
}

/// Run a local install, build, or terminal session in a private OCI container.
///
/// The launcher must provide piped stdio, the standard isolation mounts and
/// ceilings, and a caller-owned, size-capped filesystem at `/buildroot`.
/// `/objects` is a read-only bind mount for install and build only.
///
/// # Errors
/// Rejects a mismatched launch mode, root, profile, budget or control stream.
#[doc(hidden)]
pub fn run_local_container(mode: &str, profile: &TrustedProfile) -> Result<()> {
    let mode = mode.parse()?;
    ensure!(
        profile.isolation == IsolationClass::Container,
        "local container requires a container profile"
    );
    let local = {
        // A buffered stdin reader could consume terminal bytes beyond the prefix.
        let mut input = File::from(fcntl_dupfd_cloexec(io::stdin(), 3)?);
        read_local_start(&mut input, mode)?
    };
    let root = Path::new("/buildroot");
    if mode == LocalMode::Enter {
        isolation::preflight(root, None, local.budget, Some(local), false)?;
        let input = File::from(fcntl_dupfd_cloexec(io::stdin(), 3)?);
        let output = File::from(fcntl_dupfd_cloexec(io::stdout(), 3)?);
        let result = terminal(
            input,
            output.try_clone()?,
            root,
            profile,
            local.stamp,
            &guest::ToolLauncher::Direct,
            terminal_deadline(local)?,
        );
        isolation::reap_children()?;
        let exit = result?;
        syncfs(File::open(root)?).context("flush local container root")?;
        return terminal_exit(&output, exit);
    }

    let objects = File::from(open(
        "/objects",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let meta = objects.metadata()?;
    ensure!(meta.is_file(), "invalid object table file");
    let mut input = io::stdin();
    let frame = read_frame(&mut input)?;
    ensure!(
        frame.seq == 1 && frame.minor == PROTOCOL_MINOR,
        "unexpected Start frame"
    );
    run_session(
        input,
        frame,
        Outputs {
            control: &mut io::stdout().lock(),
            data: None,
            control_seq: 0,
        },
        StartContext {
            objects: &objects,
            object_bytes: meta.len(),
            root,
            profile,
            cgroup: Some(isolation::CGROUP),
            procfs: "/proc",
            local: Some(local),
            preflight: |budget, arch_install, _: &mut dyn FnMut() -> Result<()>| {
                isolation::preflight(root, Some(&objects), budget, Some(local), arch_install)?;
                Ok(guest::ToolLauncher::Direct)
            },
        },
    )
}

/// Dispatch the container's private terminal or file-capability probe helper.
///
/// # Errors
/// Returns an error if the requested helper cannot be started.
#[doc(hidden)]
pub fn dispatch_container_tool() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(arg) if arg == guest::PTY_HELPER => {
            let program = args.next().context("missing terminal tool path")?;
            let mut command = Command::new(program);
            command.args(args);
            guest::exec_pty(command).map(|never| match never {})
        }
        Some(arg) if arg == guest::ALPINE_TOOL_HELPER => {
            let program = args.next().context("missing Alpine build tool path")?;
            guest::exec_alpine_tool(Command::new(program).args(args)).map(|never| match never {})
        }
        Some(arg) if arg == pod::PROBE_ARG => pod::exec_capability_probe(args),
        _ => Ok(()),
    }
}

fn read_local_start(input: &mut dyn Read, mode: LocalMode) -> Result<LocalStart> {
    let local = LocalStart::read(input)?;
    ensure!(
        local.mode == mode,
        "local mode disagrees with trusted launch"
    );
    Ok(local)
}

fn terminal_deadline(local: LocalStart) -> Result<Instant> {
    Instant::now()
        .checked_add(Duration::from_millis(local.wall_timeout_ms))
        .context("invalid terminal deadline")
}

fn terminal_exit(output: &File, exit: crate::local::ShellExit) -> Result<()> {
    pty::write_exit(output, exit, Instant::now() + Duration::from_secs(2))
}

fn terminal(
    input: File,
    output: File,
    root: &Path,
    profile: &TrustedProfile,
    stamp: RootStamp,
    launcher: &guest::ToolLauncher,
    deadline: Instant,
) -> Result<crate::local::ShellExit> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    check_stamp(root, profile, stamp)?;
    pty::run(input, output, root, launcher, deadline)
}

struct Outputs<'a> {
    control: &'a mut dyn Write,
    data: Option<[File; 2]>,
    control_seq: u64,
}

struct StartContext<'a, F> {
    objects: &'a File,
    object_bytes: u64,
    root: &'a Path,
    profile: &'a TrustedProfile,
    cgroup: Option<&'a str>,
    procfs: &'static str,
    local: Option<LocalStart>,
    preflight: F,
}

fn validate_start(
    start: &obsr_proto::builder::v1::Start,
    run_id: &str,
    profile: &TrustedProfile,
    object_bytes: u64,
    local: Option<LocalStart>,
) -> Result<ValidatedSpec> {
    let install = local.is_some_and(|start| start.mode == LocalMode::Install);
    let spec = if install {
        validate_install_start(start, run_id, profile, object_bytes)?
    } else {
        validate(start, run_id, profile, object_bytes)?
    };
    if let Some(local) = local {
        ensure!(
            matches!(spec.spec().identity, Some(Identity::Local(_))),
            "local runtime requires a local Start identity"
        );
        ensure!(
            spec.budget() == local.budget
                && spec
                    .spec()
                    .limits
                    .as_ref()
                    .map(|limits| limits.wall_timeout_ms)
                    == Some(local.wall_timeout_ms),
            "local Start budget disagrees with the launch header"
        );
    }
    Ok(spec)
}

fn run_session(
    mut input: impl Read + Send + 'static,
    frame: Envelope,
    outputs: Outputs<'_>,
    startup: StartContext<
        '_,
        impl FnOnce(Budget, bool, &mut dyn FnMut() -> Result<()>) -> Result<guest::ToolLauncher>,
    >,
) -> Result<()> {
    let StartContext {
        objects,
        object_bytes,
        root,
        profile,
        cgroup,
        procfs,
        local,
        preflight,
    } = startup;
    let started = Instant::now();
    let Some(Body::Start(start)) = frame.body else {
        anyhow::bail!("expected Start");
    };
    let spec = validate_start(&start, &frame.run_id, profile, object_bytes, local)?;
    let mode = local.map(|start| start.mode);
    let mut state = SessionState::default();
    let digest: [u8; 32] = start.spec_sha256.as_slice().try_into()?;
    let start_bytes = start.spec;
    state.start(digest)?;
    let Outputs {
        control,
        data,
        control_seq,
    } = outputs;
    let guest = data.is_some();
    let minor = frame.minor;
    let input_seq = frame.seq;
    let mut writer = Wire {
        outputs: Outputs {
            control: &mut *control,
            data,
            control_seq,
        },
        run_id: &frame.run_id,
        minor,
        scratch: Vec::new(),
        data_scratch: Vec::new(),
        sequences: [control_seq, 0, 0],
        digest,
    };
    let limits = spec.spec().limits.as_ref().context("missing limits")?;
    let deadline = started
        .checked_add(Duration::from_millis(limits.wall_timeout_ms))
        .context("invalid build deadline")?;
    let heartbeat_interval =
        (Duration::from_millis(limits.heartbeat_timeout_ms) / 2).min(Duration::from_secs(1));
    let mut last_heartbeat = started;
    let cancellation = Arc::new(Cancellation::default());
    let credits = Arc::new(Credits {
        log_end: AtomicU64::new(0),
        files: Mutex::new(HashMap::new()),
        verified: AtomicU64::new(0),
        inbox: Mutex::new(Inbox::Open(0)),
        log_limit: limits.max_log_bytes,
        file_limit: limits.max_output_files,
        byte_limit: limits.max_output_bytes,
    });
    writer.accepted()?;
    let run_id = frame.run_id.clone();
    let control_stop = Arc::clone(&cancellation);
    let control_credits = Arc::clone(&credits);
    thread::Builder::new()
        .name("builder-control".into())
        .spawn(move || {
            // This reader starts before preflight. Capabilities are per-thread.
            let restrict = if guest {
                guest::restrict_control_reader()
            } else {
                CapState::empty()
                    .set_current()
                    .context("drop control reader capabilities")
            };
            let ready = restrict
                .inspect_err(|error| eprintln!("restrict control reader: {error:#}"))
                .is_ok();
            let mut seq = input_seq;
            loop {
                let frame = ready.then(|| read_frame(&mut input)).transpose();
                let mut inbox = control_credits
                    .inbox
                    .lock()
                    .expect("control inbox poisoned");
                let Inbox::Open(repeats) = &mut *inbox else {
                    return;
                };
                if let Ok(Some(frame)) = frame
                    && frame.run_id == run_id
                    && frame.minor == minor
                    && seq.checked_add(1) == Some(frame.seq)
                {
                    seq = frame.seq;
                    match frame.body {
                        Some(Body::WindowAck(value)) if control_credits.grant(&value) => continue,
                        Some(Body::VerifiedAck(value))
                            if value.manifest_seq != 0
                                && control_credits
                                    .verified
                                    .compare_exchange(
                                        0,
                                        value.manifest_seq,
                                        Ordering::Release,
                                        Ordering::Relaxed,
                                    )
                                    .is_ok() =>
                        {
                            continue;
                        }
                        Some(Body::Cancel(value)) if value.reason() != StopReason::Unspecified => {
                            control_stop.stop(value.reason());
                            *inbox = Inbox::Closed;
                            return;
                        }
                        Some(Body::Start(value))
                            if value.spec_sha256.as_slice() == digest
                                && value.spec == start_bytes =>
                        {
                            // Every checked sequence can request at most one reply.
                            *repeats += 1;
                            continue;
                        }
                        _ => {}
                    }
                }
                *inbox = Inbox::Malformed;
                control_stop.stop(StopReason::Canceled);
                return;
            }
        })?;
    let mut progress = || {
        writer.heartbeat(
            &credits,
            &cancellation,
            deadline,
            &mut last_heartbeat,
            heartbeat_interval,
        )
    };
    let format = spec.spec().format();
    let arch_install = format == RecipeFormat::Arch && mode != Some(LocalMode::Build);
    let launcher =
        match preflight(spec.budget(), arch_install, &mut progress).and_then(|launcher| {
            if format == RecipeFormat::Alpine {
                alpine_preflight(root)?;
            }
            progress()?;
            Ok(launcher)
        }) {
            Ok(launcher) => launcher,
            Err(error) => {
                eprintln!("refusing isolation or capacity: {error:#}");
                let mut report = BuildReport::default();
                if guest {
                    isolation::reap_children()?;
                    let mut sample =
                        isolation::sample(cgroup, root, started, None, SampleKind::Final);
                    sample.root_used_peak_bytes = None;
                    writer.send(Body::Sample(sample))?;
                    report.observations.push(sample);
                }
                if guest && local.is_some() {
                    guest::teardown()?;
                }
                let end = writer.seal_run(&credits, &cancellation, deadline)?;
                report.outcome = writer.finish_run(&mut state, end, Outcome::Capacity)? as i32;
                writer.send(Body::Finished(Finished {
                    report: Some(report),
                }))?;
                return Ok(());
            }
        };
    let work = root.join(".obsr");
    let mut context = Context {
        spec: &spec,
        root,
        cgroup,
        procfs,
        launcher,
        work: &work,
        objects,
        report: BuildReport::default(),
        wire: &mut writer,
        cancellation: &cancellation,
        credits: &credits,
        started,
        deadline,
        idle: Duration::from_millis(limits.log_idle_timeout_ms),
        log_limit: limits.max_log_bytes,
        log_offset: 0,
        data_failed: false,
        current: None,
        peak_root: 0,
        last_heartbeat,
        heartbeat_interval,
    };
    let run = (|| {
        context.phase(Phase::Prepare)?;
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
        if let Some(local) = local.filter(|start| start.mode == LocalMode::Build) {
            check_stamp(root, profile, local.stamp)?;
        }
        // `/run` is owned by the runtime rather than package payload extraction.
        let lock_dir = root.join("run/lock");
        match fs::create_dir(&lock_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                ensure!(
                    fs::symlink_metadata(lock_dir)?.is_dir(),
                    "invalid runtime lock directory"
                );
            }
            Err(error) => return Err(error).context("create runtime lock directory"),
        }
        if matches!(format, RecipeFormat::Arch | RecipeFormat::Alpine) {
            isolation::link_process_descriptors(root)?;
        }
        context.materialize(mode)?;
        if mode != Some(LocalMode::Build) {
            match format {
                RecipeFormat::Rpm => rpm::install(&mut context)?,
                RecipeFormat::Debian => debian::install(&mut context)?,
                RecipeFormat::Arch => {
                    let installed = arch::install(&mut context);
                    let mut caps = CapState::get_current()?;
                    caps.effective.drop(Cap::SETFCAP);
                    caps.permitted.drop(Cap::SETFCAP);
                    caps.set_current().context("drop Arch install capability")?;
                    installed?;
                }
                RecipeFormat::Alpine => alpine::install::install(&mut context)?,
                _ => unreachable!("validated recipe format"),
            }
        }
        if mode == Some(LocalMode::Install) {
            context.prepare_identity()?;
            return context.end_phase();
        }
        let alpine_expected = match format {
            RecipeFormat::Rpm => {
                rpm::build(&mut context)?;
                None
            }
            RecipeFormat::Debian => {
                // Do not give package installation scripts a writable copy of
                // the verified recipe or its attachments.
                context.materialize_sources(&["SOURCES", "DEBS"])?;
                debian::build(&mut context)?;
                None
            }
            RecipeFormat::Arch => {
                context.materialize_sources(&["SOURCES", "ARCHPKGS"])?;
                arch::build(&mut context)?;
                None
            }
            RecipeFormat::Alpine => {
                context.materialize_sources(&["SOURCES", "APKS"])?;
                Some(alpine::build(&mut context)?)
            }
            _ => unreachable!("validated recipe format"),
        };
        context.phase(Phase::Collect)?;
        let manifest = outputs::collect(&mut context, &credits, alpine_expected.as_ref())?;
        state.verified()?;
        context.phase(Phase::Finish)?;
        context.end_phase()?;
        context.report.manifest = Some(manifest);
        Ok::<_, anyhow::Error>(())
    })();
    isolation::reap_children_in(procfs)?;
    context.sample(SampleKind::Final)?;
    let proposed = if let Err(error) = run {
        eprintln!("{error:#}");
        if cancellation.reason().is_none()
            && credits.log_end.load(Ordering::Acquire) != 0
            && !context.data_failed
        {
            let logged = context.log(format!("{error:#}\n").as_bytes());
            if cancellation.reason().is_none() {
                logged?;
            }
        }
        if format == RecipeFormat::Alpine
            && error.chain().any(|cause| {
                cause
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error)
                    == Some(libc::ENOSPC)
                    || cause.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOSPC)
            })
        {
            Outcome::Capacity
        } else {
            Outcome::try_from(context.report.outcome)
                .ok()
                .filter(|outcome| *outcome != Outcome::Unspecified)
                .unwrap_or(Outcome::InfrastructureFailure)
        }
    } else {
        Outcome::Success
    };
    let end = context.wire.seal_run(&credits, &cancellation, deadline)?;
    let installing = local.filter(|start| start.mode == LocalMode::Install);
    let successful = matches!(end, RunEnd::Ready) && proposed == Outcome::Success;
    let stamp = if successful {
        installing.map(|start| start.stamp)
    } else {
        None
    };
    let persist = if installing.is_some() {
        complete_install(root, &work, profile, stamp)
    } else {
        Ok(())
    };
    let cleanup = if guest && local.is_some() {
        guest::teardown()
    } else if local.is_some() && successful && persist.is_ok() {
        File::open(root)
            .context("open local root for flush")
            .and_then(|root| syncfs(root).context("flush local container root"))
    } else {
        Ok(())
    };
    if let Err(error) = cleanup {
        if stamp.is_some() && persist.is_ok() {
            fs::remove_file(root.join(ROOT_STAMP)).context("roll back installed-root stamp")?;
        }
        return Err(error);
    }
    persist?;
    if stamp.is_some() {
        state.verified()?;
    }
    let outcome = context.wire.finish_run(&mut state, end, proposed)?;
    context.report.outcome = outcome as i32;
    if outcome != Outcome::Success {
        context.report.manifest = None;
        context.report.failure_stage = context.current.map(|phase| phase as i32);
    }
    context.wire.send(Body::Finished(Finished {
        report: Some(context.report),
    }))?;
    Ok(())
}

fn alpine_preflight(root: &Path) -> Result<()> {
    // Follow the already authenticated root mount; temporary /run and /dev
    // mounts are not the filesystem on which apk installs its database.
    let kind = statfs(root)?.f_type as u32;
    ensure!(
        matches!(kind, 0xef53 | 0x5846_5342 | 0x9123_683e),
        "native Alpine requires a block-backed ext4, XFS or Btrfs root"
    );
    ensure!(
        getrlimit(Resource::Nofile)
            .maximum
            .is_none_or(|max| max >= ALPINE_NOFILE),
        "native Alpine requires a hard nofile limit of at least {ALPINE_NOFILE}"
    );
    Ok(())
}

fn complete_install(
    root: &Path,
    work: &Path,
    profile: &TrustedProfile,
    stamp: Option<RootStamp>,
) -> Result<()> {
    // The directory is runtime scratch, never part of an installed root.
    match fs::remove_dir_all(work) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("remove dependency scratch"),
    }
    if let Some(stamp) = stamp {
        write_stamp(root, profile, stamp)?;
    }
    Ok(())
}

fn stamp_bytes(profile: &TrustedProfile, stamp: RootStamp) -> [u8; 88] {
    let mut digest = Sha256::new();
    digest.update(b"obsr local root profile v1");
    for field in [&profile.id, &profile.bootstrap_id, &profile.architecture] {
        digest.update((field.len() as u64).to_le_bytes());
        digest.update(field.as_bytes());
    }
    digest.update(profile.bootstrap_sha256);
    digest.update((profile.isolation as i32).to_le_bytes());
    let mut bytes = [0; 88];
    bytes[..56].copy_from_slice(&stamp.encode());
    bytes[56..].copy_from_slice(&digest.finalize());
    bytes
}

fn check_stamp(root: &Path, profile: &TrustedProfile, stamp: RootStamp) -> Result<()> {
    check_root_owner(root)?;
    let mut marker = File::from(open(
        root.join(ROOT_STAMP),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let expected = stamp_bytes(profile, stamp);
    let meta = marker.metadata()?;
    ensure!(
        meta.is_file()
            && meta.len() == expected.len() as u64
            && meta.mode() & 0o777 == 0o600
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.nlink() == 1,
        "invalid installed-root stamp"
    );
    let mut bytes = [0; 88];
    marker.read_exact(&mut bytes)?;
    ensure!(
        bytes == expected,
        "installed-root stamp does not match launch"
    );
    Ok(())
}

fn write_stamp(root: &Path, profile: &TrustedProfile, stamp: RootStamp) -> Result<()> {
    check_root_owner(root)?;
    let path = root.join(ROOT_STAMP);
    let mut marker = OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(&path)?;
    let result = marker
        .write_all(&stamp_bytes(profile, stamp))
        .and_then(|()| marker.sync_all())
        .and_then(|()| File::open(root)?.sync_all());
    if result.is_err() {
        fs::remove_file(path)?;
    }
    result.context("persist installed-root stamp")
}

fn check_root_owner(root: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(root)?;
    ensure!(
        meta.is_dir()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o022 == 0,
        "local root must be writable only by its trusted owner"
    );
    Ok(())
}

enum Inbox {
    Open(u64),
    Malformed,
    Closed,
}

enum RunEnd {
    Ready,
    Malformed,
    Stopped(StopReason),
}

struct Credits {
    log_end: AtomicU64,
    files: Mutex<HashMap<u64, u64>>,
    verified: AtomicU64,
    inbox: Mutex<Inbox>,
    log_limit: u64,
    file_limit: u32,
    byte_limit: u64,
}

impl Credits {
    fn grant(&self, ack: &WindowAck) -> bool {
        if ack.next_offset != 0 || ack.window_bytes == 0 {
            return false;
        }
        // This local transport grants each bounded stream once, in full.
        match &ack.stream {
            Some(window_ack::Stream::Log(_)) if ack.window_bytes == self.log_limit => self
                .log_end
                .compare_exchange(0, ack.window_bytes, Ordering::Release, Ordering::Relaxed)
                .is_ok(),
            Some(window_ack::Stream::FileId(id))
                if *id != 0 && ack.window_bytes <= self.byte_limit =>
            {
                let Ok(mut files) = self.files.lock() else {
                    return false;
                };
                if files.len() >= self.file_limit as usize {
                    return false;
                }
                if let std::collections::hash_map::Entry::Vacant(entry) = files.entry(*id) {
                    entry.insert(ack.window_bytes);
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn file_end(&self, id: u64) -> u64 {
        self.files
            .lock()
            .ok()
            .and_then(|files| files.get(&id).copied())
            .unwrap_or(0)
    }
}

struct Wire<'a> {
    outputs: Outputs<'a>,
    run_id: &'a str,
    minor: u32,
    scratch: Vec<u8>,
    data_scratch: Vec<u8>,
    sequences: [u64; 3],
    digest: [u8; 32],
}

impl Wire<'_> {
    fn accepted(&mut self) -> Result<()> {
        self.send(Body::Accepted(Accepted {
            spec_sha256: self.digest.to_vec(),
        }))?;
        Ok(())
    }

    fn replay_starts(
        &mut self,
        repeats: u64,
        deadline: Instant,
        cancellation: &Cancellation,
    ) -> Result<()> {
        for _ in 0..repeats {
            expire(deadline, cancellation);
            if cancellation.reason().is_some() {
                break;
            }
            self.accepted()?;
        }
        Ok(())
    }

    fn heartbeat(
        &mut self,
        credits: &Credits,
        cancellation: &Cancellation,
        deadline: Instant,
        last_heartbeat: &mut Instant,
        interval: Duration,
    ) -> Result<()> {
        let repeats = match &mut *credits.inbox.lock().expect("control inbox poisoned") {
            Inbox::Open(repeats) => std::mem::take(repeats),
            _ => 0,
        };
        self.replay_starts(repeats, deadline, cancellation)?;
        expire(deadline, cancellation);
        check_cancellation(cancellation)?;
        if last_heartbeat.elapsed() >= interval {
            self.send(Body::Heartbeat(Heartbeat {}))?;
            *last_heartbeat = Instant::now();
        }
        Ok(())
    }

    fn seal_run(
        &mut self,
        credits: &Credits,
        cancellation: &Cancellation,
        deadline: Instant,
    ) -> Result<RunEnd> {
        // Close input under the same lock that applies control frames, so a
        // mismatch already received by the state machine cannot race success.
        let inbox = std::mem::replace(
            &mut *credits.inbox.lock().expect("control inbox poisoned"),
            Inbox::Closed,
        );
        if matches!(inbox, Inbox::Malformed) {
            return Ok(RunEnd::Malformed);
        }
        if let Inbox::Open(repeats) = inbox {
            self.replay_starts(repeats, deadline, cancellation)?;
        }
        expire(deadline, cancellation);
        if cancellation.seal() {
            Ok(RunEnd::Ready)
        } else {
            Ok(RunEnd::Stopped(
                cancellation.reason().context("missing reason for stop")?,
            ))
        }
    }

    fn finish_run(
        &mut self,
        state: &mut SessionState,
        end: RunEnd,
        proposed: Outcome,
    ) -> Result<Outcome> {
        match end {
            RunEnd::Malformed => {
                state.disconnect();
            }
            RunEnd::Ready => state.finish(proposed)?,
            RunEnd::Stopped(reason) => {
                state.cancel(reason);
                self.send(Body::Stopping(Stopping {
                    reason: reason as i32,
                }))?;
            }
        }
        state.outcome().context("run has no outcome")
    }

    fn stream(body: &Body) -> usize {
        match body {
            Body::Log(_) => 1,
            Body::File(_) => 2,
            _ => 0,
        }
    }

    fn next(&mut self, stream: usize, body: Body) -> Result<Envelope> {
        let seq = self.sequences[stream]
            .checked_add(1)
            .context("stream sequence overflow")?;
        self.sequences[stream] = seq;
        let mut message = envelope(self.run_id, seq, body);
        message.minor = self.minor;
        Ok(message)
    }

    fn send(&mut self, body: Body) -> Result<u64> {
        let stream = Self::stream(&body);
        ensure!(
            stream == 0 || self.outputs.data.is_none(),
            "guest data must use its own lane"
        );
        let message = self.next(stream, body)?;
        write_frame(&mut self.outputs.control, &mut self.scratch, &message)?;
        Ok(message.seq)
    }

    fn encode_data(&mut self, body: Body) -> Result<usize> {
        let lane = Self::stream(&body)
            .checked_sub(1)
            .context("control frame cannot use a data lane")?;
        let message = self.next(lane + 1, body)?;
        self.data_scratch.clear();
        encode_frame(&message, &mut self.data_scratch)?;
        Ok(lane)
    }
}

struct Context<'a> {
    spec: &'a ValidatedSpec,
    root: &'a Path,
    cgroup: Option<&'a str>,
    procfs: &'static str,
    launcher: guest::ToolLauncher,
    work: &'a Path,
    objects: &'a File,
    report: BuildReport,
    wire: &'a mut Wire<'a>,
    cancellation: &'a Cancellation,
    credits: &'a Credits,
    started: Instant,
    deadline: Instant,
    idle: Duration,
    log_limit: u64,
    log_offset: u64,
    data_failed: bool,
    current: Option<Phase>,
    peak_root: u64,
    last_heartbeat: Instant,
    heartbeat_interval: Duration,
}

impl Context<'_> {
    fn phase(&mut self, phase: Phase) -> Result<()> {
        self.heartbeat()?;
        self.end_phase()?;
        self.report.tool_status = None;
        self.current = Some(phase);
        self.wire.send(Body::PhaseStarted(PhaseStarted {
            phase: phase as i32,
        }))?;
        self.sample(SampleKind::PhaseBoundary)
    }

    fn end_phase(&mut self) -> Result<()> {
        if let Some(phase) = self.current.take() {
            self.wire.send(Body::PhaseEnded(PhaseEnded {
                phase: phase as i32,
                tool_status: self.report.tool_status,
            }))?;
        }
        Ok(())
    }

    fn sample(&mut self, kind: SampleKind) -> Result<()> {
        let mut sample =
            isolation::sample(self.cgroup, self.root, self.started, self.current, kind);
        if let Some(used) = sample.root_used_peak_bytes {
            self.peak_root = self.peak_root.max(used);
            sample.root_used_peak_bytes = Some(self.peak_root);
        }
        if kind != SampleKind::Periodic && self.report.observations.len() < 16 {
            self.report.observations.push(sample);
        }
        self.wire.send(Body::Sample(sample))?;
        self.last_heartbeat = Instant::now();
        Ok(())
    }

    fn heartbeat(&mut self) -> Result<()> {
        self.wire.heartbeat(
            self.credits,
            self.cancellation,
            self.deadline,
            &mut self.last_heartbeat,
            self.heartbeat_interval,
        )
    }

    // Run work that can spend longer than one interval inside a parser or
    // decoder. Only this thread owns Wire; the worker never waits for it.
    fn with_heartbeat<T: Send>(
        &mut self,
        work: impl FnOnce(&WorkerControl<'_>) -> Result<T> + Send,
    ) -> Result<T> {
        self.with_worker(None, work)
    }

    fn with_worker<T: Send>(
        &mut self,
        progress_label: Option<&str>,
        work: impl FnOnce(&WorkerControl<'_>) -> Result<T> + Send,
    ) -> Result<T> {
        self.check_running()?;
        let control = WorkerControl::new(self.cancellation);
        thread::scope(|scope| {
            let (sender, receiver) = mpsc::sync_channel(1);
            let control = &control;
            let _worker = thread::Builder::new()
                .name("builder-bootstrap".into())
                .spawn_scoped(scope, move || drop(sender.send(work(control))))?;
            let mut reported = 0;
            loop {
                self.check_running()?;
                if let Err(error) = self.heartbeat() {
                    control.output_failed.store(true, Ordering::Release);
                    return Err(error);
                }
                if let Some(label) = progress_label {
                    let completed = control.progress.load(Ordering::Relaxed);
                    if completed != reported {
                        if let Err(error) = self.log(format!("{label}: {completed}\n").as_bytes()) {
                            control.output_failed.store(true, Ordering::Release);
                            return Err(error);
                        }
                        reported = completed;
                    }
                }
                let wait = self
                    .heartbeat_interval
                    .saturating_sub(self.last_heartbeat.elapsed())
                    .min(self.deadline.saturating_duration_since(Instant::now()));
                match receiver.recv_timeout(wait) {
                    Ok(result) => {
                        self.check_running()?;
                        return result;
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        anyhow::bail!("bootstrap worker exited without a result");
                    }
                }
            }
        })
    }

    fn check_running(&self) -> Result<()> {
        expire(self.deadline, self.cancellation);
        check_cancellation(self.cancellation)
    }

    fn log(&mut self, bytes: &[u8]) -> Result<()> {
        for chunk in bytes.chunks(MAX_CHUNK_BYTES) {
            let len = usize::try_from((self.log_limit - self.log_offset).min(chunk.len() as u64))?;
            if len == 0 {
                break;
            }
            let credit = &self.credits.log_end;
            let end = self.log_offset + len as u64;
            outputs::wait_for(self, || credit.load(Ordering::Acquire) >= end)?;
            self.send_data(Body::Log(Log {
                offset: self.log_offset,
                data: chunk[..len].to_vec(),
            }))?;
            self.log_offset += len as u64;
        }
        Ok(())
    }

    fn send_data(&mut self, body: Body) -> Result<()> {
        if self.wire.outputs.data.is_none() {
            self.wire.send(body)?;
            return Ok(());
        }
        let result = self.send_guest_data(body);
        self.data_failed |= result.is_err();
        result
    }

    fn send_guest_data(&mut self, body: Body) -> Result<()> {
        let lane = self.wire.encode_data(body)?;
        let mut offset = 0;
        while offset < self.wire.data_scratch.len() {
            self.check_running()?;
            let data = self
                .wire
                .outputs
                .data
                .as_mut()
                .context("missing data lanes")?;
            match data[lane].write(&self.wire.data_scratch[offset..]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(written) => offset += written,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.heartbeat()?;
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn command(&mut self, command: &mut Command) -> Result<ExitStatus> {
        self.run_command(command, None)
    }

    fn capture(&mut self, command: &mut Command) -> Result<(ExitStatus, Vec<u8>)> {
        let mut output = Vec::new();
        let status = self.run_command(command, Some(Capture::Stdout(&mut output)))?;
        Ok((status, output))
    }

    fn capture_stderr(&mut self, command: &mut Command) -> Result<(ExitStatus, Vec<u8>)> {
        let mut diagnostic = Diagnostics::default();
        let status = self.observe_stderr(command, &mut |data| diagnostic.push(data))?;
        diagnostic.end_line()?;
        Ok((status, diagnostic.output))
    }

    fn observe_stderr(
        &mut self,
        command: &mut Command,
        observer: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<ExitStatus> {
        self.run_command(command, Some(Capture::Stderr(observer)))
    }

    fn run_command(
        &mut self,
        command: &mut Command,
        mut capture: Option<Capture<'_>>,
    ) -> Result<ExitStatus> {
        self.check_running()?;
        ensure!(
            Path::new(command.get_program()).is_absolute(),
            "tool path must be absolute"
        );
        let env: Vec<_> = command
            .get_envs()
            .map(|(name, value)| (name.to_owned(), value.map(ToOwned::to_owned)))
            .collect();
        let alpine = self.spec.spec().format() == RecipeFormat::Alpine;
        let mut helper = self.launcher.wrap(command, alpine);
        let command = helper.as_mut().unwrap_or(command);
        command
            .env_clear()
            .env("LANG", "C.UTF-8")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        for (key, value) in env {
            if let Some(value) = value {
                command.env(key, value);
            } else {
                command.env_remove(key);
            }
        }
        let mut child = command
            .stdin(self.launcher.stdin())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("launch {}", command.get_program().to_string_lossy()))?;
        let result = (|| {
            self.launcher.release(&mut child)?;
            let mut out = child.stdout.take().context("missing tool stdout")?;
            let mut err = child.stderr.take().context("missing tool stderr")?;
            for pipe in [&out as &dyn std::os::fd::AsFd, &err] {
                let fd = pipe.as_fd();
                fcntl_setfl(fd, fcntl_getfl(fd)? | rustix::fs::OFlags::NONBLOCK)?;
            }
            let mut last_output = Instant::now();
            let mut last_sample = last_output;
            let mut buffer = [0; IO_BUFFER];
            loop {
                self.check_running()?;
                self.heartbeat()?;
                if last_output.elapsed() >= self.idle {
                    self.cancellation.stop(StopReason::Timeout);
                    self.check_running()?;
                }
                let status = child.try_wait()?;
                if status.is_some() {
                    isolation::reap_children_in(self.procfs)?;
                }
                let mut progress = false;
                for (input, is_stdout) in [(&mut out as &mut dyn Read, true), (&mut err, false)] {
                    loop {
                        let n = match input.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                            Err(error) => return Err(error.into()),
                        };
                        self.check_running()?;
                        progress = true;
                        match (capture.as_mut(), is_stdout) {
                            (Some(Capture::Stdout(output)), true) => {
                                ensure!(
                                    output.len() + n <= 1024 * 1024,
                                    "tool output exceeds capture limit"
                                );
                                output.extend_from_slice(&buffer[..n]);
                            }
                            (Some(Capture::Stderr(observer)), false) => {
                                self.log(&buffer[..n])?;
                                observer(&buffer[..n])?;
                            }
                            _ => self.log(&buffer[..n])?,
                        }
                        // Alternate streams even when a child is continuously writing.
                        if status.is_none() {
                            break;
                        }
                    }
                }
                if let Some(status) = status {
                    self.report.tool_status = Some(tool_status(status));
                    return Ok(status);
                }
                if progress {
                    last_output = Instant::now();
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
                if last_sample.elapsed() >= Duration::from_secs(1) {
                    self.sample(SampleKind::Periodic)?;
                    last_sample = Instant::now();
                }
            }
        })();
        if result.is_err() {
            isolation::kill_children_in(self.procfs)?;
            let status = child.wait()?;
            self.report.tool_status = Some(tool_status(status));
            isolation::reap_children_in(self.procfs)?;
        }
        result
    }

    fn materialize(&mut self, mode: Option<LocalMode>) -> Result<()> {
        let spec = self.spec;
        let inputs = spec.spec().inputs.as_ref().context("missing inputs")?;
        let extension = match spec.spec().format() {
            RecipeFormat::Rpm => "rpm",
            RecipeFormat::Debian => "deb",
            RecipeFormat::Arch => "pkg.tar",
            RecipeFormat::Alpine => "apk",
            _ => unreachable!("validated recipe format"),
        };
        if mode != Some(LocalMode::Build) {
            fs::DirBuilder::new().mode(0o700).create(self.work)?;
            fs::create_dir(self.work.join("objects"))?;
        }
        if mode != Some(LocalMode::Install) && spec.spec().format() == RecipeFormat::Rpm {
            self.materialize_sources(&["SOURCES", "SPECS", "RPMS", "SRPMS", "BUILD", "BUILDROOT"])?;
        }
        let deps = inputs
            .dependencies
            .as_ref()
            .map(|list| list.entries.as_slice())
            .unwrap_or_default();
        let by_id: std::collections::HashMap<_, _> = inputs
            .objects
            .iter()
            .map(|object| (object.id, object))
            .collect();
        let mut seen: std::collections::HashSet<_> = spec
            .sources()
            .iter()
            .map(|source| source.object_id)
            .collect();
        for dep in deps {
            if mode != Some(LocalMode::Build) {
                self.copy_object(
                    by_id[&dep.object_id],
                    &self
                        .work
                        .join("objects")
                        .join(format!("{}.{extension}", dep.object_id)),
                    None,
                )?;
            }
            seen.insert(dep.object_id);
        }
        if let Some(id) = inputs.expanded_config_object_id {
            if mode != Some(LocalMode::Build) {
                self.copy_object(by_id[&id], &self.work.join("expanded-config"), None)?;
            }
            seen.insert(id);
        }
        ensure!(seen.len() == inputs.objects.len(), "unreferenced objects");
        Ok(())
    }

    fn materialize_sources(&mut self, directories: &[&str]) -> Result<()> {
        let spec = self.spec;
        let inputs = spec.spec().inputs.as_ref().context("missing inputs")?;
        let top = self.root.join(rpm::RPM_TOPDIR.trim_start_matches('/'));
        let rpm = spec.spec().format() == RecipeFormat::Rpm;
        let uid = Some(Uid::from_raw(BUILD_UID));
        let gid = Some(Gid::from_raw(BUILD_GID));
        fs::create_dir(&top)?;
        if rpm {
            chown(&top, uid, gid)?;
        }
        for &directory in directories {
            let path = top.join(directory);
            fs::create_dir(&path)?;
            if rpm || directory == "DEBS" {
                chown(&path, uid, gid)?;
            }
        }
        let by_id: HashMap<_, _> = inputs
            .objects
            .iter()
            .map(|object| (object.id, object))
            .collect();
        let source_dir = top.join("SOURCES");
        for source in spec.sources() {
            self.copy_object(
                by_id[&source.object_id],
                &source_dir.join(&source.name),
                source.md5,
            )?;
        }
        Ok(())
    }

    fn prepare_identity(&self) -> Result<()> {
        let dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let root = open(self.root, dir, Mode::empty())?;
        let etc = openat(&root, "etc", dir, Mode::empty())?;
        for (name, id, record) in [
            (
                "passwd",
                BUILD_UID,
                format!("obsrbuild:x:{BUILD_UID}:{BUILD_GID}::/obsr-build:/bin/sh"),
            ),
            ("group", BUILD_GID, format!("obsrbuild:x:{BUILD_GID}:")),
        ] {
            let mut file = File::from(openat(
                &etc,
                name,
                OFlags::RDWR
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::APPEND,
                Mode::empty(),
            )?);
            let meta = file.metadata()?;
            ensure!(
                meta.is_file() && meta.len() <= 1024 * 1024,
                "invalid buildroot /etc/{name}"
            );
            let mut current = String::new();
            (&file).take(meta.len()).read_to_string(&mut current)?;
            let mut existing = false;
            for line in current.lines() {
                let mut fields = line.split(':');
                if fields.next() == Some("obsrbuild")
                    || fields.nth(1).and_then(|value| value.parse().ok()) == Some(id)
                {
                    ensure!(
                        !existing && line == record,
                        "build identity conflicts in /etc/{name}"
                    );
                    existing = true;
                }
            }
            if !existing {
                if !current.is_empty() && !current.ends_with('\n') {
                    file.write_all(b"\n")?;
                }
                writeln!(file, "{record}")?;
            }
        }
        Ok(())
    }

    fn copy_object(
        &mut self,
        blob: &obsr_proto::builder::v1::Blob,
        target: &Path,
        expected_md5: Option<[u8; 16]>,
    ) -> Result<()> {
        let mut output = OpenOptions::new()
            .mode(0o644)
            .write(true)
            .create_new(true)
            .open(target)?;
        let mut sha = Sha256::new();
        let mut md5 = expected_md5.map(|_| Md5::new());
        let mut buffer = [0; IO_BUFFER];
        let mut offset = 0;
        while offset < blob.size_bytes {
            self.check_running()?;
            self.heartbeat()?;
            let len = usize::try_from((blob.size_bytes - offset).min(buffer.len() as u64))?;
            let bytes = &mut buffer[..len];
            self.objects
                .read_exact_at(bytes, blob.disk_offset + offset)?;
            sha.update(&*bytes);
            if let Some(md5) = &mut md5 {
                md5.update(&*bytes);
            }
            output.write_all(bytes)?;
            offset += len as u64;
        }
        ensure!(
            sha.finalize().as_slice() == blob.sha256,
            "object {} digest mismatch",
            blob.id
        );
        if let Some((hash, expected)) = md5.zip(expected_md5) {
            ensure!(
                hash.finalize().as_slice() == expected,
                "source {} MD5 mismatch",
                blob.id
            );
        }
        Ok(())
    }
}

struct WorkerControl<'a> {
    cancellation: &'a Cancellation,
    output_failed: AtomicBool,
    progress: AtomicU64,
}

impl<'a> WorkerControl<'a> {
    fn new(cancellation: &'a Cancellation) -> Self {
        Self {
            cancellation,
            output_failed: AtomicBool::new(false),
            progress: AtomicU64::new(0),
        }
    }

    fn step_completed(&self) {
        self.progress.fetch_add(1, Ordering::Relaxed);
    }

    fn check_running(&self) -> Result<()> {
        ensure!(
            !self.output_failed.load(Ordering::Acquire),
            "bootstrap output failed"
        );
        check_cancellation(self.cancellation)
    }
}

fn check_cancellation(cancellation: &Cancellation) -> Result<()> {
    ensure!(cancellation.reason().is_none(), "build was stopped");
    Ok(())
}

fn expire(deadline: Instant, cancellation: &Cancellation) {
    if Instant::now() >= deadline {
        cancellation.stop(StopReason::Timeout);
    }
}

type StderrObserver<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

enum Capture<'a> {
    Stdout(&'a mut Vec<u8>),
    Stderr(&'a mut StderrObserver<'a>),
}

#[derive(Default)]
struct Diagnostics {
    output: Vec<u8>,
    line: Vec<u8>,
    oversized: bool,
}

impl Diagnostics {
    fn push(&mut self, data: &[u8]) -> Result<()> {
        for part in data.split_inclusive(|byte| *byte == b'\n') {
            if self.line.len() + part.len() > 16 * 1024 {
                self.oversized = true;
            } else if !self.oversized {
                self.line.extend_from_slice(part);
            }
            if part.ends_with(b"\n") {
                self.end_line()?;
            }
        }
        Ok(())
    }

    fn end_line(&mut self) -> Result<()> {
        let relevant = [
            b"scriptlet".as_slice(),
            b"lua script failed:",
            b" is needed",
            b"Failed build dependencies",
        ];
        if relevant.iter().any(|phrase| {
            self.line
                .windows(phrase.len())
                .any(|window| window == *phrase)
        }) {
            ensure!(
                !self.oversized && self.output.len() + self.line.len() <= 1024 * 1024,
                "RPM diagnostics exceed capture limit"
            );
            self.output.extend_from_slice(&self.line);
        }
        self.line.clear();
        self.oversized = false;
        Ok(())
    }
}

fn tool_status(status: ExitStatus) -> ToolStatus {
    ToolStatus {
        status: status
            .code()
            .map(tool_status::Status::ExitCode)
            .or_else(|| {
                status
                    .signal()
                    .and_then(|signal| u32::try_from(signal).ok())
                    .map(tool_status::Status::Signal)
            }),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::Cursor,
        os::unix::{fs::symlink, net::UnixStream},
        sync::mpsc,
        thread,
        time::Duration,
    };

    use anyhow::{Context as _, Result, bail, ensure};
    use obsr_proto::builder::v1::{
        Accepted, BuildLane, BuildSpec, Outcome, ServerIdentity, Start, build_spec::Identity,
        envelope::Body,
    };
    use prost::Message;

    use super::{
        Outputs, ROOT_STAMP, StartContext, check_stamp, complete_install, read_local_start,
        run_once, run_session, validate_start,
    };
    use crate::{
        core::tests::{RUN, profile, spec, start},
        driver::{envelope, read_frame, write_frame},
        local::{LocalMode, LocalStart, RootStamp},
    };

    fn exchange_starts(first: Start, different: Option<Start>) -> Result<Outcome> {
        let (mut host, mut runner) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(2));
        host.set_read_timeout(timeout)?;
        host.set_write_timeout(timeout)?;
        runner.set_write_timeout(timeout)?;
        thread::scope(|scope| {
            let (release, released) = mpsc::channel();
            let runtime = scope.spawn(move || -> Result<()> {
                let first = read_frame(&mut runner)?;
                let objects = tempfile::tempfile()?;
                let root = tempfile::tempdir()?;
                run_session(
                    runner.try_clone()?,
                    first,
                    Outputs {
                        control: &mut runner,
                        data: None,
                        control_seq: 0,
                    },
                    StartContext {
                        objects: &objects,
                        object_bytes: 1,
                        root: root.path(),
                        profile: &profile(),
                        cgroup: Some(super::isolation::CGROUP),
                        procfs: "/proc",
                        local: None,
                        preflight: |_budget, _arch_install, progress: &mut dyn FnMut() -> Result<()>| loop {
                            progress()?;
                            match released.recv_timeout(Duration::from_millis(2)) {
                                Err(mpsc::RecvTimeoutError::Timeout) => {}
                                _ => bail!("fixture stopped before launching any tools"),
                            }
                        },
                    },
                )
            });
            let result = (|| {
                let mut scratch = Vec::new();
                let expected = Some(Body::Accepted(Accepted {
                    spec_sha256: first.spec_sha256.clone(),
                }));
                let mut outbound = |host: &mut UnixStream, seq, start| {
                    write_frame(host, &mut scratch, &envelope(RUN, seq, Body::Start(start)))
                };
                let mut seq = 0;
                let mut inbound = |host: &mut UnixStream| loop {
                    let frame = read_frame(host)?;
                    seq += 1;
                    ensure!(
                        frame.run_id == RUN && frame.seq == seq,
                        "invalid reply envelope"
                    );
                    if !matches!(frame.body, Some(Body::Heartbeat(_))) {
                        return Ok::<_, anyhow::Error>(frame.body);
                    }
                };
                outbound(&mut host, 1, first.clone())?;
                assert_eq!(inbound(&mut host)?, expected, "initial Start");
                outbound(&mut host, 2, first.clone())?;
                outbound(&mut host, 3, first)?;
                assert_eq!(inbound(&mut host)?, expected, "first repeat");
                assert_eq!(inbound(&mut host)?, expected, "second repeat");
                if let Some(different) = different {
                    outbound(&mut host, 4, different)?;
                } else {
                    release.send(())?;
                }
                let Some(Body::Finished(result)) = inbound(&mut host)? else {
                    bail!("expected terminal report without another acceptance or any build phase");
                };
                Ok(result.report.context("missing terminal report")?.outcome())
            })();
            drop(release);
            drop(host);
            runtime.join().expect("builder runtime panicked")?;
            result
        })
    }

    fn candidate() -> BuildSpec {
        let mut candidate = spec();
        let limits = candidate.limits.as_mut().expect("test build limits");
        limits.heartbeat_timeout_ms = 250;
        limits.wall_timeout_ms = 2_000;
        candidate
    }

    fn local_build_header(recipe: &BuildSpec) -> Result<LocalStart> {
        let request = start(recipe.encode_to_vec());
        let budget = validate_start(&request, RUN, &profile(), 1, None)?.budget();
        Ok(LocalStart {
            mode: LocalMode::Build,
            stamp: RootStamp {
                key: [10; 32],
                nonce: [21; 16],
                root_bytes: budget.disk_bytes,
            },
            budget,
            wall_timeout_ms: recipe
                .limits
                .as_ref()
                .context("test limits")?
                .wall_timeout_ms,
        })
    }

    #[test]
    fn lifecycle_prefix_does_not_change_the_trusted_runner_mode() -> Result<()> {
        let header = local_build_header(&candidate())?;
        let mut bytes = Vec::new();
        header.write(&mut bytes)?;
        assert!(read_local_start(&mut bytes.as_slice(), LocalMode::Install).is_err());
        let objects = tempfile::tempfile()?;
        let root = tempfile::tempdir()?;
        let mut output = Vec::new();
        assert!(
            run_once(
                Cursor::new(bytes),
                &mut output,
                &objects,
                root.path(),
                &profile()
            )
            .is_err()
        );
        assert!(
            output.is_empty(),
            "service emitted a response to a local prefix"
        );
        Ok(())
    }

    #[test]
    fn local_build_and_dependency_only_install_require_different_start_inputs() -> Result<()> {
        let mut recipe = candidate();
        let build = local_build_header(&recipe)?;
        let install = LocalStart {
            mode: LocalMode::Install,
            ..build
        };
        let with_recipe = start(recipe.encode_to_vec());
        assert!(validate_start(&with_recipe, RUN, &profile(), 1, Some(install)).is_err());
        validate_start(&with_recipe, RUN, &profile(), 1, Some(build))?;
        let wrong_budget = LocalStart {
            wall_timeout_ms: build.wall_timeout_ms + 1,
            ..build
        };
        assert!(validate_start(&with_recipe, RUN, &profile(), 1, Some(wrong_budget)).is_err());
        recipe.recipe.clear();
        let inputs = recipe.inputs.as_mut().context("test inputs")?;
        inputs.sources = None;
        inputs.objects.clear();
        let no_recipe = start(recipe.encode_to_vec());
        assert!(validate_start(&no_recipe, RUN, &profile(), 0, Some(build)).is_err());
        validate_start(&no_recipe, RUN, &profile(), 0, Some(install))?;
        Ok(())
    }

    #[test]
    fn local_runner_rejects_a_valid_server_start() -> Result<()> {
        let mut recipe = candidate();
        let build = local_build_header(&recipe)?;
        recipe.identity = Some(Identity::Server(ServerIdentity {
            job_id: 1,
            attempt: 1,
            lease_generation: 1,
            lane: BuildLane::Primary as i32,
        }));
        let request = start(recipe.encode_to_vec());
        validate_start(&request, RUN, &profile(), 1, None)?;
        assert!(validate_start(&request, RUN, &profile(), 1, Some(build)).is_err());
        Ok(())
    }

    #[test]
    fn failed_install_removes_dependency_scratch_without_stamping_root() -> Result<()> {
        let root = tempfile::tempdir()?;
        let work = root.path().join(".obsr");
        fs::create_dir_all(work.join("objects"))?;
        fs::write(work.join("objects/1.rpm"), b"partial data")?;
        let stamp = local_build_header(&candidate())?.stamp;
        complete_install(root.path(), &work, &profile(), None)?;
        assert!(!work.exists(), "dependency scratch survived cancellation");
        assert!(check_stamp(root.path(), &profile(), stamp).is_err());
        Ok(())
    }

    #[test]
    fn installed_root_is_bound_to_its_profile_and_instance() -> Result<()> {
        let root = tempfile::tempdir()?;
        let work = root.path().join(".obsr");
        let stamp = local_build_header(&candidate())?.stamp;
        complete_install(root.path(), &work, &profile(), Some(stamp))?;
        check_stamp(root.path(), &profile(), stamp)?;
        let mut other_profile = profile();
        other_profile.bootstrap_sha256[0] ^= 1;
        assert!(check_stamp(root.path(), &other_profile, stamp).is_err());
        let mut other_stamp = stamp;
        other_stamp.nonce[0] ^= 1;
        assert!(check_stamp(root.path(), &profile(), other_stamp).is_err());
        let marker = root.path().join(ROOT_STAMP);
        let moved = root.path().join("other-root-marker");
        fs::rename(&marker, &moved)?;
        symlink(moved, marker)?;
        assert!(check_stamp(root.path(), &profile(), stamp).is_err());
        Ok(())
    }

    #[test]
    fn repeated_start_returns_acceptance_during_the_same_setup() -> Result<()> {
        let first = start(candidate().encode_to_vec());
        assert_eq!(exchange_starts(first, None)?, Outcome::Capacity);
        Ok(())
    }

    #[test]
    fn changed_start_terminates_the_wire_session() -> Result<()> {
        let mut changed_spec = candidate();
        let first = start(changed_spec.encode_to_vec());
        changed_spec
            .limits
            .as_mut()
            .expect("test build limits")
            .wall_timeout_ms = 1_900;
        let different = start(changed_spec.encode_to_vec());
        let inconsistent = Start {
            spec_sha256: first.spec_sha256.clone(),
            spec: different.spec.clone(),
        };
        for replay in [different, inconsistent] {
            assert_eq!(
                exchange_starts(first.clone(), Some(replay))?,
                Outcome::InfrastructureFailure
            );
        }
        Ok(())
    }
}
