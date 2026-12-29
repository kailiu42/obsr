// SPDX-License-Identifier: GPL-2.0-or-later

//! Read pinned project boot inputs inside a restricted, time-bounded helper.

use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsFd, AsRawFd as _, BorrowedFd, RawFd},
        unix::{
            fs::FileExt,
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use capctl::{CapSet, CapState, caps::ambient, prctl};
use obsr_proto::builder::v1::{Blob, Dependency, Nevra, RecipeFormat};
use rpm::{CompressionType, IndexTag};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, SealFlags, fcntl_add_seals, fcntl_getfl},
    process::{Resource, Rlimit, geteuid, getppid, getrlimit, setrlimit},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::{
    bundle::{boot_memfd, validate_native_kernel},
    initrd::{INITRD_MAX_BYTES as INITRD, validate_initrd},
    material::{
        self, AgentObject, MaterialHostError, MaterialIdentity, MaterialOutputError,
        MaterialStorageError,
    },
};
use crate::{
    core::{ValidatedSpec, checked_span},
    driver::{Cancellation, ReapError},
    runtime::read_boot_rpm,
};

pub(super) mod packages;

const PACKAGE: &str = "kernel-obs-build";
const AGENT_PACKAGE: &str = "obsr-guest-agent";
/// Internal worker mode dispatched before normal worker startup.
#[doc(hidden)]
pub const CHILD_ARG: &str = "__obsr-kvm-extract-v1";
const HEADER: u64 = 16 * 1024 * 1024;
const EXPANDED: u64 = 1024 * 1024 * 1024;
const KERNEL: u64 = 128 * 1024 * 1024;
/// Maximum total size of an extracted project kernel and initrd.
pub const PROJECT_BOOT_PAIR_MAX_BYTES: u64 = KERNEL + INITRD;
const META: usize = 4096;
const WINDOW: usize = 32 * 1024 * 1024;
const ADDRESS_SPACE: u64 = 192 * 1024 * 1024;
/// Maximum address space granted to the project boot extractor.
pub const PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES: u64 = ADDRESS_SPACE;
const MAX_ENTRIES: usize = 65_536;
const MAX_PATH: usize = 4095;
const TAIL: u64 = 64 * 1024;
const BUFFER: usize = 32 * 1024;
const WALL: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const HOST_EXIT: i32 = 2;
const PROJECT_EXIT: i32 = 3;
const STORAGE_EXIT: i32 = 4;
const RESPONSE: u64 = (META * 2 + 1024) as u64;
const MATERIAL_MODE: &str = "material";
const MAX_REQUEST: u64 = 1024 * 1024;
const MAX_EMBEDDED_AGENT: u64 = 16 * 1024 * 1024;

/// A project kernel and matching initrd emitted by the restricted extractor.
#[derive(Debug)]
pub(super) struct ProjectPair {
    pub(super) kernel: File,
    pub(super) initrd: File,
    pub(super) object: FrozenObject,
    pub(super) repository: String,
    pub(super) cmdline_sha256: Option<[u8; 32]>,
    pub(super) console: Option<String>,
}

/// Evidence for a project input selection failure.
#[derive(Debug, thiserror::Error)]
pub enum SelectionError {
    /// A candidate was present but was ambiguous, invalid, or exceeded extraction limits.
    #[error("invalid project boot input: {0:#}")]
    Project(#[source] anyhow::Error),
    /// The selected object could not be read or did not match its storage digest.
    #[error("project boot object integrity: {0:#}")]
    Storage(#[source] anyhow::Error),
    /// Host I/O or sandbox setup failed independently of the project input.
    #[error("project boot extractor infrastructure: {0:#}")]
    Host(#[source] anyhow::Error),
    /// The controller canceled or lost the lease.
    #[error("project kernel extraction canceled")]
    Canceled,
    /// The selection failed and termination of the extractor could not be confirmed.
    #[error("{selection}; {cleanup}")]
    ExitUnconfirmed {
        /// The original selection failure, before attempting cleanup.
        #[source]
        selection: Box<SelectionError>,
        /// The independent isolation-boundary failure.
        cleanup: ReapError,
    },
}

fn candidate<'a>(
    spec: &'a ValidatedSpec,
    name: &str,
) -> Result<Option<(&'a Dependency, &'a Blob)>, SelectionError> {
    let inputs = spec
        .spec()
        .inputs
        .as_ref()
        .context("validated inputs missing")
        .map_err(SelectionError::Host)?;
    let deps = inputs
        .dependencies
        .as_ref()
        .map_or(&[][..], |deps| deps.entries.as_slice());
    candidate_dependency(deps, &inputs.objects, &spec.bootstrap().vminstall, name)
}

pub(super) fn boot_objects(
    spec: &ValidatedSpec,
    repository: &str,
) -> Result<(FrozenObject, Option<FrozenObject>), SelectionError> {
    let (dep, kernel) = candidate(spec, PACKAGE)?
        .ok_or_else(|| SelectionError::Project(anyhow!("缺少 VMinstall: kernel-obs-build")))?;
    if source_repository(dep) != repository {
        return Err(SelectionError::Project(anyhow!(
            "sealed kernel provenance does not match the frozen VMinstall source"
        )));
    }
    let agent = candidate(spec, AGENT_PACKAGE)?
        .map(|(_, blob)| FrozenObject::try_from(blob))
        .transpose()?;
    Ok((FrozenObject::try_from(kernel)?, agent))
}

fn candidate_dependency<'a>(
    deps: &'a [Dependency],
    blobs: &'a [Blob],
    vminstall: &[u64],
    name: &str,
) -> Result<Option<(&'a Dependency, &'a Blob)>, SelectionError> {
    let mut found: Option<(&Dependency, &Blob)> = None;
    for dep in deps
        .iter()
        .filter(|dep| dep.nevra.as_ref().is_some_and(|nevra| nevra.name == name))
    {
        if !vminstall.contains(&dep.object_id) {
            continue;
        }
        let blob = blobs
            .iter()
            .find(|blob| blob.id == dep.object_id)
            .context("validated vminstall object missing")
            .map_err(SelectionError::Host)?;
        if let Some((first, object)) = found {
            if object.sha256 != blob.sha256
                || object.size_bytes != blob.size_bytes
                || first.nevra != dep.nevra
                || first.origin != dep.origin
                || first.binary != dep.binary
                || first.hdrmd5 != dep.hdrmd5
                || first.srcmd5 != dep.srcmd5
            {
                return Err(SelectionError::Project(anyhow!(
                    "multiple or conflicting {name} objects in VMinstall"
                )));
            }
        } else {
            found = Some((dep, blob));
        }
    }
    Ok(found)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FrozenObject {
    offset: u64,
    length: u64,
    pub(super) digest: [u8; 32],
}

impl TryFrom<&Blob> for FrozenObject {
    type Error = SelectionError;

    fn try_from(blob: &Blob) -> Result<Self, Self::Error> {
        Ok(Self {
            offset: blob.disk_offset,
            length: blob.size_bytes,
            digest: blob
                .sha256
                .as_slice()
                .try_into()
                .context("invalid boot object SHA-256")
                .map_err(SelectionError::Storage)?,
        })
    }
}

impl FrozenObject {
    pub(super) fn verify(
        &self,
        objects: &File,
        cancel: &Cancellation,
        deadline: Instant,
    ) -> Result<(), SelectionError> {
        self.validate_range(objects)?;
        self.visit(objects, cancel, deadline, |_| Ok(()))
    }

    fn validate_range(&self, objects: &File) -> Result<(), SelectionError> {
        let stat = objects
            .metadata()
            .context("stat boot object store")
            .map_err(SelectionError::Storage)?;
        let flags = fcntl_getfl(objects)
            .context("check boot object store access mode")
            .map_err(SelectionError::Storage)?;
        if !stat.is_file()
            || self.length == 0
            || checked_span(self.offset, self.length, stat.len()).is_none()
            || flags.intersection(OFlags::ACCMODE) != OFlags::RDONLY
        {
            return Err(SelectionError::Storage(anyhow!(
                "boot object range is not available read-only"
            )));
        }
        Ok(())
    }
}

pub(super) fn package_arch(format: RecipeFormat) -> &'static str {
    if format == RecipeFormat::Debian {
        crate::core::debian_arch(std::env::consts::ARCH)
    } else {
        std::env::consts::ARCH
    }
}

fn boot_nevra(dep: &Dependency, format: RecipeFormat) -> Result<&Nevra, SelectionError> {
    let nevra = dep
        .nevra
        .as_ref()
        .context("validated boot identity missing")
        .map_err(SelectionError::Host)?;
    if nevra.arch.as_deref() != Some(package_arch(format))
        || nevra.version.is_none()
        || (format == RecipeFormat::Rpm && nevra.release.is_none())
    {
        return Err(SelectionError::Project(anyhow!(
            "{} requires a frozen version and native architecture {}",
            nevra.name,
            package_arch(format),
        )));
    }
    Ok(nevra)
}
pub(super) struct Selection<'a> {
    spec: &'a ValidatedSpec,
    objects: &'a File,
    grant_bytes: u64,
    cancel: &'a Cancellation,
    group: Option<&'a Path>,
    deadline: Instant,
}

impl<'a> Selection<'a> {
    pub(super) fn new(
        spec: &'a ValidatedSpec,
        objects: &'a File,
        grant_bytes: u64,
        cancel: &'a Cancellation,
        group: Option<&'a Path>,
    ) -> Result<Self, SelectionError> {
        check_cancel(cancel)?;
        let wall_ms = spec
            .spec()
            .limits
            .as_ref()
            .context("validated limits missing")
            .map_err(SelectionError::Host)?
            .wall_timeout_ms;
        Ok(Self {
            spec,
            objects,
            grant_bytes,
            cancel,
            group,
            deadline: Instant::now() + WALL.min(Duration::from_millis(wall_ms)),
        })
    }

    pub(super) fn with_target(&self, error: SelectionError) -> SelectionError {
        match (error, self.spec.spec().target.as_ref()) {
            (SelectionError::Project(error), Some(target)) => {
                SelectionError::Project(error.context(format!(
                    "{}/{} ({})",
                    target.project,
                    target.repository,
                    self.spec.spec().build_arch
                )))
            }
            (error, _) => error,
        }
    }

    pub(super) fn kernel(&self) -> Result<ProjectPair, SelectionError> {
        extract_pair(self)
    }

    pub(super) fn material(
        &self,
        initrd: &File,
        grant: u64,
        embedded_agent: &[u8],
        fresh_root: bool,
    ) -> Result<(MaterialIdentity, Option<FrozenObject>), SelectionError> {
        let format = self.spec.spec().format();
        let candidate = candidate(self.spec, AGENT_PACKAGE)?
            .map(|(dep, blob)| -> Result<_, SelectionError> {
                let object = FrozenObject::try_from(blob)?;
                object.validate_range(self.objects)?;
                let nevra = boot_nevra(dep, format)?;
                Ok((
                    AgentObject {
                        name: nevra.name.clone(),
                        version: nevra.version.clone(),
                        release: nevra.release.clone(),
                        epoch: nevra.epoch.clone(),
                        arch: nevra.arch.clone(),
                        offset: object.offset,
                        len: object.length,
                        sha256: object.digest,
                    },
                    object,
                ))
            })
            .transpose()?;
        let embedded_agent = if candidate.is_some() {
            &[]
        } else {
            embedded_agent
        };
        let (candidate, object) = candidate.unzip();
        let request = MaterialRequest {
            candidate,
            format: format as i32,
            grant: grant.min(material::BOOT_MATERIAL_MAX_BYTES + 3),
            fresh_root,
        };
        if request.grant == 0 {
            return Err(SelectionError::Project(anyhow!(
                "no space left for the project boot overlay"
            )));
        }
        let identity = run_material(self, initrd, &request, embedded_agent)?;
        if identity.agent_object_sha256 != object.map(|object| object.digest) {
            return Err(SelectionError::Host(anyhow!(
                "inconsistent boot agent object selection"
            )));
        }
        Ok((identity, object))
    }
}

fn extract_pair(selection: &Selection<'_>) -> Result<ProjectPair, SelectionError> {
    let Selection {
        spec,
        objects,
        grant_bytes,
        cancel,
        group,
        deadline,
    } = *selection;
    let format = spec.spec().format();
    let (dep, blob) = candidate(spec, PACKAGE)?
        .ok_or_else(|| SelectionError::Project(anyhow!("缺少 VMinstall: kernel-obs-build")))?;
    let object = FrozenObject::try_from(blob)?;
    object.validate_range(objects)?;
    // The streaming extractor authenticates the bytes it consumes. Even an
    // invalid declared identity must not mask corruption of the frozen range.
    let nevra = match boot_nevra(dep, format) {
        Ok(nevra) => nevra,
        Err(error) => {
            object.verify(objects, cancel, deadline)?;
            return Err(error);
        }
    };
    let expanded = grant_bytes.min(EXPANDED);
    let memory = spec.budget().memory_bytes.min(ADDRESS_SPACE);
    if expanded == 0 {
        return Err(SelectionError::Project(anyhow!(
            "no remaining boot input grant"
        )));
    }
    let kernel = boot_memfd("obsr-project-kernel").map_err(SelectionError::Host)?;
    let initrd = boot_memfd("obsr-project-initrd").map_err(SelectionError::Host)?;
    let reply = run_helper(Request {
        objects,
        object,
        format,
        nevra,
        hdrmd5: if format == RecipeFormat::Rpm {
            dep.hdrmd5.as_deref()
        } else {
            None
        },
        expanded,
        memory,
        kernel: &kernel,
        initrd: &initrd,
        cancel,
        deadline,
        group,
    })?;
    let kernel_bytes = kernel
        .metadata()
        .context("stat extracted kernel")
        .map_err(SelectionError::Host)?
        .len();
    let initrd_bytes = initrd
        .metadata()
        .context("stat extracted initrd")
        .map_err(SelectionError::Host)?
        .len();
    if kernel_bytes == 0
        || kernel_bytes > KERNEL
        || initrd_bytes == 0
        || initrd_bytes > INITRD
        || checked_span(kernel_bytes, initrd_bytes, expanded).is_none()
    {
        return Err(SelectionError::Project(anyhow!(
            "project boot output exceeds its size limits"
        )));
    }
    fcntl_add_seals(
        &kernel,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )
    .context("seal extracted project kernel")
    .map_err(SelectionError::Host)?;
    validate_native_kernel(&kernel).map_err(output_validation)?;
    validate_initrd(&initrd).map_err(output_validation)?;
    check_cancel(cancel)?;
    Ok(ProjectPair {
        kernel,
        initrd,
        object,
        repository: source_repository(dep),
        cmdline_sha256: reply.cmdline_sha256,
        console: reply.console,
    })
}

fn source_repository(dep: &Dependency) -> String {
    dep.origin
        .as_ref()
        .and_then(|origin| match (&origin.project, &origin.repository) {
            (Some(project), Some(repo)) => Some(format!("{project}/{repo}")),
            (None, Some(repo)) => Some(repo.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

fn output_validation(error: anyhow::Error) -> SelectionError {
    if error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() != io::ErrorKind::UnexpectedEof)
    {
        SelectionError::Host(error)
    } else {
        SelectionError::Project(error)
    }
}

fn check_cancel(cancel: &Cancellation) -> Result<(), SelectionError> {
    if cancel.reason().is_some() {
        Err(SelectionError::Canceled)
    } else {
        Ok(())
    }
}

fn check_deadline(cancel: &Cancellation, deadline: Instant) -> Result<(), SelectionError> {
    check_cancel(cancel)?;
    if Instant::now() >= deadline {
        return Err(SelectionError::Project(anyhow!(
            "project boot extraction timed out"
        )));
    }
    Ok(())
}

impl FrozenObject {
    fn visit(
        &self,
        objects: &File,
        cancel: &Cancellation,
        deadline: Instant,
        mut consume: impl FnMut(&[u8]) -> Result<(), SelectionError>,
    ) -> Result<(), SelectionError> {
        let mut buffer = [0; BUFFER];
        let mut offset = self.offset;
        let mut remaining = self.length;
        let mut digest = Sha256::new();
        while remaining != 0 {
            check_deadline(cancel, deadline)?;
            let bytes = buffer.len().min(remaining.try_into().unwrap_or(usize::MAX));
            let data = &mut buffer[..bytes];
            objects
                .read_exact_at(data, offset)
                .context("read selected project package range")
                .map_err(SelectionError::Storage)?;
            digest.update(&*data);
            consume(data)?;
            offset += bytes as u64;
            remaining -= bytes as u64;
        }
        check_cancel(cancel)?;
        if <[u8; 32]>::from(digest.finalize()) != self.digest {
            return Err(SelectionError::Storage(anyhow!(
                "project boot object SHA-256 mismatch"
            )));
        }
        Ok(())
    }
}

trait ExtractorChild {
    fn id(&self) -> u32;
    fn kill(&mut self) -> io::Result<()>;
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
}

impl ExtractorChild for Child {
    fn id(&self) -> u32 {
        Child::id(self)
    }

    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Child::try_wait(self)
    }
}

struct Extractor<C: ExtractorChild> {
    child: C,
    needs_cleanup: bool,
}

impl<C: ExtractorChild> Extractor<C> {
    fn new(child: C) -> Self {
        Self {
            child,
            needs_cleanup: true,
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.needs_cleanup = false;
        }
        Ok(status)
    }

    fn terminate(&mut self, timeout: Duration) -> Result<()> {
        // An explicit cleanup attempt owns its outcome; Drop must not retry it.
        self.needs_cleanup = false;
        let kill = self.child.kill();
        let result = self.reap_until(Instant::now() + timeout);
        match (result, kill) {
            (Ok(()), _) => Ok(()),
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(kill)) => {
                Err(error.context(format!("kill project boot extractor: {kill}")))
            }
        }
    }

    fn reap_until(&mut self, deadline: Instant) -> Result<()> {
        loop {
            match self.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => (),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) => return Err(error).context("reap project boot extractor"),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(
                !remaining.is_zero(),
                "could not confirm project boot extractor exit"
            );
            thread::sleep(POLL.min(remaining));
        }
    }
}

impl<C: ExtractorChild> Drop for Extractor<C> {
    fn drop(&mut self) {
        if self.needs_cleanup {
            let _ = self.terminate(REAP_TIMEOUT);
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    cmdline_sha256: Option<[u8; 32]>,
    console: Option<String>,
}

struct Request<'a> {
    objects: &'a File,
    object: FrozenObject,
    format: RecipeFormat,
    nevra: &'a Nevra,
    hdrmd5: Option<&'a [u8]>,
    expanded: u64,
    memory: u64,
    kernel: &'a File,
    initrd: &'a File,
    cancel: &'a Cancellation,
    deadline: Instant,
    group: Option<&'a Path>,
}

fn run_helper(request: Request<'_>) -> Result<Reply, SelectionError> {
    let (control, input) = UnixStream::pair()
        .context("create extractor channel")
        .map_err(SelectionError::Host)?;
    control
        .set_nonblocking(true)
        .context("configure extractor channel")
        .map_err(SelectionError::Host)?;
    // Reexecute this inode, not a path that could have changed since worker startup.
    let mut command = Command::new("/proc/self/exe");
    command
        .arg(CHILD_ARG)
        .arg(std::process::id().to_string())
        .arg(request.object.length.to_string())
        .arg(request.expanded.to_string())
        .arg(request.memory.to_string())
        .arg((request.format as i32).to_string())
        .arg(request.nevra.version.as_deref().unwrap_or_default())
        .arg(request.nevra.release.as_deref().unwrap_or_default())
        .arg(request.nevra.epoch.as_deref().unwrap_or_default())
        .arg(request.hdrmd5.map(hex::encode).unwrap_or_default())
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(input)))
        .stdout(
            request
                .kernel
                .try_clone()
                .context("duplicate boot kernel descriptor")
                .map_err(SelectionError::Host)?,
        )
        .stderr(
            request
                .initrd
                .try_clone()
                .context("duplicate boot initrd descriptor")
                .map_err(SelectionError::Host)?,
        );
    if geteuid().is_root() {
        command.uid(65_534).gid(65_534);
    }
    let mut child = Extractor::new(
        command
            .spawn()
            .context("start project boot extractor")
            .map_err(SelectionError::Host)?,
    );
    drop(command);
    exchange(&request, control, &mut child, REAP_TIMEOUT)
}

fn exchange(
    request: &Request<'_>,
    mut control: UnixStream,
    child: &mut Extractor<impl ExtractorChild>,
    reap_timeout: Duration,
) -> Result<Reply, SelectionError> {
    exchange_child(
        &mut control,
        child,
        request.group,
        request.cancel,
        reap_timeout,
        |control, child| send_and_reap(request, control, child),
    )
}

fn exchange_child<R: DeserializeOwned, C: ExtractorChild>(
    control: &mut UnixStream,
    child: &mut Extractor<C>,
    group: Option<&Path>,
    cancel: &Cancellation,
    reap_timeout: Duration,
    send: impl FnOnce(&mut UnixStream, &mut Extractor<C>) -> Result<ExitStatus, SelectionError>,
) -> Result<R, SelectionError> {
    // The child cannot parse any package bytes until it is charged to the job.
    let status = group
        .map_or(Ok(()), |group| {
            OpenOptions::new()
                .write(true)
                .open(group.join("cgroup.procs"))
                .and_then(|mut file| file.write_all(child.child.id().to_string().as_bytes()))
                .context("attach project boot extractor to the job cgroup")
                .map_err(SelectionError::Host)
        })
        .and_then(|()| send(control, child));
    let status = match status {
        Ok(status) => status,
        Err(selection) => {
            let _ = control.shutdown(Shutdown::Both);
            return Err(match child.terminate(reap_timeout) {
                Ok(()) => selection,
                Err(error) => SelectionError::ExitUnconfirmed {
                    selection: Box::new(selection),
                    cleanup: ReapError::new(error),
                },
            });
        }
    };
    let mut response = Vec::new();
    let read_result = control.take(RESPONSE + 1).read_to_end(&mut response);
    check_cancel(cancel)?;
    match status.code() {
        Some(0) => {
            read_result
                .context("read extractor response")
                .map_err(SelectionError::Host)?;
            if response.len() as u64 > RESPONSE {
                return Err(SelectionError::Host(anyhow!(
                    "oversized extractor response"
                )));
            }
            serde_json::from_slice(&response)
                .context("decode extractor response")
                .map_err(SelectionError::Host)
        }
        Some(HOST_EXIT) => Err(SelectionError::Host(anyhow!(
            "extractor setup or output I/O failed: {}",
            diagnostic(&response)
        ))),
        Some(PROJECT_EXIT) => Err(SelectionError::Project(anyhow!(
            "{}",
            diagnostic(&response)
        ))),
        Some(STORAGE_EXIT) => Err(SelectionError::Storage(anyhow!(
            "{}",
            diagnostic(&response)
        ))),
        _ if status.signal() == Some(libc::SIGSYS) => Err(SelectionError::Host(anyhow!(
            "extractor violated its syscall policy"
        ))),
        _ => Err(SelectionError::Project(anyhow!(
            "extractor stopped before completing: {status}"
        ))),
    }
}

fn send_and_reap(
    request: &Request<'_>,
    control: &mut UnixStream,
    child: &mut Extractor<impl ExtractorChild>,
) -> Result<ExitStatus, SelectionError> {
    let Request {
        objects,
        object,
        cancel,
        deadline,
        ..
    } = *request;
    let mut receiver_open = true;
    object.visit(objects, cancel, deadline, |data| {
        if receiver_open {
            receiver_open = write_request(control, data, cancel, deadline)?;
        }
        Ok(())
    })?;
    finish_request(control, child, cancel, deadline)
}

fn write_request(
    control: &mut UnixStream,
    mut data: &[u8],
    cancel: &Cancellation,
    deadline: Instant,
) -> Result<bool, SelectionError> {
    while !data.is_empty() {
        check_deadline(cancel, deadline)?;
        match control.write(data) {
            Ok(0) => return Ok(false),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let timeout = Timespec {
                    tv_sec: 0,
                    tv_nsec: POLL.as_nanos() as _,
                };
                match poll(&mut [PollFd::new(control, PollFlags::OUT)], Some(&timeout)) {
                    Ok(_) | Err(rustix::io::Errno::INTR) => (),
                    Err(e) => {
                        return Err(SelectionError::Host(
                            anyhow!(e).context("poll project boot channel"),
                        ));
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(false);
            }
            Err(e) => {
                return Err(SelectionError::Host(
                    anyhow!(e).context("write project boot channel"),
                ));
            }
        }
    }
    Ok(true)
}

fn finish_request(
    control: &UnixStream,
    child: &mut Extractor<impl ExtractorChild>,
    cancel: &Cancellation,
    deadline: Instant,
) -> Result<ExitStatus, SelectionError> {
    match control.shutdown(Shutdown::Write) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotConnected => (),
        Err(e) => {
            return Err(SelectionError::Host(
                anyhow!(e).context("close project boot stream"),
            ));
        }
    }
    loop {
        check_deadline(cancel, deadline)?;
        if let Some(status) = child
            .try_wait()
            .context("reap project boot extractor")
            .map_err(SelectionError::Host)?
        {
            return Ok(status);
        }
        thread::sleep(POLL);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterialRequest {
    candidate: Option<AgentObject>,
    format: i32,
    grant: u64,
    fresh_root: bool,
}

fn run_material(
    selection: &Selection<'_>,
    initrd: &File,
    request: &MaterialRequest,
    agent: &[u8],
) -> Result<MaterialIdentity, SelectionError> {
    let Selection {
        spec,
        objects,
        cancel,
        deadline,
        group,
        ..
    } = *selection;
    check_deadline(cancel, deadline)?;
    let metadata = serde_json::to_vec(request)
        .context("encode material extractor request")
        .map_err(SelectionError::Host)?;
    if metadata.len() as u64 > MAX_REQUEST {
        return Err(SelectionError::Project(anyhow!(
            "too many project boot material inputs"
        )));
    }
    if agent.len() as u64 > MAX_EMBEDDED_AGENT {
        return Err(SelectionError::Host(anyhow!(
            "embedded guest agent exceeds its build-time limit"
        )));
    }
    let (mut control, input) = UnixStream::pair()
        .context("create material extractor channel")
        .map_err(SelectionError::Host)?;
    control
        .set_nonblocking(true)
        .context("configure material extractor channel")
        .map_err(SelectionError::Host)?;
    let memory = spec.budget().memory_bytes.min(ADDRESS_SPACE);
    let fsize = initrd
        .metadata()
        .context("stat material initrd")
        .map_err(SelectionError::Host)?
        .len()
        + request.grant;
    let mut command = Command::new("/proc/self/exe");
    command
        .arg(CHILD_ARG)
        .arg(MATERIAL_MODE)
        .arg(std::process::id().to_string())
        .arg(memory.to_string())
        .arg(fsize.to_string())
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(input)))
        .stdout(
            objects
                .try_clone()
                .context("duplicate material object descriptor")
                .map_err(SelectionError::Host)?,
        )
        .stderr(
            initrd
                .try_clone()
                .context("duplicate material initrd descriptor")
                .map_err(SelectionError::Host)?,
        );
    if geteuid().is_root() {
        command.uid(65_534).gid(65_534);
    }
    let mut child = Extractor::new(
        command
            .spawn()
            .context("start boot material extractor")
            .map_err(SelectionError::Host)?,
    );
    drop(command);
    exchange_child(
        &mut control,
        &mut child,
        group,
        cancel,
        REAP_TIMEOUT,
        |control, child| {
            if write_request(
                control,
                &(metadata.len() as u32).to_le_bytes(),
                cancel,
                deadline,
            )? && write_request(control, &metadata, cancel, deadline)?
            {
                write_request(control, agent, cancel, deadline)?;
            }
            finish_request(control, child, cancel, deadline)
        },
    )
}

fn diagnostic(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(512)
        .map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                char::from(byte)
            } else {
                '?'
            }
        })
        .collect()
}

#[derive(Debug, thiserror::Error)]
#[error("write boot output")]
struct OutputError(#[source] io::Error);

struct Descriptor<'a>(BorrowedFd<'a>);

impl Read for Descriptor<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        rustix::io::read(self.0, data).map_err(Into::into)
    }
}

impl Write for Descriptor<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        rustix::io::write(self.0, data).map_err(Into::into)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Dispatch the internal worker subprocess before application setup or argument parsing.
/// The caller supplies only the arguments following `__obsr-kvm-extract-v1`.
pub fn child_main(args: impl Iterator<Item = OsString>) -> i32 {
    let mut args = args.peekable();
    if args.peek().is_some_and(|arg| arg == MATERIAL_MODE) {
        args.next();
        return material_child(args);
    }
    let channel = std::io::stdin();
    let kernel = std::io::stdout();
    let initrd = std::io::stderr();
    let mut response = Descriptor(channel.as_fd());
    let setup = child_setup(args);
    let ChildRequest {
        length,
        limit,
        format,
        nevra,
        hdrmd5,
    } = match setup {
        Ok(request) => request,
        Err(e) => {
            report_error(&mut response, &e);
            return HOST_EXIT;
        }
    };
    let input = BufReader::with_capacity(BUFFER, Descriptor(channel.as_fd()));
    let (mut kernel, mut initrd) = (Descriptor(kernel.as_fd()), Descriptor(initrd.as_fd()));
    let result = if format == RecipeFormat::Rpm {
        extract_rpm(
            input,
            length,
            limit,
            &nevra,
            hdrmd5.as_deref(),
            &mut kernel,
            &mut initrd,
        )
    } else {
        extract_tar_package(
            format,
            input,
            length,
            limit,
            &nevra,
            &mut kernel,
            &mut initrd,
        )
    };
    match result {
        Ok(reply) => {
            // The parent waits for child exit before reading this bounded reply.
            // Coalesce the encoder's small writes so Unix socket bookkeeping
            // cannot fill its send queue with tiny packets.
            serde_json::to_vec(&reply)
                .ok()
                .and_then(|data| response.write_all(&data).ok())
                .map_or(HOST_EXIT, |()| 0)
        }
        Err(e) => {
            report_error(&mut response, &e);
            if e.is::<OutputError>() {
                HOST_EXIT
            } else {
                PROJECT_EXIT
            }
        }
    }
}

fn material_child(mut args: impl Iterator<Item = OsString>) -> i32 {
    let channel = std::io::stdin();
    let mut response = Descriptor(channel.as_fd());
    let setup = (|| -> Result<(File, File)> {
        let mut number = || {
            args.next()
                .and_then(|arg| arg.into_string().ok())
                .context("invalid material extractor argument")
        };
        let parent = number()?.parse()?;
        let memory = number()?.parse::<u64>()?;
        let fsize = number()?.parse()?;
        ensure!(
            args.next().is_none()
                && (1..=ADDRESS_SPACE).contains(&memory)
                && (1..=INITRD + material::BOOT_MATERIAL_MAX_BYTES + 3).contains(&fsize),
            "invalid material extractor limits"
        );
        // Take CLOEXEC duplicates without reopening the parent's paths or
        // changing access mode under the helper identity.
        let objects = File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
        let initrd = File::from(std::io::stderr().as_fd().try_clone_to_owned()?);
        restrict(
            parent,
            memory,
            fsize,
            Some([objects.as_raw_fd(), initrd.as_raw_fd()]),
        )?;
        Ok((objects, initrd))
    })();
    let (objects, initrd) = match setup {
        Ok(files) => files,
        Err(error) => {
            report_error(&mut response, &error);
            return HOST_EXIT;
        }
    };
    let result = (|| -> Result<MaterialIdentity> {
        let mut input = BufReader::with_capacity(BUFFER, Descriptor(channel.as_fd()));
        let mut length = [0; 4];
        input.read_exact(&mut length)?;
        let length = u32::from_le_bytes(length);
        ensure!(
            u64::from(length) <= MAX_REQUEST,
            "oversized boot material request"
        );
        let mut metadata = vec![0; length as usize];
        input.read_exact(&mut metadata)?;
        let request: MaterialRequest = serde_json::from_slice(&metadata)?;
        drop(metadata);
        let format = RecipeFormat::try_from(request.format)?;
        let profile =
            super::trusted_profile_for(format).context("unsupported boot material format")?;
        ensure!(
            (1..=material::BOOT_MATERIAL_MAX_BYTES + 3).contains(&request.grant),
            "invalid material grant"
        );
        let mut agent = Vec::new();
        input.take(MAX_EMBEDDED_AGENT + 1).read_to_end(&mut agent)?;
        ensure!(
            agent.len() as u64 <= MAX_EMBEDDED_AGENT,
            "oversized embedded guest agent"
        );
        material::append(
            &initrd,
            &objects,
            request.candidate.as_ref(),
            format,
            &profile,
            &agent,
            request.fresh_root,
            request.grant,
        )
    })();
    match result {
        Ok(reply) => serde_json::to_vec(&reply)
            .ok()
            .and_then(|data| response.write_all(&data).ok())
            .map_or(HOST_EXIT, |()| 0),
        Err(error) => {
            report_error(&mut response, &error);
            if error.is::<MaterialStorageError>() {
                STORAGE_EXIT
            } else if error.is::<MaterialOutputError>() || error.is::<MaterialHostError>() {
                HOST_EXIT
            } else {
                PROJECT_EXIT
            }
        }
    }
}

fn report_error(response: &mut Descriptor<'_>, error: &anyhow::Error) {
    // Header diagnostics can contain long tag values. Never block the child
    // writing a response while the parent still has input to stream.
    struct Message {
        bytes: [u8; 512],
        len: usize,
    }
    impl std::fmt::Write for Message {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            let len = text.len().min(self.bytes.len() - self.len);
            self.bytes[self.len..self.len + len].copy_from_slice(&text.as_bytes()[..len]);
            self.len += len;
            Ok(())
        }
    }
    let mut message = Message {
        bytes: [0; 512],
        len: 0,
    };
    let _ = std::fmt::write(&mut message, format_args!("{error:#}"));
    let _ = response.write_all(&message.bytes[..message.len]);
}

struct ChildRequest {
    length: u64,
    limit: u64,
    format: RecipeFormat,
    nevra: Nevra,
    hdrmd5: Option<Vec<u8>>,
}

fn child_setup(mut args: impl Iterator<Item = OsString>) -> Result<ChildRequest> {
    let mut next = || {
        args.next()
            .and_then(|arg| arg.into_string().ok())
            .context("invalid extractor argument")
    };
    let parent = next()?.parse::<i32>()?;
    let length = next()?.parse::<u64>()?;
    let limit = next()?.parse::<u64>()?;
    let memory = next()?.parse::<u64>()?;
    let format = RecipeFormat::try_from(next()?.parse::<i32>()?)?;
    let version = next()?;
    let release = next()?;
    let epoch = next()?;
    let md5 = next()?;
    ensure!(
        args.next().is_none()
            && length > 0
            && (1..=EXPANDED).contains(&limit)
            && (1..=ADDRESS_SPACE).contains(&memory),
        "invalid extractor limits"
    );
    let md5 = if md5.is_empty() {
        None
    } else {
        Some(hex::decode(md5)?)
    };
    let nevra = Nevra {
        name: PACKAGE.to_owned(),
        arch: Some(package_arch(format).to_owned()),
        epoch: (!epoch.is_empty()).then_some(epoch),
        version: (!version.is_empty()).then_some(version),
        release: (!release.is_empty()).then_some(release),
    };
    restrict(parent, memory, INITRD.min(limit), None)?;
    Ok(ChildRequest {
        length,
        limit,
        format,
        nevra,
        hdrmd5: md5,
    })
}

fn restrict(parent: i32, memory: u64, fsize: u64, material: Option<[RawFd; 2]>) -> Result<()> {
    ensure!(!geteuid().is_root(), "extractor must not retain root");
    prctl::set_pdeathsig(Some(libc::SIGKILL))?;
    ensure!(
        getppid().is_some_and(|pid| pid.as_raw_pid() == parent),
        "extractor parent exited"
    );
    // Fail closed if a launcher ever introduces a non-CLOEXEC descriptor.
    // read_dir owns the one transient descriptor pointing to this directory.
    let own_fd_dir = format!("/proc/{}/fd", std::process::id());
    let mut dir_seen = false;
    for item in std::fs::read_dir("/proc/self/fd")? {
        let item = item?;
        if item
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<RawFd>().ok())
            .is_some_and(|n| n > 2 && !material.is_some_and(|fds| fds.contains(&n)))
        {
            ensure!(
                !dir_seen && std::fs::read_link(item.path())? == Path::new(&own_fd_dir),
                "unexpected inherited extractor descriptor"
            );
            dir_seen = true;
        }
    }
    ambient::clear()?;
    CapState {
        effective: CapSet::empty(),
        permitted: CapSet::empty(),
        inheritable: CapSet::empty(),
    }
    .set_current()?;
    prctl::set_no_new_privs()?;
    prctl::set_dumpable(false)?;
    for (resource, ceiling) in [
        (Resource::As, memory),
        (Resource::Fsize, fsize),
        (Resource::Core, 0),
        (Resource::Nofile, 3),
        (Resource::Cpu, 15),
    ] {
        let inherited = getrlimit(resource);
        let maximum = ceiling.min(inherited.maximum.unwrap_or(ceiling));
        let current = maximum.min(inherited.current.unwrap_or(maximum));
        setrlimit(
            resource,
            Rlimit {
                current: Some(current),
                maximum: Some(maximum),
            },
        )?;
    }
    sandbox(material)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn sandbox(material: Option<[RawFd; 2]>) -> Result<()> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule,
    };
    let eq = |index, value| {
        SeccompCondition::new(index, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, value)
    };
    let nonexec = |index| {
        SeccompCondition::new(
            index,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
            0,
        )
    };
    let mut calls = [
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_getrandom,
        libc::SYS_rt_sigreturn,
        libc::SYS_futex,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ]
    .into_iter()
    .map(|number| (number, Vec::new()))
    .collect::<std::collections::BTreeMap<_, _>>();
    calls.insert(libc::SYS_read, vec![SeccompRule::new(vec![eq(0, 0)?])?]);
    let material_outputs = material.map(|[_, initrd]| [0, initrd as u64]);
    let outputs = material_outputs
        .as_ref()
        .map_or(&[0, 1, 2][..], |fds| fds.as_slice());
    calls.insert(
        libc::SYS_write,
        outputs
            .iter()
            .map(|&fd| SeccompRule::new(vec![eq(0, fd)?]))
            .collect::<Result<Vec<_>, _>>()?,
    );
    if let Some([objects, initrd]) = material {
        let object_fd = objects as u64;
        let initrd_fd = initrd as u64;
        for call in [
            libc::SYS_pread64,
            libc::SYS_fstat,
            libc::SYS_lseek,
            libc::SYS_close,
        ] {
            calls.insert(
                call,
                vec![
                    SeccompRule::new(vec![eq(0, object_fd)?])?,
                    SeccompRule::new(vec![eq(0, initrd_fd)?])?,
                ],
            );
        }
        calls.insert(
            libc::SYS_pwrite64,
            vec![SeccompRule::new(vec![eq(0, initrd_fd)?])?],
        );
        // Rust's I/O-safety checks query an owned FD just before closing it in
        // debug builds. Do not grant any mutating fcntl operation.
        calls.insert(
            libc::SYS_fcntl,
            [object_fd, initrd_fd]
                .into_iter()
                .map(|fd| SeccompRule::new(vec![eq(0, fd)?, eq(1, libc::F_GETFD as u64)?]))
                .collect::<Result<Vec<_>, _>>()?,
        );
    }
    calls.insert(
        libc::SYS_mmap,
        vec![SeccompRule::new(vec![
            nonexec(2)?,
            SeccompCondition::new(
                3,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(libc::MAP_ANONYMOUS as u64),
                libc::MAP_ANONYMOUS as u64,
            )?,
        ])?],
    );
    calls.insert(
        libc::SYS_mprotect,
        vec![SeccompRule::new(vec![nonexec(2)?])?],
    );
    let filter: BpfProgram = SeccompFilter::new(
        calls,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter(&filter)?;
    Ok(())
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn sandbox(_: Option<[RawFd; 2]>) -> Result<()> {
    bail!("unsupported extractor architecture")
}

fn extract_rpm(
    mut input: impl BufRead,
    length: u64,
    limit: u64,
    nevra: &Nevra,
    md5: Option<&[u8]>,
    kernel: &mut impl Write,
    initrd: &mut impl Write,
) -> Result<Reply> {
    let header = read_boot_rpm(&mut input, length, HEADER.min(limit), nevra, md5)?;
    ensure!(
        header
            .header
            .get_entry_data_as_string(IndexTag::RPMTAG_PAYLOADFORMAT)?
            == "cpio",
        "RPM payload is not cpio"
    );
    let compressor = header.get_payload_compressor()?;
    drop(header);
    let reply = match compressor {
        CompressionType::None => read_cpio(&mut input, limit, kernel, initrd),
        CompressionType::Gzip => read_cpio(
            flate2::bufread::GzDecoder::new(&mut input),
            limit,
            kernel,
            initrd,
        ),
        CompressionType::Bzip2 => read_cpio(
            bzip2::bufread::BzDecoder::new(&mut input),
            limit,
            kernel,
            initrd,
        ),
        CompressionType::Xz => read_cpio(
            lzma_rust2::XzReader::new_mem_limit(&mut input, false, (WINDOW / 1024) as u32),
            limit,
            kernel,
            initrd,
        ),
        CompressionType::Zstd => read_cpio(
            ruzstd::decoding::StreamingDecoder::new_with_max_window_size(&mut input, WINDOW as _)?,
            limit,
            kernel,
            initrd,
        ),
    }?;
    ensure!(
        input.fill_buf()?.is_empty(),
        "unexpected data after compressed RPM payload"
    );
    Ok(reply)
}

fn extract_tar_package(
    format: RecipeFormat,
    input: impl BufRead,
    length: u64,
    limit: u64,
    nevra: &Nevra,
    kernel: &mut impl Write,
    initrd: &mut impl Write,
) -> Result<Reply> {
    let (mut have_kernel, mut have_initrd) = (false, false);
    packages::visit(
        format,
        input,
        length,
        limit,
        nevra,
        |name, size, mode, data| {
            let (seen, max, output): (&mut bool, u64, &mut dyn Write) = match name {
                b".build.kernel.kvm" => (&mut have_kernel, KERNEL, kernel),
                b".build.initrd.kvm" => (&mut have_initrd, INITRD, initrd),
                _ => return Ok(()),
            };
            ensure!(
                !*seen && mode & 0o170_000 == 0o100_000 && (1..=max).contains(&size),
                "duplicate, non-regular, empty or oversized project boot member: {}",
                String::from_utf8_lossy(name),
            );
            let mut buffer = [0; BUFFER];
            let mut left = size;
            while left != 0 {
                let len = left.min(BUFFER as u64) as usize;
                data.read_exact(&mut buffer[..len])?;
                output.write_all(&buffer[..len]).map_err(OutputError)?;
                left -= len as u64;
            }
            *seen = true;
            Ok(())
        },
    )?;
    ensure!(
        have_kernel && have_initrd,
        "project boot package must contain a nonempty kernel and matching initrd"
    );
    Ok(Reply::default())
}

struct Bounded<R> {
    input: R,
    left: u64,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 && !out.is_empty() {
            return if self.input.read(&mut [0; 1])? == 0 {
                Ok(0)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expanded RPM exceeds grant",
                ))
            };
        }
        let len = out.len().min(self.left as usize);
        let n = self.input.read(&mut out[..len])?;
        self.left -= n as u64;
        Ok(n)
    }
}

#[derive(Clone, Copy)]
enum Member {
    Other,
    Kernel,
    Initrd,
    Hostarch,
    Console,
    Cmdline,
}

fn canonical_name(path: &[u8]) -> Option<&[u8]> {
    let path = path.strip_prefix(b"./").unwrap_or(path);
    if path.split(|&c| c == b'/').any(|segment| {
        segment.len() > 255 || matches!(segment, b"" | b"." | b"..") || segment.contains(&0)
    }) {
        return None;
    }
    Some(path)
}

fn member(name: &[u8]) -> Member {
    match name {
        b".build.kernel.kvm" => Member::Kernel,
        b".build.initrd.kvm" => Member::Initrd,
        b".build.hostarch.kvm" => Member::Hostarch,
        b".build.console.kvm" => Member::Console,
        b".build.cmdline.kvm" => Member::Cmdline,
        _ => Member::Other,
    }
}

fn cpio_hex(field: &[u8; 8]) -> Result<u32> {
    field.iter().try_fold(0, |value, &byte| {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => bail!("invalid cpio hexadecimal field"),
        };
        Ok(value * 16 + u32::from(digit))
    })
}

fn alignment(length: u64) -> u64 {
    (4 - (length % 4)) % 4
}

fn member_end(name_size: u64, size: u64, remaining: u64) -> Option<u64> {
    let data_start = name_size.checked_add(alignment(name_size.checked_add(110)?))?;
    let data_end = checked_span(data_start, size, remaining)?;
    checked_span(data_end, alignment(size), remaining)
}

fn padding(input: &mut impl Read, len: u64) -> Result<()> {
    let mut zero = [0; 3];
    let bytes = &mut zero[..len as usize];
    input.read_exact(bytes)?;
    ensure!(
        bytes.iter().all(|&byte| byte == 0),
        "nonzero cpio alignment padding"
    );
    Ok(())
}

fn read_cpio(
    input: impl Read,
    limit: u64,
    kernel: &mut impl Write,
    initrd: &mut impl Write,
) -> Result<Reply> {
    let mut input = Bounded { input, left: limit };
    let mut seen = HashSet::<Box<[u8]>>::new();
    let mut name_bytes = 0usize;
    let mut name = [0; MAX_PATH + 1];
    let mut bytes = [0; BUFFER];
    let (mut have_kernel, mut have_initrd) = (false, false);
    let mut reply = Reply::default();
    loop {
        let mut header = [0; 110];
        input.read_exact(&mut header)?;
        let crc = match &header[..6] {
            b"070701" => false,
            b"070702" => true,
            _ => bail!("not a newc or CRC cpio payload"),
        };
        let mut fields = [0; 13];
        for (field, raw) in fields.iter_mut().zip(header[6..].as_chunks::<8>().0) {
            *field = cpio_hex(raw)?;
        }
        let [
            _,
            mode,
            _,
            _,
            links,
            _,
            size,
            _,
            _,
            _,
            _,
            name_size,
            expected,
        ] = fields;
        let size = u64::from(size);
        let name_size = u64::from(name_size);
        ensure!(
            (2..=name.len() as u64).contains(&name_size),
            "invalid cpio name length"
        );
        ensure!(
            member_end(name_size, size, input.left).is_some(),
            "cpio member exceeds expansion grant"
        );
        ensure!(crc || expected == 0, "unexpected newc checksum");
        let raw = &mut name[..name_size as usize];
        input.read_exact(raw)?;
        let raw = raw.strip_suffix(b"\0").context("unterminated cpio path")?;
        padding(&mut input, alignment(110 + name_size))?;
        if raw == b"TRAILER!!!" {
            ensure!(
                mode == 0 && links == 1 && size == 0 && expected == 0,
                "invalid cpio trailer"
            );
            break;
        }
        let path = canonical_name(raw).context("noncanonical cpio path")?;
        ensure!(
            path != b"TRAILER!!!" && seen.len() < MAX_ENTRIES && !seen.contains(path),
            "invalid or duplicate cpio path, or too many paths"
        );
        // Bound the path set independently of the potentially very large stream.
        name_bytes += path.len();
        ensure!(
            name_bytes <= HEADER.min(limit) as usize,
            "cpio path table exceeds grant"
        );
        seen.insert(path.into());
        let kind = member(path);
        match mode & 0o170_000 {
            0o040_000 => ensure!(
                matches!(kind, Member::Other) && links != 0 && size == 0 && expected == 0,
                "invalid cpio directory"
            ),
            0o100_000 => ensure!(links == 1, "hard-linked cpio file"),
            _ => bail!("cpio links and special files are not allowed"),
        }
        let cap = match kind {
            Member::Other => size,
            Member::Kernel => KERNEL,
            Member::Initrd => INITRD,
            _ => META as u64,
        };
        ensure!(size <= cap, "boot member exceeds its byte limit");
        let mut left = size;
        let mut checksum = 0u32;
        while left != 0 {
            let n = bytes.len().min(left as usize);
            let block = &mut bytes[..n];
            input.read_exact(block)?;
            if crc {
                checksum = block
                    .iter()
                    .fold(checksum, |sum, &byte| sum.wrapping_add(u32::from(byte)));
            }
            match kind {
                Member::Other => (),
                Member::Kernel => kernel.write_all(block).map_err(OutputError)?,
                Member::Initrd => initrd.write_all(block).map_err(OutputError)?,
                Member::Hostarch => ensure!(
                    single_line(block) == std::env::consts::ARCH.as_bytes(),
                    "project hostarch does not match native ISA"
                ),
                Member::Cmdline => reply.cmdline_sha256 = Some(Sha256::digest(block).into()),
                Member::Console => {
                    let hint = single_line(block);
                    ensure!(
                        hint.iter()
                            .all(|byte| byte.is_ascii_graphic() || *byte == b' '),
                        "nonprintable project console hint"
                    );
                    reply.console = Some(std::str::from_utf8(hint)?.to_owned());
                }
            }
            left -= n as u64;
        }
        ensure!(checksum == expected, "cpio payload checksum mismatch");
        match kind {
            Member::Kernel => have_kernel = size != 0,
            Member::Initrd => have_initrd = size != 0,
            Member::Hostarch => ensure!(size != 0, "empty project hostarch"),
            Member::Cmdline if size == 0 => reply.cmdline_sha256 = Some(Sha256::digest([]).into()),
            _ => (),
        }
        padding(&mut input, alignment(size))?;
    }
    ensure!(
        have_kernel && have_initrd,
        "project RPM must contain a nonempty kernel and matching initrd"
    );
    let mut tail = 0;
    loop {
        let n = input.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        tail += n as u64;
        ensure!(
            tail <= TAIL && bytes[..n].iter().all(|&byte| byte == 0),
            "invalid trailing data after cpio trailer"
        );
    }
    Ok(reply)
}

fn single_line(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\r\n")
        .or_else(|| data.strip_suffix(b"\n"))
        .unwrap_or(data)
}

/// In-process parser entry for fuzzing; production calls the restricted child.
#[doc(hidden)]
pub fn fuzz_project_input(data: &[u8]) {
    let Some((&kind, body)) = data.split_first() else {
        return;
    };
    let (mut kernel, mut initrd) = (io::sink(), io::sink());
    let _ = match kind % 3 {
        0 => read_cpio(body, 64 * 1024, &mut kernel, &mut initrd),
        1 => read_cpio(
            flate2::bufread::GzDecoder::new(body),
            64 * 1024,
            &mut kernel,
            &mut initrd,
        ),
        _ => {
            let nevra = Nevra {
                name: PACKAGE.to_owned(),
                arch: Some(std::env::consts::ARCH.to_owned()),
                ..Nevra::default()
            };
            extract_rpm(
                body,
                body.len() as u64,
                64 * 1024,
                &nevra,
                None,
                &mut kernel,
                &mut initrd,
            )
        }
    };
}

#[cfg(kani)]
#[kani::proof]
fn boot_bounds() {
    let (name, size, grant): (u64, u64, u64) = kani::any();
    let wide_name = u128::from(name) + 110;
    let padded = (wide_name.next_multiple_of(4) - 110) + u128::from(size).next_multiple_of(4);
    if let Some(end) = member_end(name, size, grant) {
        assert_eq!(u128::from(end), padded);
        assert!(end <= grant && end >= size && end >= name);
        assert_eq!((u128::from(end) + 110) % 4, 0);
    } else if name <= MAX_PATH as u64 + 1 {
        assert!(padded > u128::from(grant));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Blob, Cancellation, Dependency, Extractor, ExtractorChild, FrozenObject, Instant, Nevra,
        PACKAGE, RecipeFormat, Request, SelectionError, WALL, candidate_dependency, exchange,
        read_cpio,
    };
    use obsr_proto::builder::v1::StopReason;
    use sha2::{Digest, Sha256};
    use std::{
        io::{self, Write, sink},
        os::unix::{net::UnixStream, process::ExitStatusExt},
        path::Path,
        process::ExitStatus,
        time::Duration,
    };

    #[derive(Default)]
    struct TestChild {
        exits_after_kill: bool,
        killed: bool,
        reaped: bool,
    }

    impl ExtractorChild for TestChild {
        fn id(&self) -> u32 {
            42
        }

        fn kill(&mut self) -> io::Result<()> {
            self.killed = true;
            Ok(())
        }

        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            self.reaped = self.killed && self.exits_after_kill;
            Ok(self.reaped.then(|| ExitStatus::from_raw(libc::SIGKILL)))
        }
    }

    fn fail_during_visit(
        cancel: &Cancellation,
        child: &mut Extractor<TestChild>,
        group: Option<&Path>,
    ) -> SelectionError {
        let objects = tempfile::tempfile().expect("empty object file");
        let (control, _input) = UnixStream::pair().expect("extractor channel");
        exchange(
            &Request {
                objects: &objects,
                object: FrozenObject {
                    offset: 0,
                    length: 1,
                    digest: [0; 32],
                },
                format: RecipeFormat::Rpm,
                nevra: &Nevra::default(),
                hdrmd5: None,
                expanded: 0,
                memory: 0,
                kernel: &objects,
                initrd: &objects,
                cancel,
                deadline: Instant::now() + WALL,
                group,
            },
            control,
            child,
            Duration::ZERO,
        )
        .expect_err("visiting the object must fail before sending data")
    }

    #[test]
    fn canceled_visit_returns_only_after_explicitly_reaping_the_extractor() {
        let cancel = Cancellation::default();
        cancel.stop(StopReason::Canceled);
        let mut child = Extractor::new(TestChild {
            exits_after_kill: true,
            ..TestChild::default()
        });

        let error = fail_during_visit(&cancel, &mut child, None);

        assert!(matches!(error, SelectionError::Canceled));
        assert!(child.child.reaped, "reap must not be deferred to Drop");
    }

    #[test]
    fn failed_visit_and_unconfirmed_exit_keep_both_errors() {
        let mut child = Extractor::new(TestChild::default());

        let error = fail_during_visit(&Cancellation::default(), &mut child, None);

        let SelectionError::ExitUnconfirmed { selection, cleanup } = error else {
            panic!("expected both selection and cleanup errors, got {error:?}");
        };
        let SelectionError::Storage(storage) = *selection else {
            panic!("expected the original storage error, got {selection:?}");
        };
        assert_eq!(
            storage.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::UnexpectedEof)
        );
        assert!(
            cleanup
                .to_string()
                .contains("could not confirm project boot extractor exit"),
            "{cleanup}"
        );
        assert!(child.child.killed);
    }

    #[test]
    fn missing_cgroup_control_reaps_extractor_before_visiting_the_rpm() {
        let group = tempfile::tempdir().expect("private cgroup stand-in");
        let mut child = Extractor::new(TestChild {
            exits_after_kill: true,
            ..TestChild::default()
        });

        let error = fail_during_visit(&Cancellation::default(), &mut child, Some(group.path()));

        let SelectionError::Host(error) = error else {
            panic!("expected cgroup attachment failure, got {error:?}");
        };
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::NotFound)
        );
        assert!(child.child.reaped, "failed attachment must reap the child");
        assert!(!group.path().join("cgroup.procs").exists());
    }

    fn entry(out: &mut Vec<u8>, name: &[u8], mode: u32, links: u32, data: &[u8], crc: Option<u32>) {
        let marker = if crc.is_some() { "070702" } else { "070701" };
        out.extend_from_slice(marker.as_bytes());
        let fields = [
            1,
            mode,
            0,
            0,
            links,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            crc.unwrap_or(0),
        ];
        for field in fields {
            write!(out, "{field:08x}").expect("write cpio header field");
        }
        out.extend_from_slice(name);
        out.push(0);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(4), 0);
    }

    fn pair() -> Vec<u8> {
        let mut bytes = Vec::new();
        entry(
            &mut bytes,
            b"./.build.kernel.kvm",
            0o100_644,
            1,
            b"kernel",
            None,
        );
        entry(
            &mut bytes,
            b".build.initrd.kvm",
            0o100_644,
            1,
            b"original opaque initrd",
            None,
        );
        bytes
    }

    fn finish(out: &mut Vec<u8>) {
        entry(out, b"TRAILER!!!", 0, 1, b"", None);
    }

    #[test]
    fn selection_uses_only_exact_bootstrap_name_and_deduplicates_object_ids() {
        fn dep(name: &str, object_id: u64) -> Dependency {
            Dependency {
                object_id,
                nevra: Some(Nevra {
                    name: name.to_owned(),
                    ..Nevra::default()
                }),
                ..Dependency::default()
            }
        }
        let deps = [
            dep("kernel-obs-build-debug", 1),
            dep(PACKAGE, 2),
            dep(PACKAGE, 2),
            dep(PACKAGE, 3),
            dep(PACKAGE, 4),
        ];
        let blobs = [
            Blob {
                id: 2,
                disk_offset: 0,
                size_bytes: 42,
                sha256: vec![1; 32],
            },
            Blob {
                id: 3,
                disk_offset: 512,
                size_bytes: 42,
                sha256: vec![2; 32],
            },
            Blob {
                id: 4,
                disk_offset: 1024,
                size_bytes: 42,
                sha256: vec![1; 32],
            },
        ];
        assert!(
            candidate_dependency(&deps, &blobs, &[1], PACKAGE)
                .expect("exact name required")
                .is_none()
        );
        assert_eq!(
            candidate_dependency(&deps, &blobs, &[2, 2, 4], PACKAGE)
                .expect("one object")
                .expect("project candidate")
                .0
                .object_id,
            2
        );
        assert!(matches!(
            candidate_dependency(&deps, &blobs, &[2, 3], PACKAGE),
            Err(SelectionError::Project(_))
        ));
    }

    #[test]
    fn storage_check_hashes_the_selected_span_not_adjacent_objects() {
        let mut file = tempfile::NamedTempFile::new().expect("object file");
        file.write_all(b"prefixRPMsuffix")
            .expect("test object bytes");
        let read_only = std::fs::File::open(file.path()).expect("read-only object store");
        let object = FrozenObject {
            offset: 6,
            length: 3,
            digest: Sha256::digest(b"RPM").into(),
        };
        let cancel = Cancellation::default();
        let mut range = Vec::new();
        object
            .visit(&read_only, &cancel, Instant::now() + WALL, |data| {
                range.extend_from_slice(data);
                Ok(())
            })
            .expect("matching range");
        assert_eq!(range, b"RPM");
        assert!(
            object
                .verify(&read_only, &cancel, Instant::now() + WALL)
                .is_ok()
        );
        assert!(matches!(
            object.verify(file.as_file(), &cancel, Instant::now() + WALL),
            Err(SelectionError::Storage(_))
        ));
        std::os::unix::fs::FileExt::write_all_at(file.as_file(), b"NEW", 6)
            .expect("simulate object replacement");
        assert!(matches!(
            object.verify(&read_only, &cancel, Instant::now() + WALL),
            Err(SelectionError::Storage(_))
        ));
        let expired = Instant::now();
        assert!(matches!(
            object.verify(&read_only, &cancel, expired),
            Err(SelectionError::Project(_))
        ));
        cancel.stop(StopReason::LeaseExpired);
        assert!(matches!(
            object.verify(&read_only, &cancel, expired),
            Err(SelectionError::Canceled)
        ));
    }

    #[test]
    fn only_root_allowlist_is_emitted_and_cmdline_is_not_returned() {
        let mut bytes = pair();
        let cmdline = b"init=/another/path arbitrary project text";
        entry(
            &mut bytes,
            b".build.cmdline.kvm",
            0o100_644,
            1,
            cmdline,
            None,
        );
        entry(
            &mut bytes,
            b"nested/.build.kernel.kvm",
            0o100_644,
            1,
            b"unrelated",
            None,
        );
        entry(
            &mut bytes,
            b".build.hostarch.kvm",
            0o100_644,
            1,
            format!("{}\r\n", std::env::consts::ARCH).as_bytes(),
            None,
        );
        finish(&mut bytes);
        let (mut kernel, mut initrd) = (Vec::new(), Vec::new());
        let reply = read_cpio(
            bytes.as_slice(),
            bytes.len() as u64,
            &mut kernel,
            &mut initrd,
        )
        .expect("matched pair");
        assert_eq!(kernel, b"kernel");
        assert_eq!(initrd, b"original opaque initrd");
        assert_eq!(reply.cmdline_sha256, Some(Sha256::digest(cmdline).into()));
    }

    #[test]
    fn rpm_requires_both_nonempty_root_boot_files() {
        for name in [b".build.kernel.kvm".as_slice(), b".build.initrd.kvm"] {
            let mut bytes = Vec::new();
            entry(&mut bytes, name, 0o100_644, 1, b"present", None);
            finish(&mut bytes);
            assert!(
                read_cpio(bytes.as_slice(), 8192, &mut sink(), &mut sink())
                    .is_err_and(|error| error.to_string().contains("matching initrd"))
            );
        }
    }

    #[test]
    fn rejects_noncanonical_duplicates_and_non_regular_members() {
        for (name, mode, nlink) in [
            (&b".build.kernel.kvm"[..], 0o100_644, 1),
            (b"/absolute", 0o100_644, 1),
            (b"nested/../parent", 0o100_644, 1),
            (b"nested//empty", 0o100_644, 1),
            (b"././double-prefix", 0o100_644, 1),
            (b"embedded\0nul", 0o100_644, 1),
            (b"hardlink", 0o100_644, 2),
            (b"symlink", 0o120_777, 1),
            (b"fifo", 0o010_644, 1),
        ] {
            let mut bytes = pair();
            entry(&mut bytes, name, mode, nlink, b"body", None);
            finish(&mut bytes);
            assert!(
                read_cpio(bytes.as_slice(), 8192, &mut sink(), &mut sink()).is_err(),
                "{name:?}"
            );
        }
    }

    #[test]
    fn rejects_wrong_arch_bad_crc_grant_overflow_and_truncated_or_nonzero_tail() {
        let mut bytes = pair();
        entry(
            &mut bytes,
            b".build.hostarch.kvm",
            0o100_644,
            1,
            b"not-the-native-architecture",
            None,
        );
        finish(&mut bytes);
        assert!(read_cpio(bytes.as_slice(), 8192, &mut sink(), &mut sink()).is_err());
        let mut bytes = pair();
        entry(&mut bytes, b"other", 0o100_644, 1, b"a", Some(98));
        finish(&mut bytes);
        assert!(read_cpio(bytes.as_slice(), 8192, &mut sink(), &mut sink()).is_err());
        let mut bytes = pair();
        finish(&mut bytes);
        let short = bytes.len() - 1;
        assert!(read_cpio(&bytes[..short], 8192, &mut sink(), &mut sink()).is_err());
        assert!(read_cpio(bytes.as_slice(), short as u64, &mut sink(), &mut sink()).is_err());
        bytes.push(1);
        assert!(read_cpio(bytes.as_slice(), 8192, &mut sink(), &mut sink()).is_err());
    }
}
