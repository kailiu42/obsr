// SPDX-License-Identifier: GPL-2.0-or-later

mod archive;
mod control;
mod graph;

pub(crate) use archive::visit_deb;
pub(crate) use control::{Version as DebianVersion, identity as debian_identity};

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use obsr_proto::builder::v1::{self, IsolationClass, Outcome, Phase};
use rustix::fs::{self, Gid, Mode, OFlags, Uid};
use rustix::io::Errno;

use self::archive::Deb;
use self::control::{Control, Version};
use self::graph::{Graph, Stage};
use super::super::{Context, WorkerControl, archive as unpack};
use crate::core::{ValidatedSpec, debian_arch};

const DPKG: &str = "/usr/bin/dpkg";
const CHROOT: &str = "/usr/bin/chroot";
const RUNTIME_DIRS: &[&str] = &[
    ".obsr",
    "obsr-build",
    "dev",
    "dev/pts",
    "dev/shm",
    "proc",
    "run",
    "run/lock",
];
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

pub(super) fn install(context: &mut Context<'_>) -> Result<()> {
    context.phase(Phase::Bootstrap)?;
    let spec = context.spec;
    let root = context.root;
    let work = context.work;
    let Prepared {
        packages,
        graph,
        order,
        early,
    } = context.with_heartbeat(|worker| bootstrap(spec, root, work, worker))?;
    if order.is_empty() {
        return context.phase(Phase::Install);
    }

    prepare_root(root).context("initialize fresh Debian package database")?;
    let mut probe = dpkg(root);
    probe.arg("--print-architecture");
    let (status, output) = context
        .capture(&mut probe)
        .context("launch Debian bootstrap dpkg via /usr/bin/chroot")?;
    ensure!(
        status.success(),
        "bootstrap dpkg cannot run ({status}); preinstall must include dpkg and its runtime closure"
    );
    ensure!(
        std::str::from_utf8(&output)?.trim() == target_arch(spec),
        "bootstrap dpkg architecture does not match {}",
        target_arch(spec)
    );

    if !early.is_empty() {
        // Bootstrap payloads already exist, but dpkg has no records for the
        // non-early packages. Only this explicitly selected subset may run
        // scripts early, so verify the complete graph before permitting dpkg
        // to configure the subset out of dependency order.
        transaction(context, &packages, Stage::Unpack(&early), true)?;
        transaction(context, &packages, Stage::Configure(&early), true)?;
    }

    context.phase(Phase::Install)?;
    graph.install(&packages, &order, &early, |stage| {
        transaction(context, &packages, stage, false)
    })?;
    checked(
        context,
        dpkg(root).args(["--triggers-only", "--pending"]),
        "run pending Debian triggers",
    )?;
    Ok(())
}

/// Read the Package, Version and Architecture from a bounded binary control archive.
///
/// # Errors
/// Rejects malformed, unsupported, oversized or truncated archive metadata.
pub(super) fn read_binary(file: &mut File) -> Result<(String, String, String)> {
    let archive = Deb::open(file)?;
    control::identity(&archive.control(file)?)
}

pub(in crate::runtime) fn verify_archive(
    input: &[u8],
    root: &File,
    quota: unpack::ArchiveLimits,
) -> Result<()> {
    let mut input = io::Cursor::new(input);
    let archive = Deb::open(&mut input)?;
    let _ = control::identity(&archive.control(&mut input)?)?;
    Ok(unpack::extract_tar(archive.payload(input)?, root, quota)?)
}

struct Package {
    id: u64,
    install: bool,
    control: Control,
}

struct Prepared {
    packages: Vec<Package>,
    graph: Graph,
    order: Vec<usize>,
    early: Vec<usize>,
}

fn target_arch(spec: &ValidatedSpec) -> &str {
    debian_arch(&spec.spec().target_arch)
}

fn bootstrap(
    spec: &ValidatedSpec,
    root: &Path,
    work: &Path,
    worker: &WorkerControl<'_>,
) -> Result<Prepared> {
    let arch = target_arch(spec);
    let dependencies = spec
        .spec()
        .inputs
        .as_ref()
        .and_then(|inputs| inputs.dependencies.as_ref())
        .map_or(&[][..], |list| list.entries.as_slice());
    let packages: Vec<_> = dependencies
        .iter()
        .map(|dependency| {
            worker.check_running()?;
            load_package(work, dependency, arch)
                .with_context(|| format!("read Debian dependency object {}", dependency.object_id))
        })
        .collect::<Result<_>>()?;
    let graph = Graph::new(&packages, arch, worker)?;
    let order = spec.order(&graph.prerequisites(|_| true))?;
    let directives = spec.bootstrap();
    let vm = spec.spec().profile.as_ref().is_some_and(|profile| {
        matches!(
            IsolationClass::try_from(profile.isolation),
            Ok(IsolationClass::Kvm | IsolationClass::Kata)
        )
    });
    let mut bootstrap: HashSet<_> = directives.preinstall.iter().copied().collect();
    if vm {
        bootstrap.extend(directives.vminstall.iter().copied());
    }
    let selected = |index: usize| bootstrap.contains(&packages[index].id);
    let mut quota = unpack::ArchiveLimits {
        bytes: spec.budget().disk_bytes,
        files: 250_000,
    };
    let root = File::open(root)?;
    let mut early = Vec::new();
    let scripts: HashSet<_> = directives.runscripts.iter().copied().collect();
    for index in spec
        .order(&graph.prerequisites(selected))?
        .into_iter()
        .filter(|&index| selected(index))
    {
        worker.check_running()?;
        let package = &packages[index];
        let mut file = File::open(object_path(work, package.id))?;
        let deb = Deb::open(&mut file)?;
        let compressed = Interruptible {
            inner: file,
            worker,
        };
        let payload = Interruptible {
            inner: deb.payload(compressed)?,
            worker,
        };
        unpack::extract_tar_preserving_mounts(payload, &root, &mut quota, RUNTIME_DIRS)
            .with_context(|| {
                format!("extract Debian bootstrap package {}", package.control.name)
            })?;
        if scripts.contains(&package.id) {
            early.push(index);
        }
    }
    worker.check_running()?;
    Ok(Prepared {
        packages,
        graph,
        order,
        early,
    })
}

fn object_path(work: &Path, id: u64) -> PathBuf {
    work.join("objects").join(format!("{id}.deb"))
}

fn load_package(work: &Path, dependency: &v1::Dependency, target: &str) -> Result<Package> {
    let mut file = File::open(object_path(work, dependency.object_id))?;
    let archive = Deb::open(&mut file)?;
    let control = Control::parse(&archive.control(&mut file)?)?;
    let nevra = dependency
        .nevra
        .as_ref()
        .context("missing Debian dependency identity")?;
    ensure!(
        control.name == nevra.name,
        "Debian package name {:?} does not match pin {:?}",
        control.name,
        nevra.name
    );
    ensure!(
        control.arch == "all" || control.arch == target,
        "Debian package {} has architecture {}, expected {target} or all",
        control.name,
        control.arch
    );
    if let Some(arch) = nevra.arch.as_deref() {
        ensure!(
            control.arch == debian_arch(arch),
            "Debian package {} architecture {} does not match pin {arch}",
            control.name,
            control.arch
        );
    }
    let version = Version::parse(&control.version)?;
    ensure!(
        nevra.epoch.as_deref().is_none_or(|pinned| {
            pinned.trim_start_matches('0') == version.epoch.unwrap_or("0").trim_start_matches('0')
        }) && nevra
            .version
            .as_deref()
            .is_none_or(|pinned| pinned == version.upstream)
            && nevra
                .release
                .as_deref()
                .is_none_or(|pinned| Some(pinned) == version.revision),
        "Debian package {} version {} does not match pinned version components",
        control.name,
        control.version
    );
    Ok(Package {
        id: dependency.object_id,
        install: !dependency
            .flags
            .as_ref()
            .is_some_and(|flags| flags.noinstall == Some(true)),
        control,
    })
}

struct Interruptible<'a, 'run, R> {
    inner: R,
    worker: &'a WorkerControl<'run>,
}

impl<R: Read> Read for Interruptible<'_, '_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.worker.check_running().map_err(io::Error::other)?;
        self.inner.read(output)
    }
}

impl<R: Seek> Seek for Interruptible<'_, '_, R> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.worker.check_running().map_err(io::Error::other)?;
        self.inner.seek(from)
    }
}

fn directory(parent: &File, name: &str) -> Result<File> {
    match fs::mkdirat(parent, name, Mode::from_bits_truncate(0o755)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(File::from(fs::openat(
        parent,
        name,
        DIRECTORY,
        Mode::empty(),
    )?))
}

fn prepare_root(root: &Path) -> Result<()> {
    let root = File::from(fs::open(root, DIRECTORY, Mode::empty())?);
    let tmp = directory(&root, "tmp")?;
    fs::fchown(&tmp, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))?;
    fs::fchmod(&tmp, Mode::from_bits_truncate(0o1777))?;
    let var = directory(&root, "var")?;
    directory(&var, "log")?;
    let database = directory(&directory(&var, "lib")?, "dpkg")?;
    for name in ["info", "parts", "triggers", "updates"] {
        directory(&database, name)?;
    }
    for name in ["available", "status"] {
        fs::openat(
            &database,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o644),
        )?;
    }
    Ok(())
}

fn dpkg(root: &Path) -> Command {
    let mut command = Command::new(CHROOT);
    command.arg(root).arg(DPKG);
    command.envs([
        ("HOME", "/root"),
        ("LC_ALL", "C"),
        ("DEBIAN_FRONTEND", "noninteractive"),
        ("SYSTEMD_OFFLINE", "1"),
    ]);
    command
}

fn transaction(
    context: &mut Context<'_>,
    packages: &[Package],
    stage: Stage<'_>,
    early: bool,
) -> Result<()> {
    let mut command = dpkg(context.root);
    command.args(["--no-triggers", "--force-confdef", "--force-confold"]);
    if early {
        command.arg("--force-depends");
    }
    let label = match stage {
        Stage::Unpack(indices) => {
            command.args(["--unpack", "--"]);
            command.args(
                indices
                    .iter()
                    .map(|&index| format!("/.obsr/objects/{}.deb", packages[index].id)),
            );
            "unpack Debian dependencies"
        }
        Stage::Configure(indices) => {
            command.args(["--configure", "--"]);
            command.args(indices.iter().map(|&index| &packages[index].control.name));
            "configure Debian dependencies"
        }
    };
    checked(context, &mut command, label)
}

fn checked(context: &mut Context<'_>, command: &mut Command, label: &str) -> Result<()> {
    let status = context.command(command).with_context(|| label.to_owned())?;
    if status.code() == Some(1) {
        // dpkg reports per-package errors (including maintainer scripts) as 1.
        // An inability to start dpkg or a fatal transaction error is distinct.
        context.report.outcome = Outcome::RecipeFailure as i32;
    }
    ensure!(status.success(), "{label}: {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn reads_binary_identity_and_rejects_truncated_ar_payload() -> Result<()> {
        fn member(file: &mut File, name: &str, content: &[u8]) -> Result<()> {
            writeln!(
                file,
                "{name:16}{:12}{:6}{:6}{:8o}{:10}`",
                0,
                0,
                0,
                0o100644,
                content.len()
            )?;
            file.write_all(content)?;
            if !content.len().is_multiple_of(2) {
                file.write_all(b"\n")?;
            }
            Ok(())
        }

        let fields = b"Package: sample-lib\nVersion: 2:1.4~rc1-3\nArchitecture: all\n";
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(encoder);
        let mut header = tar::Header::new_ustar();
        header.set_mode(0o644);
        header.set_size(fields.len() as u64);
        tar.append_data(&mut header, "./control", &fields[..])?;
        let control = tar.into_inner()?.finish()?;
        let mut file = tempfile::tempfile()?;
        file.write_all(b"!<arch>\n")?;
        member(&mut file, "debian-binary", b"2.0\n")?;
        member(&mut file, "control.tar.gz", &control)?;
        member(&mut file, "data.tar", &[0; 1024])?;
        let length = file.stream_position()?;
        assert_eq!(
            read_binary(&mut file)?,
            ("sample-lib".into(), "2:1.4~rc1-3".into(), "all".into())
        );
        file.set_len(length - 1)?;
        assert!(
            read_binary(&mut file)
                .unwrap_err()
                .to_string()
                .contains("truncated Debian ar member")
        );
        Ok(())
    }
}
