// SPDX-License-Identifier: GPL-2.0-or-later

mod order;
mod payload;

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use obsr_proto::builder::v1::{self, IsolationClass, Outcome, Phase};
use rustix::fs::{self, Dir, Gid, Mode, OFlags, ResolveFlags, Uid};
use rustix::io::Errno;

use super::super::{Context, WorkerControl, archive};
use super::package;
use crate::core::ValidatedSpec;
use crate::core::arch::{PackageInfo, version_parts};

const PACMAN: &str = "/usr/bin/pacman";
const CONFIG: &str = "arch-pacman.conf";
const DB: &str = "var/lib/pacman";
const PRIVATE_CONFIG: &str = "[options]\n\
    RootDir = /\n\
    DBPath = /var/lib/pacman\n\
    LogFile = /.obsr/arch-pacman.log\n\
    LocalFileSigLevel = Never\n";
const DIRECTORY: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY);

struct Package {
    id: u64,
    install: bool,
    bootstrap: bool,
    early: bool,
    info: PackageInfo,
}

struct Prepared {
    packages: Vec<Package>,
    transaction: Vec<usize>,
    has_bootstrap_files: bool,
}

pub(in crate::runtime) fn install(context: &mut Context<'_>) -> Result<()> {
    context.phase(Phase::Bootstrap)?;
    let spec = context.spec;
    let root = context.root;
    let work = context.work;
    let prepared = context.with_worker(Some("Arch bootstrap archive steps"), |worker| {
        bootstrap(spec, root, work, worker)
    })?;
    if prepared.transaction.is_empty() {
        return context.phase(Phase::Install);
    }

    prepare_root(root, work)?;
    let mut probe = pacman(root);
    probe.arg("--version");
    let (status, _) = context.capture(&mut probe)?;
    ensure!(
        status.success(),
        "bootstrap pacman cannot run ({status}); preinstall must supply pacman and its runtime closure"
    );
    context.phase(Phase::Install)?;

    let mut command = pacman(root);
    command.args([
        "-U",
        "--config",
        "/.obsr/arch-pacman.conf",
        "--arch",
        &spec.spec().target_arch,
        "--noconfirm",
        "--noprogressbar",
        "--color",
        "never",
    ]);
    if prepared.has_bootstrap_files {
        // The root was fresh and the complete, canonical payload inventory
        // already rejected overlapping leaves and protected paths. The only
        // existing package files are our own bootstrap copies. Passing each
        // path as a glob makes libalpm rescan the entire list for every file.
        command.args(["--overwrite", "*"]);
    }
    command.arg("--");
    command.args(
        prepared
            .transaction
            .iter()
            .map(|&index| format!("/.obsr/objects/{}.pkg.tar", prepared.packages[index].id)),
    );
    let mut diagnostic = PacmanError::default();
    let status = context.observe_stderr(&mut command, &mut |bytes| {
        diagnostic.push(bytes);
        Ok(())
    })?;
    let failure = diagnostic.finish();
    if status.code() == Some(1) || failure.is_some() && status.success() {
        context.report.outcome = Outcome::RecipeFailure as i32;
    }
    if let Some(failure) = failure {
        anyhow::bail!(
            "Arch offline pacman transaction failed ({status}): {}",
            String::from_utf8_lossy(&failure)
        );
    }
    ensure!(
        status.success(),
        "Arch offline pacman transaction failed: {status}"
    );
    context.with_heartbeat(|worker| verify_installed(root, &prepared, worker))
}

fn bootstrap(
    spec: &ValidatedSpec,
    root: &Path,
    work: &Path,
    worker: &WorkerControl<'_>,
) -> Result<Prepared> {
    let dependencies = spec
        .spec()
        .inputs
        .as_ref()
        .and_then(|inputs| inputs.dependencies.as_ref())
        .map_or(&[][..], |list| list.entries.as_slice());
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
    let early: HashSet<_> = directives.runscripts.iter().copied().collect();

    let mut inventory = payload::Inventory::new(spec.budget().disk_bytes);
    let mut packages = Vec::with_capacity(dependencies.len());
    for dependency in dependencies {
        worker.check_running()?;
        let id = dependency.object_id;
        let install = !dependency
            .flags
            .as_ref()
            .is_some_and(|flags| flags.noinstall == Some(true));
        let unpack = install && bootstrap.contains(&id);
        let mut payload = inventory.package(install);
        let input = Interruptible {
            inner: File::open(object_path(work, id))?,
            worker,
        };
        let info = (|| {
            let info = package::binary_members(
                input,
                dependency.hdrmd5.as_deref(),
                || worker.check_running(),
                |member| payload.visit(member),
            )?;
            verify_pin(
                &info,
                dependency
                    .nevra
                    .as_ref()
                    .context("missing Arch dependency identity")?,
                &spec.spec().target_arch,
            )?;
            Ok::<_, anyhow::Error>(info)
        })()
        .with_context(|| format!("read Arch dependency object {id}"))?;
        packages.push(Package {
            id,
            install,
            bootstrap: unpack,
            early: install && early.contains(&id),
            info,
        });
        worker.step_completed();
    }
    inventory.finish(|| worker.check_running())?;
    let transaction = order::packages(&packages, |package| package.install, worker)?;
    let bootstrap = order::packages(&packages, |package| package.bootstrap, worker)?;
    let has_bootstrap_files = !bootstrap.is_empty();
    let root = File::open(root)?;
    let mut quota = archive::ArchiveLimits {
        bytes: spec.budget().disk_bytes,
        files: payload::MAX_MEMBERS,
    };
    for index in bootstrap {
        worker.check_running()?;
        let package = &packages[index];
        let input = Interruptible {
            inner: File::open(object_path(work, package.id))?,
            worker,
        };
        archive::extract_arch_tar(
            Interruptible {
                inner: package::open_archive(input)?,
                worker,
            },
            &root,
            &mut quota,
            payload::PROTECTED,
        )
        .with_context(|| format!("extract Arch bootstrap package {}", package.info.name))?;
        worker.step_completed();
    }
    Ok(Prepared {
        packages,
        transaction,
        has_bootstrap_files,
    })
}

fn verify_pin(info: &PackageInfo, pin: &v1::Nevra, target: &str) -> Result<()> {
    ensure!(
        info.name == pin.name,
        "Arch package name {:?} does not match pin {:?}",
        info.name,
        pin.name
    );
    ensure!(
        info.arch == "any" || info.arch == target,
        "Arch package {} has architecture {}, expected {target} or any",
        info.name,
        info.arch
    );
    ensure!(
        pin.arch.as_ref().is_none_or(|arch| arch == &info.arch),
        "Arch package {} architecture {} does not match its pin",
        info.name,
        info.arch
    );
    let (epoch, version, release) = version_parts(&info.version).context("invalid Arch version")?;
    ensure!(
        pin.epoch.as_deref().is_none_or(|pinned| {
            pinned.trim_start_matches('0') == epoch.unwrap_or("0").trim_start_matches('0')
        }) && pin
            .version
            .as_deref()
            .is_none_or(|pinned| pinned == version)
            && pin
                .release
                .as_deref()
                .is_none_or(|pinned| pinned == release),
        "Arch package {} version {} does not match pinned version components",
        info.name,
        info.version
    );
    ensure!(
        info.name.len() + 1 + info.version.len() <= 255,
        "Arch package record name is too long"
    );
    Ok(())
}

fn object_path(work: &Path, id: u64) -> PathBuf {
    work.join("objects").join(format!("{id}.pkg.tar"))
}

struct Interruptible<'a, 'run, R> {
    inner: R,
    worker: &'a WorkerControl<'run>,
}

impl<R: Read> Read for Interruptible<'_, '_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.worker.check_running().map_err(io::Error::other)?;
        self.inner.read(bytes)
    }
}

fn pacman(root: &Path) -> Command {
    let mut command = Command::new("/usr/bin/chroot");
    command.arg(root).arg(PACMAN);
    command.envs([("HOME", "/root"), ("LC_ALL", "C"), ("SYSTEMD_OFFLINE", "1")]);
    command
}

fn open(parent: &File, path: impl rustix::path::Arg, flags: OFlags) -> Result<File> {
    Ok(File::from(fs::openat2(
        parent,
        path,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}

fn directory(parent: &File, name: &str) -> Result<File> {
    match fs::mkdirat(parent, name, Mode::from_bits_truncate(0o755)) {
        Ok(()) | Err(Errno::EXIST) => open(parent, name, DIRECTORY),
        Err(error) => Err(error.into()),
    }
}

fn prepare_root(root: &Path, work: &Path) -> Result<()> {
    let root = File::open(root)?;
    let tmp = directory(&root, "tmp")?;
    fs::fchown(&tmp, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))?;
    fs::fchmod(&tmp, Mode::from_bits_truncate(0o1777))?;
    let lib = directory(&directory(&root, "var")?, "lib")?;
    fs::mkdirat(&lib, "pacman", Mode::from_bits_truncate(0o755))
        .context("initialize fresh Arch package database")?;
    // Local archive bytes and identity were checked before invoking pacman;
    // there are no repository sections, Includes, or download commands.
    OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(work.join(CONFIG))?
        .write_all(PRIVATE_CONFIG.as_bytes())?;
    Ok(())
}

fn verify_installed(root: &Path, prepared: &Prepared, worker: &WorkerControl<'_>) -> Result<()> {
    const MAX_DESC: usize = 1024 * 1024;
    let local = open(&File::open(root)?, "var/lib/pacman/local", DIRECTORY)?;
    let count = Dir::read_from(&local)?.try_fold(0, |count, entry| {
        worker.check_running()?;
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        Ok::<_, anyhow::Error>(
            count + usize::from(!matches!(name, b"." | b".." | b"ALPM_DB_VERSION")),
        )
    })?;
    ensure!(
        count == prepared.transaction.len(),
        "Arch installed package count {count} differs from the install plan"
    );
    for &index in &prepared.transaction {
        worker.check_running()?;
        let info = &prepared.packages[index].info;
        let name = format!("{}-{}", info.name, info.version);
        let record = open(&local, name.as_str(), DIRECTORY)
            .with_context(|| format!("missing Arch installed record for {name}"))?;
        let file = open(&record, "desc", OFlags::RDONLY | OFlags::NONBLOCK)?;
        ensure!(
            file.metadata()?.is_file(),
            "Arch installed record desc is not a regular file"
        );
        let mut data = String::new();
        file.take(MAX_DESC as u64 + 1).read_to_string(&mut data)?;
        ensure!(
            data.len() <= MAX_DESC
                && record_field(&data, "%NAME%") == Some(info.name.as_str())
                && record_field(&data, "%VERSION%") == Some(info.version.as_str())
                && record_field(&data, "%ARCH%") == Some(info.arch.as_str()),
            "Arch installed record does not match package {name}"
        );
    }
    Ok(())
}

fn record_field<'a>(record: &'a str, field: &str) -> Option<&'a str> {
    let mut fields = record.split("\n\n").filter_map(|section| {
        let (key, value) = section.split_once('\n')?;
        (key == field).then_some(value)
    });
    let value = fields.next()?.trim_end_matches('\n');
    (!value.contains('\n') && fields.next().is_none()).then_some(value)
}

#[derive(Default)]
struct PacmanError {
    line: Vec<u8>,
    first: Option<Vec<u8>>,
}

impl PacmanError {
    fn push(&mut self, bytes: &[u8]) {
        for part in bytes.split_inclusive(|&byte| byte == b'\n') {
            if self.first.is_some() {
                return;
            }
            let end = part.ends_with(b"\n");
            let part = part.strip_suffix(b"\n").unwrap_or(part);
            let n = (4096 - self.line.len()).min(part.len());
            self.line.extend_from_slice(&part[..n]);
            if end {
                self.end_line();
            }
        }
    }

    fn end_line(&mut self) {
        // libalpm logs ALPM_LOG_ERROR for scriptlet/hook failures even when
        // its commit succeeds. Child output is forwarded on pacman's stdout.
        if self.first.is_none()
            && (self.line.starts_with(b"error: ")
                || self
                    .line
                    .starts_with(b"warning: warning given when extracting ")
                || self
                    .line
                    .starts_with(b"warning: file not found in file list "))
        {
            self.first = Some(std::mem::take(&mut self.line));
        }
        self.line.clear();
    }

    fn finish(mut self) -> Option<Vec<u8>> {
        self.end_line();
        self.first
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arch_pin_checks_each_component_without_coercing_any() -> Result<()> {
        let info = PackageInfo {
            debug: false,
            name: "pkg".into(),
            version: "2:1.3-4.5".into(),
            arch: "any".into(),
            base: None,
            depends: Vec::new(),
            provides: Vec::new(),
        };
        let mut pin = v1::Nevra {
            name: "pkg".into(),
            epoch: Some("02".into()),
            version: Some("1.3".into()),
            release: Some("4.5".into()),
            arch: Some("any".into()),
        };
        verify_pin(&info, &pin, "x86_64")?;
        pin.release = Some("4".into());
        assert!(verify_pin(&info, &pin, "x86_64").is_err());
        pin.release = None;
        pin.arch = Some("x86_64".into());
        assert!(verify_pin(&info, &pin, "x86_64").is_err());
        Ok(())
    }

    #[test]
    fn detects_a_fragmented_nonfatal_to_pacman_hook_failure() {
        let mut errors = PacmanError::default();
        errors.push(b"warning: directory permissions differ\nerr");
        errors.push(b"or: command failed to execute correctly");
        assert_eq!(
            errors.finish().as_deref(),
            Some(&b"error: command failed to execute correctly"[..])
        );
    }

    #[test]
    fn rejects_an_extraction_warning_that_can_mean_a_lost_capability() {
        let mut errors = PacmanError::default();
        errors.push(b"warning: warning given when extracting /usr/bin/ping (Cannot restore extended attributes)\n");
        assert!(errors.finish().is_some());
    }

    #[test]
    fn installed_record_requires_an_unambiguous_exact_version() {
        assert_eq!(
            record_field(
                "%NAME%\npkg\n\n%VERSION%\n2:1.3-4\n\n%ARCH%\nany\n\n",
                "%VERSION%"
            ),
            Some("2:1.3-4")
        );
        assert_eq!(
            record_field("%ARCH%\nany\n\n%ARCH%\nx86_64\n", "%ARCH%"),
            None
        );
    }
}
