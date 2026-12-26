// SPDX-License-Identifier: GPL-2.0-or-later

mod installed;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use obsr_proto::builder::v1::{self, IsolationClass, Outcome, Phase};

use super::super::{Context, WorkerControl, archive};
use super::package::{self, PkgInfo};
use crate::core::ValidatedSpec;

const APK: &str = "/sbin/apk";
const MAX_MEMBERS: u32 = 250_000;
const MAX_PATH_BYTES: usize = 32 * 1024 * 1024;
const PROTECTED: &[&str] = &[
    "dev",
    "dev/pts",
    "dev/shm",
    "proc",
    "run",
    "run/lock",
    "sys",
    ".obsr",
    ".obsr-installed-root",
    "obsr-build",
    "etc/apk/arch",
    "etc/apk/world",
    "etc/apk/world.new",
    "lib/apk/db",
    "lib/apk/exec",
];

struct Package {
    id: u64,
    info: PkgInfo,
}

struct Prepared {
    packages: Vec<Package>,
    early_scripts: Vec<usize>,
}

pub(in crate::runtime) fn install(context: &mut Context<'_>) -> Result<()> {
    context.phase(Phase::Bootstrap)?;
    let spec = context.spec;
    let root = context.root;
    let work = context.work;
    let prepared = context.with_worker(Some("Alpine bootstrap archive steps"), |worker| {
        bootstrap(spec, root, work, worker)
    })?;
    if prepared.packages.is_empty() {
        return context.phase(Phase::Install);
    }

    let status = context.command(chroot(root, APK).arg("--version"))?;
    ensure!(
        status.success(),
        "bootstrap apk cannot run ({status}); preinstall must supply apk-tools and its runtime closure"
    );
    // Match OBS runscripts: run the selected preinstalled post-install scripts
    // before the transaction. In particular BusyBox creates the shell applets
    // needed by other packages' pre-install scripts.
    for &index in &prepared.early_scripts {
        let package = &prepared.packages[index];
        let script = script_name(package.id);
        let status = context.command(&mut chroot(root, &format!("/.obsr/{script}")))?;
        if status.code().is_some_and(|code| code != 0) {
            context.report.outcome = Outcome::RecipeFailure as i32;
        }
        ensure!(
            status.success(),
            "Alpine bootstrap post-install script for {} failed: {status}",
            package.info.pkgname
        );
        fs::remove_file(work.join(script)).context("remove Alpine bootstrap script")?;
    }

    context.phase(Phase::Install)?;
    let mut command = chroot(root, APK);
    command.args([
        "add",
        "--root",
        "/",
        "--arch",
        &spec.spec().target_arch,
        "--initdb",
        "--no-network",
        "--no-cache",
        "--no-progress",
        "--repositories-file",
        "/dev/null",
        // These are exclusively local files whose manifest SHA-256, APK v2
        // framing, payload hash, and identity have already been verified.
        "--allow-untrusted",
        "--",
    ]);
    command.args(
        prepared
            .packages
            .iter()
            .map(|package| format!("/.obsr/objects/{}.apk", package.id)),
    );
    let mut diagnostic = ApkError::default();
    let status = context.observe_stderr(&mut command, &mut |bytes| {
        diagnostic.push(bytes);
        Ok(())
    })?;
    // apk reports trigger and post-commit hook failures on stderr without
    // necessarily including them in the process exit status.
    let failure = diagnostic.finish();
    if status.code().is_some_and(|code| code != 0) || failure.is_some() {
        context.report.outcome = Outcome::RecipeFailure as i32;
    }
    if let Some(failure) = failure {
        anyhow::bail!(
            "Alpine offline apk transaction failed ({status}): {}",
            String::from_utf8_lossy(&failure)
        );
    }
    ensure!(
        status.success(),
        "Alpine offline apk transaction failed: {status}"
    );
    let verified =
        context.with_heartbeat(|worker| installed::verify(root, &prepared.packages, worker));
    if verified.is_err() {
        context.report.outcome = Outcome::RecipeFailure as i32;
    }
    verified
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
    let mut packages = Vec::with_capacity(dependencies.len());
    let budget = spec.budget().disk_bytes;
    let mut remaining = budget;
    let mut paths = PayloadPaths::default();
    for dependency in dependencies {
        worker.check_running()?;
        let id = dependency.object_id;
        let install = !dependency
            .flags
            .as_ref()
            .is_some_and(|flags| flags.noinstall == Some(true));
        let mut file = open_package(work, id)?;
        let info = package::inspect_protecting(&mut file, budget, PROTECTED, |path, directory| {
            worker.check_running()?;
            if install {
                paths.add(path, directory)?;
            }
            Ok(())
        })
        .with_context(|| format!("inspect Alpine dependency object {id}"))?;
        verify_pin(&info, dependency, &spec.spec().target_arch)
            .with_context(|| format!("verify Alpine dependency object {id}"))?;
        if install {
            remaining = remaining
                .checked_sub(info.size)
                .context("Alpine package installed sizes exceed root budget")?;
            packages.push(Package { id, info });
        }
        worker.step_completed();
    }
    paths.finish(|| worker.check_running())?;

    let directives = spec.bootstrap();
    let vm = spec.spec().profile.as_ref().is_some_and(|profile| {
        matches!(
            IsolationClass::try_from(profile.isolation),
            Ok(IsolationClass::Kvm | IsolationClass::Kata)
        )
    });
    let vm_ids = if vm {
        directives.vminstall.as_slice()
    } else {
        &[]
    };
    let by_id: HashMap<_, _> = packages
        .iter()
        .enumerate()
        .map(|(index, package)| (package.id, index))
        .collect();
    let root = File::open(root)?;
    let mut quota = archive::ArchiveLimits {
        bytes: budget,
        files: MAX_MEMBERS,
    };
    let mut unpacked = HashSet::new();
    for &id in directives.preinstall.iter().chain(vm_ids) {
        if !unpacked.insert(id) {
            continue;
        }
        worker.check_running()?;
        let package = &packages[by_id[&id]];
        let mut file = open_package(work, id)?;
        // TAR headers, alignment and end padding are separate from the
        // charged payload bodies and member count in the shared extractor.
        let limit = quota
            .bytes
            .saturating_add(1024 * u64::from(quota.files) + 66 * 1024);
        let decoder = package::data_tar(&mut file, &package.info, limit)?;
        archive::extract_tar_preserving_mounts(
            Interruptible { decoder, worker },
            &root,
            &mut quota,
            PROTECTED,
        )
        .with_context(|| format!("extract Alpine bootstrap package {}", package.info.pkgname))?;
        worker.step_completed();
    }

    let mut early_scripts = Vec::new();
    for &id in &directives.runscripts {
        if !unpacked.contains(&id) {
            continue;
        }
        worker.check_running()?;
        let index = by_id[&id];
        let mut file = open_package(work, id)?;
        if let Some(script) = package::post_install(&mut file, &packages[index].info)? {
            OpenOptions::new()
                .mode(0o700)
                .write(true)
                .create_new(true)
                .open(work.join(script_name(id)))?
                .write_all(&script)?;
            early_scripts.push(index);
        }
    }
    Ok(Prepared {
        packages,
        early_scripts,
    })
}

#[derive(Default)]
struct PayloadPaths {
    paths: BTreeMap<PathBuf, bool>,
    bytes: usize,
}

impl PayloadPaths {
    fn add(&mut self, path: &Path, directory: bool) -> Result<()> {
        if let Some(existing) = self.paths.get(path) {
            ensure!(
                *existing == directory,
                "Alpine payload path {path:?} is both a directory and a leaf"
            );
        } else {
            self.bytes += path.as_os_str().len();
            ensure!(
                self.paths.len() < MAX_MEMBERS as usize && self.bytes <= MAX_PATH_BYTES,
                "Alpine payload path inventory exceeds its limit"
            );
            self.paths.insert(path.to_owned(), directory);
        }
        Ok(())
    }

    fn finish(self, check_running: impl Fn() -> Result<()>) -> Result<()> {
        // Directory records may be shared by several packages. A leaf from
        // one package must never redirect an extraction from another package,
        // especially through the base layout's aliases of runtime mounts.
        // Path ordering groups descendants consecutively after their ancestor.
        let mut paths = self.paths.iter().peekable();
        while let Some((path, &directory)) = paths.next() {
            check_running()?;
            ensure!(
                directory || !paths.peek().is_some_and(|(next, _)| next.starts_with(path)),
                "Alpine payload descends through a non-directory {path:?}"
            );
        }
        Ok(())
    }
}

fn verify_pin(info: &PkgInfo, dependency: &v1::Dependency, target: &str) -> Result<()> {
    let pin = dependency
        .nevra
        .as_ref()
        .context("missing Alpine dependency identity")?;
    ensure!(
        info.pkgname == pin.name,
        "Alpine package name {:?} does not match pin {:?}",
        info.pkgname,
        pin.name
    );
    ensure!(
        info.arch == target || info.arch == "noarch",
        "Alpine package {} has architecture {}, expected {target} or noarch",
        info.pkgname,
        info.arch
    );
    ensure!(
        pin.arch.as_ref().is_none_or(|arch| arch == &info.arch),
        "Alpine package {} architecture {} does not match its pin",
        info.pkgname,
        info.arch
    );
    let (version, release) = info
        .pkgver
        .rsplit_once('-')
        .context("missing Alpine package release")?;
    ensure!(
        pin.epoch
            .as_deref()
            .is_none_or(|epoch| epoch.bytes().all(|byte| byte == b'0'))
            && pin
                .version
                .as_deref()
                .is_none_or(|pinned| pinned == version)
            && pin
                .release
                .as_deref()
                .is_none_or(|pinned| pinned == release),
        "Alpine package {} version {} does not match pinned version components",
        info.pkgname,
        info.pkgver
    );
    ensure!(
        dependency
            .hdrmd5
            .as_deref()
            .is_none_or(|expected| expected == info.hdrmd5.as_slice()),
        "Alpine package {} header MD5 does not match its pin",
        info.pkgname
    );
    Ok(())
}

fn open_package(work: &Path, id: u64) -> Result<File> {
    File::open(work.join("objects").join(format!("{id}.apk")))
        .with_context(|| format!("open Alpine dependency object {id}"))
}

fn script_name(id: u64) -> String {
    format!("alpine-post-install-{id}")
}

fn chroot(root: &Path, path: &str) -> Command {
    let mut command = Command::new("/usr/bin/chroot");
    command
        .arg(root)
        .arg(path)
        .envs([("HOME", "/root"), ("LC_ALL", "C")]);
    command
}

struct Interruptible<'a, 'run, R> {
    decoder: R,
    worker: &'a WorkerControl<'run>,
}

impl<R: Read> Read for Interruptible<'_, '_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.worker.check_running().map_err(io::Error::other)?;
        self.decoder.read(output)
    }
}

#[derive(Default)]
struct ApkError {
    line: Vec<u8>,
    first: Option<Vec<u8>>,
}

impl ApkError {
    fn push(&mut self, data: &[u8]) {
        for part in data.split_inclusive(|&byte| byte == b'\n') {
            if self.first.is_some() {
                return;
            }
            let line = part.strip_suffix(b"\n").unwrap_or(part);
            let len = line.len().min(4096 - self.line.len());
            self.line.extend_from_slice(&line[..len]);
            if line.len() != part.len() {
                self.end_line();
            }
        }
    }

    fn end_line(&mut self) {
        if self.line.starts_with(b"ERROR: ") {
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
    use std::path::Path;

    use anyhow::Result;

    use super::{ApkError, PayloadPaths};

    #[test]
    fn rejects_members_below_another_packages_alias() -> Result<()> {
        let mut paths = PayloadPaths::default();
        paths.add(Path::new("var"), true)?;
        paths.add(Path::new("var/run"), false)?;
        paths.add(Path::new("var/runaway/file"), false)?;
        paths.add(Path::new("var/run/redirected"), false)?;
        assert!(paths.finish(|| Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn captures_trigger_failure_split_across_stderr_chunks() {
        let mut diagnostic = ApkError::default();
        diagnostic.push(b"WARNING: directory metadata preserved\nER");
        diagnostic.push(b"ROR: busybox.trigger: script exited with error 1");
        assert_eq!(
            diagnostic.finish().as_deref(),
            Some(b"ERROR: busybox.trigger: script exited with error 1".as_slice())
        );
    }
}
