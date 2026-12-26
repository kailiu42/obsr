// SPDX-License-Identifier: GPL-2.0-or-later

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use obsr_builder::local::{
    self, FreshRoot, LocalCancellation, LocalEvent, LocalRun, PtyIo, ReapError, RootIdentity,
    ShellExit, WorkRoot,
};
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, open, renameat_with};
use sha2::{Digest, Sha256};
use tempfile::{Builder, TempDir};

use super::session::Runtime;

const REGISTRY: &str = ".obsr-local-v1";
const FORMAT: &[u8; 8] = b"OSCRG\0\x01\n";
const ID_LEN: usize = 108;
const ROOT_NAME: &str = "root";

#[derive(Debug)]
enum NonEngineFailure {
    Recipe,
    Canceled,
    RootSelection,
    Registration,
    Publication,
    Display,
}

impl std::fmt::Display for NonEngineFailure {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(match self {
            Self::Recipe => "native recipe failed",
            Self::Canceled => "native operation canceled",
            Self::RootSelection => "open the selected native build root",
            Self::Registration => "register published working root",
            Self::Publication => "publish verified native artifacts",
            Self::Display => "print verified native artifacts",
        })
    }
}

/// Local root selection, recipe, cancellation and bookkeeping failures aren't engine failures.
pub(super) fn is_non_engine_failure(error: &anyhow::Error) -> bool {
    error.downcast_ref::<NonEngineFailure>().is_some()
}

fn classify_failure(error: anyhow::Error, cancel: &LocalCancellation) -> anyhow::Error {
    if error.downcast_ref::<ReapError>().is_some() {
        return error;
    }
    // LocalRun currently reports the terminal outcome as a formatted error.
    // Do not match runner log messages, arbitrary substrings, or timeouts.
    let cause = error.root_cause().to_string();
    match cause.as_str() {
        "local build failed: OUTCOME_RECIPE_FAILURE" => error.context(NonEngineFailure::Recipe),
        "local build failed: OUTCOME_CANCELED" | "local install failed: OUTCOME_CANCELED" => {
            error.context(NonEngineFailure::Canceled)
        }
        "local operation canceled" | "local shell canceled before isolation exited"
            if cancel.as_driver().reason().is_some() =>
        {
            error.context(NonEngineFailure::Canceled)
        }
        _ => error,
    }
}

/// Identify a native registry without opting an existing legacy root into it.
pub(super) fn registered(root: &Path) -> Result<bool> {
    let registry = root.join(REGISTRY);
    if !exists(&registry)? {
        return Ok(false);
    }
    check_outer(root)?;
    check_private_dir(&registry)?;
    ensure!(
        &read_record::<8>(&registry.join("format"))? == FORMAT,
        "unsupported native build root registry: {}",
        registry.display()
    );
    Ok(true)
}

/// Build in a fresh copy of a clean baseline and register the published working root.
pub(super) fn build(
    root: &Path,
    runtime: &mut Runtime,
    run: LocalRun,
    key: &str,
    clean: bool,
    cancel: &LocalCancellation,
    register: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let store = Store::open(root, key, true).context(NonEngineFailure::RootSelection)?;
    let kvm = runtime.is_kvm();
    let baseline = store.baseline(run.install_key());
    let working = store.working();
    let old_work = read_entry(&working, kvm)?;
    let old_install = read_entry(&baseline, kvm)?;
    if clean {
        if old_work.is_some() {
            store.retire(&working, runtime)?;
        }
        if old_install.is_some() {
            store.retire(&baseline, runtime)?;
        }
    }

    let staging = private_temp(".stage-", &store.path)?;
    let identity = match old_install.filter(|_| !clean) {
        Some(identity) => identity,
        None => install(&store, &baseline, runtime, &run, cancel, &staging)?,
    };
    let pending = store.pending()?;
    let entry = pending.entry();
    private_dir(&entry)?;
    let target = entry.join(ROOT_NAME);
    if let Err(error) = runtime.copy_root(&baseline.join(ROOT_NAME), &target) {
        return pending.discard_after(runtime, error);
    }
    write_entry(&entry, identity, kvm)?;
    sync_dir(&pending.path)?;
    let result = {
        let target = Target::open(&target, kvm)?;
        let mut events = print_event;
        run.build(
            target.work(identity),
            local::Session {
                backend: runtime.backend(),
                cancellation: cancel,
                events: &mut events,
                staging: staging.path(),
            },
        )
        .map_err(|error| classify_failure(error, cancel))
    };
    let outputs = pending.publish_build(
        &working,
        result,
        || {
            if !clean && old_work.is_some() {
                store.retire(&working, runtime)?;
            }
            Ok(())
        },
        register,
    )?;
    let (published, artifacts) = store
        .publish_outputs(&staging, outputs.path())
        .context(NonEngineFailure::Publication)?;
    print_artifacts(&published, &artifacts).context(NonEngineFailure::Display)
}

fn print_artifacts(published: &Path, artifacts: &[Artifact]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    for artifact in artifacts {
        writeln!(
            stdout,
            "{}\t{}\t{} bytes\tSHA-256 {}",
            artifact.name,
            artifact.role(),
            artifact.size,
            hex::encode(artifact.sha256)
        )?;
    }
    writeln!(stdout, "Published artifacts: {}", published.display())
}

/// Enter the last registered working copy without opening a clean baseline.
pub(super) fn enter(
    root: &Path,
    runtime: &mut Runtime,
    key: &str,
    cancel: &LocalCancellation,
    tty: &mut dyn PtyIo,
) -> Result<ShellExit> {
    let store = Store::open(root, key, false)?;
    let kvm = runtime.is_kvm();
    let (working, identity) = store.working_entry(kvm)?;
    let staging = private_temp(".stage-", &store.path)?;
    let profile = runtime.profile();
    let budget = runtime.budget();
    let pending = store.detach(&working)?;
    let path = pending.entry().join(ROOT_NAME);
    let result = (|| {
        let target = Target::open(&path, kvm)?;
        let mut events = print_event;
        local::enter(
            target.work(identity),
            profile,
            budget,
            local::Session {
                backend: runtime.backend(),
                cancellation: cancel,
                events: &mut events,
                staging: staging.path(),
            },
            tty,
        )
    })()
    .map_err(|error| classify_failure(error, cancel));
    let result = pending.check_reaped(result)?;
    pending.publish(&working)?;
    result
}

fn install(
    store: &Store,
    baseline: &Path,
    runtime: &mut Runtime,
    run: &LocalRun,
    cancel: &LocalCancellation,
    staging: &TempDir,
) -> Result<RootIdentity> {
    let pending = store.pending()?;
    let entry = pending.entry();
    private_dir(&entry)?;
    let path = entry.join(ROOT_NAME);
    let kvm = runtime.is_kvm();
    let result = (|| {
        let target = Target::create(&path, kvm)?;
        sync_dir(&entry)?;
        sync_dir(&pending.path)?;
        let mut events = print_event;
        let clean = run
            .install(
                target.fresh(),
                local::Session {
                    backend: runtime.backend(),
                    cancellation: cancel,
                    events: &mut events,
                    staging: staging.path(),
                },
            )
            .map_err(|error| classify_failure(error, cancel))?;
        if let Target::Raw(file) = target {
            file.sync_all()?;
        }
        Ok(clean.identity())
    })();
    let identity = match pending.check_reaped(result)? {
        Ok(identity) => identity,
        Err(error) => return pending.discard_after(runtime, error),
    };
    write_entry(&entry, identity, kvm)?;
    pending.publish(baseline)?;
    Ok(identity)
}

struct Store {
    path: PathBuf,
}

struct Artifact {
    name: String,
    size: u64,
    sha256: [u8; 32],
}

impl Artifact {
    fn role(&self) -> &'static str {
        // Display categories derivable from the verified filenames. The builder
        // does not expose its distinction between main and secondary packages.
        let name = self.name.as_str();
        if name.ends_with(".changes") || name.ends_with(".buildinfo") {
            "auxiliary"
        } else if name.ends_with(".src.rpm")
            || name.ends_with(".nosrc.rpm")
            || !([".rpm", ".deb", ".udeb", ".ddeb", ".apk"]
                .into_iter()
                .any(|suffix| name.ends_with(suffix))
                || obsr_builder::core::is_arch_binary(name))
        {
            "source-package"
        } else {
            "binary-package"
        }
    }
}

impl Store {
    fn open(root: &Path, key: &str, create: bool) -> Result<Self> {
        ensure!(
            !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "invalid native build context key"
        );
        if create && !exists(root)? {
            private_dir(root)?;
        }
        let registry = root.join(REGISTRY);
        if !registered(root)? {
            ensure!(
                create,
                "no native build root registry at {}",
                root.display()
            );
            check_outer(root)?;
            ensure!(
                fs::read_dir(root)?.next().transpose()?.is_none(),
                "refusing nonempty unregistered build root {}; choose a new build root",
                root.display()
            );
            let staged = private_temp(".registry-", root)?;
            write_record(&staged.path().join("format"), FORMAT)?;
            move_entry(staged.path(), &registry)?;
        }
        let path = registry.join(key);
        if !exists(&path)? {
            ensure!(create, "no registered working root; run osc build first");
            let staged = private_temp(".context-", &registry)?;
            private_dir(&staged.path().join("baselines"))?;
            private_dir(&staged.path().join("artifacts"))?;
            move_entry(staged.path(), &path)?;
        }
        check_private_dir(&path)?;
        check_private_dir(&path.join("baselines"))?;
        check_private_dir(&path.join("artifacts"))?;
        Ok(Self { path })
    }

    fn baseline(&self, key: [u8; 32]) -> PathBuf {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut name = String::with_capacity(64);
        for byte in key {
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 15)]));
        }
        self.path.join("baselines").join(name)
    }

    fn working(&self) -> PathBuf {
        self.path.join("working")
    }

    fn working_entry(&self, kvm: bool) -> Result<(PathBuf, RootIdentity)> {
        let working = self.working();
        let identity = read_entry(&working, kvm)?
            .context("no registered working root; run osc build first")?;
        Ok((working, identity))
    }

    fn pending(&self) -> Result<Pending> {
        // Do not give TempDir ownership of a root that could outlive this process.
        let path = private_temp(".pending-", &self.path)?.keep();
        sync_dir(&self.path)?;
        Ok(Pending { path })
    }

    fn detach(&self, source: &Path) -> Result<Pending> {
        let pending = self.pending()?;
        move_entry(source, &pending.entry())?;
        Ok(pending)
    }

    fn retire(&self, source: &Path, runtime: &Runtime) -> Result<()> {
        self.detach(source)?.discard(runtime)
    }

    fn publish_outputs(
        &self,
        staging: &TempDir,
        verified: &Path,
    ) -> Result<(PathBuf, Vec<Artifact>)> {
        let name = staging
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix(".stage-"))
            .context("invalid output run name")?;
        let path = self.path.join("artifacts").join(format!("run-{name}"));
        let mut artifacts = Vec::new();
        let mut buffer = [0; 16 * 1024];
        for product in fs::read_dir(verified)? {
            let product = product?;
            let mut file = File::open(product.path())?;
            let mut sha256 = Sha256::new();
            let mut size = 0;
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                sha256.update(&buffer[..count]);
                size += count as u64;
            }
            file.sync_all()?;
            artifacts.push(Artifact {
                name: product
                    .file_name()
                    .into_string()
                    .ok()
                    .context("verified artifact filename is not UTF-8")?,
                size,
                sha256: sha256.finalize().into(),
            });
        }
        artifacts.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        move_entry(verified, &path)?;
        Ok((path, artifacts))
    }
}

struct Pending {
    path: PathBuf,
}

impl Pending {
    fn entry(&self) -> PathBuf {
        self.path.join("entry")
    }

    fn check_reaped<T>(&self, result: Result<T>) -> Result<Result<T>> {
        // Check before publishing or deleting anything the backend might still own.
        match result {
            Err(error) if error.downcast_ref::<ReapError>().is_some() => {
                Err(error).with_context(|| format!("root quarantined at {}", self.path.display()))
            }
            result => Ok(result),
        }
    }

    fn publish(self, destination: &Path) -> Result<()> {
        move_entry(&self.entry(), destination)?;
        fs::remove_dir(&self.path)?;
        Ok(())
    }

    fn publish_build<T>(
        self,
        destination: &Path,
        result: Result<T>,
        retire_previous: impl FnOnce() -> Result<()>,
        register: impl FnOnce() -> Result<()>,
    ) -> Result<T> {
        let result = self.check_reaped(result)?;
        // A definitive failure is still useful for inspecting the failed build.
        retire_previous()?;
        self.publish(destination)?;
        match (result, register()) {
            (result, Ok(())) => result,
            (Ok(_), Err(error)) => Err(error).context(NonEngineFailure::Registration),
            (Err(build_error), Err(error)) => Err(build_error).with_context(|| {
                format!("also failed to register published working root: {error:#}")
            }),
        }
    }

    fn discard(self, runtime: &Runtime) -> Result<()> {
        let entry = self.entry();
        let target = entry.join(ROOT_NAME);
        if exists(&target)? {
            runtime.remove_root(&target)?;
        }
        fs::remove_dir_all(&self.path)?;
        Ok(())
    }

    fn discard_after<T>(self, runtime: &Runtime, error: anyhow::Error) -> Result<T> {
        if let Err(cleanup) = self.discard(runtime) {
            return Err(error).context(format!("discard incomplete root: {cleanup:#}"));
        }
        Err(error)
    }
}

enum Target<'a> {
    Directory(&'a Path),
    Raw(File),
}

impl<'a> Target<'a> {
    fn create(path: &'a Path, kvm: bool) -> Result<Self> {
        if kvm {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            Ok(Self::Raw(file))
        } else {
            private_dir(path)?;
            // The registry wrapper stays private; the chroot's build UID needs
            // to traverse its own `/` once the wrapper is no longer visible.
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
            Ok(Self::Directory(path))
        }
    }

    fn open(path: &'a Path, kvm: bool) -> Result<Self> {
        if kvm {
            let file = File::from(open(
                path,
                OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )?);
            ensure!(file.metadata()?.is_file(), "KVM root is not a regular file");
            Ok(Self::Raw(file))
        } else {
            Ok(Self::Directory(path))
        }
    }

    fn fresh(&self) -> FreshRoot<'_> {
        match self {
            Self::Directory(path) => FreshRoot::directory(path),
            Self::Raw(file) => FreshRoot::raw(file),
        }
    }

    fn work(&self, identity: RootIdentity) -> WorkRoot<'_> {
        match self {
            Self::Directory(path) => WorkRoot::directory(path, identity),
            Self::Raw(file) => WorkRoot::raw(file, identity),
        }
    }
}

fn print_event(event: LocalEvent<'_>) {
    if let LocalEvent::Log(bytes) = event {
        let _ = io::stderr().lock().write_all(bytes);
    }
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn check_outer(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o022 == 0,
        "native build root must be a directory owned by the current user and not writable by others: {}",
        path.display()
    );
    Ok(())
}

fn check_private_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    ensure!(
        meta.is_dir()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o077 == 0,
        "invalid private native build registry directory: {}",
        path.display()
    );
    Ok(())
}

fn private_dir(path: &Path) -> Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}

fn private_temp(prefix: &str, parent: &Path) -> Result<TempDir> {
    Ok(Builder::new()
        .prefix(prefix)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?)
}

fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn move_entry(from: &Path, to: &Path) -> Result<()> {
    sync_dir(from)?;
    let from_parent = from.parent().context("missing source directory")?;
    let to_parent = to.parent().context("missing destination directory")?;
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
        .with_context(|| format!("move {} to {}", from.display(), to.display()))?;
    // The source must stop being visible at its old name before the next launch.
    sync_dir(from_parent)?;
    if from_parent != to_parent {
        sync_dir(to_parent)?;
    }
    Ok(())
}

fn target_meta(entry: &Path, kvm: bool) -> Result<Metadata> {
    let path = entry.join(ROOT_NAME);
    let meta =
        fs::symlink_metadata(&path).with_context(|| format!("inspect {}", path.display()))?;
    let valid = if kvm {
        meta.is_file() && meta.nlink() == 1
    } else {
        meta.is_dir()
    };
    ensure!(valid, "invalid native root: {}", path.display());
    Ok(meta)
}

fn read_entry(entry: &Path, kvm: bool) -> Result<Option<RootIdentity>> {
    if !exists(entry)? {
        return Ok(None);
    }
    check_private_dir(entry)?;
    let meta = target_meta(entry, kvm)?;
    let bytes = read_record::<{ ID_LEN + 16 }>(&entry.join("identity"))?;
    ensure!(
        bytes[ID_LEN..ID_LEN + 8] == meta.dev().to_le_bytes()
            && bytes[ID_LEN + 8..] == meta.ino().to_le_bytes(),
        "foreign native root at {}",
        entry.display()
    );
    Ok(Some(RootIdentity::from_bytes(&bytes[..ID_LEN])?))
}

fn write_entry(entry: &Path, identity: RootIdentity, kvm: bool) -> Result<()> {
    let meta = target_meta(entry, kvm)?;
    let mut bytes = [0; ID_LEN + 16];
    bytes[..ID_LEN].copy_from_slice(&identity.to_bytes());
    bytes[ID_LEN..ID_LEN + 8].copy_from_slice(&meta.dev().to_le_bytes());
    bytes[ID_LEN + 8..].copy_from_slice(&meta.ino().to_le_bytes());
    write_record(&entry.join("identity"), &bytes)?;
    sync_dir(entry)
}

fn read_record<const N: usize>(path: &Path) -> Result<[u8; N]> {
    let mut file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .with_context(|| format!("open native root record {}", path.display()))?,
    );
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() == N as u64 && meta.nlink() == 1,
        "invalid native root record: {}",
        path.display()
    );
    let mut bytes = [0; N];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_record(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn identity() -> Result<RootIdentity> {
        let mut bytes = [0; ID_LEN];
        bytes[..4].copy_from_slice(b"ORI1");
        RootIdentity::from_bytes(&bytes)
    }

    fn pending_work(store: &Store, identity: RootIdentity) -> Result<Pending> {
        let pending = store.pending()?;
        let entry = pending.entry();
        private_dir(&entry)?;
        private_dir(&entry.join(ROOT_NAME))?;
        write_entry(&entry, identity, false)?;
        Ok(pending)
    }

    #[test]
    fn refuses_to_adopt_legacy_and_symlinked_roots() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join("usr"))?;
        assert!(!registered(root.path())?);
        assert!(Store::open(root.path(), "target", true).is_err());
        assert!(root.path().join("usr").is_dir());
        let other = tempfile::tempdir()?;
        Store::open(other.path(), "target", true)?;
        symlink(other.path().join(REGISTRY), root.path().join(REGISTRY))?;
        assert!(registered(root.path()).is_err());
        Ok(())
    }

    #[test]
    fn interrupted_entries_stay_invisible_and_contexts_are_isolated() -> Result<()> {
        let root = tempfile::tempdir()?;
        let a = Store::open(root.path(), "first-target", true)?;
        let b = Store::open(root.path(), "second-target", true)?;
        let identity = identity()?;
        let work = a.working();
        pending_work(&a, identity)?.publish(&work)?;
        assert_eq!(read_entry(&work, false)?, Some(identity));
        assert_eq!(read_entry(&b.working(), false)?, None);
        let detached = a.detach(&work)?;
        assert_eq!(read_entry(&a.working(), false)?, None);
        assert!(detached.entry().join(ROOT_NAME).is_dir());
        detached.publish(&work)?;
        assert_eq!(read_entry(&work, false)?, Some(identity));
        Ok(())
    }

    #[test]
    fn kvm_composition_scopes_baseline_and_working_root_lookup() -> Result<()> {
        use obsr_osc_core::{config::Config, remote::build::LogTarget};

        use super::super::{native_key, scoped_root_key};

        let root = tempfile::tempdir()?;
        let api_url = "https://obs.example";
        let host = Config::load_with_env(None, Some(api_url), &[], None, |_| None)?.active;
        let target = LogTarget {
            project: "Project",
            repository: "standard",
            package: "pkg",
            arch: "x86_64",
        };
        let context_key = |composition: [u8; 32]| -> Result<String> {
            let profile = format!("kvm:{}", hex::encode(composition));
            let domain = native_key(&host, target, root.path(), "pkg", &profile, Some("rpm"))?;
            Ok(scoped_root_key(&domain, "test-account", true))
        };
        let identity = identity()?;
        let publish = |store: &Store, destination: &Path| -> Result<()> {
            let pending = store.pending()?;
            let entry = pending.entry();
            private_dir(&entry)?;
            Target::create(&entry.join(ROOT_NAME), true)?;
            write_entry(&entry, identity, true)?;
            pending.publish(destination)
        };

        // Keep the install inputs fixed so only the composition changes the lookup.
        let install_key = [0x33; 32];
        let composition = [0x11; 32];
        let store = Store::open(root.path(), &context_key(composition)?, true)?;
        let baseline = store.baseline(install_key);
        publish(&store, &baseline)?;
        assert!(
            store.working_entry(true).is_err(),
            "a baseline alone must not be enterable"
        );
        let working = store.working();
        publish(&store, &working)?;

        let changed_key = context_key([0x22; 32])?;
        assert!(
            Store::open(root.path(), &changed_key, false).is_err(),
            "enter must not see the previous composition's context"
        );
        let changed = Store::open(root.path(), &changed_key, true)?;
        assert_eq!(read_entry(&changed.baseline(install_key), true)?, None);
        assert!(
            changed.working_entry(true).is_err(),
            "the new context must not see the previous working root"
        );

        publish(&changed, &changed.baseline(install_key))?;
        publish(&changed, &changed.working())?;
        let (changed_working, _) = changed.working_entry(true)?;
        assert_ne!(changed_working, working);

        let same = Store::open(root.path(), &context_key(composition)?, false)?;
        assert_eq!(
            read_entry(&same.baseline(install_key), true)?,
            Some(identity)
        );
        assert_eq!(same.working_entry(true)?, (working, identity));
        Ok(())
    }

    #[test]
    fn registers_first_failed_build_after_publishing_working_root() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = Store::open(root.path(), "target", true)?;
        let identity = identity()?;
        let registration = root.path().join("registration");
        let error = pending_work(&store, identity)?
            .publish_build(
                &store.working(),
                Err::<(), _>(io::Error::other("RPM build failed").into()),
                || Ok(()),
                || {
                    let (_, published_identity) = store.working_entry(false)?;
                    fs::write(&registration, published_identity.to_bytes())?;
                    Ok(())
                },
            )
            .expect_err("the failed build must still report an error");
        assert_eq!(error.to_string(), "RPM build failed");
        assert_eq!(fs::read(registration)?, identity.to_bytes());
        Ok(())
    }

    #[test]
    fn preserves_build_error_if_registration_also_fails() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = Store::open(root.path(), "target", true)?;
        let identity = identity()?;
        let error = pending_work(&store, identity)?
            .publish_build(
                &store.working(),
                Err::<(), _>(io::Error::other("RPM build failed").into()),
                || Ok(()),
                || anyhow::bail!("registration failed"),
            )
            .expect_err("both build and registration failed");
        assert_eq!(
            error.downcast_ref::<io::Error>().map(ToString::to_string),
            Some("RPM build failed".into())
        );
        assert!(format!("{error:#}").contains("registration failed"));
        assert_eq!(store.working_entry(false)?.1, identity);
        Ok(())
    }

    #[test]
    fn quarantined_build_is_not_registered_or_enterable() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = Store::open(root.path(), "target", true)?;
        let identity = identity()?;
        let pending = pending_work(&store, identity)?;
        let entry = pending.entry();
        let registration = root.path().join("registration");
        let error = pending
            .publish_build(
                &store.working(),
                Err::<(), _>(ReapError::new(anyhow::anyhow!("isolation still running")).into()),
                || Ok(()),
                || {
                    fs::write(&registration, b"registered")?;
                    Ok(())
                },
            )
            .expect_err("an unreaped build must be quarantined");
        assert!(error.downcast_ref::<ReapError>().is_some());
        assert!(!registration.exists());
        assert_eq!(read_entry(&entry, false)?, Some(identity));
        let error = store
            .working_entry(false)
            .expect_err("enter must not find the quarantined root");
        assert_eq!(
            error.to_string(),
            "no registered working root; run osc build first"
        );
        Ok(())
    }

    #[test]
    fn rejects_replaced_root_even_with_original_registry_record() -> Result<()> {
        let root = tempfile::tempdir()?;
        let entry = root.path();
        let target = entry.join(ROOT_NAME);
        private_dir(&target)?;
        write_entry(entry, identity()?, false)?;
        fs::rename(&target, entry.join("old"))?;
        private_dir(&target)?;
        assert!(read_entry(entry, false).is_err());
        Ok(())
    }

    #[test]
    fn revocation_does_not_treat_recipe_failure_or_cancel_as_engine_failure() {
        let cancel = LocalCancellation::default();
        let failure = "local build failed: OUTCOME_RECIPE_FAILURE";
        assert!(is_non_engine_failure(&classify_failure(
            anyhow::anyhow!(failure),
            &cancel
        )));
        assert!(!is_non_engine_failure(&classify_failure(
            anyhow::anyhow!("local build failed: OUTCOME_TIMEOUT"),
            &cancel
        )));
        cancel.cancel();
        assert!(is_non_engine_failure(&classify_failure(
            anyhow::anyhow!("local operation canceled"),
            &cancel
        )));
        assert!(!is_non_engine_failure(&classify_failure(
            anyhow::anyhow!(failure).context(ReapError::new(anyhow::anyhow!("cleanup failed"))),
            &cancel
        )));
    }

    #[test]
    fn publishes_artifact_set_without_replacing_a_previous_result() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = Store::open(root.path(), "target", true)?;
        let staging = private_temp(".stage-", &store.path)?;
        let ready = staging.path().join("ready");
        fs::create_dir(&ready)?;
        fs::write(ready.join("example.rpm"), b"binary")?;
        fs::write(ready.join("example.src.rpm"), b"source")?;
        let (published, artifacts) = store.publish_outputs(&staging, &ready)?;
        assert!(!ready.exists());
        fs::create_dir(&ready)?;
        fs::write(ready.join("example.rpm"), b"new binary")?;
        assert!(store.publish_outputs(&staging, &ready).is_err());
        assert_eq!(fs::read(published.join("example.rpm"))?, b"binary");
        assert_eq!(fs::read(published.join("example.src.rpm"))?, b"source");
        let [binary, source] = artifacts.as_slice() else {
            anyhow::bail!("expected two reported artifacts");
        };
        assert_eq!(binary.name, "example.rpm");
        assert_eq!(binary.role(), "binary-package");
        assert_eq!(binary.size, 6);
        assert_eq!(binary.sha256, <[u8; 32]>::from(Sha256::digest(b"binary")));
        assert_eq!(source.name, "example.src.rpm");
        assert_eq!(source.role(), "source-package");
        Ok(())
    }
}
