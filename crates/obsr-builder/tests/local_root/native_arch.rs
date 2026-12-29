// SPDX-License-Identifier: GPL-2.0-or-later
//! Offline GNU which 2.26-1 (the OBSR-430 legacy replay inputs) and split-package
//! acceptance. Run as a rootless Podman user with the capped reflink mounts
//! described in `local_root.rs`. Set `OBSR_ARCH_FIXTURE` to a cache directory.
//! A populated QA `arch-2026-12-01` cache can be used directly. To populate a
//! fresh cache, run from the repository root, with `OBSR_ARCH_FIXTURE` set:
//!
//! ```sh
//! set -eu
//! mkdir -p "$OBSR_ARCH_FIXTURE"
//! lock=crates/obsr-compat-qa/e2e/fixtures/arch/lock.tsv
//! awk -F '\t' '!/^#/ && $1 !~ /\/which-2[.]25-1-/ {print $1, $3}' "$lock" |
//! while read -r location digest; do
//!     file="$OBSR_ARCH_FIXTURE/${location##*/}"
//!     curl -fsSL "https://archive.archlinux.org/repos/2026/12/01/$location" -o "$file"
//!     printf '%s  %s\n' "$digest" "$file" | sha256sum -c -
//! done
//! curl -fsSL https://gitlab.archlinux.org/archlinux/packaging/packages/which/-/raw/2.26-1/PKGBUILD \
//!   -o "$OBSR_ARCH_FIXTURE/PKGBUILD"
//! curl -fsSL https://ftp.gnu.org/gnu/which/which-2.26.tar.gz \
//!   -o "$OBSR_ARCH_FIXTURE/which-2.26.tar.gz"
//! image=$(awk -F '"' '/^arch = / {print $2}' crates/obsr-compat-qa/e2e/images.toml)
//! podman pull --platform linux/amd64 "$image"
//! cargo test -p obsr-builder --test local_root native_arch:: -- --ignored --nocapture --test-threads=1
//! ```
//!
//! To use another already loaded x86_64 Linux tooling image with `mount`,
//! `setpriv`, and `chroot`, set `OBSR_ARCH_TOOL_IMAGE` to its immutable image
//! ID or digest. Set `OBSR_ARCH_INSTALL_IMAGE` to override the preloaded Arch
//! install image. To exercise the native tools without claiming COW or a
//! dedicated quota, set `OBSR_ARCH_COPY_ROOTS=1` and create the three root
//! directories on a writable tmpfs with `exec`. No downloads occur in the tests.

use super::{
    ARCH, Command, Dependency, File, Harness, ID_MAP, InputObject, InstallFlags, LocalBudget,
    LocalProfile, LocalRun, Podman, PublicInputs, PublicOrigin, Root, Session, Source, bind,
    budget, checked, log_tail, podman_unshare, required_path,
};
use anyhow::{Context as _, Result, bail, ensure};
use obsr_builder::local::VerifiedOutputs;
use sha2::{Digest as _, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use tempfile::{TempDir, tempdir};

const QA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../obsr-compat-qa/e2e/fixtures/arch"
);
const LOCK: &str = include_str!("../../../obsr-compat-qa/e2e/fixtures/arch/lock.tsv");
const BOOTSTRAP_FLAGS: &str =
    include_str!("../../../obsr-worker/tests/fixtures/multiformat/arch-packages.lock");
const QA_IMAGES: &str = include_str!("../../../obsr-compat-qa/e2e/images.toml");
const WHICH: &str = "which-2.26-1-x86_64.pkg.tar.zst";
const WHICH_SRC: &str = "which-2.26-1.src.tar.gz";
const WHICH_FILES: [(&str, u64, &str); 2] = [
    (
        "PKGBUILD",
        844,
        "27841a03e15cdbdb066c5a02299a98dbb3abf69bfe8a807d6efa7f84a49e960e",
    ),
    (
        "which-2.26.tar.gz",
        205_751,
        "758dc7d6fb44b9a2812a2884cacc6d19227dd3258d165357381a752cfa94f4b2",
    ),
];
const LIB: &str = "obsr-lib-1.0-1-x86_64.pkg.tar.zst";
const DATA: &str = "obsr-data-1.0-1-any.pkg.tar.zst";
const LIB_SRC: &str = "obsr-lib-1.0-1.src.tar.gz";
const SPLIT_FILES: [(&str, &str); 3] = [
    (
        "PKGBUILD",
        "c7bc517659ae219d02dc0145daa6e5623ea6a4c8db5903d4a4a82ef48148a801",
    ),
    (
        "obsr.c",
        "e426db0a4210eb52a147dda0ae02aa378c9587f6c7f7d0689fd2b2d67bb4671c",
    ),
    (
        "obsr.h",
        "a5bc57b177f4035526b46b933e136b7ddd9a7cac16531a12697916fefad7ce87",
    ),
];
const HOOK: &str = "obsr-failed-hook-1-1-any.pkg.tar.zst";
const HOOK_RECIPE: &[u8] = br#"pkgname=obsr-failed-hook
pkgver=1
pkgrel=1
pkgdesc='Local Arch acceptance: fail an actual libalpm hook'
arch=(any)
license=(MIT)

package() {
    install -dm755 "$pkgdir/usr/bin" "$pkgdir/usr/share/libalpm/hooks"
    printf '%s\n' '#!/bin/sh' 'printf "%s\n" obsr-failed-hook-ran' 'exit 42' \
        > "$pkgdir/usr/bin/obsr-failed-hook"
    chmod 755 "$pkgdir/usr/bin/obsr-failed-hook"
    cat > "$pkgdir/usr/share/libalpm/hooks/99-obsr-failed.hook" <<'HOOK'
[Trigger]
Type = Package
Operation = Install
Target = obsr-failed-hook

[Action]
Description = Running OBSR failing transaction hook
When = PostTransaction
Exec = /usr/bin/obsr-failed-hook
HOOK
}
"#;

fn object(path: &Path, size: u64, digest: &str) -> Result<InputObject> {
    Ok(InputObject {
        file: File::open(path).with_context(|| format!("open fixture {}", path.display()))?,
        size_bytes: size,
        sha256: hex::decode(digest)?.as_slice().try_into()?,
    })
}

fn source(name: &str, object: InputObject) -> Source {
    Source {
        name: name.into(),
        md5: None,
        object,
    }
}

fn dependency(file: &str, object: InputObject, flags: InstallFlags) -> Result<Dependency> {
    let stem = file
        .strip_suffix(".pkg.tar.zst")
        .context("expected an Arch binary package")?;
    let (stem, arch) = stem
        .rsplit_once('-')
        .context("missing package architecture")?;
    let (stem, release) = stem.rsplit_once('-').context("missing pkgrel")?;
    let (name, version) = stem.rsplit_once('-').context("missing pkgver")?;
    let (epoch, version) = version
        .split_once(':')
        .map_or((None, version), |(epoch, version)| {
            (Some(epoch.into()), version)
        });
    Ok(Dependency {
        name: name.into(),
        epoch,
        version: Some(version.into()),
        release: Some(release.into()),
        arch: Some(arch.into()),
        binary: Some(file.into()),
        hdrmd5: None,
        origin: PublicOrigin::default(),
        flags,
        object,
    })
}

fn inputs(fixture: &Path, package: &str, sources: Vec<Source>) -> Result<PublicInputs> {
    let flags = BOOTSTRAP_FLAGS
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let file = fields.nth(2).context("incomplete Arch bootstrap lock")?;
            let flags = fields.nth(1).context("missing Arch bootstrap flags")?;
            Ok((file, flags))
        })
        .collect::<Result<std::collections::HashMap<_, _>>>()?;
    let mut dependencies = Vec::new();
    for line in LOCK
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let mut fields = line.split('\t');
        let (location, size, digest) = (
            fields.next().context("missing Arch package location")?,
            fields.next().context("missing Arch package size")?,
            fields.next().context("missing Arch package SHA-256")?,
        );
        let (_, file) = location
            .rsplit_once('/')
            .context("missing Arch package filename")?;
        // The client must start without any which binary, including the older snapshot copy.
        if file == "which-2.25-1-x86_64.pkg.tar.zst" {
            continue;
        }
        let mut install = InstallFlags::default();
        for flag in flags.get(file).copied().unwrap_or("-").split(',') {
            match flag {
                "preinstall" => install.preinstall = true,
                "vminstall" => install.vminstall = true,
                "-" => {}
                _ => bail!("unexpected Arch bootstrap flag: {flag}"),
            }
        }
        dependencies.push(dependency(
            file,
            object(&fixture.join(file), size.parse()?, digest)?,
            install,
        )?);
    }
    Ok(PublicInputs {
        local_id: format!("arch-{package}"),
        project: "Arch:20261201".into(),
        repository: "standard".into(),
        package: package.into(),
        flavor: None,
        architecture: ARCH.into(),
        recipe: "PKGBUILD".into(),
        config: None,
        sources,
        dependencies,
        runscripts: None,
    })
}

fn which_sources(fixture: &Path, include_tarball: bool) -> Result<Vec<Source>> {
    WHICH_FILES
        .iter()
        .take(if include_tarball {
            WHICH_FILES.len()
        } else {
            1
        })
        .map(|&(name, size, hash)| Ok(source(name, object(&fixture.join(name), size, hash)?)))
        .collect()
}

fn split_sources() -> Result<Vec<Source>> {
    SPLIT_FILES
        .into_iter()
        .map(|(name, hash)| {
            let path = Path::new(QA).join("obsr-lib").join(name);
            Ok(source(name, object(&path, path.metadata()?.len(), hash)?))
        })
        .collect()
}

struct Setup {
    fixture: PathBuf,
    mounts: PathBuf,
    copy_roots: bool,
    budget: LocalBudget,
    profile: LocalProfile,
    install_image: String,
    staging: TempDir,
    harness: Harness<'static>,
}

fn pinned_image(setting: &str, default: &str) -> Result<String> {
    let image = env::var(setting).unwrap_or_else(|_| default.into());
    let digest = image
        .strip_prefix("sha256:")
        .or_else(|| image.rsplit_once("@sha256:").map(|(_, digest)| digest))
        .unwrap_or(&image);
    ensure!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{setting} must identify a preloaded image by digest or image ID"
    );
    Ok(image)
}

impl Setup {
    fn new() -> Result<Self> {
        ensure!(
            !rustix::process::geteuid().is_root(),
            "run with rootless Podman"
        );
        let fixture = required_path("OBSR_ARCH_FIXTURE")?;
        let mounts = required_path("OBSR_LOCAL_PODMAN_ROOTS")?;
        let copy_roots = env::var("OBSR_ARCH_COPY_ROOTS").is_ok_and(|value| value == "1");
        let cap = rustix::fs::statvfs(&mounts)?;
        let bytes = cap
            .f_blocks
            .checked_mul(cap.f_frsize)
            .context("root capacity overflow")?;
        ensure!(
            bytes >= 2 << 30 && (copy_roots || bytes <= 16 << 30),
            "use a dedicated capped reflink filesystem (2–16 GiB), got {bytes} bytes"
        );
        if copy_roots {
            eprintln!("Arch copy mode: no copy-on-write or dedicated filesystem quota asserted");
        }
        let budget = LocalBudget {
            disk_bytes: bytes,
            root_bytes: bytes,
            ..budget(false)
        };
        let qa_image = QA_IMAGES
            .lines()
            .find_map(|line| line.strip_prefix("arch = \"")?.strip_suffix('"'))
            .context("missing QA Arch image digest")?;
        let image = pinned_image("OBSR_ARCH_TOOL_IMAGE", qa_image)?;
        let install_image = pinned_image("OBSR_ARCH_INSTALL_IMAGE", qa_image)?;
        let mapping = podman_unshare()
            .args(["cat", "/proc/self/uid_map", "/proc/self/gid_map"])
            .output()?;
        ensure!(
            mapping.status.success(),
            "could not read Podman UID/GID maps: {}",
            String::from_utf8_lossy(&mapping.stderr)
        );
        let mut mapping_id = Sha256::new();
        mapping_id.update(format!("{image}\0{ID_MAP}\0"));
        mapping_id.update(&mapping.stdout);
        let mut lock_id = Sha256::new();
        lock_id.update(LOCK);
        lock_id.update(BOOTSTRAP_FLAGS);
        let profile = LocalProfile::container(
            "arch-local-root-fixture".into(),
            "arch-2026-12-01".into(),
            lock_id.finalize().into(),
            ARCH.into(),
            mapping_id.finalize().into(),
        );
        let staging = tempdir()?;
        let runner = staging.path().join("runner");
        fs::copy(env!("CARGO_BIN_EXE_obsr-builder-runner"), &runner)?;
        let harness = Harness::Oci(Podman { runner, image });
        Ok(Self {
            fixture,
            mounts,
            copy_roots,
            budget,
            profile,
            install_image,
            staging,
            harness,
        })
    }

    fn run(&self, package: &str, sources: Vec<Source>, budget: LocalBudget) -> Result<LocalRun> {
        LocalRun::new(
            inputs(&self.fixture, package, sources)?,
            self.profile.clone(),
            budget,
        )
    }

    fn observe<T>(&mut self, f: impl FnOnce(Session<'_>) -> Result<T>) -> (Result<T>, Vec<u8>) {
        self.harness.observe(self.staging.path(), f)
    }

    fn baseline(&self) -> Result<Root> {
        Root::directory(&self.mounts.join("baseline"))
    }

    fn snapshot(&self, root: &Root, slot: &str) -> Result<Root> {
        let mount = self.mounts.join(slot);
        if !self.copy_roots {
            return root.snapshot(&mount);
        }
        let (Root::Directory(source), Root::Directory(target)) = (root, Root::directory(&mount)?)
        else {
            bail!("Arch copy mode needs directory roots");
        };
        checked(
            podman_unshare()
                .args(["cp", "-a", "--reflink=auto", "--"])
                .arg(source.0.path().join("."))
                .arg(target.0.path()),
        )?;
        Ok(Root::Directory(target))
    }

    fn assert_staging_empty(&self) -> Result<()> {
        for entry in fs::read_dir(self.staging.path())? {
            let entry = entry?;
            ensure!(
                entry.file_name() == "runner",
                "a rejected invocation left staged data at {}",
                entry.path().display()
            );
        }
        Ok(())
    }
}

fn require_failure<T>(
    (result, log): &(Result<T>, Vec<u8>),
    expected: &str,
    scenario: &str,
) -> Result<()> {
    let Err(error) = result else {
        bail!("{scenario} unexpectedly succeeded");
    };
    ensure!(
        format!("{error:#}").contains(expected) || String::from_utf8_lossy(log).contains(expected),
        "wrong failure for {scenario}: {error:#}\n{}",
        log_tail(log)
    );
    Ok(())
}

fn assert_outputs(outputs: &VerifiedOutputs, expected: &[&str]) -> Result<()> {
    for name in expected {
        ensure!(
            outputs.path().join(name).is_file(),
            "missing verified artifact {name}"
        );
    }
    Ok(())
}

fn offline_client() -> Command {
    let mut command = Command::new("timeout");
    command.args([
        "--kill-after=5s",
        "60s",
        "podman",
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--no-hosts",
        "--uidmap",
        ID_MAP,
        "--gidmap",
        ID_MAP,
        "--user=0:0",
        "--systemd=false",
        "--security-opt=no-new-privileges",
        "--entrypoint",
        "/usr/bin/bash",
    ]);
    command
}

fn install_which(image: &str, outputs: &VerifiedOutputs) -> Result<()> {
    let mut command = offline_client();
    bind(&mut command, outputs.path(), "/artifacts", "ro,private,Z")?;
    checked(command.args([image, "-ec", INSTALL_WHICH]))
}

const INSTALL_WHICH: &str = r#"
    set -o pipefail
    test ! -e /usr/bin/which
    export LC_ALL=C
    printf '[options]\nArchitecture = x86_64\nSigLevel = Never\n' >/tmp/obsr-pacman.conf
    /usr/bin/pacman --config /tmp/obsr-pacman.conf --noconfirm -U \
        /artifacts/which-2.26-1-x86_64.pkg.tar.zst
    test "$(/usr/bin/pacman -Q which)" = 'which 2.26-1'
    /usr/bin/which --version | grep -F 'GNU which v2.26'
    test "$(PATH=/usr/bin /usr/bin/which bash)" = /usr/bin/bash
"#;

const ARCH_TERMINAL: &[u8] = br#"test "$(id -u):$(id -g)" = 399:399 && test -t 0 && test -t 1 && test "$(stty size)" = '31 93' && test -f /obsr-build/arch-recipe/PKGBUILD && test ! -e /objects && test ! -e /obsr-builder-runner && test "$(getcap /usr/bin/newgidmap)" = '/usr/bin/newgidmap cap_setgid=ep' && awk '/^Cap(Prm|Eff):/ { if ($2 !~ /^0+$/) exit 1; count++ } END { if (count != 2) exit 1 }' /proc/self/status && awk -F: 'NR > 2 && $1 !~ /^[[:space:]]*lo$/ {exit 1}' /proc/net/dev
exit $?
"#;

#[test]
#[ignore = "requires a capped reflink filesystem, rootless Podman and the pinned Arch which fixture"]
fn builds_which_twice_on_fresh_roots_and_installs_offline() -> Result<()> {
    use super::{ShellExit, TerminalAction, terminal};

    let mut test = Setup::new()?;
    let run = test.run("which", which_sources(&test.fixture, true)?, test.budget)?;
    for attempt in 0..2 {
        let baseline = test.baseline()?;
        let (installed, log) = test.observe(|session| run.install(baseline.fresh(), session));
        let identity = installed
            .with_context(|| format!("install Arch root {attempt}:\n{}", log_tail(&log)))?
            .identity();
        let pristine = test.snapshot(&baseline, "pristine")?;
        let working = test.snapshot(&pristine, "working")?;
        let (outputs, log) = test.observe(|session| run.build(working.work(identity), session));
        let outputs = outputs
            .with_context(|| format!("build GNU which on root {attempt}:\n{}", log_tail(&log)))?;
        assert_outputs(&outputs, &[WHICH, WHICH_SRC])?;
        let (exit, transcript) = terminal(
            &mut test.harness,
            working.work(identity),
            &test.profile,
            test.budget,
            test.staging.path(),
            [
                (b"" as &[u8], TerminalAction::Resize),
                (b"", TerminalAction::Bytes(ARCH_TERMINAL)),
            ],
        )?;
        ensure!(
            exit == ShellExit::Code(0),
            "Arch work root or file-capability confinement changed:\n{}",
            log_tail(&transcript)
        );
        let (exit, transcript) = terminal(
            &mut test.harness,
            pristine.work(identity),
            &test.profile,
            test.budget,
            test.staging.path(),
            [(
                b"" as &[u8],
                TerminalAction::Bytes(b"test ! -e /obsr-build/arch-recipe/PKGBUILD\nexit $?\n"),
            )],
        )?;
        ensure!(
            exit == ShellExit::Code(0),
            "Arch build mutated its pristine sibling:\n{}",
            log_tail(&transcript)
        );
        install_which(&test.install_image, &outputs)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires the pinned Arch roots and native makepkg/pacman for negative cases"]
fn rejects_missing_source_over_budget_outputs_and_failed_transaction_hook() -> Result<()> {
    use super::{CheckCase, fingerprint, source_bytes};

    let mut test = Setup::new()?;
    let budget = test.budget;
    let missing = test.run("which", which_sources(&test.fixture, false)?, budget)?;
    let limited = LocalRun::new_with_checks(
        inputs(&test.fixture, "obsr-lib", split_sources()?)?,
        test.profile.clone(),
        LocalBudget {
            max_output_files: 1,
            ..budget
        },
        Some(false),
        None,
    )?;
    let split = test.run("obsr-lib", split_sources()?, budget)?;
    let baseline = test.baseline()?;
    let (installed, log) = test.observe(|session| split.install(baseline.fresh(), session));
    let identity = installed
        .with_context(|| format!("install Arch root:\n{}", log_tail(&log)))?
        .identity();

    for case in CheckCase::ALL {
        let recipe = include_str!("../fixtures/recipe_checks/PKGBUILD")
            .replace("@CHECK_STATUS@", case.status());
        let run = case.run(
            inputs(
                &test.fixture,
                "obsr-recipe-check",
                vec![source_bytes("PKGBUILD", recipe.as_bytes())?],
            )?,
            test.profile.clone(),
            budget,
        )?;
        let working = test.snapshot(&baseline, "working")?;
        let (result, log) = test.observe(|session| run.build(working.work(identity), session));
        case.verify(
            result,
            &log,
            "obsr-arch-recipe-check-ran",
            &[
                "obsr-recipe-check-1-1-any.pkg.tar.zst",
                "obsr-recipe-check-1-1.src.tar.gz",
            ],
        )?;
        test.assert_staging_empty()?;
    }

    let undersized = test.run(
        "obsr-lib",
        split_sources()?,
        LocalBudget {
            disk_bytes: budget.disk_bytes - 4096,
            root_bytes: budget.root_bytes - 4096,
            ..budget
        },
    )?;
    let uncapped_root = test.baseline()?;
    require_failure(
        &test.observe(|session| undersized.install(uncapped_root.fresh(), session)),
        "OUTCOME_CAPACITY",
        "install on a filesystem larger than its grant",
    )?;
    drop(uncapped_root);
    test.assert_staging_empty()?;

    for (run, expected, scenario) in [
        (
            &missing,
            "missing Arch source file which-2.26.tar.gz",
            "build without a declared source",
        ),
        (
            &limited,
            "too many output artifacts",
            "build exceeding the output file budget",
        ),
    ] {
        let working = test.snapshot(&baseline, "working")?;
        require_failure(
            &test.observe(|session| run.build(working.work(identity), session)),
            expected,
            scenario,
        )?;
        test.assert_staging_empty()?;
    }
    let working = test.snapshot(&baseline, "working")?;
    let (outputs, log) = test.observe(|session| split.build(working.work(identity), session));
    let outputs =
        outputs.with_context(|| format!("build split Arch package:\n{}", log_tail(&log)))?;
    assert_outputs(&outputs, &[LIB, DATA, LIB_SRC])?;
    drop(outputs);
    drop(working);

    let recipe = tempfile::NamedTempFile::new()?;
    fs::write(recipe.path(), HOOK_RECIPE)?;
    let hook_recipe = source(
        "PKGBUILD",
        InputObject {
            file: recipe.reopen()?,
            size_bytes: u64::try_from(HOOK_RECIPE.len())?,
            sha256: Sha256::digest(HOOK_RECIPE).into(),
        },
    );
    let hook = LocalRun::new_with_checks(
        inputs(&test.fixture, "obsr-failed-hook", vec![hook_recipe])?,
        test.profile.clone(),
        budget,
        Some(true),
        None,
    )?;
    let working = test.snapshot(&baseline, "working")?;
    let (outputs, log) = test.observe(|session| hook.build(working.work(identity), session));
    let outputs =
        outputs.with_context(|| format!("build Arch hook package:\n{}", log_tail(&log)))?;
    let path = outputs.path().join(HOOK);
    let artifact = File::open(&path).context("missing verified hook package")?;
    let hook_object = InputObject {
        size_bytes: artifact.metadata()?.len(),
        sha256: fingerprint(&artifact)?,
        file: artifact,
    };
    let mut bad_inputs = inputs(&test.fixture, "which", which_sources(&test.fixture, false)?)?;
    bad_inputs
        .dependencies
        .push(dependency(HOOK, hook_object, InstallFlags::default())?);
    drop(outputs);
    drop(working);
    drop(baseline);
    let bad = LocalRun::new(bad_inputs, test.profile.clone(), budget)?;
    let bad_root = test.baseline()?;
    let bad_install = test.observe(|session| bad.install(bad_root.fresh(), session));
    require_failure(
        &bad_install,
        "command failed to execute correctly",
        "install with a failing hook",
    )?;
    ensure!(
        String::from_utf8_lossy(&bad_install.1).contains("obsr-failed-hook-ran"),
        "pacman failed before executing the test hook:\n{}",
        log_tail(&bad_install.1)
    );
    test.assert_staging_empty()?;
    Ok(())
}
