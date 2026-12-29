// SPDX-License-Identifier: GPL-2.0-or-later
//! Offline Alpine v3.22.8 GNU patch replay on a dedicated, size-capped block
//! filesystem with reflinks. Use the rootless Podman setup in `local_root.rs`.
//! Set `OBSR_ALPINE_PATCH_FIXTURE` to a cache directory with `APKBUILD`,
//! `patch-2.8.tar.xz`, and `deps/<filename>` from the worker's Alpine lock
//! (`abuild` uses the prebuilt `patch`). Also cache `diffutils-3.12-r0.apk` and `ed-1.21-r0.apk`
//! from `v3.22/main/x86_64` for the upstream test suite. Every file is pinned
//! below or in the worker lock; no downloader runs in the tests.
//!
//! Recipes: `https://gitlab.alpinelinux.org/alpine/aports/-/raw/v3.22.8/main/patch/APKBUILD`
//! and `https://ftp.gnu.org/gnu/patch/patch-2.8.tar.xz`. For the locked APKs,
//! use the repository-relative URLs in the lock. An updated mirror may have
//! removed a pinned version; supply the exact cached archive, not a replacement.
//! Pull the digest-pinned Alpine image from the QA image list, and set
//! `OBSR_ALPINE_TOOL_IMAGE` to the preloaded x86_64 GNU/Linux tooling image
//! digest or image ID (it needs `/usr/bin/mount`, `/usr/bin/setpriv`, and
//! `/usr/bin/chroot`; the pinned QA Leap image works).
//!
//! `cargo test -p obsr-builder --test local_root native_alpine:: -- --ignored --nocapture --test-threads=1`

use super::{
    ARCH, CheckCase, Command, Dependency, File, Harness, ID_MAP, INTERRUPT, InputObject,
    InstallFlags, LocalBudget, LocalProfile, LocalRun, Podman, PublicInputs, PublicOrigin, Root,
    RootIdentity, Session, ShellExit, Source, TerminalAction, WAIT, assert_check_marker, bind,
    budget, checked, fingerprint, log_tail, podman_unshare, required_path, source_bytes, terminal,
};
use anyhow::{Context as _, Result, bail, ensure};
use obsr_builder::local::VerifiedOutputs;
use rustix::fs::{FallocateFlags, fallocate, statfs, statvfs};
use sha2::{Digest as _, Sha256};
use std::{
    env, fs,
    io::{Seek as _, Write as _},
    path::{Path, PathBuf},
};
use tempfile::{NamedTempFile, TempDir, tempdir, tempfile};

const LOCK: &str =
    include_str!("../../../obsr-worker/tests/fixtures/multiformat/alpine-packages.lock");
const QA_IMAGES: &str = include_str!("../../../obsr-compat-qa/e2e/images.toml");
const PATCH: &str = "patch-2.8-r0.apk";
const DOC: &str = "patch-doc-2.8-r0.apk";
const CHECK_DEPS: [(&str, &str, u64, &str); 2] = [
    (
        "diffutils",
        "diffutils-3.12-r0.apk",
        137_561,
        "6ac2404adcea38557cf45668261cc36a83358aae037df8ce22bf5d301be6e986",
    ),
    (
        "ed",
        "ed-1.21-r0.apk",
        24_977,
        "36216f9e1cfaa5535cd43762f1d0a95902f2938334eb41becedc7fe4d93d861e",
    ),
];
const PATCH_SOURCES: [(&str, u64, &str); 2] = [
    (
        "APKBUILD",
        1_106,
        "b431aeb6d0b0bd2f1b0ffa5a35bdeda52406cc8b9d22aae2ac271861d52909db",
    ),
    (
        "patch-2.8.tar.xz",
        907_208,
        "f87cee69eec2b4fcbf60a396b030ad6aa3415f192aa5f7ee84cad5e11f7f5ae3",
    ),
];
const NOARCH: &[&str] = &[
    "alpine-baselayout",
    "alpine-baselayout-data",
    "build-base",
    "busybox-binsh",
    "ca-certificates-bundle",
    "fortify-headers",
    "ncurses-terminfo-base",
];

fn object(path: &Path, size_bytes: u64, sha256: &str) -> Result<InputObject> {
    Ok(InputObject {
        file: File::open(path).with_context(|| format!("open {}", path.display()))?,
        size_bytes,
        sha256: hex::decode(sha256)?.as_slice().try_into()?,
    })
}

fn source(name: &str, object: InputObject) -> Source {
    Source {
        name: name.into(),
        object,
        md5: None,
    }
}

fn dependency(
    fixture: &Path,
    name: &str,
    file: &str,
    size: u64,
    hash: &str,
    flags: InstallFlags,
) -> Result<Dependency> {
    let version = file
        .strip_prefix(name)
        .and_then(|tail| tail.strip_prefix('-'))
        .and_then(|tail| tail.strip_suffix(".apk"))
        .context("invalid locked Alpine filename")?;
    let (version, release) = version.rsplit_once('-').context("missing APK release")?;
    let arch = if NOARCH.contains(&name) {
        "noarch"
    } else {
        ARCH
    };
    Ok(Dependency {
        name: name.into(),
        epoch: None,
        version: Some(version.into()),
        release: Some(release.into()),
        arch: Some(arch.into()),
        binary: Some(file.into()),
        hdrmd5: None,
        origin: PublicOrigin::default(),
        flags,
        object: object(&fixture.join("deps").join(file), size, hash)?,
    })
}

fn inputs(fixture: &Path, package: &str, sources: Vec<Source>) -> Result<PublicInputs> {
    let mut dependencies = Vec::new();
    let mut runscripts = Vec::new();
    for line in LOCK
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [hash, size, file, name, flags, _url] = fields.as_slice() else {
            bail!("invalid Alpine lock entry: {line}");
        };
        let mut install = InstallFlags::default();
        for flag in flags.split(',') {
            match flag {
                "preinstall" => install.preinstall = true,
                "vminstall" => install.vminstall = true,
                "runscripts" => runscripts.push((*name).into()),
                "-" => {}
                _ => bail!("unexpected Alpine bootstrap flag: {flag}"),
            }
        }
        dependencies.push(dependency(
            fixture,
            name,
            file,
            size.parse()?,
            hash,
            install,
        )?);
    }
    for (name, file, size, hash) in CHECK_DEPS {
        dependencies.push(dependency(
            fixture,
            name,
            file,
            size,
            hash,
            InstallFlags::default(),
        )?);
    }
    Ok(PublicInputs {
        local_id: format!("alpine-{package}"),
        project: "Alpine:3.22".into(),
        repository: "standard".into(),
        package: package.into(),
        flavor: None,
        architecture: ARCH.into(),
        recipe: "APKBUILD".into(),
        config: None,
        sources,
        dependencies,
        runscripts: Some(runscripts),
    })
}

struct Setup {
    fixture: PathBuf,
    mounts: PathBuf,
    budget: LocalBudget,
    profile: LocalProfile,
    staging: TempDir,
    harness: Harness<'static>,
}

impl Setup {
    fn new() -> Result<Self> {
        ensure!(
            !rustix::process::geteuid().is_root(),
            "run with rootless Podman"
        );
        let fixture = required_path("OBSR_ALPINE_PATCH_FIXTURE")?;
        let mounts = required_path("OBSR_LOCAL_PODMAN_ROOTS")?;
        let cap = statvfs(&mounts)?;
        let bytes = cap
            .f_blocks
            .checked_mul(cap.f_frsize)
            .context("root capacity overflow")?;
        ensure!(
            (1 << 30..=4 << 30).contains(&bytes),
            "use a dedicated 1–4 GiB capped reflink block filesystem, got {bytes} bytes"
        );
        for slot in ["baseline", "working", "pristine"] {
            let path = mounts.join(slot);
            let fs = statfs(&path)?;
            ensure!(
                matches!(fs.f_type as u32, 0xef53 | 0x5846_5342 | 0x9123_683e)
                    && statvfs(&path)?.f_fsid == cap.f_fsid,
                "{} must be on the same dedicated block filesystem",
                path.display()
            );
        }
        let budget = LocalBudget {
            disk_bytes: bytes,
            root_bytes: bytes,
            ..budget(false)
        };
        let image = env::var("OBSR_ALPINE_TOOL_IMAGE").context("set OBSR_ALPINE_TOOL_IMAGE")?;
        let digest = image
            .strip_prefix("sha256:")
            .or_else(|| image.rsplit_once("@sha256:").map(|(_, digest)| digest))
            .unwrap_or(&image);
        ensure!(
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "OBSR_ALPINE_TOOL_IMAGE must be a preloaded immutable image ID or digest"
        );
        let mapping = podman_unshare()
            .args(["cat", "/proc/self/uid_map", "/proc/self/gid_map"])
            .output()?;
        ensure!(
            mapping.status.success(),
            "Podman user namespace mapping unavailable"
        );
        let mut mapping_id = Sha256::new();
        mapping_id.update(format!("{image}\0{ID_MAP}\0"));
        mapping_id.update(&mapping.stdout);
        let mut lock_id = Sha256::new();
        lock_id.update(LOCK);
        for (_, _, _, hash) in CHECK_DEPS {
            lock_id.update(hash);
        }
        let profile = LocalProfile::container(
            "alpine-local-root-fixture".into(),
            "alpine-3.22.8".into(),
            lock_id.finalize().into(),
            ARCH.into(),
            mapping_id.finalize().into(),
        );
        let staging = tempdir()?;
        let runner = staging.path().join("runner");
        fs::copy(env!("CARGO_BIN_EXE_obsr-builder-runner"), &runner)?;
        Ok(Self {
            fixture,
            mounts,
            budget,
            profile,
            staging,
            harness: Harness::Oci(Podman { runner, image }),
        })
    }

    fn patch(&self, budget: LocalBudget) -> Result<LocalRun> {
        let sources = PATCH_SOURCES
            .into_iter()
            .map(|(name, size, hash)| {
                Ok(source(name, object(&self.fixture.join(name), size, hash)?))
            })
            .collect::<Result<_>>()?;
        LocalRun::new(
            inputs(&self.fixture, "patch", sources)?,
            self.profile.clone(),
            budget,
        )
    }

    fn observe<T>(&mut self, f: impl FnOnce(Session<'_>) -> Result<T>) -> (Result<T>, Vec<u8>) {
        self.harness.observe(self.staging.path(), f)
    }

    fn shell(
        &mut self,
        root: &Root,
        identity: RootIdentity,
        steps: impl IntoIterator<Item = (&'static [u8], TerminalAction)>,
    ) -> Result<(ShellExit, Vec<u8>)> {
        terminal(
            &mut self.harness,
            root.work(identity),
            &self.profile,
            self.budget,
            self.staging.path(),
            steps,
        )
    }

    fn assert_no_staging(&self) -> Result<()> {
        for entry in fs::read_dir(self.staging.path())? {
            ensure!(
                entry?.file_name() == "runner",
                "local operation leaked staged data"
            );
        }
        Ok(())
    }
}

fn assert_products(outputs: &VerifiedOutputs, expected: &[&str]) -> Result<()> {
    let mut names = fs::read_dir(outputs.path())?
        .map(|entry| Ok(entry?.file_name()))
        .collect::<Result<Vec<_>>>()?;
    names.sort_unstable();
    ensure!(names == expected, "unexpected APK artifacts: {names:?}");
    Ok(())
}

fn install_offline(outputs: &VerifiedOutputs) -> Result<()> {
    assert_products(outputs, &[PATCH, DOC])?;
    let image = QA_IMAGES
        .lines()
        .find_map(|line| line.strip_prefix("alpine = \"")?.strip_suffix('"'))
        .context("missing QA Alpine image")?;
    let mut command = Command::new("podman");
    command.args([
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--no-hosts",
        "--http-proxy=false",
        "--entrypoint",
        "/bin/sh",
    ]);
    bind(&mut command, outputs.path(), "/artifacts", "ro,private,Z")?;
    checked(command.args([
        image,
        "-ec",
        r#"
        test ! -e /usr/bin/patch
        if apk --no-network --repositories-file /dev/null info -e patch; then exit 1; fi
        awk -F: 'NR > 2 && $1 !~ /^[[:space:]]*lo$/ {exit 1}' /proc/net/dev
        apk --no-network --no-cache --repositories-file /dev/null add --allow-untrusted \
            /artifacts/patch-2.8-r0.apk /artifacts/patch-doc-2.8-r0.apk
        test -s /usr/share/man/man1/patch.1.gz
        /usr/bin/patch --version | grep -Fx 'GNU patch 2.8'
        printf 'old\n' >/tmp/value
        printf '%s\n' '--- value' '+++ value' '@@ -1 +1 @@' '-old' '+new' | /usr/bin/patch /tmp/value
        grep -Fx new /tmp/value
        "#,
    ]))
}

const PTY_PROBE: &[u8] = br#"if test "$(id -u):$(id -g)" = 399:399 && test -t 0 && test -t 1 && test "$(stty size)" = '31 93' && test -f /obsr-build/APKS/x86_64/patch-2.8-r0.apk && test ! -e /objects && test ! -e /obsr-builder-runner && test -z "${PACKAGER_PRIVKEY-}" && test -z "$(find /obsr-build /dev/shm -name '*.rsa' -o -name '*.rsa.pub' -o -name 'obsr-abuild-*')" && awk '/^Cap(Prm|Eff):/ {if ($2 !~ /^0+$/) exit 1; count++} END {if (count != 2) exit 1}' /proc/self/status && awk -F: 'NR > 2 && $1 !~ /^[[:space:]]*lo$/ {exit 1}' /proc/net/dev; then printf '%s%s\n' OBSR_ PROBE_OK; else exit 91; fi
"#;
const CLEAN_PROBE: &[u8] = br#"test ! -e /obsr-build/APKS && test ! -e /obsr-build/alpine-home && apk --no-network --repositories-file /dev/null info -e abuild patch
exit $?
"#;

fn assert_no_key(root: &Root, log: &[u8]) -> Result<()> {
    let Root::Directory(root) = root else {
        bail!("expected a directory root");
    };
    let scan = podman_unshare()
        .arg("find")
        .arg(root.0.path())
        .args([
            "-xdev",
            "(",
            "-name",
            "*.rsa",
            "-o",
            "-name",
            "*.rsa.pub",
            "-o",
            "-name",
            "obsr-abuild-*",
            ")",
        ])
        .output()?;
    ensure!(
        scan.status.success() && scan.stdout.is_empty(),
        "local build left signing files in the root: {}{}",
        String::from_utf8_lossy(&scan.stdout),
        String::from_utf8_lossy(&scan.stderr)
    );
    let log = String::from_utf8_lossy(log);
    ensure!(
        !log.contains("PRIVATE KEY")
            && !log.contains("signing.rsa")
            && !log.contains("obsr-abuild-"),
        "local build disclosed ephemeral signing information"
    );
    Ok(())
}

fn exercise_terminal(test: &mut Setup, working: &Root, identity: RootIdentity) -> Result<()> {
    let (exit, transcript) = test.shell(
        working,
        identity,
        [
            (b"" as &[u8], TerminalAction::Resize),
            (b"", TerminalAction::Bytes(PTY_PROBE)),
            (b"OBSR_PROBE_OK", TerminalAction::Bytes(INTERRUPT)),
            (b"OBSR_FOREGROUND_READY", TerminalAction::Bytes(b"\x03")),
            (
                b"OBSR_INTERRUPTED",
                TerminalAction::Bytes(b"if test \"$?\" = 73; then exit 27; else exit 92; fi\n"),
            ),
        ],
    )?;
    ensure!(
        exit == ShellExit::Code(27),
        "Alpine PTY or Ctrl-C failed:\n{}",
        log_tail(&transcript)
    );
    for (action, expected) in [
        (TerminalAction::Disconnect, "disconnected"),
        (TerminalAction::Cancel, "cancel"),
    ] {
        let error = test
            .shell(
                working,
                identity,
                [
                    (b"" as &[u8], TerminalAction::Bytes(WAIT)),
                    (b"OBSR_WAITING", action),
                ],
            )
            .expect_err("an abandoned Alpine terminal must not report success");
        ensure!(
            format!("{error:#}").contains(expected),
            "wrong terminal failure: {error:#}"
        );
    }
    Ok(())
}

fn require_failure<T>(
    (result, log): (Result<T>, Vec<u8>),
    outcome: &str,
    evidence: Option<&str>,
) -> Result<()> {
    let Err(error) = result else {
        bail!("expected {outcome}, but the local operation succeeded");
    };
    ensure!(
        format!("{error:#}").contains(outcome)
            && evidence.is_none_or(|needle| String::from_utf8_lossy(&log).contains(needle)),
        "expected {outcome} with {evidence:?}: {error:#}\n{}",
        log_tail(&log)
    );
    Ok(())
}

const FAILED_RECIPE: &[u8] = br#"# Maintainer: OBSR <build@obsr.invalid>
pkgname=obsr-alpine-failure
pkgver=1
pkgrel=0
pkgdesc='Exercise failure after Alpine creates a transient signing key'
url='https://example.invalid/'
arch='all'
license='MIT'
options='!check'

package() {
    test -s "$PACKAGER_PRIVKEY" || return 18
    echo obsr-alpine-rootpkg-ran
    return 42
}
"#;

fn limits_inputs(fixture: &Path, status: &str, options: &str, uid: &str) -> Result<PublicInputs> {
    let recipe = include_str!("../fixtures/recipe_checks/APKBUILD")
        .replace("@CHECK_STATUS@", status)
        .replace("@CHECK_OPTIONS@", options)
        .replace("@CHECK_UID@", uid);
    inputs(
        fixture,
        "obsr-alpine-limits",
        vec![source_bytes("APKBUILD", recipe.as_bytes())?],
    )
}

fn recipe_checks(test: &mut Setup, pristine: &Root, identity: RootIdentity) -> Result<()> {
    const MARKER: &str = "obsr-alpine-recipe-check-ran";
    const PRODUCTS: &[&str] = &[
        "obsr-alpine-limits-1-r0.apk",
        "obsr-alpine-limits-doc-1-r0.apk",
    ];
    let work_slot = test.mounts.join("working");
    for case in CheckCase::ALL {
        let (options, uid) = match case {
            CheckCase::Passes => ("checkroot", "0"),
            _ => ("", "399"),
        };
        let run = case.run(
            limits_inputs(&test.fixture, case.status(), options, uid)?,
            test.profile.clone(),
            test.budget,
        )?;
        let working = pristine.snapshot(&work_slot)?;
        let (result, log) = test.observe(|session| run.build(working.work(identity), session));
        assert_no_key(&working, &log)?;
        case.verify(result, &log, MARKER, PRODUCTS)?;
        test.assert_no_staging()?;
    }

    let native_opt_out = LocalRun::new_with_checks(
        limits_inputs(&test.fixture, CheckCase::Fails.status(), "!check", "399")?,
        test.profile.clone(),
        test.budget,
        Some(true),
        None,
    )?;
    let working = pristine.snapshot(&work_slot)?;
    let (result, log) =
        test.observe(|session| native_opt_out.build(working.work(identity), session));
    assert_check_marker(&log, MARKER, false)?;
    assert_no_key(&working, &log)?;
    let products =
        result.with_context(|| format!("build Alpine with !check:\n{}", log_tail(&log)))?;
    assert_products(&products, PRODUCTS)?;
    drop(products);
    test.assert_no_staging()
}

fn negatives(
    test: &mut Setup,
    patch: &LocalRun,
    pristine: &Root,
    identity: RootIdentity,
) -> Result<()> {
    let tmpfs = Path::new("/dev/shm");
    ensure!(
        statfs(tmpfs)?.f_type as u32 == 0x0102_1994,
        "need /dev/shm on tmpfs"
    );
    let rejected = Root::directory(tmpfs)?;
    let cap = statvfs(tmpfs)?;
    let bytes = cap
        .f_blocks
        .checked_mul(cap.f_frsize)
        .context("tmpfs capacity overflow")?;
    let tmpfs_run = test.patch(LocalBudget {
        disk_bytes: bytes,
        root_bytes: bytes,
        ..test.budget
    })?;
    require_failure(
        test.observe(|session| tmpfs_run.install(rejected.fresh(), session)),
        "OUTCOME_CAPACITY",
        None,
    )?;
    let Root::Directory(rejected) = &rejected else {
        unreachable!()
    };
    ensure!(
        fs::symlink_metadata(rejected.0.path().join("bin"))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "tmpfs preflight extracted Alpine dependencies"
    );
    test.assert_no_staging()?;

    let undersized = test.patch(LocalBudget {
        disk_bytes: test.budget.disk_bytes - 4096,
        root_bytes: test.budget.root_bytes - 4096,
        ..test.budget
    })?;
    let over_grant = Root::directory(&test.mounts.join("baseline"))?;
    require_failure(
        test.observe(|session| undersized.install(over_grant.fresh(), session)),
        "OUTCOME_CAPACITY",
        None,
    )?;
    test.assert_no_staging()?;

    recipe_checks(test, pristine, identity)?;

    let work_slot = test.mounts.join("working");
    let working = pristine.snapshot(&work_slot)?;
    let failure = LocalRun::new_with_checks(
        inputs(
            &test.fixture,
            "obsr-alpine-failure",
            vec![source_bytes("APKBUILD", FAILED_RECIPE)?],
        )?,
        test.profile.clone(),
        test.budget,
        Some(false),
        None,
    )?;
    ensure!(
        patch.install_key() == failure.install_key(),
        "source-only edit invalidated the baseline"
    );
    let failed = test.observe(|session| failure.build(working.work(identity), session));
    assert_no_key(&working, &failed.1)?;
    require_failure(
        failed,
        "OUTCOME_RECIPE_FAILURE",
        Some("obsr-alpine-rootpkg-ran"),
    )?;
    drop(working);
    test.assert_no_staging()?;

    let mut failure_inputs = inputs(
        &test.fixture,
        "obsr-alpine-failure",
        vec![source_bytes("APKBUILD", FAILED_RECIPE)?],
    )?;
    let mut payload = tempfile()?;
    for _ in 0..256 {
        payload.write_all(&[b'x'; 64 * 1024])?;
    }
    payload.rewind()?;
    failure_inputs.sources.push(source(
        "capacity-probe",
        InputObject {
            size_bytes: payload.metadata()?.len(),
            sha256: fingerprint(&payload)?,
            file: payload,
        },
    ));
    let filled = LocalRun::new(failure_inputs, test.profile.clone(), test.budget)?;
    let working = pristine.snapshot(&work_slot)?;
    let reserve = NamedTempFile::new_in(&work_slot)?;
    let space = statvfs(&work_slot)?;
    let available = space
        .f_bavail
        .checked_mul(space.f_frsize)
        .context("free space overflow")?;
    let allocation = available
        .checked_sub(8 << 20)
        .context("not enough space to set up ENOSPC acceptance")?;
    fallocate(reserve.as_file(), FallocateFlags::empty(), 0, allocation)?;
    let failed = test.observe(|session| filled.build(working.work(identity), session));
    drop(reserve);
    assert_no_key(&working, &failed.1)?;
    require_failure(failed, "OUTCOME_CAPACITY", Some("No space left on device"))?;
    test.assert_no_staging()
}

#[test]
#[ignore = "requires pinned Alpine patch inputs, rootless Podman and a dedicated capped reflink block filesystem"]
fn builds_locked_patch_twice_and_reenters_cleans_and_rejects_failures() -> Result<()> {
    let mut test = Setup::new()?;
    let run = test.patch(test.budget)?;
    let mut previous = None;
    for attempt in 1..=2 {
        let baseline = Root::directory(&test.mounts.join("baseline"))?;
        let (installed, log) = test.observe(|session| run.install(baseline.fresh(), session));
        let identity = installed
            .with_context(|| format!("install Alpine root {attempt}:\n{}", log_tail(&log)))?
            .identity();
        ensure!(
            previous.replace(identity) != Some(identity),
            "reused an installation identity"
        );
        let pristine = baseline.snapshot(&test.mounts.join("pristine"))?;
        let working_slot = test.mounts.join("working");
        let working = pristine.snapshot(&working_slot)?;
        let (built, log) = test.observe(|session| run.build(working.work(identity), session));
        let outputs =
            built.with_context(|| format!("build Alpine patch {attempt}:\n{}", log_tail(&log)))?;
        assert_no_key(&working, &log)?;
        install_offline(&outputs)?;
        drop(outputs);
        test.assert_no_staging()?;
        exercise_terminal(&mut test, &working, identity)?;
        drop(working);
        let clean = pristine.snapshot(&working_slot)?;
        let (exit, transcript) = test.shell(
            &clean,
            identity,
            [(b"" as &[u8], TerminalAction::Bytes(CLEAN_PROBE))],
        )?;
        ensure!(
            exit == ShellExit::Code(0),
            "clean Alpine snapshot contains build state:\n{}",
            log_tail(&transcript)
        );
        drop(clean);
        if attempt == 2 {
            negatives(&mut test, &run, &pristine, identity)?;
        }
    }
    Ok(())
}
