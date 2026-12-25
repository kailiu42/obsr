// SPDX-License-Identifier: GPL-2.0-or-later
//! Offline native Debian patch acceptance. Use a fresh capped filesystem and a
//! preloaded tooling image with chroot, mount and setpriv. Set
//! `OBSR_DEBIAN_PATCH_FIXTURE` to an authenticated fixture directory:
//! the three patch source files below, `deps/<basename>`, and `inputs.tsv`
//! (basename, package, full Debian version, arch, size, SHA-256, preinstall and
//! vminstall; the last two columns are 0 or 1). No downloader runs in the test.
//! Set `OBSR_LOCAL_PODMAN_ROOTS` to the capped filesystem, and
//! `OBSR_DEBIAN_TOOL_IMAGE` / `OBSR_DEBIAN_INSTALL_IMAGE` to the exact preloaded
//! OCI image IDs used for the evidence.

use super::{
    ARCH, Command, Dependency, File, FreshRoot, Harness, ID_MAP, InputObject, InstallFlags,
    LocalBudget, LocalCancellation, LocalEvent, LocalProfile, LocalRun, OciRoot, Podman,
    PublicInputs, PublicOrigin, Session, ShellExit, Source, TerminalAction, WorkRoot, bind, budget,
    checked, log_tail, podman_unshare, required_path, terminal,
};
use anyhow::{Context as _, Result, bail, ensure};
use sha2::{Digest as _, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use tempfile::tempdir;

const DSC: &str = "patch_2.7.6-7.dsc";
const PATCH_DEB: &str = "patch_2.7.6-7_amd64.deb";
const SOURCES: [(&str, &str); 3] = [
    (
        DSC,
        "d954fd576d935ac54b7d44d4976eb52d0da84a57f7bad90c6e5bd5e33595030a",
    ),
    (
        "patch_2.7.6-7.debian.tar.xz",
        "7725f30b042d8cf63516e480036e93ca2ff0ce5ad3754db4a4e69d33e96a2624",
    ),
    (
        "patch_2.7.6.orig.tar.xz",
        "ac610bda97abe0d9f6b7c963255a11dcb196c25e337c61f94e4778d632f1d8fd",
    ),
];

fn object(path: &Path, size: u64, digest: &str) -> Result<InputObject> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    Ok(InputObject {
        file,
        size_bytes: size,
        sha256: hex::decode(digest)?.as_slice().try_into()?,
    })
}

fn inputs(fixture: &Path) -> Result<PublicInputs> {
    let mut sources = Vec::new();
    for (name, hash) in SOURCES {
        let path = fixture.join(name);
        sources.push(Source {
            name: name.into(),
            md5: None,
            object: object(&path, path.metadata()?.len(), hash)?,
        });
    }
    let mut dependencies = Vec::new();
    for line in fs::read_to_string(fixture.join("inputs.tsv"))?.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        let [
            file,
            name,
            version,
            arch,
            size,
            digest,
            preinstall,
            vminstall,
        ] = fields.as_slice()
        else {
            bail!("invalid dependency fixture line: {line}");
        };
        ensure!(!file.contains(['/', '\\']), "invalid dependency basename");
        let (epoch, version) = version
            .split_once(':')
            .map_or((None, *version), |(epoch, version)| {
                (Some(epoch.to_owned()), version)
            });
        let (version, release) = version
            .rsplit_once('-')
            .map_or((version, None), |(version, release)| {
                (version, Some(release.to_owned()))
            });
        dependencies.push(Dependency {
            name: (*name).into(),
            epoch,
            version: Some(version.into()),
            release,
            arch: Some((*arch).into()),
            binary: Some((*file).into()),
            hdrmd5: None,
            origin: PublicOrigin::default(),
            flags: InstallFlags {
                preinstall: *preinstall == "1",
                vminstall: *vminstall == "1",
                ..Default::default()
            },
            object: object(&fixture.join("deps").join(file), size.parse()?, digest)?,
        });
    }
    Ok(PublicInputs {
        local_id: "debian-patch".into(),
        project: "Debian:12".into(),
        repository: "standard".into(),
        package: "patch".into(),
        flavor: None,
        architecture: ARCH.into(),
        recipe: DSC.into(),
        config: None,
        sources,
        dependencies,
        runscripts: Some(
            ["base-passwd", "user-setup", "base-files", "gawk"]
                .map(str::to_owned)
                .into(),
        ),
    })
}

struct TestSetup {
    fixture: PathBuf,
    mounts: PathBuf,
    budget: LocalBudget,
    profile: LocalProfile,
    staging: tempfile::TempDir,
    harness: Harness<'static>,
}

fn setup() -> Result<TestSetup> {
    let fixture = required_path("OBSR_DEBIAN_PATCH_FIXTURE")?;
    let mounts = required_path("OBSR_LOCAL_PODMAN_ROOTS")?;
    let cap = rustix::fs::statvfs(&mounts)?;
    let bytes = cap
        .f_blocks
        .checked_mul(cap.f_frsize)
        .context("root size overflow")?;
    let budget = LocalBudget {
        disk_bytes: bytes,
        root_bytes: bytes,
        ..budget(false)
    };
    let image = env::var("OBSR_DEBIAN_TOOL_IMAGE")?;
    let profile = LocalProfile::container(
        "bookworm-local-root-fixture".into(),
        "bookworm-dpkg".into(),
        Sha256::digest(fs::read(fixture.join("inputs.tsv"))?).into(),
        ARCH.into(),
        Sha256::digest(format!("{image}\0{ID_MAP}")).into(),
    );
    let staging = tempdir()?;
    let runner_path = staging.path().join("runner");
    fs::copy(env!("CARGO_BIN_EXE_obsr-builder-runner"), &runner_path)?;
    let harness = Harness::Oci(Podman {
        runner: runner_path,
        image,
        arch_install: false,
    });
    Ok(TestSetup {
        fixture,
        mounts,
        budget,
        profile,
        staging,
        harness,
    })
}

#[test]
#[ignore = "requires a capped rootless Podman filesystem and pinned Debian patch inputs"]
fn builds_patch_twice_on_fresh_merged_usr_roots() -> Result<()> {
    let TestSetup {
        fixture,
        mounts,
        budget,
        profile,
        staging,
        mut harness,
    } = setup()?;
    let install_image = env::var("OBSR_DEBIAN_INSTALL_IMAGE")?;
    let run = LocalRun::new(inputs(&fixture)?, profile.clone(), budget)?;
    for _ in 0..2 {
        let baseline = OciRoot::new(&mounts)?;
        let working = OciRoot::new(&mounts)?;
        let mut log = Vec::new();
        let mut logger = |event: LocalEvent<'_>| {
            if let LocalEvent::Log(bytes) = event {
                log.extend_from_slice(bytes);
            }
        };
        let installed = run.install(
            FreshRoot::directory(baseline.0.path()),
            Session {
                backend: harness.backend(),
                cancellation: &LocalCancellation::default(),
                events: &mut logger,
                staging: staging.path(),
            },
        );
        let identity = installed
            .with_context(|| format!("install Debian root:\n{}", log_tail(&log)))?
            .identity();
        // A capped tmpfs is also suitable for this test; it need not implement
        // reflink as long as the work copy cannot mutate the installed baseline.
        checked(
            podman_unshare()
                .args(["cp", "-a", "--reflink=auto", "--"])
                .arg(baseline.0.path().join("."))
                .arg(working.0.path()),
        )?;
        log.clear();
        let mut logger = |event: LocalEvent<'_>| {
            if let LocalEvent::Log(bytes) = event {
                log.extend_from_slice(bytes);
            }
        };
        let root = || WorkRoot::directory(working.0.path(), identity);
        let outputs = run.build(
            root(),
            Session {
                backend: harness.backend(),
                cancellation: &LocalCancellation::default(),
                events: &mut logger,
                staging: staging.path(),
            },
        );
        let outputs =
            outputs.with_context(|| format!("build Debian patch:\n{}", log_tail(&log)))?;
        let (exit, transcript) = terminal(
            &mut harness,
            root(),
            &profile,
            budget,
            staging.path(),
            [(b"" as &[u8], TerminalAction::Bytes(br#"test "$(id -u)" = 399 && test -t 0 && test "$(readlink /bin)" = usr/bin && test "$(dpkg-query -W -f='${Status}' usrmerge)" = 'install ok installed' && awk '$5 ~ /^\/(usr|bin|lib[^/]*)(\/|$)/ {bad=1} END {exit bad}' /proc/self/mountinfo
exit $?
"#))],
        )?;
        ensure!(
            exit == ShellExit::Code(0),
            "Debian terminal check failed: {}",
            log_tail(&transcript)
        );
        let mut command = Command::new("podman");
        command.args(["run", "--rm", "--pull=never", "--network=none"]);
        bind(
            &mut command,
            &outputs.path().join(PATCH_DEB),
            "/patch.deb",
            "ro,private,Z",
        )?;
        checked(command.args([
            &install_image,
            "/bin/sh",
            "-ec",
            r#"
            dpkg -i /patch.deb
            printf 'old\n' >/tmp/value
            printf '%s\n' '--- /tmp/value' '+++ /tmp/value' '@@ -1 +1 @@' '-old' '+new' |
                patch /tmp/value
            grep -Fx new /tmp/value
        "#,
        ]))?;
        ensure!(
            !baseline.0.path().join("obsr-build").exists(),
            "working build mutated baseline"
        );
    }

    let broken = staging.path().join("broken");
    let control = broken.join("DEBIAN");
    fs::create_dir_all(&control)?;
    fs::write(
        control.join("control"),
        "Package: obsr-broken-install\nVersion: 1\nArchitecture: all\nMaintainer: OBSR <obsr@example.invalid>\nDescription: install failure fixture\n",
    )?;
    let script = control.join("postinst");
    fs::write(&script, "#!/bin/sh\nexit 42\n")?;
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(script, fs::Permissions::from_mode(0o755))?;
    let fail_deb = "obsr-broken-install_1_all.deb";
    let mut command = Command::new("podman");
    command.args(["run", "--rm", "--pull=never", "--network=none"]);
    bind(&mut command, staging.path(), "/fixture", "rw,private,Z")?;
    checked(command.args([
        &install_image,
        "dpkg-deb",
        "--root-owner-group",
        "-b",
        "/fixture/broken",
        &format!("/fixture/{fail_deb}"),
    ]))?;
    let file_path = staging.path().join(fail_deb);
    let bytes = fs::read(&file_path)?;
    let object = object(
        &file_path,
        bytes.len().try_into()?,
        &hex::encode(Sha256::digest(bytes)),
    )?;
    let mut broken_inputs = inputs(&fixture)?;
    broken_inputs.dependencies.push(Dependency {
        name: "obsr-broken-install".into(),
        epoch: None,
        version: Some("1".into()),
        release: None,
        arch: Some("all".into()),
        binary: Some(fail_deb.into()),
        hdrmd5: None,
        origin: PublicOrigin::default(),
        flags: InstallFlags::default(),
        object,
    });
    let run = LocalRun::new(broken_inputs, profile, budget)?;
    let bad_root = OciRoot::new(&mounts)?;
    let mut log = Vec::new();
    let error = run
        .install(
            FreshRoot::directory(bad_root.0.path()),
            Session {
                backend: harness.backend(),
                cancellation: &LocalCancellation::default(),
                events: &mut |event| {
                    if let LocalEvent::Log(bytes) = event {
                        log.extend_from_slice(bytes);
                    }
                },
                staging: staging.path(),
            },
        )
        .expect_err("failed maintainer script must not produce a reusable root");
    ensure!(
        String::from_utf8_lossy(&log).contains("exit status 42"),
        "expected maintainer script failure, got {error:#}:\n{}",
        log_tail(&log)
    );
    Ok(())
}

#[test]
#[ignore = "requires a capped rootless Podman filesystem and pinned Debian build dependencies"]
fn collects_debian_artifacts_after_recipe_writes_home_cache() -> Result<()> {
    let TestSetup {
        fixture,
        mounts,
        budget,
        profile,
        staging,
        mut harness,
    } = setup()?;
    const PACKAGE: &str = "obsr-home-cache";
    const RECIPE: &str = "obsr-home-cache_1.dsc";
    const TARBALL: &str = "obsr-home-cache_1.tar.gz";
    let archive_path = staging.path().join(TARBALL);
    let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
        File::create(&archive_path)?,
        flate2::Compression::fast(),
    ));
    for (name, contents, mode) in [
        ("source/format", "3.0 (native)\n", 0o644),
        (
            "control",
            "Source: obsr-home-cache\nMaintainer: OBSR <obsr@example.invalid>\nBuild-Depends: debhelper-compat (= 13)\n\nPackage: obsr-home-cache\nArchitecture: all\nDescription: build home regression fixture\n",
            0o644,
        ),
        (
            "changelog",
            "obsr-home-cache (1) unstable; urgency=medium\n\n  * Exercise the build home.\n\n -- OBSR <obsr@example.invalid>  Thu, 24 Dec 2026 00:00:00 +0000\n",
            0o644,
        ),
        (
            "rules",
            "#!/usr/bin/make -f\n%:\n\tdh $@\noverride_dh_auto_build:\n\tmkdir -p \"$$HOME/.cache\"\n\tprintf 'cache survived\\n' > \"$$HOME/.cache/proof\"\n",
            0o755,
        ),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(mode);
        archive.append_data(
            &mut header,
            format!("{PACKAGE}-1/debian/{name}"),
            contents.as_bytes(),
        )?;
    }
    archive.into_inner()?.finish()?;
    let bytes = fs::read(&archive_path)?;
    let sha = hex::encode(Sha256::digest(&bytes));
    let md5 = hex::encode(md5::Md5::digest(&bytes));
    let size = bytes.len() as u64;
    let recipe = format!(
        "Format: 3.0 (native)\nSource: {PACKAGE}\nBinary: {PACKAGE}\nArchitecture: all\nVersion: 1\nMaintainer: OBSR <obsr@example.invalid>\nChecksums-Sha256:\n {sha} {size} {TARBALL}\nFiles:\n {md5} {size} {TARBALL}\n"
    );
    let recipe_path = staging.path().join(RECIPE);
    fs::write(&recipe_path, &recipe)?;
    let mut input = inputs(&fixture)?;
    input.package = PACKAGE.into();
    input.recipe = RECIPE.into();
    input.sources = vec![
        Source {
            name: RECIPE.into(),
            md5: None,
            object: object(
                &recipe_path,
                recipe.len() as u64,
                &hex::encode(Sha256::digest(recipe)),
            )?,
        },
        Source {
            name: TARBALL.into(),
            md5: None,
            object: object(&archive_path, size, &sha)?,
        },
    ];
    let run = LocalRun::new(input, profile, budget)?;
    let baseline = OciRoot::new(&mounts)?;
    let working = OciRoot::new(&mounts)?;
    let mut log = Vec::new();
    let mut capture = |event: LocalEvent<'_>| {
        if let LocalEvent::Log(bytes) = event {
            log.extend_from_slice(bytes);
        }
    };
    let identity = run
        .install(
            FreshRoot::directory(baseline.0.path()),
            Session {
                backend: harness.backend(),
                cancellation: &LocalCancellation::default(),
                events: &mut capture,
                staging: staging.path(),
            },
        )?
        .identity();
    checked(
        podman_unshare()
            .args(["cp", "-a", "--reflink=auto", "--"])
            .arg(baseline.0.path().join("."))
            .arg(working.0.path()),
    )?;
    let result = run
        .build(
            WorkRoot::directory(working.0.path(), identity),
            Session {
                backend: harness.backend(),
                cancellation: &LocalCancellation::default(),
                events: &mut capture,
                staging: staging.path(),
            },
        )
        .with_context(|| {
            format!(
                "collect and verify Debian build with HOME cache:\n{}",
                log_tail(&log)
            )
        })?;
    assert!(result.path().join("obsr-home-cache_1_all.deb").is_file());
    let cache = podman_unshare()
        .arg("cat")
        .arg(working.0.path().join("obsr-build/home/.cache/proof"))
        .output()?;
    assert!(
        cache.status.success(),
        "recipe did not leave its cache in the isolated HOME"
    );
    assert_eq!(cache.stdout, b"cache survived\n");
    Ok(())
}
