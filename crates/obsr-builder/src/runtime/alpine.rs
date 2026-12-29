// SPDX-License-Identifier: GPL-2.0-or-later

pub(super) mod install;
pub(super) mod package;
pub(crate) use package::visit_apk;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write as _,
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    time::UNIX_EPOCH,
};

use anyhow::{Context as _, Result, ensure};
use obsr_proto::builder::v1::{FileRole, Outcome, Phase};
use rustix::fs::{Gid, Uid, chown};

use super::{BUILD_GID, BUILD_UID, Context};
use crate::core::validate_output_name;

const TOP: &str = "/obsr-build";
const SOURCES: &str = "/obsr-build/SOURCES";
const OUTPUT_DIR: &str = "/obsr-build/APKS";
// abuild uses the basename of the recipe directory's parent as its repository.
const RECIPE_PARENT: &str = "/obsr-build/alpine-input/APKS";
const RECIPE_DIR: &str = "/obsr-build/alpine-input/APKS/recipe";
const APKBUILD: &str = "/obsr-build/alpine-input/APKS/recipe/APKBUILD";
const HOME: &str = "/obsr-build/alpine-home";
const TEMP: &str = "/obsr-build/alpine-home/tmp";
const SOURCETREE: &str = "/obsr-build/alpine-home/src";
const PKGTREE: &str = "/obsr-build/alpine-home/pkg";
const TOOLS: &str = "/obsr-build/alpine-tools";
const SHM: &str = "/dev/shm";

const CONFIG: &str = r#"
export JOBS="$OBSR_JOBS"
export MAKEFLAGS="-j$JOBS"
export SAMUFLAGS="$MAKEFLAGS"
export CARGO_BUILD_JOBS="$JOBS"
export CMAKE_BUILD_PARALLEL_LEVEL="$JOBS"
export CTEST_PARALLEL_LEVEL="$JOBS"
export GOMAXPROCS="$JOBS"
unset USE_CCACHE

obsr_check() {
    want_check || return 0
    if options_has checkroot; then
        check_fakeroot
    else
        runpart check
    fi
}
"#;

// abuild verify calls fetch internally, even for already supplied remote
// sources. Replace its downloader (not its checksum or source linking logic).
const OFFLINE_FETCH: &str = r#"#!/bin/sh
[ "$#" -eq 3 ] && [ "$1" = -d ] && [ "$2" = /obsr-build/SOURCES ] || exit 1
case "$3" in
    *::*) name=${3%%::*} ;;
    *) name=${3##*/} ;;
esac
case "$name" in
    ''|.|..|*/*) exit 1 ;;
esac
[ -f "$2/$name" ] || { echo 'Source not supplied for offline Alpine build' >&2; exit 1; }
"#;

pub(super) struct Expected {
    main: String,
    names: BTreeSet<String>,
}

pub(super) fn build(context: &mut Context<'_>) -> Result<Expected> {
    context.prepare_identity()?;
    context.phase(Phase::Build)?;
    let root = context.root;
    fs::create_dir_all(inside(root, RECIPE_PARENT))?;
    fs::create_dir(inside(root, RECIPE_DIR))?;
    for path in [HOME, TEMP] {
        let dir = inside(root, path);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        build_owner(&dir)?;
    }
    build_owner(&inside(root, OUTPUT_DIR))?;
    fs::create_dir(inside(root, TOOLS))?;
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(inside(root, TOOLS).join("abuild-fetch"))?
        .write_all(OFFLINE_FETCH.as_bytes())?;
    let config = inside(root, HOME).join(".abuild");
    fs::DirBuilder::new().mode(0o755).create(&config)?;
    File::create_new(config.join("abuild.conf"))?.write_all(CONFIG.as_bytes())?;

    let spec = context.spec;
    let sources = inside(root, SOURCES);
    let recipe_dir = inside(root, RECIPE_DIR);
    let recipe = inside(root, APKBUILD);
    for source in spec.sources() {
        context.check_running()?;
        context.heartbeat()?;
        let name = &source.name;
        if name == spec.recipe() {
            // A symlink would make abuild resolve the recipe outside its
            // category and therefore write to the wrong repository.
            fs::rename(sources.join(name), &recipe)?;
        } else {
            ensure!(name != "APKBUILD", "source name collides with APKBUILD");
            symlink(Path::new(SOURCES).join(name), recipe_dir.join(name))?;
        }
    }

    let epoch = match spec.spec().options.as_ref().and_then(|o| o.buildtime) {
        Some(time) => time.to_string(),
        None => fs::metadata(&recipe)?
            .modified()?
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .to_string(),
    };
    let mut command = abuild(context, &epoch);
    command.args([
        "check_arch",
        "validate",
        "verify",
        "unpack",
        "prepare",
        "build",
    ]);
    let status = context.command(&mut command)?;
    checked(context, status, "build")?;

    context.phase(Phase::Check)?;
    if spec.spec().checks.as_ref().and_then(|c| c.recipe_checks) == Some(false) {
        context.log(b"recipe_checks=disabled format=alpine action=skip-obsr_check\n")?;
    } else {
        context.log(b"recipe_checks=enabled format=alpine action=obsr_check-tool-decides\n")?;
        let status = context.command(abuild(context, &epoch).arg("obsr_check"))?;
        checked(context, status, "check")?;
    }

    let (status, output) = context.capture(abuild(context, &epoch).arg("listpkg"))?;
    checked(context, status, "listpkg")?;
    let limit = spec.spec().limits.as_ref().context("missing limits")?;
    let expected = expected_outputs(&output, limit.max_output_files)
        .inspect_err(|_| context.report.outcome = Outcome::RecipeFailure as i32)?;
    rootpkg(context, &epoch)?;
    Ok(expected)
}

fn inside(root: &Path, absolute: &str) -> PathBuf {
    root.join(absolute.trim_start_matches('/'))
}

fn build_owner(path: &Path) -> Result<()> {
    chown(
        path,
        Some(Uid::from_raw(BUILD_UID)),
        Some(Gid::from_raw(BUILD_GID)),
    )?;
    Ok(())
}

fn chroot(root: &Path) -> Command {
    let mut command = Command::new("/usr/bin/chroot");
    command
        .arg(format!("--userspec={BUILD_UID}:{BUILD_GID}"))
        .arg(format!("--groups={BUILD_GID}"))
        .arg(root)
        .env("HOME", HOME)
        .env("TMPDIR", TEMP)
        .env("USER", "obsrbuild");
    command
}

fn abuild(context: &Context<'_>, epoch: &str) -> Command {
    let mut command = chroot(context.root);
    let jobs = context.spec.budget().jobs.to_string();
    command
        .args(["/usr/bin/abuild", "-m", "-d"])
        .env("APKBUILD", APKBUILD)
        .env("SRCDEST", SOURCES)
        .env("REPODEST", TOP)
        .env("srcdir", SOURCETREE)
        .env("pkgbasedir", PKGTREE)
        .env("tmpdir", TEMP)
        .env("CARCH", &context.spec.spec().target_arch)
        .env("PATH", format!("{TOOLS}:/usr/sbin:/usr/bin:/sbin:/bin"))
        .env("OBSR_JOBS", jobs)
        // These sources are pinned snapshots, not an aports git checkout.
        .env("ABUILD_LAST_COMMIT", "unknown")
        .env("SOURCE_DATE_EPOCH", epoch);
    command
}

fn rootpkg(context: &mut Context<'_>, epoch: &str) -> Result<()> {
    // Every launcher supplies a fresh private tmpfs here. The private key is
    // never written to the build filesystem, even if the runner is killed.
    let key = tempfile::Builder::new()
        .prefix("obsr-abuild-")
        .tempdir_in(inside(context.root, SHM))?;
    let key_mount = Path::new(SHM).join(key.path().file_name().context("missing key directory")?);
    let key_home = key_mount.join("key");
    let result = (|| {
        // Keep the enclosing directory supervisor-owned so the build user
        // cannot rename it or replace the directory that cleanup removes.
        fs::set_permissions(key.path(), fs::Permissions::from_mode(0o711))?;
        let path = key.path().join("key");
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        build_owner(&path)?;
        let mut keygen = chroot(context.root);
        keygen
            .args([
                "/bin/sh",
                "-ec",
                r#"
/usr/bin/abuild-keygen -n -q >/dev/null 2>&1
set -- "$ABUILD_USERDIR"/*.rsa
[ "$#" -eq 1 ]
[ -f "$1" ]
mv "$1" "$ABUILD_USERDIR/signing.rsa"
rm "$1.pub"
"#,
            ])
            .env("HOME", &key_home)
            .env("TMPDIR", &key_home)
            .env("ABUILD_USERDIR", &key_home)
            .env("ABUILD_USERCONF", "/dev/null")
            .env("PACKAGER", "OBSR <build@obsr.invalid>");
        let status = context.command(&mut keygen)?;
        ensure!(
            status.success(),
            "Alpine temporary key generation failed: {status}"
        );
        let mut command = abuild(context, epoch);
        command
            .env("PACKAGER_PRIVKEY", key_home.join("signing.rsa"))
            .arg("rootpkg");
        let status = context.command(&mut command)?;
        checked(context, status, "rootpkg")
    })();
    // Context::command stops and reaps tool descendants before returning.
    key.close().context("remove Alpine temporary signing key")?;
    result
}

fn checked(context: &mut Context<'_>, status: ExitStatus, stage: &str) -> Result<()> {
    if status.success() {
        return Ok(());
    }
    if matches!(status.code(), Some(1..=124)) {
        context.report.outcome = Outcome::RecipeFailure as i32;
    }
    anyhow::bail!("abuild {stage} failed: {status}")
}

fn expected_outputs(output: &[u8], limit: u32) -> Result<Expected> {
    let mut names = BTreeSet::new();
    let mut main = None;
    for name in std::str::from_utf8(output)?.lines() {
        validate_output_name(name)?;
        ensure!(
            name.ends_with(".apk") && names.len() < limit as usize && names.insert(name.to_owned()),
            "invalid, repeated or excess abuild package filename: {name}"
        );
        if main.is_none() {
            main = Some(name.to_owned());
        }
    }
    Ok(Expected {
        main: main.context("empty abuild package list")?,
        names,
    })
}

pub(super) fn roles(
    files: &mut BTreeMap<String, File>,
    arch: &str,
    expected: Option<&Expected>,
    mut progress: impl FnMut() -> Result<()>,
) -> Result<BTreeMap<String, FileRole>> {
    if let Some(expected) = expected {
        ensure!(
            files.keys().eq(expected.names.iter()),
            "Alpine outputs do not match abuild listpkg"
        );
    }
    let mut identity = None;
    let mut main = None;
    let mut roles = BTreeMap::new();
    for (name, file) in files {
        progress()?;
        validate_output_name(name)?;
        let len = file.metadata()?.len();
        let info = package::inspect_with_progress(file, len, &mut progress)
            .with_context(|| format!("read Alpine package metadata from {name}"))?;
        ensure!(
            name.strip_suffix(".apk")
                .and_then(|stem| stem.strip_prefix(info.pkgname.as_str()))
                .and_then(|version| version.strip_prefix('-'))
                == Some(info.pkgver.as_str()),
            "Alpine filename disagrees with .PKGINFO: {name}"
        );
        ensure!(info.signed, "unsigned Alpine output: {name}");
        ensure!(
            info.matches_arch(arch),
            "unexpected Alpine package architecture for {name}"
        );
        let role = if info.pkgname == info.origin {
            ensure!(main.is_none(), "multiple Alpine main packages");
            main = Some(name.as_str());
            FileRole::MainPackage
        } else {
            FileRole::Package
        };
        let current = (info.origin, info.pkgver);
        if let Some(prior) = &identity {
            ensure!(
                prior == &current,
                "Alpine package {name} disagrees with the package set origin or version"
            );
        } else {
            identity = Some(current);
        }
        roles.insert(name.clone(), role);
    }
    let main = main.context("missing Alpine main package")?;
    if let Some(expected) = expected {
        ensure!(
            main == expected.main.as_str(),
            "Alpine main package disagrees with abuild listpkg"
        );
    }
    Ok(roles)
}

#[cfg(test)]
mod tests {
    use super::{CONFIG, expected_outputs};
    use std::process::Command;

    #[test]
    fn abuild_check_dispatch_respects_recipe_policy_and_checkroot() -> anyhow::Result<()> {
        let script = format!(
            r#"{CONFIG}
want_check() {{ [ "$check_enabled" = yes ]; }}
options_has() {{ [ "$1" = checkroot ] && [ "$check_root" = yes ]; }}
check_fakeroot() {{ printf root; return 17; }}
runpart() {{ printf '%s' "$1"; return 18; }}
check_enabled=$1
check_root=$2
obsr_check
"#
        );
        for (enabled, root, status, marker) in [
            ("yes", "yes", 17, "root"),
            ("yes", "no", 18, "check"),
            ("no", "yes", 0, ""),
        ] {
            let output = Command::new("/bin/sh")
                .env_clear()
                .args(["-ec", &script, "obsr-check", enabled, root])
                .output()?;
            assert_eq!(output.status.code(), Some(status));
            assert_eq!(output.stdout, marker.as_bytes());
        }
        Ok(())
    }

    #[test]
    fn abuild_list_preserves_main_and_rejects_non_flat_or_repeated_entries() -> anyhow::Result<()> {
        let expected = expected_outputs(b"z-1-r0.apk\na-1-r0.apk\n", 2)?;
        assert_eq!(expected.main, "z-1-r0.apk");
        assert!(expected_outputs(b"repo/x86_64/z-1-r0.apk\n", 2).is_err());
        assert!(expected_outputs(b"z-1-r0.apk\nz-1-r0.apk\n", 2).is_err());
        assert!(expected_outputs(b"z-1-r0.apk\na-1-r0.apk\n", 1).is_err());
        Ok(())
    }
}
