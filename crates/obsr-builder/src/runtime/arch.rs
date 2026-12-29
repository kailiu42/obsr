// SPDX-License-Identifier: GPL-2.0-or-later

mod install;
pub(super) mod package;
pub(crate) use package::open_boot_archive;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write as _,
    os::unix::fs::{DirBuilderExt as _, symlink},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

use anyhow::{Context as _, Result, ensure};
use obsr_proto::builder::v1::{FileRole, Outcome, Phase};
use rustix::fs::{Gid, Uid, chown};

use super::{BUILD_GID, BUILD_UID, Context};
use crate::core::{arch::PackageInfo, is_arch_binary, validate_output_name};

pub(super) use install::install;

const TOP: &str = "/obsr-build";
const SOURCES: &str = "/obsr-build/SOURCES";
const RECIPE_DIR: &str = "/obsr-build/arch-recipe";
const BUILD_DIR: &str = "/obsr-build/arch-build";
const OUTPUT_DIR: &str = "/obsr-build/ARCHPKGS";
const HOME: &str = "/obsr-build/arch-home";
const TEMP: &str = "/obsr-build/arch-home/tmp";
const GNUPGHOME: &str = "/obsr-build/arch-home/gnupg";
const CONFIG: &str = "/obsr-build/makepkg.conf";

const MAKEPKG_CONFIG: &str = r#"
source /etc/makepkg.conf || exit 1
DLAGENTS=()
VCSCLIENTS=()
CARCH="$OBSR_ARCH"
MAKEFLAGS="-j$OBSR_JOBS"
BUILDENV+=(!distcc !ccache !sign)
PKGEXT='.pkg.tar.zst'
SRCEXT='.src.tar.gz'
"#;

pub(super) fn build(context: &mut Context<'_>) -> Result<()> {
    context.prepare_identity()?;
    context.phase(Phase::Build)?;
    for path in [RECIPE_DIR, BUILD_DIR, HOME, TEMP, GNUPGHOME] {
        let path = inside(context.root, path);
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        build_owner(&path)?;
    }
    build_owner(&inside(context.root, OUTPUT_DIR))?;
    File::create_new(inside(context.root, CONFIG))?.write_all(MAKEPKG_CONFIG.as_bytes())?;
    File::create_new(inside(context.root, GNUPGHOME).join("gpg.conf"))?
        .write_all(b"no-auto-key-retrieve\nauto-key-locate local\n")?;

    let spec = context.spec;
    let recipe = spec.recipe();
    let mut supplied = BTreeSet::new();
    let recipe_dir = inside(context.root, RECIPE_DIR);
    let sources = inside(context.root, SOURCES);
    for source in spec.sources() {
        context.check_running()?;
        context.heartbeat()?;
        let name = source.name.as_str();
        let target = recipe_dir.join(name);
        supplied.insert(name);
        if name == recipe {
            // makepkg may rewrite a computed pkgver; the published source
            // archive must include the same actual version as the binaries.
            fs::rename(sources.join(name), &target)?;
            build_owner(&target)?;
        } else {
            symlink(Path::new(SOURCES).join(name), target)?;
        }
    }

    let mut command = makepkg(context, "--printsrcinfo")?;
    let (status, output) = context.capture(&mut command)?;
    checked(context, status, "--printsrcinfo")?;
    let preflight = (|| -> Result<()> {
        let declared = package::parse_srcinfo(std::str::from_utf8(&output)?)?;
        for name in &declared.sources {
            ensure!(
                supplied.contains(name.as_str()),
                "missing Arch source file {name}"
            );
        }
        for package in &declared.packages {
            declared.output_arch(Some(package), &spec.spec().target_arch)?;
        }
        Ok(())
    })();
    preflight.inspect_err(|_| context.report.outcome = Outcome::RecipeFailure as i32)?;

    for mode in ["--nobuild", "--noextract"] {
        let mut command = makepkg(context, mode)?;
        let status = context.command(&mut command)?;
        checked(context, status, mode)?;
    }
    let mut command = makepkg(context, "--packagelist")?;
    let (status, output) = context.capture(&mut command)?;
    checked(context, status, "--packagelist")?;
    let expected = expected_outputs(&output)
        .inspect_err(|_| context.report.outcome = Outcome::RecipeFailure as i32)?;

    let mut command = makepkg(context, "--allsource")?;
    let status = context.command(&mut command)?;
    checked(context, status, "--allsource")?;
    for entry in fs::read_dir(inside(context.root, OUTPUT_DIR))? {
        context.check_running()?;
        context.heartbeat()?;
        let name = entry?.file_name();
        if let Some(name) = name.to_str()
            && is_arch_binary(name)
            && !expected.contains(name)
        {
            context.report.outcome = Outcome::RecipeFailure as i32;
            anyhow::bail!("Arch binary not listed by makepkg --packagelist: {name}");
        }
    }
    context.phase(Phase::Check)
}

fn expected_outputs(output: &[u8]) -> Result<BTreeSet<&str>> {
    let mut expected = BTreeSet::new();
    for path in std::str::from_utf8(output)?.lines() {
        let name = path
            .strip_prefix(OUTPUT_DIR)
            .and_then(|path| path.strip_prefix('/'))
            .context("makepkg announced a package outside ARCHPKGS")?;
        validate_output_name(name)?;
        ensure!(
            is_arch_binary(name) && expected.insert(name),
            "invalid or repeated makepkg package filename: {name}"
        );
    }
    ensure!(!expected.is_empty(), "empty makepkg package list");
    Ok(expected)
}

fn inside(root: &Path, absolute_path: &str) -> PathBuf {
    root.join(absolute_path.trim_start_matches('/'))
}

fn build_owner(path: &Path) -> Result<()> {
    chown(
        path,
        Some(Uid::from_raw(BUILD_UID)),
        Some(Gid::from_raw(BUILD_GID)),
    )?;
    Ok(())
}

fn makepkg(context: &mut Context<'_>, mode: &str) -> Result<Command> {
    let spec = context.spec.spec();
    let jobs = context.spec.budget().jobs.to_string();
    let parallel = format!("-j{jobs}");
    let mut command = Command::new("/usr/bin/chroot");
    command
        .arg(format!("--userspec={BUILD_UID}:{BUILD_GID}"))
        .arg(format!("--groups={BUILD_GID}"))
        .arg(context.root)
        .args([
            "/usr/bin/makepkg",
            "--dir",
            RECIPE_DIR,
            "--config",
            CONFIG,
            "--nocolor",
            "--nosign",
            "-p",
            context.spec.recipe(),
            mode,
        ])
        .env("HOME", HOME)
        .env("XDG_CONFIG_HOME", format!("{HOME}/.config"))
        .env("TMPDIR", TEMP)
        .env("GNUPGHOME", GNUPGHOME)
        .env("OBSR_ARCH", &spec.target_arch)
        .env("OBSR_JOBS", &jobs)
        .env("BUILDDIR", BUILD_DIR)
        .env("SRCDEST", RECIPE_DIR)
        .env("PKGDEST", OUTPUT_DIR)
        .env("SRCPKGDEST", OUTPUT_DIR)
        .env("LOGDEST", TOP)
        .env("MAKEFLAGS", &parallel)
        .env("NINJAFLAGS", &parallel);
    for variable in [
        "CMAKE_BUILD_PARALLEL_LEVEL",
        "CARGO_BUILD_JOBS",
        "GOMAXPROCS",
        "MESON_NUM_PROCESSES",
        "RAYON_NUM_THREADS",
        "npm_config_jobs",
    ] {
        command.env(variable, &jobs);
    }
    if let Some(buildtime) = spec.options.as_ref().and_then(|options| options.buildtime) {
        command.env("SOURCE_DATE_EPOCH", buildtime.to_string());
    }
    let suppression = check_suppression_arg(
        mode,
        spec.checks.as_ref().and_then(|checks| checks.recipe_checks),
    );
    if mode == "--noextract" {
        context.log(if suppression.is_some() {
            b"recipe_checks=disabled format=arch action=--nocheck\n"
        } else {
            b"recipe_checks=enabled format=arch action=tool-decides\n"
        })?;
    }
    command.args(suppression);
    Ok(command)
}

fn check_suppression_arg(mode: &str, recipe_checks: Option<bool>) -> Option<&'static str> {
    // Only --noextract runs the check() function: --nobuild stops after
    // preparing sources, and metadata and source archive modes do not build.
    (mode == "--noextract" && recipe_checks == Some(false)).then_some("--nocheck")
}

fn checked(context: &mut Context<'_>, status: ExitStatus, mode: &str) -> Result<()> {
    if status.success() {
        return Ok(());
    }
    // makepkg distinguishes an invalid launcher/configuration from failures
    // in dependencies, source verification and recipe functions.
    if !matches!(status.code(), Some(2 | 3 | 10 | 11 | 15 | 125..=127)) {
        context.report.outcome = Outcome::RecipeFailure as i32;
    }
    anyhow::bail!("makepkg {mode} failed: {status}")
}

pub(super) fn roles(
    files: &mut BTreeMap<String, File>,
    arch: &str,
    mut progress: impl FnMut() -> Result<()>,
) -> Result<BTreeMap<String, FileRole>> {
    let mut sources = files
        .iter_mut()
        .filter(|(name, _)| package::source_stem(name).is_some());
    let (source_name, source_file) = sources.next().context("missing Arch source archive")?;
    ensure!(sources.next().is_none(), "multiple Arch source archives");
    let declared = package::output_source(source_file, source_name, &mut progress)
        .with_context(|| format!("read Arch source declarations from {source_name}"))?;
    let expected = format!("{}-{}", declared.base, declared.version);
    ensure!(
        package::source_stem(source_name) == Some(expected.as_str()),
        "Arch source archive filename disagrees with .SRCINFO: {source_name}"
    );

    let source_name = source_name.clone();
    let binaries = files
        .iter_mut()
        .filter(|(name, _)| *name != &source_name)
        .map(|(name, file)| {
            progress()?;
            ensure!(is_arch_binary(name), "unexpected Arch output file: {name}");
            let info = package::output_binary(file, name, &mut progress)
                .with_context(|| format!("read Arch binary metadata from {name}"))?;
            Ok((name.as_str(), info))
        });
    let mut roles = binary_roles(&declared, binaries, arch)?;
    roles.insert(source_name, FileRole::SourcePackage);
    Ok(roles)
}

fn binary_roles<'a>(
    declared: &package::SourceInfo,
    binaries: impl IntoIterator<Item = Result<(&'a str, PackageInfo)>>,
    arch: &str,
) -> Result<BTreeMap<String, FileRole>> {
    let mut expected = BTreeMap::new();
    for (index, package) in declared.packages.iter().enumerate() {
        let target = declared.output_arch(Some(package), arch)?;
        let role = if index == 0 {
            FileRole::MainPackage
        } else {
            FileRole::Package
        };
        expected.insert(package.name.as_str(), (target, role));
    }
    let debug = format!("{}-debug", declared.base);
    let mut seen_debug = false;
    let mut roles = BTreeMap::new();
    for entry in binaries {
        let (name, info) = entry?;
        let stem = format!("{}-{}-{}", info.name, info.version, info.arch);
        ensure!(
            package::binary_stem(name) == Some(stem.as_str()),
            "Arch binary filename disagrees with .PKGINFO: {name}"
        );
        ensure!(
            info.base.as_deref() == Some(declared.base.as_str())
                && info.version == declared.version,
            "Arch binary {name} disagrees with source package base or version"
        );
        let (target, role) = if let Some(value) = expected.remove(info.name.as_str()) {
            ensure!(
                !info.debug,
                "Arch debug artifact cannot satisfy a declared package: {name}"
            );
            value
        } else {
            ensure!(
                info.debug
                    && !seen_debug
                    && info.name == debug
                    && !declared
                        .packages
                        .iter()
                        .any(|package| package.name == debug),
                "undeclared or duplicate Arch binary package: {name}"
            );
            seen_debug = true;
            (declared.output_arch(None, arch)?, FileRole::Package)
        };
        ensure!(
            info.arch == target,
            "unexpected Arch binary architecture for {name}"
        );
        roles.insert(name.to_owned(), role);
    }
    ensure!(
        expected.is_empty(),
        "missing Arch binary packages: {:?}",
        expected.keys()
    );
    Ok(roles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::arch::parse_pkginfo;

    #[test]
    fn only_binary_build_can_suppress_recipe_checks() {
        for mode in [
            "--printsrcinfo",
            "--nobuild",
            "--packagelist",
            "--allsource",
        ] {
            assert_eq!(check_suppression_arg(mode, Some(false)), None, "{mode}");
        }
        assert_eq!(
            check_suppression_arg("--noextract", Some(false)),
            Some("--nocheck")
        );
        assert_eq!(check_suppression_arg("--noextract", Some(true)), None);
        assert_eq!(check_suppression_arg("--noextract", None), None);
    }

    const SPLIT: &str = "\
pkgbase = family
 pkgver = 4.2
 pkgrel = 3
 epoch = 2
 arch = x86_64

pkgname = z-main

pkgname = a-doc
 arch = any
";

    fn binary<'a>(
        file: &'a str,
        name: &str,
        version: &str,
        arch: &str,
    ) -> Result<(&'a str, PackageInfo)> {
        Ok((
            file,
            parse_pkginfo(&format!(
                "pkgname = {name}\npkgbase = family\npkgver = {version}\narch = {arch}\n"
            ))?,
        ))
    }

    #[test]
    fn split_main_follows_declaration_order_not_filename_or_pkgbase() -> Result<()> {
        let declared = package::parse_srcinfo(SPLIT)?;
        let main = "z-main-2:4.2-3-x86_64.pkg.tar.zst";
        let docs = "a-doc-2:4.2-3-any.pkg.tar.zst";
        let debug = "family-debug-2:4.2-3-x86_64.pkg.tar.zst";
        let roles = binary_roles(
            &declared,
            [
                binary(docs, "a-doc", "2:4.2-3", "any"),
                Ok((
                    debug,
                    parse_pkginfo(
                        "pkgname = family-debug\npkgbase = family\npkgver = 2:4.2-3\narch = x86_64\nxdata = pkgtype=debug\n",
                    )?,
                )),
                binary(main, "z-main", "2:4.2-3", "x86_64"),
            ],
            "x86_64",
        )?;
        assert_eq!(
            roles,
            BTreeMap::from([
                (main.to_owned(), FileRole::MainPackage),
                (docs.to_owned(), FileRole::Package),
                (debug.to_owned(), FileRole::Package),
            ])
        );
        Ok(())
    }

    #[test]
    fn split_rejects_missing_outputs_and_metadata_mismatches() -> Result<()> {
        let declared = package::parse_srcinfo(SPLIT)?;
        let main = || {
            binary(
                "z-main-2:4.2-3-x86_64.pkg.tar.zst",
                "z-main",
                "2:4.2-3",
                "x86_64",
            )
        };
        let error = binary_roles(&declared, [main()], "x86_64").unwrap_err();
        assert!(error.to_string().contains("missing Arch binary packages"));
        for (name, version, arch, error) in [
            ("a-doc", "4.2-3", "any", "disagrees with source"),
            (
                "a-doc",
                "2:4.2-3",
                "x86_64",
                "unexpected Arch binary architecture",
            ),
            ("extra", "2:4.2-3", "any", "undeclared or duplicate"),
        ] {
            let filename = format!("{name}-{version}-{arch}.pkg.tar.zst");
            let actual = binary_roles(
                &declared,
                [main(), binary(&filename, name, version, arch)],
                "x86_64",
            )
            .unwrap_err();
            assert!(actual.to_string().contains(error), "{actual:#}");
        }
        Ok(())
    }
}
