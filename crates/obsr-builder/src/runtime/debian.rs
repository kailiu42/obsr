// SPDX-License-Identifier: GPL-2.0-or-later

mod install;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::DirBuilderExt as _,
    path::Path,
    process::Command,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_proto::builder::v1::{self, FileRole, Outcome, Phase};
use rustix::fs::{Gid, Mode, OFlags, Uid, chown, open, openat};

use super::{BUILD_GID, BUILD_UID, Context};
use crate::core::{debian as declarations, debian_arch};

pub(super) fn install(context: &mut Context<'_>) -> Result<()> {
    install::install(context)
}

pub(super) use install::verify_archive;

pub(super) const WORK_TREE: &str = "tree";
const SOURCES: &str = "/obsr-build/SOURCES";
const DECLARED: &str = "/obsr-build/debian-input";
const OUTPUT: &str = "/obsr-build/DEBS";
const HOME: &str = "/obsr-build/home";

pub(super) fn build(context: &mut Context<'_>) -> Result<()> {
    context.prepare_identity()?;
    context.phase(Phase::Build)?;
    let home = context.root.join(HOME.trim_start_matches('/'));
    fs::DirBuilder::new().mode(0o700).create(&home)?;
    chown(
        &home,
        Some(Uid::from_raw(BUILD_UID)),
        Some(Gid::from_raw(BUILD_GID)),
    )?;
    let recipe = context.spec.recipe();
    let sources = context.root.join(SOURCES.trim_start_matches('/'));
    let dir = open(
        &sources,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let names: BTreeSet<_> = context
        .spec
        .sources()
        .iter()
        .map(|source| source.name.as_str())
        .collect();
    let open_source = |name: &str| -> Result<File> {
        ensure!(
            names.contains(name),
            "recipe references missing artifact {name}"
        );
        let file = File::from(openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(file.metadata()?.is_file(), "non-regular Debian build input");
        Ok(file)
    };
    let selected = declarations::verify_source(recipe, open_source, || {
        context.check_running()?;
        context.heartbeat()
    });
    let selected =
        selected.inspect_err(|_| context.report.outcome = Outcome::RecipeFailure as i32)?;
    // Give dpkg-source only the verified declaration and its attachments; an
    // unrelated OBS source or service output is not a Debian source input.
    let declared = context.root.join(DECLARED.trim_start_matches('/'));
    fs::create_dir(&declared)?;
    for name in selected.iter().map(String::as_str).chain([recipe]) {
        fs::rename(sources.join(name), declared.join(name))?;
    }

    let mut unpack = as_build_user(context.root, OUTPUT, "/usr/bin/dpkg-source");
    unpack.args(["-x", &format!("{DECLARED}/{recipe}"), WORK_TREE]);
    checked(context, &mut unpack, "dpkg-source -x")?;

    let mut build = as_build_user(
        context.root,
        &format!("{OUTPUT}/{WORK_TREE}"),
        "/usr/bin/dpkg-buildpackage",
    );
    let spec = context.spec.spec();
    let jobs = context.spec.budget().jobs;
    let configured = spec
        .options
        .as_ref()
        .and_then(|options| options.tools.as_ref())
        .and_then(|tools| tools.debian.as_ref());
    let mut options = Vec::new();
    if let Some(debian) = configured {
        for option in &debian.build_options {
            match v1::DebianBuildOption::try_from(*option)? {
                v1::DebianBuildOption::Noopt => options.push("noopt"),
                v1::DebianBuildOption::Terse => options.push("terse"),
                _ => unreachable!("validated Debian option"),
            }
        }
        build.env("DEB_BUILD_PROFILES", debian.build_profiles.join(" "));
    }
    if spec.checks.as_ref().and_then(|policy| policy.recipe_checks) == Some(false) {
        options.push("nocheck");
    }
    if let Some(buildtime) = spec.options.as_ref().and_then(|options| options.buildtime) {
        build.env("SOURCE_DATE_EPOCH", buildtime.to_string());
    }
    // -sa keeps original source archives in the upload declaration even on a
    // non-initial Debian revision. -j also sets dpkg's own parallelism policy.
    build.args(["-us", "-uc", "-sa", &format!("-j{jobs}")]);
    build.env(
        "DEB_BUILD_OPTIONS",
        parallel_options(&options.join(" "), jobs),
    );
    checked(context, &mut build, "dpkg-buildpackage")?;
    context.phase(Phase::Check)
}

fn parallel_options(configured: &str, jobs: u32) -> String {
    let mut merged = format!("parallel={jobs}");
    for option in configured.split_ascii_whitespace() {
        if !option.starts_with("parallel=") {
            merged.push(' ');
            merged.push_str(option);
        }
    }
    merged
}

fn as_build_user(root: &Path, cwd: &str, tool: &str) -> Command {
    let mut command = Command::new("/usr/bin/chroot");
    command
        .arg(format!("--userspec={BUILD_UID}:{BUILD_GID}"))
        .arg(format!("--groups={BUILD_GID}"))
        .arg(root)
        .args([
            "/bin/sh",
            "-ec",
            "cd \"$1\"; shift; exec \"$@\"",
            "obsr-debian",
            cwd,
            tool,
        ])
        .env("HOME", HOME);
    command
}

fn checked(context: &mut Context<'_>, command: &mut Command, label: &str) -> Result<()> {
    let status = context.command(command)?;
    if !status.success() {
        if !matches!(status.code(), Some(125..=127)) {
            context.report.outcome = Outcome::RecipeFailure as i32;
        }
        bail!("{label} failed: {status}");
    }
    Ok(())
}

pub(super) fn roles(
    files: &mut BTreeMap<String, File>,
    arch: &str,
    mut progress: impl FnMut() -> Result<()>,
) -> Result<BTreeMap<String, FileRole>> {
    let source = declarations::verify_outputs(files, &BTreeSet::new(), true, &mut progress)?
        .context("missing Debian source identity")?;
    let mut roles = BTreeMap::new();
    let mut main = None;
    let mut source_named = false;
    for (name, file) in files {
        progress()?;
        let role = if let Some(suffix) = ["deb", "udeb", "ddeb"].into_iter().find(|ext| {
            name.rsplit_once('.')
                .is_some_and(|(_, actual)| actual == *ext)
        }) {
            let (package, version, actual_arch) = install::read_binary(file)
                .with_context(|| format!("read Debian binary metadata for {name}"))?;
            ensure!(
                actual_arch == "all" || actual_arch == debian_arch(arch),
                "unexpected Debian binary architecture for {name}"
            );
            let version = version
                .split_once(':')
                .map_or(version.as_str(), |(_, rest)| rest);
            ensure!(
                *name == format!("{package}_{version}_{actual_arch}.{suffix}"),
                "Debian artifact name disagrees with its control metadata: {name}"
            );
            // A source and its principal binary need not have the same name.
            // Prefer the exact match, otherwise the first ordinary .deb.
            if suffix == "deb" && !package.ends_with("-dbgsym") {
                if !source_named && package == source {
                    main = Some(name.clone());
                    source_named = true;
                } else if main.is_none() {
                    main = Some(name.clone());
                }
            }
            FileRole::Package
        } else if name.ends_with(".changes") || name.ends_with(".buildinfo") {
            FileRole::Auxiliary
        } else {
            FileRole::SourcePackage
        };
        roles.insert(name.clone(), role);
    }
    let main = main.context("missing main Debian binary package")?;
    roles.insert(main, FileRole::MainPackage);
    Ok(roles)
}

#[cfg(test)]
#[test]
fn replaces_all_parallel_hints_without_discarding_other_options() {
    assert_eq!(
        parallel_options("noopt  parallel=99\tnocheck parallel=1 terse", 4),
        "parallel=4 noopt nocheck terse"
    );
}
