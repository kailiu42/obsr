//! The P1 subset of the upstream worker's obs-build invocation.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use obsr_buildrecipe::prjconf::{self, BuildConfig, FlagValue};
use obsr_model::xml::BuildInfo;

use super::{VmType, rpmlist, vm};
use crate::{config::WorkerConfig, hostinfo};

/// Rejects jobs outside P1 before resolving or downloading their inputs.
pub(crate) fn validate(cfg: &WorkerConfig, info: &BuildInfo) -> Result<()> {
    validate_job(&cfg.worker.hostarch, info)
}

fn validate_job(hostarch: &str, info: &BuildInfo) -> Result<()> {
    ensure!(
        info.followupfile.is_none() && info.followupsteps.unwrap_or_default() == 0,
        "followup builds are not supported"
    );
    ensure!(
        info.reprorepoid.is_none() && info.reprojobid.is_none(),
        "_reproduciblecheck builds are not supported"
    );
    ensure!(
        info.crossarch.is_none()
            && (info.hostarch.is_none() || info.hostarch == info.arch)
            && info.system_paths.is_empty()
            && !info.build_dependencies.iter().any(|dep| {
                dep.sysroot == Some(true)
                    || dep.cbpreinstall == Some(true)
                    || dep.cbinstall == Some(true)
            }),
        "cross builds are not supported"
    );
    ensure!(
        info.modules.is_empty()
            && info.modularity_package.is_none()
            && info.modularity_srcmd5.is_none()
            && info.modularity_macros.is_none()
            && info.modularity_label.is_none()
            && info.modularity_platform.is_none()
            && info.modularity_meta.is_none()
            && info.modularity_yaml.is_none(),
        "modularity is not supported"
    );
    ensure!(
        info.slsaprovenance != Some(true),
        "slsaprovenance is not supported"
    );
    ensure!(info.obsgendiff.is_none(), "obsgendiff is not supported");
    ensure!(
        info.preinstallimage.is_none(),
        "preinstallimage is not supported"
    );
    ensure!(
        info.image_types.is_empty()
            && info.container_paths.is_empty()
            && info.containerannotation.is_none(),
        "image mode is not supported"
    );
    if let Some(error) = info.error.as_deref().filter(|error| !error.is_empty()) {
        bail!("buildinfo reports an error: {error}");
    }
    recipe_name(info)?;
    CommandInfo::new(info)?.helper(hostarch)?;
    for dep in &info.build_dependencies {
        ensure!(
            !rpmlist::is_extra_source(dep),
            "additional source dependencies are not supported"
        );
        rpmlist::dependency_name(dep)?;
    }
    Ok(())
}

/// The recipe filename as materialized in `.build-srcdir`.
pub(crate) fn recipe_name(info: &BuildInfo) -> Result<&str> {
    let name = info
        .file
        .as_deref()
        .filter(|name| !name.is_empty())
        .or(info.specfile.as_deref())
        .context("buildinfo has no recipe filename")?;
    ensure!(
        !name.is_empty()
            && !name.starts_with('.')
            && !name.contains('/')
            && !name.chars().any(|ch| ch.is_whitespace() || ch.is_control()),
        "invalid recipe filename"
    );
    let kind = if name.starts_with("_service:") {
        name.rsplit_once(':').map_or(name, |(_, tail)| tail)
    } else {
        name
    };
    match kind {
        "_delta" | "_ptf" | "_reproduciblecheck" | "_preinstallimage" | "preinstallimage" => {
            bail!("{kind} builds are not supported");
        }
        _ if kind == "Dockerfile" || kind.starts_with("Dockerfile.") => {
            bail!("Dockerfile image builds are not supported");
        }
        "PKGBUILD" | "APKBUILD" => Ok(name),
        _ if kind.ends_with(".spec") || kind.ends_with(".dsc") => Ok(name),
        _ => bail!("unsupported recipe {name:?}: P1 supports spec, dsc, PKGBUILD, and APKBUILD"),
    }
}

/// Identifies the build root (and VM files) for both builds and control commands.
pub(super) fn root_args(cfg: &WorkerConfig, root: &Path) -> Vec<OsString> {
    let mut args = Vec::with_capacity(8);
    push_vm_root_args(&mut args, cfg.build.vm_type, root);
    args
}

fn push_vm_root_args(args: &mut Vec<OsString>, vm: VmType, root: &Path) {
    push_option(args, "--root", vm::build_root(root, vm));
    if vm != VmType::Chroot {
        push_option(args, "--vm-type", vm.as_str());
    }
    if disk_vm(vm) {
        push_option(args, "--vm-disk", root.join(".vm-disk"));
        push_option(args, "--vm-swap", root.join(".vm-swap"));
    }
}

fn disk_vm(vm: VmType) -> bool {
    matches!(vm, VmType::Kvm | VmType::Qemu)
}

/// The command and whether it exposes uninstalled package archives to the build.
#[derive(Debug)]
pub(super) struct Invocation {
    pub(super) argv: Vec<OsString>,
    pub(super) exposes_binary_archives: bool,
}

/// Inspects the recipe and renders argv, including the tool or cando helper at index zero.
pub(super) fn build(
    cfg: &WorkerConfig,
    root: &Path,
    info: &BuildInfo,
    recipe: &[u8],
) -> Result<Invocation> {
    render(
        &Settings {
            hostarch: &cfg.worker.hostarch,
            jobs: cfg.worker.jobs,
            threads: cfg.worker.threads,
            obs_build: &cfg.build.obs_build,
            vm_type: cfg.build.vm_type,
            memory: cfg.build.vm.memory,
            disk: cfg.build.vm.disk,
            swap: cfg.build.vm.swap,
            filesystem: &cfg.build.vm.filesystem,
        },
        root,
        info,
        recipe,
    )
}

struct Settings<'a> {
    hostarch: &'a str,
    jobs: u32,
    threads: u32,
    obs_build: &'a Path,
    vm_type: VmType,
    memory: u32,
    disk: u32,
    swap: u32,
    filesystem: &'a str,
}

struct CommandInfo<'a> {
    project: &'a str,
    repository: &'a str,
    package: &'a str,
    arch: &'a str,
    helper_arch: &'a str,
    srcmd5: &'a str,
    config: &'a str,
}

impl<'a> CommandInfo<'a> {
    fn new(info: &'a BuildInfo) -> Result<Self> {
        let arch = info.arch.as_ref().context("buildinfo has no target arch")?;
        Ok(Self {
            project: info
                .project
                .as_ref()
                .context("buildinfo has no project")?
                .as_ref(),
            repository: info
                .repository
                .as_ref()
                .context("buildinfo has no repository")?
                .as_ref(),
            package: info
                .package
                .as_ref()
                .context("buildinfo has no package")?
                .as_ref(),
            arch: arch.as_ref(),
            helper_arch: info.hostarch.as_ref().unwrap_or(arch).as_ref(),
            srcmd5: info
                .srcmd5
                .as_ref()
                .or(info.verifymd5.as_ref())
                .context("buildinfo has no source checksum")?
                .as_ref(),
            config: info
                .config
                .as_deref()
                .context("buildinfo has no project configuration")?,
        })
    }

    fn helper(&self, hostarch: &str) -> Result<Option<&'static str>> {
        hostinfo::helper(hostarch, self.helper_arch)
    }
}

fn render(
    settings: &Settings<'_>,
    root: &Path,
    info: &BuildInfo,
    recipe: &[u8],
) -> Result<Invocation> {
    let job = CommandInfo::new(info)?;
    let recipe_name = recipe_name(info)?;
    let features = inspect_recipe(recipe)?;
    let prjconf = prjconf::read_config(job.arch.as_bytes(), job.config.as_bytes());
    if let Some(error) = prjconf.parse_error.as_ref() {
        bail!("invalid project configuration: {error}");
    }
    ensure!(prjconf.modules.is_none(), "modularity is not supported");
    let enabled = |flag: &[u8]| prjconf.buildflag(flag).filter(|value| value.is_truthy());

    let mut args = Vec::with_capacity(52);
    if let Some(helper) = job.helper(settings.hostarch)? {
        args.push(helper.into());
    }
    args.push(settings.obs_build.into());
    push_vm_root_args(&mut args, settings.vm_type, root);
    if disk_vm(settings.vm_type) {
        args.extend(["--statistics".into(), "--vm-watchdog".into()]);
        push_nonzero(&mut args, "--memory", settings.memory);
        push_nonzero(&mut args, "--vmdisk-rootsize", settings.disk);
        push_nonzero(&mut args, "--vmdisk-swapsize", settings.swap);
        let filesystem =
            enabled(b"vmfstype").map_or(settings.filesystem.as_bytes(), FlagValue::as_bytes);
        if !filesystem.is_empty() {
            push_option(
                &mut args,
                "--vmdisk-filesystem",
                OsStr::from_bytes(filesystem),
            );
        }
        if let Some(options) = enabled(b"vmfsoptions") {
            push_option(
                &mut args,
                "--vmdisk-filesystem-options",
                OsStr::from_bytes(options.as_bytes()),
            );
        }
    } else if settings.vm_type == VmType::Lxc {
        push_nonzero(&mut args, "--memory", settings.memory);
    }

    args.extend([
        "--clean".into(),
        "--changelog".into(),
        "--baselibs-internal".into(),
    ]);
    push_option(&mut args, "--dist", root.join(".build.config"));
    push_option(&mut args, "--rpmlist", root.join(".build.rpmlist"));
    push_option(&mut args, "--logfile", root.join(".build.log"));
    if let Some(release) = &info.release {
        push_option(&mut args, "--release", release.as_str());
    }
    if info.debuginfo == Some(true) {
        args.push("--debug".into());
    }
    push_option(&mut args, "--arch", job.arch);
    let max_jobs = enabled(b"maxjobs")
        .and_then(|flag| {
            std::str::from_utf8(flag.as_bytes())
                .ok()?
                .parse::<u32>()
                .ok()
        })
        .filter(|max| *max != 0);
    let jobs = max_jobs.map_or(settings.jobs, |max| settings.jobs.min(max));
    push_nonzero(&mut args, "--jobs", jobs);
    push_nonzero(&mut args, "--threads", settings.threads);
    push_option(
        &mut args,
        "--reason",
        format!(
            "Building {} for project '{}' repository '{}' arch '{}' srcmd5 '{}'",
            job.package, job.project, job.repository, job.arch, job.srcmd5,
        ),
    );
    if enabled(b"nodisturl").is_none()
        && let Some(disturl) = info.disturl.as_deref().filter(|value| !value.is_empty())
    {
        push_option(&mut args, "--disturl", disturl);
    }
    if enabled(b"setvcs").is_some()
        && let Some(vcs) = info.vcs.as_deref().filter(|value| !value.is_empty())
    {
        push_option(&mut args, "--vcs", vcs);
    }
    if let Some(buildtime) = info.buildtime.filter(|time| *time != 0) {
        push_option(&mut args, "--buildtime", buildtime.to_string());
    }
    let (package, flavor) = job
        .package
        .rsplit_once(':')
        .filter(|(package, _)| !matches!(*package, "_product" | "_patchinfo"))
        .map_or((job.package, None), |(name, flavor)| (name, Some(flavor)));
    if features.needs_obspackage {
        args.push(format!("--obspackage={package}").into());
    }
    if let Some(flavor) = flavor {
        args.push(format!("--buildflavor={flavor}").into());
    }
    args.push(
        root.join(".build-srcdir")
            .join(recipe_name)
            .into_os_string(),
    );
    Ok(Invocation {
        argv: args,
        exposes_binary_archives: features.needs_binaries
            || engine_needs_binaries(recipe_name, &prjconf),
    })
}

fn engine_needs_binaries(recipe: &str, config: &BuildConfig) -> bool {
    // obs-build's recipe_set_buildtype checks the global engine before the
    // per-format flag. Only these two implicit archive consumers are in P1.
    let (flag, exposed_engine) = if recipe.ends_with(".spec") {
        (b"buildengine.spec".as_slice(), b"mock".as_slice())
    } else if recipe.ends_with(".dsc") {
        (b"buildengine.dsc".as_slice(), b"debootstrap".as_slice())
    } else {
        return false;
    };
    let engine = config
        .buildengine
        .as_ref()
        .map(|engine| engine.as_slice())
        .filter(|engine| !matches!(*engine, b"" | b"0" | b"UNDEFINED"))
        .or_else(|| config.buildflag(flag).map(FlagValue::as_bytes));
    engine == Some(exposed_engine)
}

#[derive(Debug, Default)]
struct RecipeFeatures {
    needs_binaries: bool,
    needs_obspackage: bool,
}

fn inspect_recipe(recipe: &[u8]) -> Result<RecipeFeatures> {
    const OBS_PACKAGE: &[u8] = b"@OBS_PACKAGE@";
    let mut features = RecipeFeatures::default();
    for line in recipe.split(|byte| *byte == b'\n') {
        if let Some(marker) = line
            .strip_prefix(b"#")
            .or_else(|| line.strip_prefix(b"Obs:"))
        {
            match marker.trim_ascii() {
                b"needsbinariesforbuild" if line.starts_with(b"#") => {
                    features.needs_binaries = true;
                }
                b"needspubkeyforbuild" if line.starts_with(b"#") => {
                    bail!("needspubkeyforbuild is not supported");
                }
                b"needssslcertforbuild" => bail!("needssslcertforbuild is not supported"),
                b"needsappxsslcertforbuild" => bail!("needsappxsslcertforbuild is not supported"),
                _ => {}
            }
        }
        if !features.needs_obspackage {
            features.needs_obspackage = line
                .windows(OBS_PACKAGE.len())
                .any(|window| window == OBS_PACKAGE);
        }
    }
    Ok(features)
}

fn push_option(args: &mut Vec<OsString>, key: &'static str, value: impl Into<OsString>) {
    args.push(key.into());
    args.push(value.into());
}

fn push_nonzero(args: &mut Vec<OsString>, key: &'static str, value: u32) {
    if value != 0 {
        push_option(args, key, value.to_string());
    }
}

#[cfg(test)]
mod tests {
    use obsr_model::xml::buildinfo::{BuildDependency, GeneratedDiffTarget, PreinstallImage};

    use super::*;

    fn job() -> BuildInfo {
        let mut info = BuildInfo::default();
        info.project = Some("home:demo".parse().unwrap());
        info.repository = Some("standard".parse().unwrap());
        info.package = Some("sample:flavor".parse().unwrap());
        info.arch = Some("i586".parse().unwrap());
        info.srcmd5 = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse().unwrap());
        info.config = Some(
            "BuildFlags: vmfstype:ext4 vmfsoptions:nodirindex setvcs\n\
             %ifarch i586\n\
             BuildFlags: maxjobs:2 nodisturl\n\
             %endif\n"
                .into(),
        );
        info.file = Some("sample.spec".into());
        info.release = Some("42.1".into());
        info.debuginfo = Some(true);
        info.disturl = Some("obs://obs/home:demo/standard/source-sample".into());
        info.vcs = Some("https://example.org/sample.git".into());
        info.buildtime = Some(123);
        info
    }

    fn settings(vm_type: VmType) -> Settings<'static> {
        Settings {
            vm_type,
            hostarch: "x86_64",
            jobs: 8,
            threads: 4,
            obs_build: Path::new("/usr/bin/build"),
            memory: 2048,
            disk: 10240,
            swap: 1024,
            filesystem: "xfs",
        }
    }

    #[test]
    fn golden_obs_build_argv() {
        for (vm_type, golden) in [
            (VmType::Kvm, include_str!("../../tests/golden/args/kvm.txt")),
            (
                VmType::Podman,
                include_str!("../../tests/golden/args/podman.txt"),
            ),
            (
                VmType::Chroot,
                include_str!("../../tests/golden/args/chroot.txt"),
            ),
            (
                VmType::Qemu,
                include_str!("../../tests/golden/args/qemu.txt"),
            ),
            (VmType::Lxc, include_str!("../../tests/golden/args/lxc.txt")),
        ] {
            let mut info = job();
            if vm_type == VmType::Chroot {
                info.arch = Some("x86_64".parse().unwrap());
                info.file = Some("_service:source:APKBUILD".into());
                info.config = Some("BuildFlags: setvcs:0\n".into());
            }
            let recipe: &[u8] = if vm_type == VmType::Chroot {
                b"pkgname=sample"
            } else {
                b"Name: @OBS_PACKAGE@"
            };
            let invocation = render(&settings(vm_type), Path::new("/jobs/0"), &info, recipe)
                .expect("render OBS command");
            assert_eq!(
                invocation.argv,
                golden.lines().map(OsString::from).collect::<Vec<_>>(),
                "{vm_type:?}"
            );
        }
    }

    #[test]
    fn raw_binary_exposure_follows_recipe_markers_and_effective_engines() {
        let settings = settings(VmType::Chroot);
        let mut info = job();
        for (name, recipe, config, exposed) in [
            (
                "sample.spec",
                "Name: sample\n#\tneedsbinariesforbuild ",
                "",
                true,
            ),
            ("sample.spec", "#needsbinariesforbuild-other\n", "", false),
            ("sample.spec", " # needsbinariesforbuild\n", "", false),
            ("sample.dsc", "Obs: needsbinariesforbuild\n", "", false),
            ("sample.spec", "", "BuildEngine: mock\n", true),
            ("sample.dsc", "", "BuildEngine: debootstrap\n", true),
            ("PKGBUILD", "", "BuildEngine: mock\n", false),
            (
                "sample.dsc",
                "",
                "BuildFlags: buildengine.dsc:debootstrap\n",
                true,
            ),
            (
                "sample.spec",
                "",
                "BuildFlags: buildengine.spec:mock\n",
                true,
            ),
            (
                "sample.spec",
                "",
                "BuildEngine: debbuild\nBuildFlags: buildengine.spec:mock\n",
                false,
            ),
        ] {
            info.file = Some(name.into());
            info.config = Some(config.into());
            let invocation = render(&settings, Path::new("/jobs/0"), &info, recipe.as_bytes())
                .expect("render job");
            assert_eq!(
                invocation.exposes_binary_archives, exposed,
                "{name}, {recipe:?}, {config:?}"
            );
        }
    }

    #[test]
    fn rejects_modes_outside_p1_even_with_service_prefix() {
        let mut info = job();
        for recipe in [
            "_delta",
            "_ptf",
            "_reproduciblecheck",
            "_preinstallimage",
            "_service:kiwi:sample.kiwi",
            "_service:docker:Dockerfile",
            "Dockerfile.spec",
            "image.productcompose",
            "mkosi.conf",
            "../sample.spec",
        ] {
            info.file = Some(recipe.into());
            assert!(recipe_name(&info).is_err(), "{recipe}");
        }
    }

    #[test]
    fn fails_unsupported_buildinfo_features_before_downloading() {
        type FeatureCase = (&'static str, fn(&mut BuildInfo));
        let cases: [FeatureCase; 11] = [
            ("followup", |info| {
                info.followupfile = Some("next.spec".parse().unwrap())
            }),
            ("_reproduciblecheck", |info| {
                info.reprojobid = info.srcmd5.clone()
            }),
            ("cross builds", |info| {
                info.crossarch = Some("x86_64".parse().unwrap())
            }),
            ("cross builds", |info| {
                info.hostarch = Some("x86_64".parse().unwrap())
            }),
            ("cross builds", |info| {
                let mut dep = BuildDependency::default();
                dep.sysroot = Some(true);
                info.build_dependencies.push(dep);
            }),
            ("modularity", |info| info.modules.push("module".into())),
            ("modularity", |info| {
                info.modularity_macros = Some("Macros:".into())
            }),
            ("slsaprovenance", |info| info.slsaprovenance = Some(true)),
            ("obsgendiff", |info| {
                info.obsgendiff = Some(GeneratedDiffTarget::default())
            }),
            ("preinstallimage", |info| {
                info.preinstallimage = Some(PreinstallImage::default())
            }),
            ("image mode", |info| info.image_types.push("product".into())),
        ];
        let base = job();
        validate_job("x86_64", &base).unwrap();
        for (reason, enable) in cases {
            let mut info = base.clone();
            enable(&mut info);
            let error = validate_job("x86_64", &info).unwrap_err();
            assert!(
                error.to_string().contains(reason),
                "expected {reason}, got {error}"
            );
        }
    }

    #[test]
    fn fails_certificate_and_key_requests_in_downloaded_recipes() {
        for (recipe, marker) in [
            ("Name: pkg\n# needspubkeyforbuild\n", "needspubkeyforbuild"),
            ("#\tneedssslcertforbuild  \r\n", "needssslcertforbuild"),
            ("Obs: needssslcertforbuild\n", "needssslcertforbuild"),
            (
                "Obs: needsappxsslcertforbuild\n",
                "needsappxsslcertforbuild",
            ),
        ] {
            let error = inspect_recipe(recipe.as_bytes()).unwrap_err();
            assert!(error.to_string().contains(marker), "{error}");
        }
    }
}
